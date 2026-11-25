/*
 * Copyright 2014-2026 Andrew Gaul <andrew@gaul.org>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.gaul.s3proxy.nio2blob;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.UserDefinedFileAttributeView;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import com.google.common.collect.Lists;
import com.google.common.jimfs.Configuration;
import com.google.common.jimfs.Jimfs;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * A key's versions are named by UUIDv7s of the time each was stored.  A
 * count in memory started over with every store, and gave a restarted one,
 * or a second one on the same directory, the ids and archive names the
 * first had already used: the archive rename replaced the version kept
 * under that name, and the id named two objects.
 */
public final class Nio2VersionNumberTest {
    private static final String CONTAINER = "container";
    private static final String KEY = "key";
    private static final byte[] CONTENT =
            "content".getBytes(StandardCharsets.UTF_8);
    /** Puts each thread makes to the one key. */
    private static final int PUTS = 50;
    /** Threads for each of the two stores. */
    private static final int THREADS = 2;

    private FileSystem fileSystem;
    private Path containerPath;
    private AbstractNio2BlobStore store;

    /** A versioning store over a filesystem the test looks into. */
    private static final class Nio2Store extends AbstractNio2BlobStore {
        Nio2Store(Path root) {
            super(root);
        }

        @Override
        public boolean supportsVersioning() {
            return true;
        }
    }

    @BeforeEach
    public void setUp() {
        fileSystem = Jimfs.newFileSystem(Configuration.unix().toBuilder()
                .setAttributeViews("posix", "user")
                .setWorkingDirectory("/")
                .build());
        store = newStore();
        store.createContainer(CONTAINER);
        store.putBucketVersioning(CONTAINER, BucketVersioningStatus.ENABLED);
        containerPath = fileSystem.getPath("/", CONTAINER);
    }

    @AfterEach
    public void tearDown() throws IOException {
        fileSystem.close();
    }

    /** A store opened again on the directory goes on from where it was. */
    @Test
    public void testRestartedStoreKeepsEveryVersion() {
        var written = new ArrayList<String>();
        written.add(put(store, KEY));
        written.add(put(store, KEY));
        var restarted = newStore();
        written.add(put(restarted, KEY));
        written.add(put(restarted, KEY));

        assertThat(versionIds(restarted)).containsExactlyElementsOf(
                Lists.reverse(written));
    }

    /** Nor does an id come back once the version it named is gone. */
    @Test
    public void testDeletedVersionIdIsNotMintedAgain() {
        String deleted = put(store, KEY);
        store.removeBlob(DeleteObjectRequest.builder()
                .bucket(CONTAINER).key(KEY).versionId(deleted).build());

        assertThat(put(newStore(), KEY)).isNotEqualTo(deleted);
    }

    /**
     * With the lock files gone, the next write numbers its version past
     * those still kept, and replaces none.
     */
    @Test
    public void testLostLockFilesLoseNoVersion() throws IOException {
        var written = new ArrayList<String>();
        written.add(put(store, KEY));
        written.add(put(store, KEY));
        written.add(put(store, KEY));
        deleteRecursively(containerPath.resolve(".s3proxy-locks"));
        written.add(put(newStore(), KEY));

        assertThat(versionIds(store)).containsExactlyElementsOf(
                Lists.reverse(written));
    }

    /** Nor does deleting an older version give its id to the next. */
    @Test
    public void testIdAfterDeletingAnOlderVersionIsNew() {
        String oldest = put(store, KEY);
        String middle = put(store, KEY);
        String newest = put(store, KEY);
        store.removeBlob(DeleteObjectRequest.builder()
                .bucket(CONTAINER).key(KEY).versionId(middle).build());

        String next = put(store, KEY);

        assertThat(next).isNotIn(oldest, middle, newest);
        assertThat(versionIds(store)).containsExactly(next, newest, oldest);
    }

    /**
     * A write that would be stored at a time no later than the key's newest
     * version, which another host's clock can leave ahead of this one's, is
     * refused as SlowDown for the client to retry, and stores nothing.
     */
    @Test
    public void testWriteBehindTheNewestVersionIsSlowDown()
            throws IOException {
        String written = put(store, KEY);
        String ahead = new UUID(((System.currentTimeMillis() + 3_600_000L) <<
                16) | 0x7000L, 0x8000000000000000L).toString();
        Files.getFileAttributeView(containerPath.resolve(KEY),
                UserDefinedFileAttributeView.class).write("version-id",
                        StandardCharsets.UTF_8.encode(ahead));

        assertThatThrownBy(() -> put(store, KEY))
                .isInstanceOfSatisfying(S3Exception.class, e -> {
                    assertThat(e.statusCode()).isEqualTo(503);
                    assertThat(e.awsErrorDetails().errorCode())
                            .isEqualTo("SlowDown");
                });
        assertThat(versionIds(store)).containsExactly(ahead);
        assertThat(written).isNotEqualTo(ahead);
    }

    /**
     * A file written through the filesystem keeps whatever time the client
     * gave it, as rsync -t and cp -p keep the time of the file copied.
     * Archived as the key's null version, it still sorts after every
     * version stored before it, and is what deleting the current version
     * brings back.
     */
    @Test
    public void testOldFileTimeKeepsItsPlace() throws IOException {
        String oldest = put(store, KEY);
        put(store, KEY);
        var path = containerPath.resolve(KEY);
        Files.delete(path);
        Files.write(path, "copied".getBytes(StandardCharsets.UTF_8));
        Files.setLastModifiedTime(path, FileTime.from(Instant.EPOCH));
        String newest = put(store, KEY);

        assertThat(versionIds(store)).containsExactly(newest, "null", oldest);

        store.removeBlob(DeleteObjectRequest.builder()
                .bucket(CONTAINER).key(KEY).versionId(newest).build());

        assertThat(versionIds(store)).containsExactly("null", oldest);
        assertThat(Files.readString(path)).isEqualTo("copied");
        assertThat(put(store, KEY)).isNotIn(oldest, newest);
        assertThat(versionIds(store)).hasSize(3).endsWith("null", oldest);
    }

    /** Every put either store answered is a version of the key. */
    @Test
    public void testTwoStoresPuttingOneKeyLoseNoVersion() throws Exception {
        var other = newStore();
        var answered = ConcurrentHashMap.<String>newKeySet();
        var failure = new AtomicReference<Throwable>();
        var start = new CountDownLatch(1);
        var threads = new ArrayList<Thread>();
        for (var racer : List.of(store, other)) {
            for (int i = 0; i < THREADS; ++i) {
                threads.add(new Thread(() -> {
                    try {
                        start.await();
                        for (int put = 0; put < PUTS; ++put) {
                            answered.add(put(racer, KEY));
                        }
                    } catch (InterruptedException | RuntimeException e) {
                        failure.compareAndSet(null, e);
                    }
                }));
            }
        }
        threads.forEach(Thread::start);
        start.countDown();
        for (var thread : threads) {
            thread.join();
        }

        assertThat(failure.get()).isNull();
        assertThat(answered).hasSize(2 * THREADS * PUTS);
        assertThat(versionIds(store))
                .containsExactlyInAnyOrderElementsOf(answered);
    }

    /**
     * A key's versions list newest first by their ids, whatever time their
     * files carry: a client writing through the filesystem may touch one.
     */
    @Test
    public void testVersionsListByIdNotFileTime() throws IOException {
        var written = List.of(put(store, KEY), put(store, KEY),
                put(store, KEY));
        Files.setLastModifiedTime(containerPath.resolve(KEY),
                FileTime.from(Instant.EPOCH));

        assertThat(versionIds(store)).containsExactlyElementsOf(
                Lists.reverse(written));
    }

    private static void deleteRecursively(Path path) throws IOException {
        if (Files.isDirectory(path)) {
            try (var children = Files.list(path)) {
                for (var child : children.toList()) {
                    deleteRecursively(child);
                }
            }
        }
        Files.delete(path);
    }

    private AbstractNio2BlobStore newStore() {
        return new Nio2Store(fileSystem.getPath("/"));
    }

    private static List<String> versionIds(AbstractNio2BlobStore target) {
        return target.listVersions(ListObjectVersionsRequest.builder()
                        .bucket(CONTAINER).build()).versions().stream()
                .map(ObjectVersion::versionId)
                .toList();
    }

    private static String put(AbstractNio2BlobStore target, String key) {
        return target.putBlob(PutObjectRequest.builder()
                        .bucket(CONTAINER).key(key)
                        .contentLength((long) CONTENT.length)
                        .build(),
                new ByteArrayInputStream(CONTENT)).versionId();
    }
}
