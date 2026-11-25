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
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import com.google.common.jimfs.Configuration;
import com.google.common.jimfs.Jimfs;

import org.gaul.s3proxy.blobstore.SdkRequests;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;

/**
 * Each store keeps its own threads apart with versionLock, which a second
 * store on the same directory -- another process, or another store in this
 * one -- knows nothing of.  What keeps the two apart is the lock file of the
 * key, under .s3proxy-locks.
 */
public final class Nio2VersionLockTest {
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
    private AbstractNio2BlobStore other;

    /** A versioning store over a filesystem the test can look into. */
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
        store = new Nio2Store(fileSystem.getPath("/"));
        other = new Nio2Store(fileSystem.getPath("/"));
        store.createContainer(CONTAINER);
        store.putBucketVersioning(CONTAINER, BucketVersioningStatus.ENABLED);
        containerPath = fileSystem.getPath("/", CONTAINER);
    }

    @AfterEach
    public void tearDown() throws IOException {
        fileSystem.close();
    }

    /** Every put either store answered is a version of the key. */
    @Test
    public void testTwoStoresPuttingOneKeyLoseNoVersion() throws Exception {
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
        assertThat(store.listVersions(ListObjectVersionsRequest.builder()
                        .bucket(CONTAINER).build()).versions())
                .extracting(ObjectVersion::versionId)
                .containsExactlyInAnyOrderElementsOf(answered);
    }

    /**
     * A write waiting on another store's lock of its key holds up no write
     * to another key.  Waiting with versionLock held, it held up all of
     * them, for as long as a process that died holding the lock kept it.
     */
    @Test
    public void testWaitOnOneKeyHoldsUpNoOther() throws Exception {
        var holding = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var holder = new Thread(() -> {
            var held = other.lockVersions(containerPath, "a");
            try {
                holding.countDown();
                release.await();
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            } finally {
                held.unlock();
            }
        });
        holder.start();
        holding.await();
        var waiting = new Thread(() -> put(store, "a"));
        waiting.start();
        try {
            // until the write of "a" is waiting on the lock
            while (waiting.getState() != Thread.State.WAITING) {
                Thread.onSpinWait();
            }
            var writeOfB = new Thread(() -> put(store, "b"));
            writeOfB.start();
            writeOfB.join(TimeUnit.SECONDS.toMillis(30));
            assertThat(writeOfB.isAlive()).as("write of b waiting")
                    .isFalse();
            assertThat(waiting.isAlive()).isTrue();
        } finally {
            release.countDown();
            holder.join();
            waiting.join();
        }
    }

    /** The lock file is the store's own, and no client reaches it. */
    @Test
    public void testLockFileIsPrivateAndNoKey() throws IOException {
        put(store, KEY);
        List<Path> locks;
        try (var stream = Files.list(containerPath.resolve(".s3proxy-locks"))) {
            locks = stream.toList();
        }
        assertThat(locks).hasSize(1);
        Set<PosixFilePermission> permissions =
                Files.getPosixFilePermissions(locks.get(0));
        assertThat(permissions).doesNotContain(
                PosixFilePermission.OTHERS_READ);

        String name = ".s3proxy-locks/" + locks.get(0).getFileName();
        for (String key : List.of(".s3proxy-locks", name,
                ".S3PROXY-LOCKS/blob")) {
            assertThatThrownBy(() -> put(store, key))
                    .as(key)
                    .isInstanceOfSatisfying(S3Exception.class, e ->
                            assertThat(e.statusCode()).isEqualTo(400));
        }
        assertThatThrownBy(() -> store.getBlob(CONTAINER, name))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(400));
        assertThat(store.list(CONTAINER).contents()).extracting(S3Object::key)
                .containsExactly(KEY);
    }

    /** Nor do the locks keep a bucket whose versions are all gone. */
    @Test
    public void testLocksLeaveWithTheBucket() {
        String versionId = put(store, KEY);
        store.removeBlob(CONTAINER, KEY, versionId);
        assertThat(containerPath.resolve(".s3proxy-locks")).exists();

        store.deleteBucket(SdkRequests.deleteBucketRequest(CONTAINER));
        assertThat(containerPath).doesNotExist();
    }

    private static String put(AbstractNio2BlobStore target, String key) {
        return target.putBlob(PutObjectRequest.builder()
                        .bucket(CONTAINER).key(key)
                        .contentLength((long) CONTENT.length)
                        .build(),
                new ByteArrayInputStream(CONTENT)).versionId();
    }
}
