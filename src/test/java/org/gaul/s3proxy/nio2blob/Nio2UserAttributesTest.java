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

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.UserDefinedFileAttributeView;
import java.util.List;
import java.util.Map;

import com.google.common.io.ByteSource;
import com.google.common.jimfs.Configuration;
import com.google.common.jimfs.Jimfs;

import org.gaul.s3proxy.TestUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * The filesystem store keeps everything about an object but its bytes in
 * user extended attributes, which some filesystems do not have: NFSv3, vfat,
 * some container bind mounts.  See issue #1210.  Jimfs configured without the
 * "user" view stands in for one of those.
 */
public final class Nio2UserAttributesTest {
    private static final String CONTAINER = "container";
    private static final ByteSource CONTENT = ByteSource.wrap(
            "hello world".getBytes(StandardCharsets.UTF_8));

    private FileSystem without;
    private AbstractNio2BlobStore store;

    /** A store over whatever filesystem it is handed. */
    private static final class Nio2Store extends AbstractNio2BlobStore {
        Nio2Store(Path root) {
            super(root);
        }
    }

    @BeforeEach
    public void setUp() {
        without = Jimfs.newFileSystem(Configuration.unix().toBuilder()
                .setAttributeViews("posix")
                .setWorkingDirectory("/")
                .build());
        store = new Nio2Store(without.getPath("/"));
        store.createContainer(CONTAINER);
    }

    @AfterEach
    public void tearDown() throws IOException {
        without.close();
    }

    /** Whether the store's filesystem keeps them is asked of the mount. */
    @Test
    public void testSupportFollowsTheFilesystem() throws IOException {
        try (var with = Jimfs.newFileSystem(Configuration.unix().toBuilder()
                .setAttributeViews("posix", "user")
                .build());
             var bare = Jimfs.newFileSystem(
                     Configuration.unix().toBuilder()
                             .setAttributeViews("posix")
                             .build())) {
            assertThat(AbstractNio2BlobStore.supportsUserAttributes(
                    with.getPath("/"))).isTrue();
            assertThat(AbstractNio2BlobStore.supportsUserAttributes(
                    bare.getPath("/"))).isFalse();
        }
    }

    /**
     * A directory is a marker by an attribute.  Without one to give it, the
     * marker was answered 200 and its directory made, which nothing then
     * reported as an object: it did not exist, and kept the key without
     * the slash from being written and the bucket from being deleted.
     */
    @Test
    public void testWithoutAttributesAMarkerIsRefused() throws IOException {
        var empty = ByteSource.empty();
        assertThatThrownBy(() -> store.putBlob(TestUtils.putRequest(
                CONTAINER, "dir/", empty), empty.openStream()))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(400));
        assertThat(Files.exists(without.getPath("/", CONTAINER, "dir")))
                .isFalse();
        store.putBlob(TestUtils.putRequest(CONTAINER, "dir", CONTENT),
                CONTENT.openStream());
        store.removeBlob(CONTAINER, "dir");
        store.deleteContainer(CONTAINER);
    }

    /**
     * Without attributes to keep it in, an object is stored without its
     * metadata, as it always has been: refusing it would break every
     * deployment already running on such a filesystem.
     */
    @Test
    public void testWithoutAttributesTheWriteSucceeds() throws IOException {
        store.putBlob(TestUtils.putRequest(CONTAINER, "key", CONTENT)
                .toBuilder().metadata(Map.of("owner", "alice")).build(),
                CONTENT.openStream());

        assertThat(store.blobExists(CONTAINER, "key")).isTrue();
    }

    /**
     * Where the filesystem does keep attributes, failing to write them is a
     * real failure, and the write fails rather than answering success over
     * metadata dropped part way.  A value past Linux's 64 KiB limit for one
     * attribute is refused by every filesystem there.
     */
    @Test
    @EnabledOnOs(OS.LINUX)
    public void testAttributesThatCannotBeWrittenFailTheWrite(
            @TempDir Path temp) throws IOException {
        var real = new FilesystemNio2BlobStore(temp.toString());
        real.createContainer(CONTAINER);

        assertThatThrownBy(() -> real.putBlob(
                TestUtils.putRequest(CONTAINER, "key", CONTENT).toBuilder()
                        .metadata(Map.of("big", "x".repeat(70_000)))
                        .build(),
                CONTENT.openStream()))
                .isInstanceOf(RuntimeException.class);

        assertThat(real.blobExists(CONTAINER, "key")).isFalse();
        try (var entries = Files.list(temp.resolve(CONTAINER))) {
            assertThat(entries).isEmpty();
        }
    }

    /**
     * Without an ETag stored, one is derived from the file, and the write,
     * a HEAD and a listing all report the same one.  It is shaped as a
     * one-part multipart ETag, since it is no MD5 of the payload.
     */
    @Test
    public void testWithoutAttributesTheETagIsDerivedFromTheFile()
            throws IOException {
        var put = TestUtils.putBlob(store, CONTAINER, "key", CONTENT);

        assertThat(put.eTag()).matches("\"?[0-9a-f]{32}-1\"?");
        assertThat(unquote(store.blobMetadata(CONTAINER, "key").eTag()))
                .isEqualTo(unquote(put.eTag()));
        assertThat(unquote(store.list(CONTAINER).contents().get(0).eTag()))
                .isEqualTo(unquote(put.eTag()));
    }

    /** Rewriting a key, even with the same bytes, gives a new ETag. */
    @Test
    public void testDerivedETagChangesWhenTheKeyIsRewritten()
            throws IOException {
        var first = TestUtils.putBlob(store, CONTAINER, "key", CONTENT);
        var second = TestUtils.putBlob(store, CONTAINER, "key", CONTENT);

        assertThat(unquote(second.eTag())).isNotEqualTo(
                unquote(first.eTag()));
        assertThat(unquote(store.blobMetadata(CONTAINER, "key").eTag()))
                .isEqualTo(unquote(second.eTag()));
    }

    /**
     * A multipart upload completes over parts whose ETags were derived, and
     * reports the ETag a HEAD of the assembled object then gives.
     */
    @Test
    public void testMultipartWithoutAttributes() throws IOException {
        var mpu = store.initiateMultipartUpload(
                TestUtils.createRequest(CONTAINER, "mpu"));
        var part = TestUtils.uploadPart(store, mpu, 1, CONTENT.openStream(),
                CONTENT.size());
        List<software.amazon.awssdk.services.s3.model.Part> parts =
                store.listMultipartUpload(mpu);
        assertThat(parts).hasSize(1);
        assertThat(unquote(parts.get(0).eTag())).isEqualTo(
                unquote(part.eTag()));

        var completed = store.completeMultipartUpload(mpu,
                TestUtils.completeRequest(mpu, parts));

        assertThat(unquote(store.blobMetadata(CONTAINER, "mpu").eTag()))
                .isEqualTo(unquote(completed.eTag()));
    }

    /**
     * A file written around S3Proxy on a filesystem that does keep
     * attributes has no ETag of ours either, and gets one the same way.
     */
    @Test
    public void testFileWrittenAroundS3ProxyHasAnETag(@TempDir Path temp)
            throws IOException {
        var real = new FilesystemNio2BlobStore(temp.toString());
        real.createContainer(CONTAINER);
        Files.write(temp.resolve(CONTAINER).resolve("outside"),
                CONTENT.read());

        String eTag = real.blobMetadata(CONTAINER, "outside").eTag();
        assertThat(eTag).matches("\"?[0-9a-f]{32}-1\"?");
        assertThat(unquote(real.list(CONTAINER).contents().get(0).eTag()))
                .isEqualTo(unquote(eTag));
    }

    /**
     * The JDK puts a user attribute in the user namespace itself, so a name
     * that began with "user." reached the filesystem as
     * "user.user.content-md5", which ZFS refuses.  See issue #1264.
     */
    @Test
    public void testAttributeNamesCarryNoPrefix(@TempDir Path temp)
            throws IOException {
        try (var with = withUserAttributes()) {
            for (Path root : List.of(with.getPath("/"), temp)) {
                if (!AbstractNio2BlobStore.supportsUserAttributes(root)) {
                    continue;
                }
                var names = rawView(putWithMetadata(root)).list();

                assertThat(names).contains("content-md5", "content-type",
                        "user-metadata.owner");
                assertThat(names).noneMatch(name -> name.startsWith("user."));
            }
        }
    }

    /**
     * An object stored by a release that wrote the longer names keeps its
     * ETag and metadata, and its key is free of them once it is rewritten.
     */
    @Test
    public void testLegacyAttributeNamesAreRead(@TempDir Path temp)
            throws IOException {
        try (var with = withUserAttributes()) {
            for (Path root : List.of(with.getPath("/"), temp)) {
                if (!AbstractNio2BlobStore.supportsUserAttributes(root)) {
                    continue;
                }
                var real = new Nio2Store(root);
                var file = putWithMetadata(root);
                var before = real.blobMetadata(CONTAINER, "key");
                var raw = rawView(file);
                for (String name : raw.list()) {
                    var value = ByteBuffer.allocate(raw.size(name));
                    raw.read(name, value);
                    value.flip();
                    raw.write("user." + name, value);
                    raw.delete(name);
                }
                assertThat(raw.list()).isNotEmpty().allMatch(
                        name -> name.startsWith("user."));

                var after = real.blobMetadata(CONTAINER, "key");
                assertThat(after.eTag()).isEqualTo(before.eTag())
                        .doesNotContain("-");
                assertThat(after.contentType()).isEqualTo("text/plain");
                assertThat(after.metadata()).containsEntry("owner", "alice");
                assertThat(real.list(CONTAINER).contents().get(0).eTag())
                        .isEqualTo(before.eTag());

                putWithMetadata(root);
                assertThat(rawView(file).list()).noneMatch(
                        name -> name.startsWith("user."));
            }
        }
    }

    /**
     * Deleting the marker of a directory that still holds objects takes its
     * attribute off the directory, under the older name as well.
     */
    @Test
    public void testLegacyDirectoryMarkerIsCleared() throws IOException {
        try (var with = withUserAttributes()) {
            var real = new Nio2Store(with.getPath("/"));
            real.createContainer(CONTAINER);
            TestUtils.putBlob(real, CONTAINER, "dir/", ByteSource.empty());
            TestUtils.putBlob(real, CONTAINER, "dir/key", CONTENT);
            var raw = rawView(with.getPath("/", CONTAINER, "dir"));
            var value = ByteBuffer.allocate(raw.size("content-md5"));
            raw.read("content-md5", value);
            value.flip();
            raw.write("user.content-md5", value);
            raw.delete("content-md5");
            assertThat(real.blobExists(CONTAINER, "dir/")).isTrue();

            real.removeBlob(CONTAINER, "dir/");

            assertThat(real.blobExists(CONTAINER, "dir/")).isFalse();
            assertThat(real.blobExists(CONTAINER, "dir/key")).isTrue();
            assertThat(raw.list()).doesNotContain("content-md5",
                    "user.content-md5");
        }
    }

    private static FileSystem withUserAttributes() {
        return Jimfs.newFileSystem(Configuration.unix().toBuilder()
                .setAttributeViews("posix", "user")
                .setWorkingDirectory("/")
                .build());
    }

    /** Stores "key" with a Content-Type and user metadata; its file. */
    private static Path putWithMetadata(Path root) throws IOException {
        var real = new Nio2Store(root);
        if (!real.containerExists(CONTAINER)) {
            real.createContainer(CONTAINER);
        }
        real.putBlob(TestUtils.putRequest(CONTAINER, "key", CONTENT)
                .toBuilder().contentType("text/plain")
                .metadata(Map.of("owner", "alice")).build(),
                CONTENT.openStream());
        return root.resolve(CONTAINER).resolve("key");
    }

    /** The attributes as the filesystem holds them, not as the store does. */
    private static UserDefinedFileAttributeView rawView(Path path) {
        return Files.getFileAttributeView(path,
                UserDefinedFileAttributeView.class);
    }

    /**
     * Without attributes nothing marks a file as an object, so a write to
     * "key/name" must not get as far as failing and cleaning up after
     * itself, which took the object "key" for an empty directory the write
     * had made and removed it.
     */
    @Test
    public void testKeyUnderAnObjectIsRefusedAndTheObjectKept()
            throws IOException {
        TestUtils.putBlob(store, CONTAINER, "key", CONTENT);

        assertThatThrownBy(() -> TestUtils.putBlob(store, CONTAINER,
                "key/name", CONTENT))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(400));

        assertThat(Files.readAllBytes(without.getPath("/", CONTAINER, "key")))
                .isEqualTo(CONTENT.read());
        assertThat(store.blobExists(CONTAINER, "key/name")).isFalse();
    }

    /**
     * Nor does a file written around S3Proxy carry an ETag attribute, on
     * any filesystem.
     */
    @Test
    public void testKeyUnderAFileWrittenAroundS3ProxyIsRefused(
            @TempDir Path temp) throws IOException {
        var real = new FilesystemNio2BlobStore(temp.toString());
        real.createContainer(CONTAINER);
        var outside = temp.resolve(CONTAINER).resolve("outside");
        Files.write(outside, CONTENT.read());

        assertThatThrownBy(() -> TestUtils.putBlob(real, CONTAINER,
                "outside/name", CONTENT))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(400));

        assertThat(Files.readAllBytes(outside)).isEqualTo(CONTENT.read());
    }

    /** ... and no type of ours, so one is guessed from its name. */
    @Test
    public void testFileWrittenAroundS3ProxyHasAGuessedType(
            @TempDir Path temp) throws IOException {
        var real = new FilesystemNio2BlobStore(temp.toString());
        real.createContainer(CONTAINER);
        Files.write(temp.resolve(CONTAINER).resolve("outside.html"),
                CONTENT.read());

        assertThat(real.blobMetadata(CONTAINER, "outside.html").contentType())
                .isEqualTo("text/html");
    }

    /**
     * An object stored through S3Proxy is not guessed at, whatever its key:
     * one uploaded without a type is stored as binary/octet-stream.
     */
    @Test
    public void testObjectStoredWithoutATypeIsNotGuessedAt()
            throws IOException {
        try (var with = Jimfs.newFileSystem(Configuration.unix().toBuilder()
                .setAttributeViews("posix", "user")
                .setWorkingDirectory("/")
                .build())) {
            var withStore = new Nio2Store(with.getPath("/"));
            withStore.createContainer(CONTAINER);
            TestUtils.putBlob(withStore, CONTAINER, "inside.html", CONTENT);

            assertThat(withStore.blobMetadata(CONTAINER, "inside.html")
                    .contentType()).isEqualTo("binary/octet-stream");

            // Nor is an object that an earlier release stored with no type
            // at all: it carries an ETag, which a file written around
            // S3Proxy does not.
            var view = Files.getFileAttributeView(
                    with.getPath("/", CONTAINER, "inside.html"),
                    UserDefinedFileAttributeView.class);
            // the names the store writes since issue #1264
            view.delete("content-type");
            assertThat(view.list()).contains("content-md5");

            assertThat(withStore.blobMetadata(CONTAINER, "inside.html")
                    .contentType()).isEqualTo("binary/octet-stream");
        }
    }

    private static String unquote(String eTag) {
        return eTag.replace("\"", "");
    }
}
