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
import java.nio.file.Files;
import java.nio.file.Path;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

/**
 * The two nio2 stores share the versioning implementation and differ in
 * whether they own up to it: the transient store's versions live in a
 * filesystem that dies with the process, while the filesystem store's would
 * be a layout on a real disk that S3Proxy would owe its users from then on.
 * Until that layout is settled the filesystem store answers no, which is what
 * turns every versioning request into a 501 at the frontend.  Issue #74.
 */
public final class Nio2VersioningSupportTest {
    private static final String CONTAINER = "container";

    @TempDir
    private Path root;
    private FilesystemNio2BlobStore filesystemStore;
    private TransientNio2BlobStore transientStore;

    @BeforeEach
    public void setUp() {
        filesystemStore = new FilesystemNio2BlobStore(root.toString());
        filesystemStore.createContainer(CONTAINER);
        transientStore = new TransientNio2BlobStore();
        transientStore.createContainer(CONTAINER);
    }

    @Test
    public void testTransientSupportsVersioning() {
        assertThat(transientStore.supportsVersioning()).isTrue();
        transientStore.putBucketVersioning(CONTAINER,
                BucketVersioningStatus.ENABLED);
        assertThat(transientStore.getBucketVersioning(CONTAINER))
                .isEqualTo(BucketVersioningStatus.ENABLED);
    }

    /**
     * A common prefix in a version listing is listed once, in key order,
     * and counts against max-keys like a version does.
     */
    @Test
    public void testVersionListingPagesCommonPrefixes() {
        transientStore.putBucketVersioning(CONTAINER,
                BucketVersioningStatus.ENABLED);
        for (String key : java.util.List.of("a/1", "a/2", "b", "c/1", "d",
                "e/1", "e/2")) {
            transientStore.putBlob(PutObjectRequest.builder()
                    .bucket(CONTAINER).key(key).contentLength(0L).build(),
                    new ByteArrayInputStream(new byte[0]));
        }
        // a second version of one key, so a page can end between the two
        transientStore.putBlob(PutObjectRequest.builder()
                .bucket(CONTAINER).key("b").contentLength(0L).build(),
                new ByteArrayInputStream(new byte[0]));

        for (int maxKeys = 1; maxKeys <= 7; ++maxKeys) {
            var seen = new java.util.ArrayList<String>();
            String keyMarker = null;
            String versionIdMarker = null;
            do {
                var page = transientStore.listVersions(
                        ListObjectVersionsRequest.builder()
                                .bucket(CONTAINER).delimiter("/")
                                .maxKeys(maxKeys).keyMarker(keyMarker)
                                .versionIdMarker(versionIdMarker).build());
                assertThat(page.versions().size() +
                        page.commonPrefixes().size())
                        .isLessThanOrEqualTo(maxKeys);
                page.versions().forEach(version -> seen.add(version.key()));
                page.commonPrefixes().forEach(
                        prefix -> seen.add(prefix.prefix()));
                keyMarker = page.nextKeyMarker();
                versionIdMarker = page.nextVersionIdMarker();
            } while (keyMarker != null);
            assertThat(seen).as("max-keys %s", maxKeys)
                    .containsExactlyInAnyOrder("a/", "b", "b", "c/", "d",
                            "e/");
        }
    }

    /**
     * A key has one null version.  A conditional create while versioning
     * is suspended mints it, replacing the null marker a delete left.
     */
    @Test
    public void testConditionalCreateReplacesTheNullVersion() {
        transientStore.putBucketVersioning(CONTAINER,
                BucketVersioningStatus.ENABLED);
        transientStore.putBucketVersioning(CONTAINER,
                BucketVersioningStatus.SUSPENDED);
        var put = PutObjectRequest.builder()
                .bucket(CONTAINER).key("key").contentLength(0L);
        transientStore.putBlob(put.build(),
                new ByteArrayInputStream(new byte[0]));
        transientStore.removeBlob(CONTAINER, "key");
        assertThat(transientStore.listVersions(ListObjectVersionsRequest
                .builder().bucket(CONTAINER).build()).deleteMarkers())
                .hasSize(1);

        transientStore.putBlob(put.ifNoneMatch("*").build(),
                new ByteArrayInputStream(new byte[0]));

        var listing = transientStore.listVersions(ListObjectVersionsRequest
                .builder().bucket(CONTAINER).build());
        assertThat(listing.deleteMarkers()).isEmpty();
        assertThat(listing.versions()).singleElement().satisfies(version -> {
            assertThat(version.versionId()).isEqualTo("null");
            assertThat(version.isLatest()).isTrue();
        });
    }

    /** A file in the root is not a bucket. */
    @Test
    public void testStrayFileInTheRootIsNotABucket() throws Exception {
        Files.writeString(root.resolve("stray-file"), "not a bucket");
        assertThat(filesystemStore.list().buckets())
                .extracting(bucket -> bucket.name())
                .containsExactly(CONTAINER);
        // and a delete in a bucket that is not there says so
        assertThatThrownBy(() -> filesystemStore.removeBlob("stray-file",
                "key")).isInstanceOf(
                software.amazon.awssdk.services.s3.model
                        .NoSuchBucketException.class);
        assertThatThrownBy(() -> filesystemStore.removeBlob("absent", "key"))
                .isInstanceOf(software.amazon.awssdk.services.s3.model
                        .NoSuchBucketException.class);
    }

    @Test
    public void testFilesystemRefusesVersioning() {
        assertThat(filesystemStore.supportsVersioning()).isFalse();

        assertThatThrownBy(() -> filesystemStore.getBucketVersioning(
                CONTAINER))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> filesystemStore.putBucketVersioning(
                CONTAINER, BucketVersioningStatus.ENABLED))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> filesystemStore.listVersions(
                ListObjectVersionsRequest.builder().bucket(CONTAINER).build()))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> filesystemStore.removeBlob(CONTAINER, "blob",
                /*versionId=*/ "v1"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    /**
     * Nothing of the version layout reaches a disk the filesystem store owns:
     * an overwrite there replaces the object as it always did.
     */
    @Test
    public void testFilesystemWritesLeaveNoVersions() throws Exception {
        for (var content : new String[] {"first", "second"}) {
            filesystemStore.putBlob(PutObjectRequest.builder()
                            .bucket(CONTAINER).key("blob")
                            .contentLength((long) content.length())
                            .build(),
                    new ByteArrayInputStream(content.getBytes()));
        }

        try (var stream = Files.newDirectoryStream(root.resolve(CONTAINER))) {
            assertThat(stream).extracting(
                    path -> path.getFileName().toString())
                    .containsExactly("blob");
        }
    }

    /**
     * A version id this store could never have minted is InvalidArgument,
     * as S3 answers one it never issued, whether the bucket's versioning was
     * ever enabled or not.  A delete answered it as a version already
     * deleted and echoed it -- control characters included -- into
     * x-amz-version-id.  Verified against AWS: DeleteObject and GetObject
     * both answer InvalidArgument "Invalid version id specified", on an
     * unversioned bucket and a versioned one alike.
     */
    @Test
    public void testVersionIdNeverMintedIsInvalidArgument() {
        put(transientStore, "key");
        for (var status : java.util.Arrays.asList(null,
                BucketVersioningStatus.ENABLED)) {
            if (status != null) {
                transientStore.putBucketVersioning(CONTAINER, status);
            }
            for (String versionId : java.util.List.of("bogus", "a\u007fb",
                    "v123", "v0000000000000001",
                    "01900000-0000-4000-8000-000000000000")) {
                String as = status + " " + versionId;
                assertInvalidVersion(as, () -> transientStore.removeBlob(
                        DeleteObjectRequest.builder().bucket(CONTAINER)
                                .key("key").versionId(versionId).build()));
                assertInvalidVersion(as, () -> transientStore.blobMetadata(
                        HeadObjectRequest.builder().bucket(CONTAINER)
                                .key("key").versionId(versionId).build()));
                assertInvalidVersion(as, () -> transientStore.getBlob(
                        GetObjectRequest.builder().bucket(CONTAINER)
                                .key("key").versionId(versionId).build()));
                assertInvalidVersion(as, () -> transientStore.getBlobAccess(
                        CONTAINER, "key", versionId));
                // nor did the refused delete touch the key
                assertThat(transientStore.blobExists(CONTAINER, "key"))
                        .as(as).isTrue();
            }
        }

        // A well-formed id that names nothing is, as before, a version
        // already deleted: S3 answers 204 and echoes it.
        String absent = "01900000-0000-7000-8000-000000000000";
        assertThat(transientStore.removeBlob(DeleteObjectRequest.builder()
                .bucket(CONTAINER).key("key").versionId(absent).build())
                .versionId()).isEqualTo(absent);
        assertThatThrownBy(() -> transientStore.blobMetadata(
                HeadObjectRequest.builder().bucket(CONTAINER).key("key")
                        .versionId(absent).build()))
                .isInstanceOfSatisfying(AwsServiceException.class,
                        e -> assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("NoSuchVersion"));

        // The filesystem store does not version, and still says so.
        put(filesystemStore, "key");
        assertThatThrownBy(() -> filesystemStore.removeBlob(
                DeleteObjectRequest.builder().bucket(CONTAINER).key("key")
                        .versionId("bogus").build()))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    private static void put(AbstractNio2BlobStore store, String key) {
        store.putBlob(PutObjectRequest.builder()
                .bucket(CONTAINER).key(key).contentLength(0L).build(),
                new ByteArrayInputStream(new byte[0]));
    }

    private static void assertInvalidVersion(String as,
            ThrowingCallable call) {
        assertThatThrownBy(call).as(as)
                .isInstanceOfSatisfying(AwsServiceException.class, e -> {
                    assertThat(e.statusCode()).as(as).isEqualTo(400);
                    assertThat(e.awsErrorDetails().errorCode()).as(as)
                            .isEqualTo("InvalidArgument");
                    assertThat(e.awsErrorDetails().errorMessage()).as(as)
                            .isEqualTo("Invalid version id specified");
                });
    }
}
