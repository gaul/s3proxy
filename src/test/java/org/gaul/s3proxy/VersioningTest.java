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

package org.gaul.s3proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import org.assertj.core.api.Fail;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.middleware.Middlewares;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.DeleteMarkerEntry;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectAttributes;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * Exercises the versioning API end-to-end against a versioning store:
 * bucket versioning configuration, versioned reads and deletes, delete
 * markers, version listing, and versioned copies.  The transient store
 * stands in for any of them, which it can since issue #74; before that
 * these ran against a hand-written stub whose answers were whatever this
 * file asserted, and which had already drifted from S3 over what a
 * suspended write reports.
 */
public final class VersioningTest {
    private BlobStore blobStore;
    private S3Proxy s3Proxy;
    private S3Client client;
    private String containerName;

    @BeforeEach
    public void setUp() throws Exception {
        blobStore = TestUtils.createTransientBlobStore();
        containerName = TestUtils.createRandomContainerName();

        s3Proxy = S3Proxy.builder()
                .stopTimeout(0)
                .endpoint(URI.create("http://127.0.0.1:0"))
                .blobStore(blobStore)
                .build();
        s3Proxy.start();

        client = S3Client.builder()
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create("identity", "credential")))
                .region(Region.US_EAST_1)
                .endpointOverride(URI.create(
                        "http://127.0.0.1:" + s3Proxy.getPort()))
                .serviceConfiguration(S3Configuration.builder()
                        .pathStyleAccessEnabled(true)
                        .build())
                .build();

        client.createBucket(b -> b.bucket(containerName));
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (client != null) {
            client.close();
        }
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
        if (blobStore != null) {
            blobStore.close();
        }
    }

    private void enableVersioning() {
        client.putBucketVersioning(b -> b.bucket(containerName)
                .versioningConfiguration(v -> v.status(
                        BucketVersioningStatus.ENABLED)));
    }

    @Test
    public void testGetBucketVersioning() throws Exception {
        // never versioned: no status at all
        var response = client.getBucketVersioning(
                b -> b.bucket(containerName));
        assertThat(response.status()).isNull();

        enableVersioning();
        response = client.getBucketVersioning(b -> b.bucket(containerName));
        assertThat(response.status()).isEqualTo(
                BucketVersioningStatus.ENABLED);

        client.putBucketVersioning(b -> b.bucket(containerName)
                .versioningConfiguration(v -> v.status(
                        BucketVersioningStatus.SUSPENDED)));
        response = client.getBucketVersioning(b -> b.bucket(containerName));
        assertThat(response.status()).isEqualTo(
                BucketVersioningStatus.SUSPENDED);
    }

    @Test
    public void testPutReturnsVersionAndGetByVersion() throws Exception {
        enableVersioning();
        var key = "key";

        var put1 = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("one"));
        var put2 = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("two"));
        assertThat(put1.versionId()).isNotNull();
        assertThat(put2.versionId()).isNotNull();
        assertThat(put1.versionId()).isNotEqualTo(put2.versionId());

        // the current object is the second write
        var current = client.getObject(b -> b.bucket(containerName).key(key));
        assertThat(new String(current.readAllBytes())).isEqualTo("two");
        assertThat(current.response().versionId()).isEqualTo(
                put2.versionId());

        // each version remains readable by its id
        var first = client.getObject(b -> b.bucket(containerName).key(key)
                .versionId(put1.versionId()));
        assertThat(new String(first.readAllBytes())).isEqualTo("one");
        assertThat(first.response().versionId()).isEqualTo(put1.versionId());

        var head = client.headObject(b -> b.bucket(containerName).key(key)
                .versionId(put1.versionId()));
        assertThat(head.versionId()).isEqualTo(put1.versionId());
        assertThat(head.contentLength()).isEqualTo(3);
    }

    @Test
    public void testGetNoSuchVersion() throws Exception {
        enableVersioning();
        var key = "key";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("one"));

        try {
            client.getObject(b -> b.bucket(containerName).key(key)
                    .versionId("01900000-0000-7000-8000-000000000000"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NoSuchVersion");
        }
    }

    @Test
    public void testDeleteCreatesMarkerAndVersionedDeleteRestores()
            throws Exception {
        enableVersioning();
        var key = "key";
        var put = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("one"));

        // an unversioned delete hides the object behind a marker
        var delete = client.deleteObject(b -> b.bucket(containerName)
                .key(key));
        assertThat(delete.deleteMarker()).isTrue();
        String markerVersionId = delete.versionId();
        assertThat(markerVersionId).isNotNull();

        try {
            client.getObject(b -> b.bucket(containerName).key(key));
            Fail.failBecauseExceptionWasNotThrown(NoSuchKeyException.class);
        } catch (NoSuchKeyException e) {
            // the 404 says it hit a delete marker, not a missing key
            assertThat(e.awsErrorDetails().sdkHttpResponse()
                    .firstMatchingHeader("x-amz-delete-marker"))
                    .contains("true");
            assertThat(e.awsErrorDetails().sdkHttpResponse()
                    .firstMatchingHeader("x-amz-version-id"))
                    .contains(markerVersionId);
        }

        // the data version is still readable by its id
        var blob = client.getObject(b -> b.bucket(containerName).key(key)
                .versionId(put.versionId()));
        assertThat(new String(blob.readAllBytes())).isEqualTo("one");

        // reading the marker itself is refused
        try {
            client.getObject(b -> b.bucket(containerName).key(key)
                    .versionId(markerVersionId));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(405);
            assertThat(e.awsErrorDetails().sdkHttpResponse()
                    .firstMatchingHeader("x-amz-delete-marker"))
                    .contains("true");
        }

        // deleting the marker restores the object
        var undelete = client.deleteObject(b -> b.bucket(containerName)
                .key(key).versionId(markerVersionId));
        assertThat(undelete.deleteMarker()).isTrue();
        var restored = client.getObject(b -> b.bucket(containerName)
                .key(key));
        assertThat(new String(restored.readAllBytes())).isEqualTo("one");

        // deleting the data version by id removes it for good
        var remove = client.deleteObject(b -> b.bucket(containerName)
                .key(key).versionId(put.versionId()));
        assertThat(remove.versionId()).isEqualTo(put.versionId());
        try {
            client.getObject(b -> b.bucket(containerName).key(key));
            Fail.failBecauseExceptionWasNotThrown(NoSuchKeyException.class);
        } catch (NoSuchKeyException e) {
            assertThat(e.awsErrorDetails().sdkHttpResponse()
                    .firstMatchingHeader("x-amz-delete-marker"))
                    .contains("false");
        }
    }

    @Test
    public void testListObjectVersions() throws Exception {
        enableVersioning();
        var put1 = client.putObject(b -> b.bucket(containerName).key("a"),
                RequestBody.fromString("one"));
        var put2 = client.putObject(b -> b.bucket(containerName).key("a"),
                RequestBody.fromString("two"));
        client.putObject(b -> b.bucket(containerName).key("b"),
                RequestBody.fromString("three"));
        client.deleteObject(b -> b.bucket(containerName).key("b"));

        var response = client.listObjectVersions(
                b -> b.bucket(containerName));
        List<ObjectVersion> versions = response.versions();
        List<DeleteMarkerEntry> markers = response.deleteMarkers();

        assertThat(versions).hasSize(3);
        // key "a": newest first
        assertThat(versions.get(0).key()).isEqualTo("a");
        assertThat(versions.get(0).versionId()).isEqualTo(put2.versionId());
        assertThat(versions.get(0).isLatest()).isTrue();
        assertThat(versions.get(0).size()).isEqualTo(3);
        assertThat(versions.get(1).key()).isEqualTo("a");
        assertThat(versions.get(1).versionId()).isEqualTo(put1.versionId());
        assertThat(versions.get(1).isLatest()).isFalse();
        // key "b": the data version hides behind the marker
        assertThat(versions.get(2).key()).isEqualTo("b");
        assertThat(versions.get(2).isLatest()).isFalse();

        assertThat(markers).hasSize(1);
        assertThat(markers.get(0).key()).isEqualTo("b");
        assertThat(markers.get(0).isLatest()).isTrue();
    }

    @Test
    public void testListObjectVersionsPagination() throws Exception {
        enableVersioning();
        for (int i = 0; i < 3; i++) {
            client.putObject(b -> b.bucket(containerName).key("a"),
                    RequestBody.fromString("payload"));
            client.putObject(b -> b.bucket(containerName).key("b"),
                    RequestBody.fromString("payload"));
        }

        var collected = new ArrayList<String>();
        String keyMarker = null;
        String versionIdMarker = null;
        while (true) {
            final String finalKeyMarker = keyMarker;
            final String finalVersionIdMarker = versionIdMarker;
            var response = client.listObjectVersions(
                    b -> b.bucket(containerName).maxKeys(2)
                            .keyMarker(finalKeyMarker)
                            .versionIdMarker(finalVersionIdMarker));
            for (ObjectVersion version : response.versions()) {
                collected.add(version.key() + ":" + version.versionId());
            }
            if (!Boolean.TRUE.equals(response.isTruncated())) {
                break;
            }
            keyMarker = response.nextKeyMarker();
            versionIdMarker = response.nextVersionIdMarker();
        }

        assertThat(collected).hasSize(6);
        assertThat(collected).doesNotHaveDuplicates();
    }

    @Test
    public void testListObjectVersionsPrefixAndDelimiter() throws Exception {
        enableVersioning();
        client.putObject(b -> b.bucket(containerName).key("dir/a"),
                RequestBody.fromString("one"));
        client.putObject(b -> b.bucket(containerName).key("dir/b"),
                RequestBody.fromString("two"));
        client.putObject(b -> b.bucket(containerName).key("top"),
                RequestBody.fromString("three"));

        var response = client.listObjectVersions(
                b -> b.bucket(containerName).delimiter("/"));
        assertThat(response.versions()).hasSize(1);
        assertThat(response.versions().get(0).key()).isEqualTo("top");
        assertThat(response.commonPrefixes()).hasSize(1);
        assertThat(response.commonPrefixes().get(0).prefix()).isEqualTo(
                "dir/");

        response = client.listObjectVersions(
                b -> b.bucket(containerName).prefix("dir/"));
        assertThat(response.versions()).hasSize(2);
    }

    @Test
    public void testMultiObjectDeleteWithVersions() throws Exception {
        enableVersioning();
        var put1 = client.putObject(b -> b.bucket(containerName).key("a"),
                RequestBody.fromString("one"));
        client.putObject(b -> b.bucket(containerName).key("b"),
                RequestBody.fromString("two"));

        var response = client.deleteObjects(b -> b.bucket(containerName)
                .delete(d -> d.objects(
                        ObjectIdentifier.builder().key("a")
                                .versionId(put1.versionId()).build(),
                        ObjectIdentifier.builder().key("b").build())));

        assertThat(response.deleted()).hasSize(2);
        assertThat(response.errors()).isEmpty();
        for (var deleted : response.deleted()) {
            if (deleted.key().equals("a")) {
                // deleted the named version outright
                assertThat(deleted.versionId()).isEqualTo(put1.versionId());
                assertThat(deleted.deleteMarker()).isNull();
            } else {
                // hid the current object behind a new marker
                assertThat(deleted.key()).isEqualTo("b");
                assertThat(deleted.deleteMarker()).isTrue();
                assertThat(deleted.deleteMarkerVersionId()).isNotNull();
            }
        }

        // deleting a version that is already gone is a success, as it is
        // on S3: the delete can be retried
        var again = client.deleteObjects(b -> b.bucket(containerName)
                .delete(d -> d.objects(
                        ObjectIdentifier.builder().key("a")
                                .versionId(put1.versionId()).build())));
        assertThat(again.errors()).isEmpty();
        assertThat(again.deleted()).hasSize(1);
        assertThat(again.deleted().get(0).versionId()).isEqualTo(
                put1.versionId());
    }

    @Test
    public void testDeleteVersionTwice() throws Exception {
        enableVersioning();
        var key = "twice";
        var put1 = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("one"));
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("two"));

        client.deleteObject(b -> b.bucket(containerName).key(key)
                .versionId(put1.versionId()));
        // S3 answers 204 and echoes the version id for a version that is
        // no longer there, verified against AWS
        var again = client.deleteObject(b -> b.bucket(containerName).key(key)
                .versionId(put1.versionId()));
        assertThat(again.versionId()).isEqualTo(put1.versionId());
        assertThat(again.deleteMarker()).isNull();

        // the same goes for a delete marker
        var marker = client.deleteObject(b -> b.bucket(containerName)
                .key(key));
        assertThat(marker.deleteMarker()).isTrue();
        client.deleteObject(b -> b.bucket(containerName).key(key)
                .versionId(marker.versionId()));
        again = client.deleteObject(b -> b.bucket(containerName).key(key)
                .versionId(marker.versionId()));
        assertThat(again.versionId()).isEqualTo(marker.versionId());

        // reading it is still NoSuchVersion
        assertThatThrownBy(() -> client.headObject(b -> b
                .bucket(containerName).key(key)
                .versionId(put1.versionId())))
                .isInstanceOf(S3Exception.class)
                .extracting(e -> ((S3Exception) e).statusCode())
                .isEqualTo(404);
    }

    @Test
    public void testCopyObjectSourceVersion() throws Exception {
        enableVersioning();
        var key = "source";
        var put1 = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("one"));
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("two"));

        // copy the older version over the key itself, restoring it
        var copy = client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey(key)
                .sourceVersionId(put1.versionId())
                .destinationBucket(containerName).destinationKey(key));
        assertThat(copy.copySourceVersionId()).isEqualTo(put1.versionId());
        assertThat(copy.versionId()).isNotNull();

        var restored = client.getObject(b -> b.bucket(containerName)
                .key(key));
        assertThat(new String(restored.readAllBytes())).isEqualTo("one");
    }

    @Test
    public void testSuspendedVersioning() throws Exception {
        enableVersioning();
        var key = "key";
        var put1 = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("one"));

        client.putBucketVersioning(b -> b.bucket(containerName)
                .versioningConfiguration(v -> v.status(
                        BucketVersioningStatus.SUSPENDED)));

        // Suspended writes mint the "null" version and replace each other.
        // S3 names no version in the response: there is no version to point
        // the caller at, only the one the next write will replace.
        var put2 = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("two"));
        assertThat(put2.versionId()).isNull();
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("three"));

        var response = client.listObjectVersions(
                b -> b.bucket(containerName));
        assertThat(response.versions()).hasSize(2);
        assertThat(response.versions().get(0).versionId()).isEqualTo("null");
        assertThat(response.versions().get(1).versionId()).isEqualTo(
                put1.versionId());

        // the enabled-era version is still readable
        var blob = client.getObject(b -> b.bucket(containerName).key(key)
                .versionId(put1.versionId()));
        assertThat(new String(blob.readAllBytes())).isEqualTo("one");

        // and the "null" version is addressable by that literal name
        var nullVersion = client.getObject(b -> b.bucket(containerName)
                .key(key).versionId("null"));
        assertThat(new String(nullVersion.readAllBytes())).isEqualTo("three");
    }

    /**
     * A middleware that turns versioning off still stands over the versions
     * its backend keeps, and there "null" is the version written before the
     * bucket was versioned rather than the current one.  Taken for the
     * current one, which it is in a store that keeps no versions, it had a
     * request naming the oldest version read, copy and share the newest.
     * Sharding any bucket did that to all the others, which the middleware
     * otherwise passes through unchanged.
     */
    @Test
    public void testNullVersionBehindMiddleware() throws Exception {
        var key = "key";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("old"));
        enableVersioning();
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("new"));

        var properties = new Properties();
        properties.setProperty(S3ProxyConstants.PROPERTY_SHARDED_BLOBSTORE +
                ".another-bucket.shards", "4");
        BlobStore sharded = Middlewares.wrap(blobStore, properties,
                unused -> {
                    throw new AssertionError("no second backend");
                });
        assertThat(sharded.supportsVersioning()).isFalse();
        assertThat(sharded.keepsVersions()).isTrue();

        S3Proxy shardedProxy = S3Proxy.builder()
                .stopTimeout(0)
                .endpoint(URI.create("http://127.0.0.1:0"))
                .blobStore(sharded)
                .build();
        shardedProxy.start();
        try (S3Client shardedClient = S3Client.builder()
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create("identity", "credential")))
                .region(Region.US_EAST_1)
                .endpointOverride(URI.create(
                        "http://127.0.0.1:" + shardedProxy.getPort()))
                .serviceConfiguration(S3Configuration.builder()
                        .pathStyleAccessEnabled(true)
                        .build())
                .build()) {
            assertNotImplemented(() -> shardedClient.getObject(b -> b
                    .bucket(containerName).key(key).versionId("null")));
            assertNotImplemented(() -> shardedClient.headObject(b -> b
                    .bucket(containerName).key(key).versionId("null")));
            assertNotImplemented(() -> shardedClient.getObjectAcl(b -> b
                    .bucket(containerName).key(key).versionId("null")));
            assertNotImplemented(() -> shardedClient.putObjectAcl(b -> b
                    .bucket(containerName).key(key).versionId("null")
                    .acl(ObjectCannedACL.PUBLIC_READ)));
            assertNotImplemented(() -> shardedClient.copyObject(b -> b
                    .sourceBucket(containerName).sourceKey(key)
                    .sourceVersionId("null")
                    .destinationBucket(containerName).destinationKey("copy")));

            // nor may a delete remove a version the middleware hides,
            // one at a time or in a batch
            assertNotImplemented(() -> shardedClient.deleteObject(b -> b
                    .bucket(containerName).key(key).versionId("null")));
            assertNotImplemented(() -> shardedClient.deleteObjects(b -> b
                    .bucket(containerName).delete(d -> d.objects(
                            ObjectIdentifier.builder().key(key)
                                    .versionId("null").build()))));
            var current = shardedClient.getObject(b -> b
                    .bucket(containerName).key(key));
            assertThat(new String(current.readAllBytes())).isEqualTo("new");
        } finally {
            shardedProxy.stop();
        }
        assertThat(client.listObjectVersions(b -> b.bucket(containerName))
                .versions()).hasSize(2);
    }

    /**
     * GetObjectAttributes answers for the current object alone, which is not
     * what "null" names in a bucket that has versions.
     */
    @Test
    public void testGetObjectAttributesRefusesNullVersion() throws Exception {
        var key = "key";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("old"));
        enableVersioning();
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("new"));

        assertNotImplemented(() -> client.getObjectAttributes(b -> b
                .bucket(containerName).key(key).versionId("null")
                .objectAttributes(ObjectAttributes.OBJECT_SIZE)));
    }

    private static void assertNotImplemented(Runnable request) {
        try {
            request.run();
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(501);
        }
    }

    /**
     * A directory marker is not versioned, so a write of "key" archives
     * nothing of "key/" before it renames a file onto the directory, which
     * the transient store's filesystem carries out by deleting one that is
     * empty.  Nothing would be left to restore the marker from.
     */
    @Test
    public void testWriteLeavesDirectoryMarker() throws Exception {
        enableVersioning();
        var key = "key";
        var marker = key + "/";
        client.putObject(b -> b.bucket(containerName).key(marker),
                RequestBody.empty());

        try {
            client.putObject(b -> b.bucket(containerName).key(key),
                    RequestBody.fromString("content"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "InvalidArgument");
        }

        assertThat(client.headObject(b -> b.bucket(containerName)
                .key(marker))).isNotNull();
        assertThat(client.listObjectVersions(b -> b.bucket(containerName))
                .versions()).extracting(ObjectVersion::key)
                .containsExactly(marker);
    }
}
