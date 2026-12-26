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

import static java.util.Objects.requireNonNull;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.gaul.s3proxy.backendrequests.BackendRequests;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.gcloudsdk.GCloudBlobStore;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.http.SdkHttpConfigurationOption;
import software.amazon.awssdk.http.apache5.Apache5HttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.utils.AttributeMap;

/**
 * Counts the requests S3Proxy sends its backend for each S3 operation, and
 * holds every backend to the count it is known to need.  A change that
 * makes an operation cost more fails here; so does one that makes it cost
 * less, until its count is lowered.  A count above what the operation
 * should need says why beside it.
 *
 * <p>The hooks in {@link BackendRequests} see every request each storage
 * SDK sends, those of the S3 client that drives S3Proxy too, which this
 * test leaves out by their port.  A backend request need not name the
 * bucket -- a batch delete, an authentication, a delegation key -- so the
 * test runs alone rather than tell its own requests from those of a test
 * beside it.
 *
 * <p>It runs on the lanes with a count table below, named for their conf
 * file, since one backend can cost differently in two of them: a bucket
 * with versioning costs more on Azure.
 */
@Isolated
public final class BackendRequestCountTest {
    private static final int PART_SIZE = 5 * 1024 * 1024;
    private static final byte[] SMALL = new byte[1024];
    private static final byte[] PART = new byte[PART_SIZE];

    /** The requests each lane's backend needs, by operation. */
    private static final Map<String, Map<String, Integer>> COUNTS = Map.of(
            "s3proxy-ministack", Map.ofEntries(
                    Map.entry("HeadBucket", 1),
                    Map.entry("PutObject", 1),
                    Map.entry("PutObjectIfMatch", 1),
                    Map.entry("HeadObject", 1),
                    Map.entry("GetObject", 1),
                    Map.entry("GetObjectRange", 1),
                    Map.entry("CopyObject", 1),
                    Map.entry("ListObjectsV2", 1),
                    Map.entry("DeleteObject", 1),
                    Map.entry("DeleteObjects", 1),
                    Map.entry("CreateMultipartUpload", 1),
                    Map.entry("UploadPart", 1),
                    Map.entry("ListParts", 1),
                    Map.entry("CompleteMultipartUpload", 1),
                    Map.entry("AbortMultipartUpload", 1)),
            "s3proxy-azurite", Map.ofEntries(
                    Map.entry("HeadBucket", 1),
                    Map.entry("PutObject", 1),
                    Map.entry("PutObjectIfMatch", 1),
                    Map.entry("HeadObject", 1),
                    Map.entry("GetObject", 1),
                    Map.entry("GetObjectRange", 1),
                    Map.entry("CopyObject", 1),
                    Map.entry("ListObjectsV2", 1),
                    Map.entry("DeleteObject", 1),
                    // One batch.
                    Map.entry("DeleteObjects", 1),
                    // Writes the upload's stub.
                    Map.entry("CreateMultipartUpload", 1),
                    // Reads the stub, then stages the block.
                    Map.entry("UploadPart", 2),
                    // Reads the stub, then the block list.
                    Map.entry("ListParts", 2),
                    // Reads the stub and the block list, which the
                    // completion reuses, commits the blocks and deletes the
                    // stub.
                    Map.entry("CompleteMultipartUpload", 4),
                    // Deletes the stub.
                    Map.entry("AbortMultipartUpload", 1)),
            "s3proxy-azurite-versioning", Map.ofEntries(
                    Map.entry("HeadBucket", 1),
                    Map.entry("PutObject", 1),
                    // Reads the key first: with no current version Azure
                    // cannot judge the one S3 has, and says so only once it
                    // has had the body.
                    Map.entry("PutObjectIfMatch", 2),
                    Map.entry("HeadObject", 1),
                    Map.entry("GetObject", 1),
                    Map.entry("GetObjectRange", 1),
                    // Reads the source before copying it.
                    Map.entry("CopyObject", 2),
                    Map.entry("ListObjectsV2", 1),
                    // Writes a delete marker.
                    Map.entry("DeleteObject", 1),
                    // Writes a delete marker for each key; no batch.
                    Map.entry("DeleteObjects", 2),
                    Map.entry("CreateMultipartUpload", 1),
                    Map.entry("UploadPart", 2),
                    Map.entry("ListParts", 2),
                    // As without versioning, then deletes the stub's one
                    // version, which its properties name.
                    Map.entry("CompleteMultipartUpload", 5),
                    // Deletes the stub, then lists its versions, having not
                    // read it, and deletes the one.
                    Map.entry("AbortMultipartUpload", 3)),
            // An operation that must know whether the bucket versions or
            // has uniform access reads both, which GCS caches for a few
            // seconds; the test forgets them before each operation, so the
            // counts are those of a bucket not touched in that time.
            "s3proxy-fake-gcs-server", Map.ofEntries(
                    Map.entry("HeadBucket", 1),
                    // Reads the bucket, then uploads.
                    Map.entry("PutObject", 2),
                    // Reads the object's generation and the bucket, then
                    // writes on the generation.
                    Map.entry("PutObjectIfMatch", 3),
                    // Reads the object and the bucket.
                    Map.entry("HeadObject", 2),
                    // Reads the object, the bucket and the object's bytes;
                    // see GCloudBlobStore.getBlob for why a download alone
                    // cannot answer for the object.
                    Map.entry("GetObject", 3),
                    Map.entry("GetObjectRange", 3),
                    // Reads the source and the bucket, then rewrites.
                    Map.entry("CopyObject", 3),
                    // Asks whether the bucket versions, then lists.
                    Map.entry("ListObjectsV2", 2),
                    // Reads the bucket, then deletes.
                    Map.entry("DeleteObject", 2),
                    // Reads the bucket, then deletes in one batch.
                    Map.entry("DeleteObjects", 2),
                    // Reads the bucket, then writes the upload's stub.
                    Map.entry("CreateMultipartUpload", 2),
                    // Reads the stub and the bucket, then sends the part in
                    // the one request that carries it whole.
                    Map.entry("UploadPart", 3),
                    // Reads the stub, then lists the parts.
                    Map.entry("ListParts", 2),
                    // Reads the stub and lists the parts, which the
                    // completion reuses, reads the bucket, composes, drops a
                    // public-read grant, lists the parts' versions and
                    // deletes them and the stub's one generation in a batch.
                    Map.entry("CompleteMultipartUpload", 7),
                    // Reads the stub, lists the parts' versions and deletes
                    // them and the stub's one generation in a batch.
                    Map.entry("AbortMultipartUpload", 3)),
            "s3proxy-swift", Map.ofEntries(
                    Map.entry("HeadBucket", 1),
                    Map.entry("PutObject", 1),
                    // Refused before asking Swift, which has no If-Match.
                    Map.entry("PutObjectIfMatch", 0),
                    Map.entry("HeadObject", 1),
                    Map.entry("GetObject", 1),
                    Map.entry("GetObjectRange", 1),
                    // Copies, then reads the copy.
                    Map.entry("CopyObject", 2),
                    Map.entry("ListObjectsV2", 1),
                    // Asks whether the object exists, then deletes it.
                    Map.entry("DeleteObject", 2),
                    // The same for each key; no bulk delete.
                    Map.entry("DeleteObjects", 4),
                    Map.entry("CreateMultipartUpload", 1),
                    // Reads the upload's marker twice, then writes the
                    // segment.
                    Map.entry("UploadPart", 3),
                    // Reads the marker twice, then lists the segments, a
                    // page past the last.
                    Map.entry("ListParts", 4),
                    // Reads the marker three times, lists the segments twice
                    // a page past the last, writes the manifest and deletes
                    // the marker.
                    Map.entry("CompleteMultipartUpload", 9),
                    // Reads the marker twice, lists the segments, deletes
                    // the marker.
                    Map.entry("AbortMultipartUpload", 4)));

    private final Map<String, List<BackendRequests.Request>> measured =
            new LinkedHashMap<>();
    private S3Proxy s3Proxy;
    private BlobStore blobStore;
    private S3Client client;
    private String lane;
    private Set<Integer> s3ProxyPorts;
    private String bucket;

    @BeforeEach
    public void setUp() throws Exception {
        String conf = System.getProperty("s3proxy.test.conf",
                "s3proxy.conf");
        lane = conf.replaceFirst("\\.conf$", "");
        assumeTrue(COUNTS.containsKey(lane), "no request counts for " + lane);
        TestUtils.S3ProxyLaunchInfo info = TestUtils.startS3Proxy(conf);
        s3Proxy = info.getS3Proxy();
        blobStore = info.getBlobStore();
        URI endpoint = info.getSecureEndpoint();
        s3ProxyPorts = Set.of(endpoint.getPort(), s3Proxy.getPort());
        client = S3Client.builder()
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(info.getS3Identity(),
                                info.getS3Credential())))
                .region(Region.US_EAST_1)
                .endpointOverride(URI.create(endpoint.toString() +
                        info.getServicePath()))
                .httpClient(Apache5HttpClient.builder().buildWithDefaults(
                        AttributeMap.builder().put(SdkHttpConfigurationOption
                                .TRUST_ALL_CERTIFICATES, true).build()))
                .serviceConfiguration(S3Configuration.builder()
                        .pathStyleAccessEnabled(true).build())
                .build();
        bucket = AwsSdkTest.createRandomContainerName();
        blobStore.createContainer(bucket);
        // Whatever the store does once, such as authenticate, it does here.
        client.headBucket(b -> b.bucket(bucket));
    }

    @AfterEach
    public void tearDown() throws Exception {
        BackendRequests.stop();
        if (client != null) {
            client.close();
        }
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
        if (blobStore != null && bucket != null) {
            blobStore.deleteContainer(bucket);
        }
    }

    @Test
    public void testRequestsPerOperation() throws Exception {
        BackendRequests.start();

        measure("HeadBucket", () -> client.headBucket(b -> b.bucket(bucket)));
        String eTag = requireNonNull(measure("PutObject",
                () -> client.putObject(b -> b.bucket(bucket).key("object"),
                        RequestBody.fromBytes(SMALL)))).eTag();
        measure("PutObjectIfMatch", () -> client.putObject(
                b -> b.bucket(bucket).key("object").ifMatch(eTag),
                RequestBody.fromBytes(SMALL)));
        measure("HeadObject", () -> client.headObject(
                b -> b.bucket(bucket).key("object")));
        measure("GetObject", () -> client.getObjectAsBytes(
                b -> b.bucket(bucket).key("object")));
        measure("GetObjectRange", () -> client.getObjectAsBytes(
                b -> b.bucket(bucket).key("object").range("bytes=0-9")));
        measure("CopyObject", () -> client.copyObject(
                b -> b.sourceBucket(bucket).sourceKey("object")
                        .destinationBucket(bucket).destinationKey("copy")));
        measure("ListObjectsV2", () -> client.listObjectsV2(
                b -> b.bucket(bucket)));
        measure("DeleteObject", () -> client.deleteObject(
                b -> b.bucket(bucket).key("copy")));

        for (String key : List.of("delete-1", "delete-2")) {
            client.putObject(b -> b.bucket(bucket).key(key),
                    RequestBody.fromBytes(SMALL));
        }
        measure("DeleteObjects", () -> client.deleteObjects(
                b -> b.bucket(bucket).delete(d -> d.objects(
                        ObjectIdentifier.builder().key("delete-1").build(),
                        ObjectIdentifier.builder().key("delete-2")
                                .build()))));

        String uploadId = requireNonNull(measure("CreateMultipartUpload",
                () -> client.createMultipartUpload(
                        b -> b.bucket(bucket).key("multipart")))).uploadId();
        String eTag1 = requireNonNull(measure("UploadPart",
                () -> client.uploadPart(b -> b.bucket(bucket).key("multipart")
                        .uploadId(uploadId).partNumber(1),
                        RequestBody.fromBytes(PART)))).eTag();
        String eTag2 = client.uploadPart(
                b -> b.bucket(bucket).key("multipart").uploadId(uploadId)
                        .partNumber(2),
                RequestBody.fromBytes(SMALL)).eTag();
        measure("ListParts", () -> client.listParts(
                b -> b.bucket(bucket).key("multipart").uploadId(uploadId)));
        measure("CompleteMultipartUpload",
                () -> client.completeMultipartUpload(b -> b.bucket(bucket)
                        .key("multipart").uploadId(uploadId)
                        .multipartUpload(m -> m.parts(
                                CompletedPart.builder().partNumber(1)
                                        .eTag(eTag1).build(),
                                CompletedPart.builder().partNumber(2)
                                        .eTag(eTag2).build()))));

        String abortId = client.createMultipartUpload(
                b -> b.bucket(bucket).key("aborted")).uploadId();
        measure("AbortMultipartUpload", () -> client.abortMultipartUpload(
                b -> b.bucket(bucket).key("aborted").uploadId(abortId)));

        var counts = new LinkedHashMap<String, Integer>();
        var detail = new StringBuilder();
        for (var entry : measured.entrySet()) {
            counts.put(entry.getKey(), entry.getValue().size());
            detail.append("            Map.entry(\"%s\", %d),%n".formatted(
                    entry.getKey(), entry.getValue().size()));
            for (var request : entry.getValue()) {
                detail.append("                // ")
                        .append(request.toString().replace(bucket, "{bucket}"))
                        .append(System.lineSeparator());
            }
        }
        assertThat(counts)
                .as("backend requests on %s; measured:%n%s", lane, detail)
                .isEqualTo(COUNTS.get(lane));
    }

    /**
     * Runs one operation and keeps the backend requests it sent.  An
     * operation the backend cannot do costs what it took to refuse it.
     */
    private <T> @Nullable T measure(String operation,
            ThrowingSupplier<T> action) throws Exception {
        if (blobStore instanceof GCloudBlobStore gcs) {
            // GCS caches what it knows of a bucket for a few seconds, so
            // each operation is counted as though none came before it.
            gcs.forgetContainerTraits();
        }
        BackendRequests.drain();
        T result = null;
        try {
            result = action.get();
        } catch (S3Exception e) {
            if (e.statusCode() != 501) {
                throw e;
            }
        }
        measured.put(operation, BackendRequests.drain().stream()
                .filter(request -> !s3ProxyPorts.contains(request.port()))
                .toList());
        return result;
    }

    @FunctionalInterface
    private interface ThrowingSupplier<T> {
        T get() throws Exception;
    }
}
