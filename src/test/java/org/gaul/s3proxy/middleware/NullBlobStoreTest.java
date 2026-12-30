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

package org.gaul.s3proxy.middleware;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.google.common.io.ByteSource;
import com.google.common.net.MediaType;

import org.gaul.s3proxy.TestUtils;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.MD5;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;

public final class NullBlobStoreTest {
    private static final ByteSource BYTE_SOURCE =
            TestUtils.randomByteSource().slice(0, 1024);
    private BlobStore blobStore;
    private String containerName;
    private BlobStore nullBlobStore;

    @BeforeEach
    public void setUp() throws Exception {
        containerName = createRandomContainerName();

        blobStore = TestUtils.createTransientBlobStore();
        blobStore.createContainer(containerName);

        nullBlobStore = NullBlobStore.newNullBlobStore(blobStore);
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (blobStore != null) {
            blobStore.deleteContainer(containerName);
        }
    }

    @Test
    public void testCreateBlobGetBlob() throws Exception {
        String blobName = createRandomBlobName();
        nullBlobStore.putBlob(makeRequest(containerName, blobName),
                BYTE_SOURCE.openStream());

        var blob = nullBlobStore.getBlob(containerName, blobName);
        validateBlobMetadata(nullBlobStore.blobMetadata(containerName,
                blobName));

        // content differs, only compare length
        try (InputStream actual = blob;
                InputStream expected = BYTE_SOURCE.openStream()) {
            long actualLength = actual.transferTo(
                    OutputStream.nullOutputStream());
            long expectedLength = expected.transferTo(
                    OutputStream.nullOutputStream());
            assertThat(actualLength).isEqualTo(expectedLength);
        }

        var pageSet = nullBlobStore.list(containerName);
        assertThat(pageSet.contents()).hasSize(1);
        S3Object sm = pageSet.contents().get(0);
        assertThat(sm.key()).isEqualTo(blobName);
        assertThat(sm.size()).isEqualTo(0);

        // the canonical overload which S3ProxyHandler calls also zeroes sizes
        pageSet = nullBlobStore.list(containerName);
        assertThat(pageSet.contents()).hasSize(1);
        assertThat(pageSet.contents().get(0).size()).isEqualTo(0);
    }

    @Test
    public void testGetBlobRange() throws Exception {
        String blobName = createRandomBlobName();
        nullBlobStore.putBlob(makeRequest(containerName, blobName),
                BYTE_SOURCE.openStream());
        long size = BYTE_SOURCE.size();

        // bytes=A-B
        var explicitGet = nullBlobStore.getBlob(GetObjectRequest.builder()
                .bucket(containerName).key(blobName)
                .range("bytes=100-199").build());
        try (InputStream is = explicitGet) {
            assertThat(is.transferTo(OutputStream.nullOutputStream()))
                    .isEqualTo(100);
        }

        // bytes=A-
        var suffixGet = nullBlobStore.getBlob(GetObjectRequest.builder()
                .bucket(containerName).key(blobName)
                .range("bytes=500-").build());
        try (InputStream is = suffixGet) {
            assertThat(is.transferTo(OutputStream.nullOutputStream()))
                    .isEqualTo(size - 500);
        }

        // bytes=-N
        var tailGet = nullBlobStore.getBlob(GetObjectRequest.builder()
                .bucket(containerName).key(blobName)
                .range("bytes=-128").build());
        try (InputStream is = tailGet) {
            assertThat(is.transferTo(OutputStream.nullOutputStream()))
                    .isEqualTo(128);
        }
    }

    @Test
    public void testCreateBlobBlobMetadata() throws Exception {
        String blobName = createRandomBlobName();
        nullBlobStore.putBlob(makeRequest(containerName, blobName),
                BYTE_SOURCE.openStream());
        var metadata = nullBlobStore.blobMetadata(containerName,
                blobName);
        validateBlobMetadata(metadata);
    }

    @Test
    public void testCreateMultipartBlobGetBlob() throws Exception {
        String blobName = "multipart-upload";
        MultipartUpload mpu = nullBlobStore.initiateMultipartUpload(
                CreateMultipartUploadRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .contentDisposition("attachment; filename=foo.mp4")
                        .contentEncoding("compress")
                        .contentType(MediaType.MP4_AUDIO.toString())
                        .metadata(Map.of("key", "value"))
                        .build());

        ByteSource byteSource = TestUtils.randomByteSource().slice(
                0, nullBlobStore.getMinimumMultipartPartSize() + 1);
        ByteSource byteSource1 = byteSource.slice(
                0, nullBlobStore.getMinimumMultipartPartSize());
        ByteSource byteSource2 = byteSource.slice(
                nullBlobStore.getMinimumMultipartPartSize(), 1);
        var part1 = TestUtils.uploadPart(nullBlobStore, mpu, 1,
                byteSource1.openStream(), byteSource1.size());
        var part2 = TestUtils.uploadPart(nullBlobStore, mpu, 2,
                byteSource2.openStream(), byteSource2.size());

        var parts = nullBlobStore.listMultipartUpload(mpu);
        assertThat(parts.get(0).partNumber()).isEqualTo(1);
        assertThat(parts.get(0).size()).isEqualTo(byteSource1.size());
        assertThat(parts.get(0).eTag()).isEqualTo(part1.eTag());
        assertThat(parts.get(1).partNumber()).isEqualTo(2);
        assertThat(parts.get(1).size()).isEqualTo(byteSource2.size());
        assertThat(parts.get(1).eTag()).isEqualTo(part2.eTag());

        assertThat(nullBlobStore.listMultipartUpload(mpu)).hasSize(2);

        nullBlobStore.completeMultipartUpload(mpu,
                TestUtils.completeRequest(mpu, parts));

        var newBlob = nullBlobStore.getBlob(containerName, blobName);
        validateBlobMetadata(nullBlobStore.blobMetadata(
                containerName, blobName));

        // content differs, only compare length
        try (InputStream actual = newBlob;
                InputStream expected = byteSource.openStream()) {
            long actualLength = actual.transferTo(
                    OutputStream.nullOutputStream());
            long expectedLength = expected.transferTo(
                    OutputStream.nullOutputStream());
            assertThat(actualLength).isEqualTo(expectedLength);
        }

        nullBlobStore.removeBlob(containerName, blobName);
        assertThat(nullBlobStore.list(containerName).contents()).isEmpty();
    }

    @Test
    public void testCompleteMultipartUploadStubMetadataName() throws Exception {
        // S3ProxyHandler reconstructs the completion MPU with blobMetadata
        // taken from the upload stub, whose name is the stub name rather than
        // the target object name.  The completed object must still land under
        // blobName.
        String blobName = "multipart-target";
        MultipartUpload initiated = nullBlobStore.initiateMultipartUpload(
                TestUtils.createRequest(containerName, blobName));

        ByteSource byteSource = TestUtils.randomByteSource().slice(
                0, nullBlobStore.getMinimumMultipartPartSize() + 1);
        ByteSource byteSource1 = byteSource.slice(
                0, nullBlobStore.getMinimumMultipartPartSize());
        ByteSource byteSource2 = byteSource.slice(
                nullBlobStore.getMinimumMultipartPartSize(), 1);
        TestUtils.uploadPart(nullBlobStore, initiated, 1,
                byteSource1.openStream(), byteSource1.size());
        TestUtils.uploadPart(nullBlobStore, initiated, 2,
                byteSource2.openStream(), byteSource2.size());
        var parts = nullBlobStore.listMultipartUpload(
                initiated);

        // Rebuild the MPU the way the handler does, from just the id and
        // the target object name.
        MultipartUpload mpu = new MultipartUpload(initiated.id(),
                TestUtils.createRequest(containerName, blobName));

        nullBlobStore.completeMultipartUpload(mpu,
                TestUtils.completeRequest(mpu, parts));

        var newBlob = nullBlobStore.getBlob(containerName, blobName);
        assertThat(newBlob).isNotNull();
        try (InputStream actual = newBlob;
                InputStream expected = byteSource.openStream()) {
            assertThat(actual.transferTo(OutputStream.nullOutputStream()))
                    .isEqualTo(expected.transferTo(
                            OutputStream.nullOutputStream()));
        }
        assertThat(nullBlobStore.list(containerName).contents().stream()
                .map(S3Object::key))
                .containsExactly(blobName);
    }

    /**
     * A completion is held to its conditions, and one they refuse leaves the
     * upload to be completed again.  A part it does not name goes with it.
     */
    @Test
    public void testCompleteMultipartUploadConditional() throws Exception {
        String blobName = "conditional";
        nullBlobStore.putBlob(makeRequest(containerName, blobName),
                BYTE_SOURCE.openStream());
        MultipartUpload mpu = nullBlobStore.initiateMultipartUpload(
                TestUtils.createRequest(containerName, blobName));
        var part = TestUtils.uploadPart(nullBlobStore, mpu, 1,
                new ByteArrayInputStream(new byte[10]), 10);
        TestUtils.uploadPart(nullBlobStore, mpu, 2,
                new ByteArrayInputStream(new byte[20]), 20);
        var request = CompleteMultipartUploadRequest.builder()
                .bucket(containerName).key(blobName).uploadId(mpu.id())
                .multipartUpload(m -> m.parts(CompletedPart.builder()
                        .partNumber(1).eTag(part.eTag()).build()));

        for (var refused : List.of(
                request.copy().ifNoneMatch("*").build(),
                request.copy().ifMatch("\"0123456789abcdef\"").build())) {
            assertThatThrownBy(() -> nullBlobStore.completeMultipartUpload(
                    mpu, refused)).isInstanceOfSatisfying(S3Exception.class,
                            e -> assertThat(e.statusCode()).isEqualTo(412));
            assertThat(nullBlobStore.blobMetadata(containerName, blobName)
                    .contentLength()).isEqualTo(BYTE_SOURCE.size());
            assertThat(nullBlobStore.listMultipartUpload(mpu)).hasSize(2);
            assertThat(blobStore.listMultipartUploads(containerName))
                    .hasSize(1);
        }

        nullBlobStore.completeMultipartUpload(mpu, request.copy()
                .ifMatch(nullBlobStore.blobMetadata(containerName, blobName)
                        .eTag()).build());

        assertThat(nullBlobStore.blobMetadata(containerName, blobName)
                .contentLength()).isEqualTo(10);
        assertThat(nullBlobStore.list(containerName).contents())
                .extracting(S3Object::key).containsExactly(blobName);
        assertThat(blobStore.listMultipartUploads(containerName)).isEmpty();
    }

    /**
     * The zeros a read returns are not what any stored checksum describes:
     * the store beneath reports one of the length stub, and the one the
     * frontend persisted in user metadata is of what the client sent.
     */
    @Test
    public void testGetBlobReportsNoChecksums() throws Exception {
        var checksummingStore = NullBlobStore.newNullBlobStore(
                new ForwardingBlobStore(blobStore) {
                    @Override
                    public ResponseInputStream<GetObjectResponse> getBlob(
                            GetObjectRequest request) {
                        var blob = super.getBlob(request);
                        return SdkResponses.getResponse(blob.response()
                                .toBuilder()
                                .checksumCRC64NVME("c3R1Yg==")
                                .checksumType(ChecksumType.FULL_OBJECT)
                                .build(), blob);
                    }
                });
        String blobName = createRandomBlobName();
        checksummingStore.putBlob(makeRequest(containerName, blobName)
                .toBuilder()
                .metadata(Map.of("key", "value",
                        FlexChecksum.CRC32.metadataKey(), "AAAAAA=="))
                .build(), BYTE_SOURCE.openStream());

        try (var blob = checksummingStore.getBlob(containerName, blobName)) {
            assertThat(blob.response().checksumCRC64NVME()).isNull();
            assertThat(blob.response().checksumTypeAsString()).isNull();
            assertThat(blob.response().metadata())
                    .isEqualTo(Map.of("key", "value"));
        }
        var head = checksummingStore.blobMetadata(containerName, blobName);
        assertThat(head.checksumCRC64NVME()).isNull();
        assertThat(head.checksumTypeAsString()).isNull();
        assertThat(head.metadata()).isEqualTo(Map.of("key", "value"));
    }

    private static String createRandomContainerName() {
        return "container-" + new Random().nextInt(Integer.MAX_VALUE);
    }

    private static String createRandomBlobName() {
        return "blob-" + new Random().nextInt(Integer.MAX_VALUE);
    }

    private static PutObjectRequest makeRequest(String containerName,
            String blobName) throws IOException {
        return PutObjectRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .contentDisposition("attachment; filename=foo.mp4")
                .contentEncoding("compress")
                .contentLength(BYTE_SOURCE.size())
                .contentType(MediaType.MP4_AUDIO.toString())
                .contentMD5(Base64.getEncoder().encodeToString(
                        MD5.hash(BYTE_SOURCE.read())))
                .metadata(Map.of("key", "value"))
                .build();
    }

    private static void validateBlobMetadata(software.amazon.awssdk.services.s3.model.HeadObjectResponse metadata)
            throws IOException {
        assertThat(metadata).isNotNull();

        var contentMetadata = metadata;
        assertThat(contentMetadata.contentDisposition())
                .isEqualTo("attachment; filename=foo.mp4");
        assertThat(contentMetadata.contentEncoding())
                .isEqualTo("compress");
        assertThat(contentMetadata.contentType())
                .isEqualTo(MediaType.MP4_AUDIO.toString());

        assertThat(metadata.metadata())
                .isEqualTo(Map.of("key", "value"));
    }

    /**
     * A read of a range says which it is, without which the frontend answers
     * 200 for a part as though it were the whole.
     */
    @Test
    public void testGetBlobRangeIsReported() throws Exception {
        String blobName = createRandomBlobName();
        nullBlobStore.putBlob(PutObjectRequest.builder()
                .bucket(containerName).key(blobName).build(),
                new ByteArrayInputStream(new byte[10]));
        for (var entry : Map.of("bytes=2-4", "bytes 2-4/10",
                "bytes=2-", "bytes 2-9/10", "bytes=-3", "bytes 7-9/10",
                "bytes=8-50", "bytes 8-9/10",
                "bytes=-50", "bytes 0-9/10").entrySet()) {
            try (var blob = nullBlobStore.getBlob(getRange(blobName,
                    entry.getKey()))) {
                assertThat(blob.response().contentRange())
                        .isEqualTo(entry.getValue());
                assertThat(blob.readAllBytes()).hasSize(
                        blob.response().contentLength().intValue());
            }
        }
        for (String range : List.of("bytes=10-", "bytes=50-60", "bytes=-0")) {
            assertThatThrownBy(() -> nullBlobStore.getBlob(getRange(blobName,
                    range))).as(range).isInstanceOfSatisfying(
                            S3Exception.class, e ->
                            assertThat(e.statusCode()).isEqualTo(416));
        }
        try (var blob = nullBlobStore.getBlob(containerName, blobName)) {
            assertThat(blob.response().contentRange()).isNull();
        }
    }

    private GetObjectRequest getRange(String blobName, String range) {
        return GetObjectRequest.builder()
                .bucket(containerName).key(blobName).range(range).build();
    }

    /**
     * The frontend holds an upload's parts while it completes the upload on
     * another thread.  A part of the client's waits for that; the one the
     * completion adds must not.
     */
    @Test
    @Timeout(value = 30, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    public void testCompleteMultipartUploadWhileHeld() throws Exception {
        String blobName = "held";
        MultipartUpload mpu = nullBlobStore.initiateMultipartUpload(
                TestUtils.createRequest(containerName, blobName));
        TestUtils.uploadPart(nullBlobStore, mpu, 1,
                new ByteArrayInputStream(new byte[10]), 10);
        var parts = nullBlobStore.listMultipartUpload(mpu);
        CompletableFuture<Void> replaced;
        var hold = nullBlobStore.holdMultipartParts(mpu.id());
        try {
            replaced = CompletableFuture.runAsync(() ->
                    TestUtils.uploadPart(nullBlobStore, mpu, 1,
                            new ByteArrayInputStream(new byte[20]), 20));
            assertThatThrownBy(() -> replaced.get(200, TimeUnit.MILLISECONDS))
                    .isInstanceOf(TimeoutException.class);
            CompletableFuture.runAsync(() ->
                    nullBlobStore.completeMultipartUpload(mpu,
                            TestUtils.completeRequest(mpu, parts))).get();
        } finally {
            hold.close();
        }
        assertThatThrownBy(replaced::get)
                .hasCauseInstanceOf(S3Exception.class);
        assertThat(nullBlobStore.blobMetadata(containerName, blobName)
                .contentLength()).isEqualTo(10);
    }

    /**
     * The frontend completes an upload it knows by no more than its id and
     * key.  The object was assembled in a second upload made from those, and
     * lost the metadata and headers the client had created its own with.
     */
    @Test
    public void testCompleteMultipartUploadKeepsMetadata() throws Exception {
        String blobName = "multipart-metadata";
        String uploadId = nullBlobStore.initiateMultipartUpload(
                CreateMultipartUploadRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .contentDisposition("attachment; filename=foo.mp4")
                        .contentEncoding("compress")
                        .contentType(MediaType.MP4_AUDIO.toString())
                        .metadata(Map.of("key", "value"))
                        .build()).id();
        MultipartUpload mpu = new MultipartUpload(uploadId,
                TestUtils.createRequest(containerName, blobName));
        // numbers with one between them, which is the store's to use
        for (int partNumber : new int[] {1, 3}) {
            TestUtils.uploadPart(nullBlobStore, mpu, partNumber,
                    new ByteArrayInputStream(new byte[10]), 10);
        }
        nullBlobStore.completeMultipartUpload(mpu, TestUtils.completeRequest(
                mpu, nullBlobStore.listMultipartUpload(mpu)));

        var head = nullBlobStore.blobMetadata(containerName, blobName);
        validateBlobMetadata(head);
        assertThat(head.contentLength()).isEqualTo(20);
        assertThat(blobStore.list(containerName).contents())
                .extracting(S3Object::key).containsExactly(blobName);
        assertThat(blobStore.listMultipartUploads(containerName)).isEmpty();
    }

    /** The store beneath judges an anonymous read by the mark on it. */
    @Test
    public void testBlobMetadataHandsOnTheRequest() throws Exception {
        String blobName = createRandomBlobName();
        nullBlobStore.putBlob(makeRequest(containerName, blobName),
                BYTE_SOURCE.openStream());
        var requests = new ArrayList<GetObjectRequest>();
        var recorder = NullBlobStore.newNullBlobStore(
                new ForwardingBlobStore(blobStore) {
                    @Override
                    public ResponseInputStream<GetObjectResponse> getBlob(
                            GetObjectRequest request) {
                        requests.add(request);
                        return super.getBlob(GetObjectRequest.builder()
                                .bucket(request.bucket())
                                .key(request.key()).build());
                    }
                });
        recorder.blobMetadata(HeadObjectRequest.builder()
                .bucket(containerName).key(blobName)
                .sseCustomerKey("key")
                .overrideConfiguration(SdkRequests.ONLY_IF_PUBLIC_READ)
                .build());
        assertThat(requests).hasSize(1);
        assertThat(SdkRequests.onlyIfPublicRead(requests.get(0))).isTrue();
        assertThat(requests.get(0).sseCustomerKey()).isEqualTo("key");
    }
}
