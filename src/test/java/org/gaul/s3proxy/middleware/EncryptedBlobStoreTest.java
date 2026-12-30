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
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.zip.CRC32;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.gaul.s3proxy.Quirks;
import org.gaul.s3proxy.S3ProxyConstants;
import org.gaul.s3proxy.S3ProxyException;
import org.gaul.s3proxy.TestUtils;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.MD5;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.crypto.Constants;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.ChecksumAlgorithm;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.Delete;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.MetadataDirective;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

@SuppressWarnings("UnstableApiUsage")
@Execution(ExecutionMode.SAME_THREAD)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
public final class EncryptedBlobStoreTest {
    private static final Logger logger =
        LoggerFactory.getLogger(EncryptedBlobStoreTest.class);
    /** The last part of an upload, which every backend lets be short. */
    private static final int LAST_PART_SIZE = 45;
    /**
     * Below this an object is swept offset by offset; above it only the
     * places the arithmetic turns are read.
     */
    private static final int SWEEPABLE_SIZE = 256;

    private BlobStore blobStore;
    private String containerName;
    private String provider;
    private BlobStore encryptedBlobStore;
    private Properties encryptionProperties;
    /**
     * What a part must weigh for the backend to take it anywhere but last.
     * S3 refuses one under 5 MB there; the stores that keep their own
     * multipart bookkeeping take any size, so the tests stay small and
     * quick wherever the backend lets them.
     */
    private int partSize;

    /** Bytes whose value names the offset they sit at. */
    private static byte[] filler(int offset, int length) {
        var bytes = new byte[length];
        for (int i = 0; i < length; ++i) {
            bytes[i] = (byte) ('a' + ((offset + i) % 26));
        }
        return bytes;
    }

    /** A multipart blob and the plaintext it was assembled from. */
    private static final class Multipart {
        private final String blobName;
        private final byte[] content;

        Multipart(String blobName, byte[] content) {
            this.blobName = blobName;
            this.content = content;
        }
    }

    private static GetObjectRequest rangeRequest(String container,
        String blobName, String range) {

        return GetObjectRequest.builder()
            .bucket(container)
            .key(blobName)
            .range(range)
            .build();
    }

    private static PutObjectRequest makeRequest(String containerName,
        String blobName, long contentLength) {

        return PutObjectRequest.builder()
            .bucket(containerName)
            .key(blobName)
            .contentLength(contentLength)
            .build();
    }

    /** Uploads a three part multipart blob and answers what it holds. */
    private Multipart uploadMultipartContent() {
        String blobName = TestUtils.createRandomBlobName();
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName));

        var content = new ByteArrayOutputStream();
        int partNumber = 1;
        for (int size : new int[] {partSize, partSize, LAST_PART_SIZE}) {
            byte[] bytes = filler(content.size(), size);
            content.writeBytes(bytes);
            TestUtils.uploadPart(encryptedBlobStore, mpu, partNumber++,
                new ByteArrayInputStream(bytes), bytes.length);
        }

        encryptedBlobStore.completeMultipartUpload(mpu,
            TestUtils.completeRequest(mpu,
                encryptedBlobStore.listMultipartUpload(mpu)));
        return new Multipart(blobName, content.toByteArray());
    }

    /**
     * The offsets a ranged read is worth trying from.  A small object is
     * swept, since every offset is cheap and each one exercises a different
     * alignment; a large one is read where the arithmetic turns -- the two
     * ends and either side of a part boundary -- because a backend that
     * demands 5 MB parts makes the sweep unaffordable without making it any
     * more revealing.
     */
    private int[] readOffsets(int length) {
        var offsets = new TreeSet<Integer>();
        if (length <= SWEEPABLE_SIZE) {
            for (int offset = 0; offset < length; ++offset) {
                offsets.add(offset);
            }
        } else {
            int[] boundaries = {0, partSize, 2 * partSize, length};
            for (int boundary : boundaries) {
                for (int delta : new int[] {-17, -16, -1, 0, 1, 16, 17}) {
                    int offset = boundary + delta;
                    if (offset >= 0 && offset < length) {
                        offsets.add(offset);
                    }
                }
            }
        }
        return offsets.stream().mapToInt(Integer::intValue).toArray();
    }

    @BeforeAll
    public void setUpBlobStore() throws Exception {
        String password = "Password1234567!";
        String salt = "12345678";

        //noinspection UnstableApiUsage
        blobStore = TestUtils.createTestBlobStore();
        provider = TestUtils.testBlobStoreProvider();
        // The encrypted layer recovers decrypted sizes from user metadata or
        // stored ETag suffixes, neither of which sftp persists.
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(provider));
        partSize = (int) Math.max(blobStore.getMinimumMultipartPartSize(),
            LAST_PART_SIZE + 1);

        var properties = new Properties();
        properties.put(S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE, "true");
        properties.put(S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_PASSWORD,
            password);
        properties.put(S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_SALT,
            salt);

        encryptionProperties = properties;
        encryptedBlobStore =
            EncryptedBlobStore.newEncryptedBlobStore(blobStore, properties);
    }

    @AfterAll
    public void tearDownBlobStore() throws Exception {
        if (blobStore != null) {
            blobStore.close();
        }
    }

    @BeforeEach
    public void setUp() throws Exception {
        containerName = TestUtils.createRandomContainerName();
        blobStore.createContainer(containerName);
    }

    @AfterEach
    public void tearDown() throws Exception {
        blobStore.deleteContainer(containerName);
    }

    /**
     * The checksum a caller asserts describes the plaintext, and the store
     * below is handed ciphertext.  A store that judges checksums would
     * refuse a write that is perfectly good, so neither an object nor a
     * part may carry one down -- the same reason the Content-MD5 is
     * dropped here.
     */
    @Test
    public void testEncryptedWriteDropsTheChecksum() throws Exception {

        var writes = new ArrayList<PutObjectRequest>();
        var parts = new ArrayList<UploadPartRequest>();
        BlobStore capturing = new ForwardingBlobStore(blobStore) {
            @Override
            public PutObjectResponse putBlob(PutObjectRequest request,
                InputStream payload) {

                writes.add(request);
                return super.putBlob(request, payload);
            }

            @Override
            public UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
                UploadPartRequest request, InputStream is) {

                parts.add(request);
                return super.uploadMultipartPart(mpu, request, is);
            }
        };
        BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
            capturing, encryptionProperties);

        byte[] content = filler(0, LAST_PART_SIZE);
        var crc32 = new CRC32();
        crc32.update(content);
        String checksum = Base64.getEncoder().encodeToString(
            ByteBuffer.allocate(4).putInt((int) crc32.getValue()).array());

        encrypted.putBlob(PutObjectRequest.builder()
                .bucket(containerName)
                .key(TestUtils.createRandomBlobName())
                .contentLength((long) content.length)
                .checksumCRC32(checksum)
                .build(),
            new ByteArrayInputStream(content));
        assertThat(writes).hasSize(1);
        assertThat(writes.get(0).checksumCRC32()).isNull();

        MultipartUpload mpu = encrypted.initiateMultipartUpload(
            TestUtils.createRequest(containerName,
                TestUtils.createRandomBlobName()));
        encrypted.uploadMultipartPart(mpu, UploadPartRequest.builder()
                .bucket(mpu.containerName())
                .key(mpu.blobName())
                .uploadId(mpu.id())
                .partNumber(1)
                .contentLength((long) content.length)
                .checksumCRC32(checksum)
                .build(),
            new ByteArrayInputStream(content));
        assertThat(parts).hasSize(1);
        assertThat(parts.get(0).checksumCRC32()).isNull();
        encrypted.abortMultipartUpload(mpu,
                SdkRequests.abortRequest(mpu));
    }

    /**
     * On a backend whose multipart ETag does not count the parts, the size
     * of an object uploaded as parts 1 and 5 is still the size of two parts.
     */
    @Test
    public void testMultipartSizeWithGapsInPartNumbers() throws Exception {
        BlobStore opaque = new ForwardingBlobStore(blobStore) {
            @Override
            public HeadObjectResponse blobMetadata(HeadObjectRequest request) {
                return super.blobMetadata(request).toBuilder()
                        .eTag("\"opaque\"").build();
            }

            @Override
            public ListObjectsV2Response list(ListObjectsV2Request request) {
                var page = super.list(request);
                return page.toBuilder().contents(page.contents().stream()
                        .map(object -> object.toBuilder()
                                .eTag("\"opaque\"").build())
                        .toList()).build();
            }
        };
        BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
            opaque, encryptionProperties);

        String blobName = TestUtils.createRandomBlobName();
        MultipartUpload mpu = encrypted.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName));
        byte[] first = filler(0, partSize);
        byte[] last = filler(partSize, LAST_PART_SIZE);
        TestUtils.uploadPart(encrypted, mpu, 1,
            new ByteArrayInputStream(first), first.length);
        TestUtils.uploadPart(encrypted, mpu, 5,
            new ByteArrayInputStream(last), last.length);
        encrypted.completeMultipartUpload(mpu, TestUtils.completeRequest(mpu,
            encrypted.listMultipartUpload(mpu)));

        long expected = (long) first.length + last.length;
        try (var is = encrypted.getBlob(GetObjectRequest.builder()
                .bucket(containerName).key(blobName).build())) {
            assertThat(is.readAllBytes()).hasSize((int) expected);
        }
        assertThat(encrypted.blobMetadata(containerName, blobName)
                .contentLength()).isEqualTo(expected);
        assertThat(encrypted.list(ListObjectsV2Request.builder()
                .bucket(containerName).prefix(blobName).build()).contents())
                .singleElement()
                .satisfies(object -> assertThat(object.size())
                        .isEqualTo(expected));
    }

    /**
     * The Content-MD5 is dropped on the way down for the same reason, and
     * the store was the one that compared it with the body.  It describes
     * the plaintext, which only this layer still holds, so this layer makes
     * the comparison: a body other than the one the digest names -- what
     * the bearer of a presigned URL that signs Content-MD5 could send -- is
     * refused as any store refuses it.
     */
    @Test
    public void testConditionalDeleteJudgesThePlaintextSize() throws Exception {
        // The client knows the plaintext's size, where the store beneath
        // holds the ciphertext and its padding: a delete conditioned on the
        // size the client was told must find it, and only it.
        byte[] content = filler(0, LAST_PART_SIZE);
        String blobName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(makeRequest(containerName, blobName,
                content.length), new ByteArrayInputStream(content));

        assertThatThrownBy(() -> encryptedBlobStore.removeBlob(
                DeleteObjectRequest.builder()
                        .bucket(containerName).key(blobName)
                        .ifMatchSize(content.length + 1L)
                        .build()))
                .isInstanceOfSatisfying(S3Exception.class,
                        e -> assertThat(e.statusCode()).isEqualTo(412));
        assertThat(encryptedBlobStore.blobExists(containerName, blobName))
                .isTrue();

        encryptedBlobStore.removeBlob(DeleteObjectRequest.builder()
                .bucket(containerName).key(blobName)
                .ifMatchSize((long) content.length)
                .build());
        assertThat(encryptedBlobStore.blobExists(containerName, blobName))
                .isFalse();
    }

    @Test
    public void testEncryptedWriteChecksTheContentMD5() throws Exception {
        byte[] content = filler(0, LAST_PART_SIZE);
        byte[] other = filler(1, LAST_PART_SIZE);
        String contentMD5 = Base64.getEncoder().encodeToString(
            MD5.hash(content));

        String blobName = TestUtils.createRandomBlobName();
        PutObjectRequest put = makeRequest(containerName, blobName,
            content.length).toBuilder().contentMD5(contentMD5).build();
        assertThatThrownBy(() -> encryptedBlobStore.putBlob(put,
                new ByteArrayInputStream(other)))
            .hasRootCauseInstanceOf(S3ProxyException.class);
        // google-cloud-storage finalizes what it was sent of a refused
        // upload, as AwsSdkTest.testPutObjectWithInvalidChecksumHeader notes
        if (!provider.equals("google-cloud-storage")) {
            assertThat(encryptedBlobStore.blobExists(containerName,
                blobName)).isFalse();
        }

        encryptedBlobStore.putBlob(put, new ByteArrayInputStream(content));
        try (InputStream is = encryptedBlobStore.getBlob(containerName,
                blobName)) {
            assertThat(is.readAllBytes()).isEqualTo(content);
        }

        String mpuBlobName = TestUtils.createRandomBlobName();
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            TestUtils.createRequest(containerName, mpuBlobName));
        UploadPartRequest part = UploadPartRequest.builder()
            .bucket(mpu.containerName())
            .key(mpu.blobName())
            .uploadId(mpu.id())
            .partNumber(1)
            .contentLength((long) content.length)
            .contentMD5(contentMD5)
            .build();
        assertThatThrownBy(() -> encryptedBlobStore.uploadMultipartPart(mpu,
                part, new ByteArrayInputStream(other)))
            .hasRootCauseInstanceOf(S3ProxyException.class);

        encryptedBlobStore.uploadMultipartPart(mpu, part,
            new ByteArrayInputStream(content));
        encryptedBlobStore.completeMultipartUpload(mpu,
            TestUtils.completeRequest(mpu,
                encryptedBlobStore.listMultipartUpload(mpu)));
        try (InputStream is = encryptedBlobStore.getBlob(containerName,
                mpuBlobName)) {
            assertThat(is.readAllBytes()).isEqualTo(content);
        }
    }

    /**
     * The part count the store subtracts from an object's stored size may
     * come from user metadata that releases through 3.3.0 wrote, and user
     * metadata is the one thing on an object its writer chooses freely.  A
     * write carrying those keys would set the size every HEAD of the object
     * reports, or fail HEAD outright with a count that is no number, so no
     * write may carry them down -- however the key is cased, and whether it
     * arrives on an object, a copy's replacement metadata or an upload.
     */
    @Test
    public void testEncryptedWriteDropsReservedMetadata() throws Exception {
        byte[] content = filler(0, LAST_PART_SIZE);
        var forged = Map.of(
            "color", "red",
            Constants.METADATA_ENCRYPTION_PARTS, "-7",
            "S3Proxy_Encryption_Multipart", "true");

        String blobName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(
            makeRequest(containerName, blobName, content.length).toBuilder()
                .metadata(forged).build(),
            new ByteArrayInputStream(content));

        String copyName = blobName + "-copy";
        encryptedBlobStore.copyBlob(CopyObjectRequest.builder()
            .sourceBucket(containerName).sourceKey(blobName)
            .destinationBucket(containerName).destinationKey(copyName)
            .metadataDirective(MetadataDirective.REPLACE)
            .metadata(Map.of("color", "red",
                Constants.METADATA_ENCRYPTION_PARTS, "x"))
            .build());

        String mpuName = TestUtils.createRandomBlobName();
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            TestUtils.createRequest(containerName, mpuName).toBuilder()
                .metadata(forged).build());
        TestUtils.uploadPart(encryptedBlobStore, mpu, 1,
            new ByteArrayInputStream(content), content.length);
        encryptedBlobStore.completeMultipartUpload(mpu,
            TestUtils.completeRequest(mpu,
                encryptedBlobStore.listMultipartUpload(mpu)));

        for (String name : List.of(blobName, copyName, mpuName)) {
            var head = encryptedBlobStore.blobMetadata(containerName, name);
            assertThat(head.contentLength()).as(name)
                .isEqualTo(content.length);
            assertThat(head.metadata()).as(name)
                .isEqualTo(Map.of("color", "red"));
        }
    }

    /**
     * An encrypted multipart object records each part's IV in a padding
     * block written after that part, so reading one means walking the
     * paddings backwards from the end of the object, a backend read apiece.
     * A client downloading a large object asks for it in ranged chunks, and
     * walking every part again for each chunk costs a round trip per part
     * per chunk -- minutes against a remote backend for an object of a few
     * hundred parts, which is what stalled #960.  The walk belongs to the
     * object, not to the request.
     */
    @Test
    public void testMultipartReadWalksThePartPaddingsOnce() throws Exception {
        int parts = 4;
        var reads = new java.util.concurrent.atomic.AtomicInteger();
        BlobStore counting = new ForwardingBlobStore(blobStore) {
            @Override
            public ResponseInputStream<GetObjectResponse> getBlob(
                GetObjectRequest request) {

                reads.incrementAndGet();
                return super.getBlob(request);
            }
        };
        BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
            counting, encryptionProperties);

        String blobName = TestUtils.createRandomBlobName();
        MultipartUpload mpu = encrypted.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName));
        var expected = new ByteArrayOutputStream();
        for (int i = 1; i <= parts; ++i) {
            byte[] bytes = filler(expected.size(),
                i == parts ? LAST_PART_SIZE : partSize);
            expected.writeBytes(bytes);
            TestUtils.uploadPart(encrypted, mpu, i,
                new ByteArrayInputStream(bytes), bytes.length);
        }
        encrypted.completeMultipartUpload(mpu, TestUtils.completeRequest(mpu,
            encrypted.listMultipartUpload(mpu)));

        try (var is = encrypted.getBlob(GetObjectRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .build())) {
            assertThat(is.readAllBytes()).isEqualTo(expected.toByteArray());
        }

        // A byte apiece is enough to count by: the walk happens before any
        // of the object is read, so what it costs does not depend on how
        // much the request asked for.
        int chunks = 6;
        reads.set(0);
        for (int i = 0; i < chunks; ++i) {
            try (var is = encrypted.getBlob(rangeRequest(
                    containerName, blobName, "bytes=0-0"))) {
                assertThat(is.readAllBytes()).isEqualTo(
                    new byte[] {expected.toByteArray()[0]});
            }
        }

        // One walk of the paddings, then a single read of the data per
        // request.  Before the walk was remembered this was parts + 1 reads
        // every time, growing with the object rather than with the download.
        assertThat(reads.get()).isLessThanOrEqualTo(parts + chunks);

        // An object replaced under the same name is a different object, and
        // the paddings remembered for the first would decrypt it to rubbish.
        MultipartUpload replacement = encrypted.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName));
        // One part, and a different length, so nothing about the walk
        // remembered for the first object would fit this one.
        byte[] replaced = filler(0, LAST_PART_SIZE + 7);
        TestUtils.uploadPart(encrypted, replacement, 1,
            new ByteArrayInputStream(replaced), replaced.length);
        encrypted.completeMultipartUpload(replacement, TestUtils.completeRequest(
            replacement, encrypted.listMultipartUpload(replacement)));

        try (var is = encrypted.getBlob(GetObjectRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .build())) {
            assertThat(is.readAllBytes()).isEqualTo(replaced);
        }
    }

    /**
     * A listing reports plaintext sizes, and an object whose ETag states no
     * part count -- anything written by a plain put -- gives up its count
     * only to a read of its final padding.  Making that read for every key
     * of every listing lets one request without a body, unsigned where the
     * bucket is public, cost the backend a thousand: enough of them hold
     * every request thread.  The count belongs to the object, not to the
     * listing that happened to ask.
     */
    @Test
    public void testListReadsAnObjectsPaddingOnce() throws Exception {
        int blobs = 5;
        var reads = new java.util.concurrent.atomic.AtomicInteger();
        BlobStore counting = new ForwardingBlobStore(blobStore) {
            @Override
            public ResponseInputStream<GetObjectResponse> getBlob(
                GetObjectRequest request) {

                reads.incrementAndGet();
                return super.getBlob(request);
            }
        };
        BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
            counting, encryptionProperties);

        for (int i = 0; i < blobs; ++i) {
            encrypted.putBlob(makeRequest(containerName, "blob-" + i, 10),
                new ByteArrayInputStream(filler(i, 10)));
        }

        var request = ListObjectsV2Request.builder()
            .bucket(containerName)
            .build();
        assertThat(encrypted.list(request).contents())
            .extracting(S3Object::size)
            .containsExactly(10L, 10L, 10L, 10L, 10L);
        assertThat(reads.get()).isLessThanOrEqualTo(blobs);

        // The same objects listed again, whole and a key at a time, are
        // read no further.  Before the counts were remembered this was a
        // read per key listed, every time.
        reads.set(0);
        assertThat(encrypted.list(request).contents())
            .extracting(S3Object::size)
            .containsExactly(10L, 10L, 10L, 10L, 10L);
        String token = null;
        do {
            var page = encrypted.list(request.toBuilder()
                .maxKeys(1)
                .continuationToken(token)
                .build());
            assertThat(page.contents())
                .extracting(S3Object::size)
                .containsExactly(10L);
            token = page.nextContinuationToken();
        } while (token != null);
        assertThat(reads.get()).isZero();

        // An object replaced under the same name is a different object, and
        // the count remembered for the first says nothing about it.
        MultipartUpload replacement = encrypted.initiateMultipartUpload(
            TestUtils.createRequest(containerName, "blob-0"));
        int[] partSizes = {partSize, LAST_PART_SIZE};
        for (int i = 0; i < partSizes.length; ++i) {
            TestUtils.uploadPart(encrypted, replacement, i + 1,
                new ByteArrayInputStream(filler(i, partSizes[i])),
                partSizes[i]);
        }
        encrypted.completeMultipartUpload(replacement,
            TestUtils.completeRequest(replacement,
                encrypted.listMultipartUpload(replacement)));

        // Where the backend's ETag does not state the part count, the size
        // is found by reading the last padding and walking the parts'
        // paddings, since a part's number is not how many there are.
        reads.set(0);
        assertThat(encrypted.list(request).contents())
            .extracting(S3Object::size)
            .containsExactly((long) partSize + LAST_PART_SIZE,
                10L, 10L, 10L, 10L);
        assertThat(reads.get()).isLessThanOrEqualTo(1 + partSizes.length);

        // and once found it is remembered as well
        reads.set(0);
        assertThat(encrypted.list(request).contents())
            .extracting(S3Object::size)
            .containsExactly((long) partSize + LAST_PART_SIZE,
                10L, 10L, 10L, 10L);
        assertThat(reads.get()).isZero();
    }

    @Test
    public void testBlobNotExists() {

        String blobName = TestUtils.createRandomBlobName();
        // neither the encrypted name nor the plaintext one is there, and
        // the wrapper answers that the way any read of an absent object does
        assertThatThrownBy(() -> encryptedBlobStore.getBlob(containerName,
                blobName)).isInstanceOf(NoSuchKeyException.class);
        assertThatThrownBy(() -> encryptedBlobStore.blobMetadata(containerName,
                blobName)).isInstanceOf(NoSuchKeyException.class);
    }

    @Test
    public void testBlobNotEncrypted() throws Exception {

        var tests = new String[] {
            "1", // only 1 char
            "123456789A12345", // lower then the AES block
            "123456789A1234567", // one byte bigger then the AES block
            "123456789A123456123456789B123456123456789C" +
                "1234123456789A123456123456789B123456123456789C1234"
        };

        Map<String, Long> contentLengths = new HashMap<>();
        for (String content : tests) {
            String blobName = TestUtils.createRandomBlobName();

            InputStream is = new ByteArrayInputStream(
                content.getBytes(StandardCharsets.UTF_8));
            contentLengths.put(blobName, (long) content.length());
            blobStore.putBlob(
                    makeRequest(containerName, blobName, content.length()),
                    is);
            var blob = encryptedBlobStore.getBlob(containerName, blobName);

            try (InputStream blobIs = blob) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String plaintext = reader.lines().collect(Collectors.joining());
                logger.debug("plaintext {}", plaintext);
                assertThat(content).isEqualTo(plaintext);
            }

            var got = encryptedBlobStore.getBlob(containerName, blobName);

            try (InputStream blobIs = got) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String plaintext = reader.lines().collect(Collectors.joining());
                logger.debug("plaintext {} with empty options ", plaintext);
                assertThat(content).isEqualTo(plaintext);
            }
        }

        var blobs = encryptedBlobStore.list(containerName);
        for (S3Object blob : blobs.contents()) {
            assertThat(blob.size()).isEqualTo(
                contentLengths.get(blob.key()));
        }

        assertThat(encryptedBlobStore.list().buckets()).isNotEmpty();
    }

    /**
     * A copy of a plaintext object onto its own key, as a client does to
     * change its metadata or its ACL, leaves only the encrypted form: the
     * plaintext neither stays on the store nor comes back once the copy is
     * deleted, which a copy that left it behind let a DELETE do.
     */
    @Test
    public void testCopyBlobNotEncryptedInPlace() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        byte[] content = filler(0, LAST_PART_SIZE);
        putUnencrypted(blobName, content);

        encryptedBlobStore.copyBlob(CopyObjectRequest.builder()
                .sourceBucket(containerName).sourceKey(blobName)
                .destinationBucket(containerName).destinationKey(blobName)
                .metadataDirective(MetadataDirective.REPLACE)
                .build());
        assertThat(blobStore.blobExists(containerName, blobName)).isFalse();
        try (var is = encryptedBlobStore.getBlob(containerName, blobName)) {
            assertThat(is.readAllBytes()).isEqualTo(content);
        }

        encryptedBlobStore.removeBlob(containerName, blobName);
        assertThat(encryptedBlobStore.blobExists(containerName, blobName))
                .isFalse();
    }

    /** Stores an object the way it was before encryption was turned on. */
    private void putUnencrypted(String blobName, byte[] content) {
        blobStore.putBlob(
                makeRequest(containerName, blobName, content.length),
                new ByteArrayInputStream(content));
    }

    /**
     * An object stored before encryption was turned on rests under its key,
     * and a write through the wrapper lands beside it under the suffixed
     * name.  The older one has to go at that point: left behind it stays in
     * the store unencrypted, is listed next to its replacement, and is what
     * the key answers with again once the replacement is deleted.
     */
    @Test
    public void testOverwriteRemovesUnencryptedBlob() throws Exception {
        byte[] old = "before encryption".getBytes(StandardCharsets.UTF_8);
        byte[] replacement = filler(0, LAST_PART_SIZE);

        String putName = TestUtils.createRandomBlobName();
        putUnencrypted(putName, old);
        encryptedBlobStore.putBlob(
                makeRequest(containerName, putName, replacement.length),
                new ByteArrayInputStream(replacement));

        String copyName = TestUtils.createRandomBlobName();
        putUnencrypted(copyName, old);
        encryptedBlobStore.copyBlob(CopyObjectRequest.builder()
                .sourceBucket(containerName).sourceKey(putName)
                .destinationBucket(containerName).destinationKey(copyName)
                .build());

        String multipartName = TestUtils.createRandomBlobName();
        putUnencrypted(multipartName, old);
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
                TestUtils.createRequest(containerName, multipartName));
        TestUtils.uploadPart(encryptedBlobStore, mpu, 1,
                new ByteArrayInputStream(replacement), replacement.length);
        encryptedBlobStore.completeMultipartUpload(mpu,
                TestUtils.completeRequest(mpu,
                        encryptedBlobStore.listMultipartUpload(mpu)));

        var names = List.of(putName, copyName, multipartName);
        assertThat(encryptedBlobStore.list(containerName).contents())
                .extracting(S3Object::key)
                .containsExactlyInAnyOrderElementsOf(names);
        for (String name : names) {
            assertThat(blobStore.blobExists(containerName, name)).isFalse();
            try (var is = encryptedBlobStore.getBlob(containerName, name)) {
                assertThat(is.readAllBytes()).isEqualTo(replacement);
            }

            encryptedBlobStore.removeBlob(containerName, name);
            assertThat(encryptedBlobStore.blobExists(containerName, name))
                    .isFalse();
        }
    }

    /**
     * A store written to before the overwrite removed the older object
     * holds both, and deleting the key has to leave neither: the encrypted
     * one alone going would hand the key back to the object it replaced.
     */
    @Test
    public void testRemoveBlobRemovesUnencryptedBlob() throws Exception {
        byte[] old = "before encryption".getBytes(StandardCharsets.UTF_8);
        byte[] replacement = filler(0, LAST_PART_SIZE);
        String blobName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(
                makeRequest(containerName, blobName, replacement.length),
                new ByteArrayInputStream(replacement));
        putUnencrypted(blobName, old);

        encryptedBlobStore.removeBlob(containerName, blobName);

        assertThat(encryptedBlobStore.blobExists(containerName, blobName))
                .isFalse();
        assertThat(blobStore.blobExists(containerName, blobName)).isFalse();
        assertThat(blobStore.blobExists(containerName,
                blobName + Constants.S3_ENC_SUFFIX)).isFalse();
    }

    /**
     * The filesystem stores refuse a key whose last segment is "." yet take
     * it with the suffix on, so there is an object to write and delete whose
     * unsuffixed name cannot even be asked after.  Looking there for an older
     * object must not turn that refusal into the request's answer.
     */
    @Test
    public void testKeyRefusedWithoutTheSuffix() throws Exception {
        assumeTrue(Quirks.NIO2_BACKENDS.contains(provider));
        byte[] content = filler(0, LAST_PART_SIZE);
        String blobName = TestUtils.createRandomBlobName() + "/.";
        assertThatThrownBy(() -> blobStore.blobExists(containerName,
                blobName)).isInstanceOf(S3Exception.class);

        encryptedBlobStore.putBlob(
                makeRequest(containerName, blobName, content.length),
                new ByteArrayInputStream(content));
        try (var is = encryptedBlobStore.getBlob(containerName, blobName)) {
            assertThat(is.readAllBytes()).isEqualTo(content);
        }

        encryptedBlobStore.removeBlob(containerName, blobName);
        assertThat(blobStore.blobExists(containerName,
                blobName + Constants.S3_ENC_SUFFIX)).isFalse();
    }

    /**
     * A condition on a write is about the key.  The object of a key written
     * before encryption was turned on rests under the key itself, not under
     * the suffixed name the write goes to and the store below judges, so a
     * write that may only create has to find it there and leave it be.
     */
    @Test
    public void testIfNoneMatchSeesBlobNotEncrypted() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        byte[] content = filler(0, LAST_PART_SIZE);
        blobStore.putBlob(
            makeRequest(containerName, blobName, content.length),
            new ByteArrayInputStream(content));
        String eTag = encryptedBlobStore.blobMetadata(containerName,
            blobName).eTag();
        byte[] replacement = filler(1, LAST_PART_SIZE);

        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName));
        TestUtils.uploadPart(encryptedBlobStore, mpu, 1,
            new ByteArrayInputStream(replacement), replacement.length);
        var parts = encryptedBlobStore.listMultipartUpload(mpu);

        String sourceName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(
            makeRequest(containerName, sourceName, replacement.length),
            new ByteArrayInputStream(replacement));

        for (String ifNoneMatch : new String[] {"*", eTag}) {
            var put = makeRequest(containerName, blobName, replacement.length)
                .toBuilder()
                .ifNoneMatch(ifNoneMatch)
                .build();
            assertThatThrownBy(() -> encryptedBlobStore.putBlob(put,
                    new ByteArrayInputStream(replacement)))
                .as("PutObject If-None-Match: %s", ifNoneMatch)
                .isInstanceOfSatisfying(AwsServiceException.class,
                    e -> assertThat(e.statusCode()).isEqualTo(412));

            var complete = TestUtils.completeRequest(mpu, parts).toBuilder()
                .ifNoneMatch(ifNoneMatch)
                .build();
            assertThatThrownBy(() ->
                    encryptedBlobStore.completeMultipartUpload(mpu, complete))
                .as("CompleteMultipartUpload If-None-Match: %s", ifNoneMatch)
                .isInstanceOfSatisfying(AwsServiceException.class,
                    e -> assertThat(e.statusCode()).isEqualTo(412));

            var copy = CopyObjectRequest.builder()
                .sourceBucket(containerName)
                .sourceKey(sourceName)
                .destinationBucket(containerName)
                .destinationKey(blobName)
                .ifNoneMatch(ifNoneMatch)
                .build();
            assertThatThrownBy(() -> encryptedBlobStore.copyBlob(copy))
                .as("CopyObject If-None-Match: %s", ifNoneMatch)
                .isInstanceOfSatisfying(AwsServiceException.class,
                    e -> assertThat(e.statusCode()).isEqualTo(412));
        }
        encryptedBlobStore.abortMultipartUpload(mpu,
                SdkRequests.abortRequest(mpu));

        assertThat(blobStore.blobExists(containerName,
            blobName + Constants.S3_ENC_SUFFIX)).isFalse();
        try (var is = encryptedBlobStore.getBlob(containerName, blobName)) {
            assertThat(is.readAllBytes()).isEqualTo(content);
        }

        // a key with no object under either name is still there to create
        String created = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(
            makeRequest(containerName, created, replacement.length)
                .toBuilder()
                .ifNoneMatch("*")
                .build(),
            new ByteArrayInputStream(replacement));
        try (var is = encryptedBlobStore.getBlob(containerName, created)) {
            assertThat(is.readAllBytes()).isEqualTo(replacement);
        }
    }

    /**
     * If-Match is about the key as well: a write conditioned on an object
     * written before encryption was turned on replaces it when the ETag is
     * the one the key answers, and is refused as unmet when it is not.  It
     * was answered 404, the suffixed name holding nothing.
     */
    @Test
    public void testIfMatchSeesBlobNotEncrypted() throws Exception {
        // judges no If-Match, and the frontend refuses one for it
        assumeTrue(!provider.equals("openstack-swift"));

        byte[] content = filler(0, LAST_PART_SIZE);
        byte[] replacement = filler(1, LAST_PART_SIZE);
        String sourceName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(
            makeRequest(containerName, sourceName, replacement.length),
            new ByteArrayInputStream(replacement));
        String plainSourceName = TestUtils.createRandomBlobName();
        blobStore.putBlob(
            makeRequest(containerName, plainSourceName, replacement.length),
            new ByteArrayInputStream(replacement));

        for (String write : List.of("put", "copy", "copy-plaintext",
                "complete")) {
            String blobName = TestUtils.createRandomBlobName();
            blobStore.putBlob(
                makeRequest(containerName, blobName, content.length),
                new ByteArrayInputStream(content));
            String eTag = encryptedBlobStore.blobMetadata(containerName,
                blobName).eTag();
            // Azurite takes the parts of an upload for an object that an
            // If-None-Match is to spare, so only "complete" uploads one.
            MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
                TestUtils.createRequest(containerName, blobName));
            if (write.equals("complete")) {
                TestUtils.uploadPart(encryptedBlobStore, mpu, 1,
                    new ByteArrayInputStream(replacement),
                    replacement.length);
            }
            var parts = encryptedBlobStore.listMultipartUpload(mpu);

            java.util.function.Consumer<String> writer = ifMatch -> {
                switch (write) {
                case "put" -> encryptedBlobStore.putBlob(
                    makeRequest(containerName, blobName, replacement.length)
                        .toBuilder().ifMatch(ifMatch).build(),
                    new ByteArrayInputStream(replacement));
                case "complete" -> encryptedBlobStore.completeMultipartUpload(
                    mpu, TestUtils.completeRequest(mpu, parts).toBuilder()
                        .ifMatch(ifMatch).build());
                default -> encryptedBlobStore.copyBlob(
                    CopyObjectRequest.builder()
                        .sourceBucket(containerName)
                        .sourceKey(write.equals("copy") ? sourceName :
                                plainSourceName)
                        .destinationBucket(containerName)
                        .destinationKey(blobName)
                        .ifMatch(ifMatch)
                        .build());
                }
            };

            assertThatThrownBy(() -> writer.accept(
                    "\"0123456789abcdef0123456789abcdef\""))
                .as(write)
                .isInstanceOfSatisfying(AwsServiceException.class,
                    e -> assertThat(e.statusCode()).isEqualTo(412));
            try (var is = encryptedBlobStore.getBlob(containerName,
                    blobName)) {
                assertThat(is.readAllBytes()).as(write).isEqualTo(content);
            }

            writer.accept(eTag);
            try (var is = encryptedBlobStore.getBlob(containerName,
                    blobName)) {
                assertThat(is.readAllBytes()).as(write)
                    .isEqualTo(replacement);
            }
            assertThat(blobStore.blobExists(containerName, blobName))
                .as(write).isFalse();

            // replaced, the ETag is no longer the key's
            assertThatThrownBy(() -> encryptedBlobStore.putBlob(
                    makeRequest(containerName, blobName, content.length)
                        .toBuilder().ifMatch(eTag).build(),
                    new ByteArrayInputStream(content)))
                .as(write)
                .isInstanceOfSatisfying(AwsServiceException.class,
                    e -> assertThat(e.statusCode()).isEqualTo(412));

            if (!write.equals("complete")) {
                encryptedBlobStore.abortMultipartUpload(mpu,
                    SdkRequests.abortRequest(mpu));
            }
        }

        // a key with no object under either name is absent
        assertThatThrownBy(() -> encryptedBlobStore.putBlob(
                makeRequest(containerName, TestUtils.createRandomBlobName(),
                    content.length).toBuilder()
                    .ifMatch("\"0123456789abcdef0123456789abcdef\"").build(),
                new ByteArrayInputStream(content)))
            .isInstanceOfSatisfying(AwsServiceException.class,
                e -> assertThat(e.statusCode()).isEqualTo(404));
    }

    /**
     * A write that lands between the judging of an If-Match and the write it
     * let through has replaced the object the condition was about.
     */
    @Test
    public void testIfMatchLosesToAWriteInBetween() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        byte[] content = filler(0, LAST_PART_SIZE);
        byte[] winner = filler(1, LAST_PART_SIZE);
        blobStore.putBlob(
            makeRequest(containerName, blobName, content.length),
            new ByteArrayInputStream(content));
        String eTag = encryptedBlobStore.blobMetadata(containerName,
            blobName).eTag();
        BlobStore racing = new ForwardingBlobStore(blobStore) {
            @Override
            public PutObjectResponse putBlob(PutObjectRequest request,
                InputStream payload) {

                encryptedBlobStore.putBlob(
                    makeRequest(containerName, blobName, winner.length),
                    new ByteArrayInputStream(winner));
                return super.putBlob(request, payload);
            }
        };

        assertThatThrownBy(() -> EncryptedBlobStore.newEncryptedBlobStore(
                racing, encryptionProperties).putBlob(
                    makeRequest(containerName, blobName, content.length)
                        .toBuilder().ifMatch(eTag).build(),
                    new ByteArrayInputStream(content)))
            .isInstanceOfSatisfying(AwsServiceException.class,
                e -> assertThat(e.statusCode()).isEqualTo(412));
        try (var is = encryptedBlobStore.getBlob(containerName, blobName)) {
            assertThat(is.readAllBytes()).isEqualTo(winner);
        }
    }

    /**
     * A copy is a write like any other, so the copy of an object that rests
     * in plaintext -- one written before encryption was turned on -- is
     * stored encrypted and under the suffixed name, where the backend's own
     * copy would leave a second plaintext object under the key itself.
     */
    @Test
    public void testCopyBlobNotEncrypted() throws Exception {
        String fromName = TestUtils.createRandomBlobName();
        String toName = TestUtils.createRandomBlobName();
        String content = "written before encryption was turned on";
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        String contentType = "plain/text; charset=utf-8";
        // around the encrypted store, as an object that predates it
        blobStore.putBlob(makeRequest(containerName, fromName, bytes.length)
                .toBuilder()
                .contentType(contentType)
                .metadata(Map.of("color", "blue"))
                .build(), new ByteArrayInputStream(bytes));
        // an encrypted object for the copy to replace
        encryptedBlobStore.putBlob(makeRequest(containerName, toName, 3),
                new ByteArrayInputStream(new byte[] {1, 2, 3}));

        encryptedBlobStore.copyBlob(CopyObjectRequest.builder()
                .sourceBucket(containerName).sourceKey(fromName)
                .destinationBucket(containerName).destinationKey(toName)
                .build());

        assertThat(blobStore.blobExists(containerName, toName)).isFalse();
        try (var is = blobStore.getBlob(containerName,
                toName + Constants.S3_ENC_SUFFIX)) {
            assertThat(new String(is.readAllBytes(),
                    StandardCharsets.ISO_8859_1)).doesNotContain(content);
        }
        try (var is = encryptedBlobStore.getBlob(containerName, toName)) {
            assertThat(is.readAllBytes()).isEqualTo(bytes);
            assertThat(is.response().contentType()).isEqualTo(contentType);
            assertThat(is.response().metadata())
                    .containsEntry("color", "blue");
        }
        assertThat(encryptedBlobStore.blobMetadata(containerName, toName)
                .contentLength()).isEqualTo(bytes.length);
    }

    /**
     * Copying a plaintext object onto itself with new metadata stores it
     * again, so it is encrypted from then on and carries the metadata of the
     * request rather than the source's.
     */
    @Test
    public void testCopyBlobNotEncryptedReplacesMetadata() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        String content = "written before encryption was turned on";
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        blobStore.putBlob(makeRequest(containerName, blobName, bytes.length)
                .toBuilder()
                .contentType("text/plain")
                .metadata(Map.of("color", "blue"))
                .build(), new ByteArrayInputStream(bytes));

        encryptedBlobStore.copyBlob(CopyObjectRequest.builder()
                .sourceBucket(containerName).sourceKey(blobName)
                .destinationBucket(containerName).destinationKey(blobName)
                .metadataDirective(MetadataDirective.REPLACE)
                .contentType("text/csv")
                .metadata(Map.of("shape", "round"))
                .build());

        try (var is = blobStore.getBlob(containerName,
                blobName + Constants.S3_ENC_SUFFIX)) {
            assertThat(new String(is.readAllBytes(),
                    StandardCharsets.ISO_8859_1)).doesNotContain(content);
        }
        try (var is = encryptedBlobStore.getBlob(containerName, blobName)) {
            assertThat(is.readAllBytes()).isEqualTo(bytes);
            assertThat(is.response().contentType()).isEqualTo("text/csv");
            assertThat(is.response().metadata())
                    .containsEntry("shape", "round")
                    .doesNotContainKey("color");
        }
    }

    /**
     * A destination ending in the suffix is a key of its own.  Copied by the
     * backend under the name the client gave, it landed on the stored form
     * of the key a suffix shorter.
     */
    @Test
    public void testCopyBlobNotEncryptedToSuffixedKey() throws Exception {
        String fromName = TestUtils.createRandomBlobName();
        String otherName = TestUtils.createRandomBlobName();
        String toName = otherName + Constants.S3_ENC_SUFFIX;
        byte[] bytes = "written before encryption was turned on".getBytes(
                StandardCharsets.UTF_8);
        byte[] other = "another object".getBytes(StandardCharsets.UTF_8);
        blobStore.putBlob(makeRequest(containerName, fromName, bytes.length),
                new ByteArrayInputStream(bytes));
        encryptedBlobStore.putBlob(makeRequest(containerName, otherName,
                other.length), new ByteArrayInputStream(other));

        encryptedBlobStore.copyBlob(CopyObjectRequest.builder()
                .sourceBucket(containerName).sourceKey(fromName)
                .destinationBucket(containerName).destinationKey(toName)
                .build());

        try (var is = encryptedBlobStore.getBlob(containerName, otherName)) {
            assertThat(is.readAllBytes()).isEqualTo(other);
        }
        try (var is = encryptedBlobStore.getBlob(containerName, toName)) {
            assertThat(is.readAllBytes()).isEqualTo(bytes);
        }
    }

    /**
     * The copy-source conditions still guard a plaintext source, and an
     * unmet one answers 412 as a copy does, not the 304 a read gives.
     */
    @Test
    public void testCopyBlobNotEncryptedConditional() throws Exception {
        String fromName = TestUtils.createRandomBlobName();
        String toName = TestUtils.createRandomBlobName();
        byte[] bytes = "written before encryption was turned on".getBytes(
                StandardCharsets.UTF_8);
        String eTag = blobStore.putBlob(makeRequest(containerName, fromName,
                bytes.length), new ByteArrayInputStream(bytes)).eTag();
        var request = CopyObjectRequest.builder()
                .sourceBucket(containerName).sourceKey(fromName)
                .destinationBucket(containerName).destinationKey(toName);

        var e = Assertions.assertThrows(AwsServiceException.class,
                () -> encryptedBlobStore.copyBlob(request
                        .copySourceIfNoneMatch(eTag).build()));
        assertThat(e.statusCode()).isEqualTo(412);
        assertThat(encryptedBlobStore.blobExists(containerName, toName))
                .isFalse();

        encryptedBlobStore.copyBlob(request.copySourceIfNoneMatch(null)
                .copySourceIfMatch(eTag).build());
        try (var is = encryptedBlobStore.getBlob(containerName, toName)) {
            assertThat(is.readAllBytes()).isEqualTo(bytes);
        }
    }

    /** Nor may the copy replace what the destination's conditions guard. */
    @Test
    public void testCopyBlobNotEncryptedDestinationConditional()
            throws Exception {
        // Swift judges no condition of a copy, and refuses one that has any in
        // checkWriteConditions, which a caller of the store has to ask first.
        assumeTrue(!provider.equals("openstack-swift"));
        String fromName = TestUtils.createRandomBlobName();
        String toName = TestUtils.createRandomBlobName();
        byte[] bytes = "written before encryption was turned on".getBytes(
                StandardCharsets.UTF_8);
        byte[] kept = "kept".getBytes(StandardCharsets.UTF_8);
        blobStore.putBlob(makeRequest(containerName, fromName, bytes.length),
                new ByteArrayInputStream(bytes));
        String eTag = encryptedBlobStore.putBlob(makeRequest(containerName,
                toName, kept.length), new ByteArrayInputStream(kept)).eTag();
        var request = CopyObjectRequest.builder()
                .sourceBucket(containerName).sourceKey(fromName)
                .destinationBucket(containerName).destinationKey(toName);

        for (var refused : List.of(
                request.copy().ifNoneMatch("*").build(),
                request.copy().ifMatch("\"0123456789abcdef\"").build())) {
            var e = Assertions.assertThrows(AwsServiceException.class,
                    () -> encryptedBlobStore.copyBlob(refused));
            assertThat(e.statusCode()).isEqualTo(412);
            try (var is = encryptedBlobStore.getBlob(containerName, toName)) {
                assertThat(is.readAllBytes()).isEqualTo(kept);
            }
        }

        encryptedBlobStore.copyBlob(request.copy().ifMatch(eTag).build());
        try (var is = encryptedBlobStore.getBlob(containerName, toName)) {
            assertThat(is.readAllBytes()).isEqualTo(bytes);
        }
    }

    /** The suffix marks a blob; a bucket that ends in it is named so. */
    @Test
    public void testListBucketNamedWithTheSuffix() {
        // Azure takes no "." in a container's name
        assumeTrue(!provider.equals("azureblob"));

        String name = containerName + Constants.S3_ENC_SUFFIX;
        blobStore.createContainer(name);
        try {
            assertThat(encryptedBlobStore.list().buckets())
                    .extracting(bucket -> bucket.name())
                    .contains(name, containerName);
        } finally {
            blobStore.deleteContainer(name);
        }
    }

    @Test
    public void testListEncrypted() {
        var contents = new String[] {
            "1", // only 1 char
            "123456789A12345", // lower then the AES block
            "123456789A1234567", // one byte bigger then the AES block
            "123456789A123456123456789B123456123456789C1234"
        };

        Map<String, Long> contentLengths = new HashMap<>();
        for (String content : contents) {
            String blobName = TestUtils.createRandomBlobName();

            InputStream is = new ByteArrayInputStream(
                content.getBytes(StandardCharsets.UTF_8));
            contentLengths.put(blobName, (long) content.length());
            encryptedBlobStore.putBlob(
                makeRequest(containerName, blobName, content.length()), is);
        }

        var blobs = encryptedBlobStore.list(containerName);
        for (S3Object blob : blobs.contents()) {
            assertThat(blob.size()).isEqualTo(
                contentLengths.get(blob.key()));
        }

        blobs =
            encryptedBlobStore.list(containerName);
        for (S3Object blob : blobs.contents()) {
            assertThat(blob.size()).isEqualTo(
                contentLengths.get(blob.key()));
            encryptedBlobStore.removeBlob(containerName, blob.key());
        }

        blobs =
            encryptedBlobStore.list(containerName);
        assertThat(blobs.contents()).isEmpty();
    }

    /**
     * A delimiter that can match in the stored suffix groups keys, not
     * stored names: the object "report" is listed, where the backend would
     * fold "report.s3enc" into a common prefix "report." and lose it.
     */
    @Test
    public void testListDelimiterThatMeetsTheSuffix() {
        for (String key : List.of("a.b/one", "a.b/two", "a.c", "plain",
                "report", "z.z")) {
            byte[] content = new byte[10];
            encryptedBlobStore.putBlob(
                makeRequest(containerName, key, content.length),
                new ByteArrayInputStream(content));
        }

        for (int maxKeys : new int[] {1000, 2, 1}) {
            var keys = new ArrayList<String>();
            var prefixes = new ArrayList<String>();
            String token = null;
            do {
                var page = encryptedBlobStore.list(
                        ListObjectsV2Request.builder()
                                .bucket(containerName)
                                .delimiter(".")
                                .maxKeys(maxKeys)
                                .continuationToken(token)
                                .build());
                assertThat(page.contents().size() +
                        page.commonPrefixes().size())
                        .isLessThanOrEqualTo(maxKeys);
                page.contents().forEach(object -> {
                    keys.add(object.key());
                    assertThat(object.size()).isEqualTo(10);
                });
                page.commonPrefixes().forEach(
                        prefix -> prefixes.add(prefix.prefix()));
                token = page.nextContinuationToken();
            } while (token != null);
            assertThat(keys).as("max-keys %s", maxKeys)
                    .containsExactlyInAnyOrder("plain", "report");
            assertThat(prefixes).as("max-keys %s", maxKeys)
                    .containsExactlyInAnyOrder("a.", "z.");
        }

        // start-after names a key, or the common prefix a page ended on
        assertThat(encryptedBlobStore.list(ListObjectsV2Request.builder()
                .bucket(containerName).delimiter(".").startAfter("plain")
                .build()).contents()).extracting(S3Object::key)
                .containsExactly("report");
        var afterGroup = encryptedBlobStore.list(
                ListObjectsV2Request.builder().bucket(containerName)
                        .delimiter(".").startAfter("a.").build());
        assertThat(afterGroup.commonPrefixes()).extracting(
                software.amazon.awssdk.services.s3.model.CommonPrefix::prefix)
                .containsExactly("z.");

        // and under a prefix, where the delimiter is sought after it
        var page = encryptedBlobStore.list(ListObjectsV2Request.builder()
                .bucket(containerName).prefix("a.").delimiter("/").build());
        assertThat(page.contents()).extracting(S3Object::key)
                .containsExactly("a.c");
        assertThat(page.commonPrefixes()).extracting(
                software.amazon.awssdk.services.s3.model.CommonPrefix::prefix)
                .containsExactly("a.b/");
    }

    /**
     * Keys are listed in the order S3 lists them, which is not that of the
     * names they are stored under: "a-b.s3enc" sorts before "a.s3enc".  A
     * page that ended on "a" was resumed past "a-b", which no page listed.
     * Every way of paging is held to what S3 answers for the same keys.
     */
    @Test
    public void testListInTheOrderOfTheKeys() throws Exception {
        var keys = new java.util.TreeSet<String>(List.of(
                "a", "a!", "a-", "a-b", "a-b-c", "a-b.json", "a.", "a.b",
                "a.json", "a.s", "a.s3", "a.s3enc", "a.s3enc-x", "a.txt",
                "a/1", "a/1-2", "a/1.gz", "aa", "b", "b-1/x", "b-1/y", "b.c/z",
                "c-1", "c-1-1", "old", "old-1", "old.txt"));
        for (String key : keys) {
            byte[] content = new byte[key.length()];
            // some were written before encryption was turned on
            (key.startsWith("old") ? blobStore : encryptedBlobStore).putBlob(
                makeRequest(containerName, key, content.length),
                new ByteArrayInputStream(content));
        }
        // and one is there under both names, as an interrupted write leaves
        blobStore.putBlob(makeRequest(containerName, "a-b", 1),
            new ByteArrayInputStream(new byte[1]));

        var startAfters = new ArrayList<String>(keys);
        startAfters.add(null);
        startAfters.addAll(List.of("a/", "a/0", "b-1/", "b-", "c", "zz"));
        var prefixes = new ArrayList<String>(List.of("a", "a.s3", "a-b", "b",
                "old", "a.s3encz"));
        prefixes.add(null);
        var delimiters = new ArrayList<String>(List.of("/", ".", "3"));
        delimiters.add(null);
        if (!Set.of("transient", "transient-nio2", "filesystem",
                "filesystem-nio2").contains(provider)) {
            // The local stores group by "/" alone, and are asked for every
            // combination; the others are across a connection.
            delimiters.add("-");
            startAfters.retainAll(java.util.Arrays.asList(
                    null, "a", "a-b", "a.s3", "a/", "a/1", "b-"));
            prefixes.retainAll(java.util.Arrays.asList(null, "a", "a.s3"));
        }
        for (String delimiter : delimiters) {
            for (String prefix : prefixes) {
                for (String startAfter : startAfters) {
                    var expected = expectedListing(keys, prefix, delimiter,
                            startAfter);
                    // paging differs by position alone, so every start is
                    // paged once and the whole listing at every size
                    for (int maxKeys : startAfter == null ?
                            new int[] {1, 2, 3, 5, 1000} : new int[] {4}) {
                        String description = ("delimiter %s, prefix %s," +
                                " start-after %s, max-keys %s").formatted(
                                delimiter, prefix, startAfter, maxKeys);
                        assertThat(pagesV2(prefix, delimiter, startAfter,
                                maxKeys)).as("V2 " + description)
                                .isEqualTo(expected);
                        assertThat(pagesV1(prefix, delimiter, startAfter,
                                maxKeys)).as("V1 " + description)
                                .isEqualTo(expected);
                    }
                }
            }
        }
    }

    /** What S3 lists: the keys and common prefixes, in order. */
    private static List<String> expectedListing(
            java.util.SortedSet<String> keys, String prefix,
            String delimiter, String startAfter) {
        var expected = new java.util.LinkedHashSet<String>();
        for (String key : keys) {
            String from = prefix == null ? "" : prefix;
            if (!key.startsWith(from) || (startAfter != null &&
                    key.compareTo(startAfter) <= 0)) {
                continue;
            }
            int index = delimiter == null ? -1 :
                    key.indexOf(delimiter, from.length());
            if (index < 0) {
                expected.add(key + "=" + key.length());
                continue;
            }
            String group = key.substring(0, index + delimiter.length());
            if (startAfter == null || !startAfter.startsWith(group)) {
                expected.add(group + "*");
            }
        }
        return new ArrayList<>(expected);
    }

    private List<String> pagesV2(String prefix, String delimiter,
            String startAfter, int maxKeys) {
        var listed = new ArrayList<String>();
        String token = null;
        do {
            var page = encryptedBlobStore.list(ListObjectsV2Request.builder()
                    .bucket(containerName).prefix(prefix)
                    .delimiter(delimiter).startAfter(startAfter)
                    .continuationToken(token).maxKeys(maxKeys).build());
            addPage(listed, page.contents(), page.commonPrefixes(), maxKeys,
                    Boolean.TRUE.equals(page.isTruncated()));
            token = page.nextContinuationToken();
        } while (token != null);
        return listed;
    }

    private List<String> pagesV1(String prefix, String delimiter,
            String startAfter, int maxKeys) {
        var listed = new ArrayList<String>();
        String marker = startAfter;
        do {
            var page = encryptedBlobStore.listV1(
                    software.amazon.awssdk.services.s3.model.ListObjectsRequest
                            .builder().bucket(containerName).prefix(prefix)
                            .delimiter(delimiter).marker(marker)
                            .maxKeys(maxKeys).build());
            addPage(listed, page.contents(), page.commonPrefixes(), maxKeys,
                    Boolean.TRUE.equals(page.isTruncated()));
            marker = page.nextMarker();
        } while (marker != null);
        return listed;
    }

    /** Adds a page's keys and common prefixes in their joint order. */
    private static void addPage(List<String> listed, List<S3Object> contents,
            List<software.amazon.awssdk.services.s3.model.CommonPrefix>
                    prefixes, int maxKeys, boolean truncated) {
        var names = new ArrayList<String>();
        contents.forEach(object -> names.add(object.key()));
        assertThat(names).isSorted();
        var page = new java.util.TreeMap<String, String>();
        contents.forEach(object -> page.put(object.key(),
                object.key() + "=" + object.size()));
        prefixes.forEach(group -> page.put(group.prefix(),
                group.prefix() + "*"));
        assertThat(page).hasSizeLessThanOrEqualTo(maxKeys);
        if (truncated) {
            assertThat(page).hasSize(maxKeys);
        }
        listed.addAll(page.values());
    }

    /**
     * What a full page costs the backend: one listing, and one look at each
     * key that belongs before the end of the page and is stored after it.
     */
    @Test
    public void testListInTheOrderOfTheKeysCostsLittle() throws Exception {
        for (int i = 0; i < 30; ++i) {
            String key = "log-2026-%02d.gz".formatted(i);
            encryptedBlobStore.putBlob(makeRequest(containerName, key, 1),
                new ByteArrayInputStream(new byte[1]));
        }
        var lists = new java.util.concurrent.atomic.AtomicInteger();
        var looks = new java.util.concurrent.atomic.AtomicInteger();
        BlobStore counting = new ForwardingBlobStore(blobStore) {
            @Override
            public ListObjectsV2Response list(ListObjectsV2Request request) {
                lists.incrementAndGet();
                return super.list(request);
            }

            @Override
            public boolean blobExists(String container, String name) {
                looks.incrementAndGet();
                return super.blobExists(container, name);
            }
        };
        BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
            counting, encryptionProperties);

        var first = encrypted.list(ListObjectsV2Request.builder()
                .bucket(containerName).maxKeys(10).build());
        assertThat(first.contents()).hasSize(10);
        assertThat(lists.get()).isEqualTo(1);
        // "log", "log-2026" and "log-2026-11"
        assertThat(looks.get()).isEqualTo(3);

        var second = encrypted.list(ListObjectsV2Request.builder()
                .bucket(containerName).maxKeys(10)
                .continuationToken(first.nextContinuationToken()).build());
        assertThat(second.contents()).hasSize(10);
        assertThat(lists.get()).isEqualTo(2);
        // the first two are known to lie behind
        assertThat(looks.get()).isEqualTo(4);

        var third = encrypted.list(ListObjectsV2Request.builder()
                .bucket(containerName).maxKeys(10)
                .continuationToken(second.nextContinuationToken()).build());
        assertThat(third.contents()).hasSize(10);
        assertThat(third.isTruncated()).isFalse();
        assertThat(lists.get()).isEqualTo(3);
        assertThat(looks.get()).isEqualTo(4);
    }

    /**
     * A continuation token this store never issued is refused as S3
     * refuses one, InvalidArgument.  It was an IllegalArgumentException,
     * which reached the client as a bare InvalidRequest.
     */
    @Test
    public void testListForeignContinuationTokenIsInvalidArgument() {
        // the latter two have the prefix this store's tokens carry, and no
        // base64 after it
        for (String token : List.of("foreign", "s3enc-!!!", "s3enc-!.!")) {
            assertThatThrownBy(() -> encryptedBlobStore.list(
                    ListObjectsV2Request.builder().bucket(containerName)
                            .delimiter(".").continuationToken(token)
                            .build()))
                    .as(token)
                    .isInstanceOfSatisfying(AwsServiceException.class, e -> {
                        assertThat(e.statusCode()).isEqualTo(400);
                        assertThat(S3Exceptions.errorCode(e))
                                .isEqualTo("InvalidArgument");
                    });
        }
    }

    /**
     * A listed size is read from each object's own padding, and a read the
     * backend refuses describes that one object: S3 answers 400 for one
     * resting under a customer key and 404 for one deleted since the page
     * was drawn up.  Either took the listing of every other object with it.
     */
    @Test
    public void testListSurvivesUnreadablePadding() throws Exception {
        String readable = TestUtils.createRandomBlobName() + "-readable";
        String refused = TestUtils.createRandomBlobName() + "-refused";
        String deleted = TestUtils.createRandomBlobName() + "-deleted";
        encryptedBlobStore.putBlob(makeRequest(containerName, readable, 10),
            new ByteArrayInputStream(new byte[10]));
        encryptedBlobStore.putBlob(makeRequest(containerName, refused, 20),
            new ByteArrayInputStream(new byte[20]));
        encryptedBlobStore.putBlob(makeRequest(containerName, deleted, 30),
            new ByteArrayInputStream(new byte[30]));

        BlobStore refusing = new ForwardingBlobStore(blobStore) {
            @Override
            public ResponseInputStream<GetObjectResponse> getBlob(
                GetObjectRequest request) {

                if (request.key().startsWith(refused)) {
                    throw S3Exceptions.invalidRequest("The object was" +
                        " stored using a form of Server Side Encryption.");
                } else if (request.key().startsWith(deleted)) {
                    throw S3Exceptions.noSuchKey(request.bucket(),
                        request.key(), /*message=*/ null);
                }
                return super.getBlob(request);
            }
        };
        var blobs = EncryptedBlobStore.newEncryptedBlobStore(refusing,
            encryptionProperties).list(containerName);

        Map<String, Long> sizes = new HashMap<>();
        for (S3Object blob : blobs.contents()) {
            sizes.put(blob.key(), blob.size());
        }
        assertThat(sizes).isEqualTo(
            Map.of(readable, 10L, refused, 20L, deleted, 30L));
    }

    /**
     * What the listing forgives is the backend's answer about one object.
     * A backend that is failing has said nothing about the object, and a
     * size made up for it would hide the failure from the caller.
     */
    @Test
    public void testListFailsWithTheBackend() throws Exception {
        encryptedBlobStore.putBlob(
            makeRequest(containerName, TestUtils.createRandomBlobName(), 10),
            new ByteArrayInputStream(new byte[10]));

        BlobStore failing = new ForwardingBlobStore(blobStore) {
            @Override
            public ResponseInputStream<GetObjectResponse> getBlob(
                GetObjectRequest request) {

                throw S3Exceptions.fromStatusCode(503);
            }
        };
        BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
            failing, encryptionProperties);

        assertThatThrownBy(() -> encrypted.list(containerName))
            .isInstanceOfSatisfying(S3Exception.class,
                e -> assertThat(e.statusCode()).isEqualTo(503));
    }

    /**
     * An object under a stored name yet shorter than one padding was not
     * written by this store and has no padding to read.  Ranging for one
     * anyway asked the backend for a negative offset.
     */
    @Test
    public void testListObjectShorterThanPadding() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        blobStore.putBlob(
            makeRequest(containerName, blobName + Constants.S3_ENC_SUFFIX,
                Constants.PADDING_BLOCK_SIZE - 1),
            new ByteArrayInputStream(
                new byte[Constants.PADDING_BLOCK_SIZE - 1]));

        var blobs = encryptedBlobStore.list(containerName);

        assertThat(blobs.contents()).hasSize(1);
        assertThat(blobs.contents().get(0).key()).isEqualTo(blobName);
        assertThat(blobs.contents().get(0).size()).isEqualTo(
            Constants.PADDING_BLOCK_SIZE - 1);
    }

    /**
     * The store reads its own objects with no caller's key to present, so
     * one written under a customer key could not be listed, read or deleted
     * through it again.  Such a write is refused rather than lost.
     */
    @Test
    public void testRefusesCustomerKey() throws Exception {
        byte[] customerKey = filler(0, 32);
        String key = Base64.getEncoder().encodeToString(customerKey);
        String keyMD5 = Base64.getEncoder().encodeToString(
            MD5.hash(customerKey));
        String blobName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(makeRequest(containerName, blobName, 1),
            new ByteArrayInputStream(new byte[1]));
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName + "-upload"));

        assertNotImplemented(() -> encryptedBlobStore.putBlob(
            makeRequest(containerName, blobName + "-put", 1).toBuilder()
                .sseCustomerAlgorithm("AES256")
                .sseCustomerKey(key)
                .sseCustomerKeyMD5(keyMD5)
                .build(),
            new ByteArrayInputStream(new byte[1])));
        assertNotImplemented(() -> encryptedBlobStore.copyBlob(
            CopyObjectRequest.builder()
                .sourceBucket(containerName).sourceKey(blobName)
                .destinationBucket(containerName)
                .destinationKey(blobName + "-copy")
                .sseCustomerAlgorithm("AES256")
                .sseCustomerKey(key)
                .sseCustomerKeyMD5(keyMD5)
                .build()));
        assertNotImplemented(() -> encryptedBlobStore.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName + "-initiate")
                .toBuilder()
                .sseCustomerAlgorithm("AES256")
                .sseCustomerKey(key)
                .sseCustomerKeyMD5(keyMD5)
                .build()));
        assertNotImplemented(() -> encryptedBlobStore.uploadMultipartPart(mpu,
            UploadPartRequest.builder()
                .bucket(mpu.containerName())
                .key(mpu.blobName())
                .uploadId(mpu.id())
                .partNumber(1)
                .contentLength(1L)
                .sseCustomerAlgorithm("AES256")
                .sseCustomerKey(key)
                .sseCustomerKeyMD5(keyMD5)
                .build(),
            new ByteArrayInputStream(new byte[1])));

        assertThat(encryptedBlobStore.listMultipartUpload(mpu)).isEmpty();
        encryptedBlobStore.abortMultipartUpload(mpu,
                SdkRequests.abortRequest(mpu));
        assertThat(blobStore.listMultipartUploads(containerName)).isEmpty();
        assertThat(blobStore.list(containerName).contents())
            .extracting(S3Object::key)
            .containsExactly(blobName + Constants.S3_ENC_SUFFIX);
    }

    private static void assertNotImplemented(ThrowingCallable callable) {
        assertThatThrownBy(callable)
            .isInstanceOfSatisfying(S3Exception.class,
                e -> assertThat(e.statusCode()).isEqualTo(501));
    }

    @Test
    public void testListEncryptedPagination() {
        var expected = new java.util.TreeMap<String, Long>();
        for (int i = 0; i < 5; i++) {
            String blobName = "blob-" + i;
            byte[] content = new byte[10 + i];
            java.util.Arrays.fill(content, (byte) 'c');
            expected.put(blobName, (long) content.length);
            encryptedBlobStore.putBlob(
                makeRequest(containerName, blobName, content.length),
                new ByteArrayInputStream(content));
        }

        // Page one blob at a time: the marker must advance so every blob is
        // returned exactly once, with its unencrypted size.
        var seen = new java.util.LinkedHashMap<String, Long>();
        String marker = null;
        for (int i = 0; i < expected.size() * 3; i++) {
            var page = encryptedBlobStore.list(ListObjectsV2Request.builder()
                .bucket(containerName)
                .maxKeys(1)
                .continuationToken(marker)
                .build());
            for (S3Object sm : page.contents()) {
                assertThat(seen).doesNotContainKey(sm.key());
                seen.put(sm.key(), sm.size());
            }
            marker = page.nextContinuationToken();
            if (marker == null) {
                break;
            }
        }

        assertThat(seen).isEqualTo(expected);
    }

    @Test
    public void testEncryptedEmptyBlob() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(makeRequest(containerName, blobName, 0),
            new ByteArrayInputStream(new byte[0]));

        // An empty object is stored as a single 64-byte padding block.  HEAD
        // and the list view report zero; GET must also return zero bytes
        // rather than exposing the padding block.
        var metadata = encryptedBlobStore.blobMetadata(
            containerName, blobName);
        assertThat(metadata.contentLength()).isEqualTo(0L);

        var got = encryptedBlobStore.getBlob(containerName, blobName);
        try (InputStream is = got) {
            assertThat(is.readAllBytes()).isEmpty();
        }
        assertThat(got.response().contentLength())
            .isEqualTo(0L);

        var blobs = encryptedBlobStore.list(containerName);
        assertThat(blobs.contents().get(0).size()).isEqualTo(0L);
    }

    @Test
    public void testListEncryptedMultipart() {

        String blobName = TestUtils.createRandomBlobName();

        int[] partSizes = {partSize, partSize, LAST_PART_SIZE};
        long total = 0;
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName));

        int partNumber = 1;
        for (int size : partSizes) {
            byte[] bytes = filler((int) total, size);
            total += size;
            TestUtils.uploadPart(encryptedBlobStore, mpu, partNumber++,
                new ByteArrayInputStream(bytes), bytes.length);
        }

        var parts = encryptedBlobStore.listMultipartUpload(mpu);

        int index = 0;
        for (var part : parts) {
            assertThat((long) partSizes[index]).isEqualTo(part.size());
            index++;
        }

        encryptedBlobStore.completeMultipartUpload(mpu,
            TestUtils.completeRequest(mpu, parts));

        var blobs = encryptedBlobStore.list(containerName);
        S3Object metadata = blobs.contents().get(0);
        assertThat(total).isEqualTo(metadata.size());

        assertThat(encryptedBlobStore.list().buckets()).isNotEmpty();

        // The batch delete reaches the encrypted name through the wrapper's
        // own single delete, which is what carries the suffix.
        encryptedBlobStore.removeBlobs(DeleteObjectsRequest.builder()
                .bucket(containerName)
                .delete(Delete.builder()
                        .objects(ObjectIdentifier.builder()
                                .key(blobName)
                                .build())
                        .build())
                .build());
        blobs = encryptedBlobStore.list(containerName);
        assertThat(blobs.contents()).isEmpty();
    }

    @Test
    public void testEncryptionMultipartUploadAbort() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        var content = "0123456789ABCDEF0123456789ABCDEF";
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName));
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        var uploaded = TestUtils.uploadPart(encryptedBlobStore, mpu, 1,
            new ByteArrayInputStream(bytes), bytes.length);
        var completeRequest = SdkRequests.completeRequest(mpu,
            List.of(TestUtils.completedPart(1, uploaded)));

        encryptedBlobStore.abortMultipartUpload(mpu,
                SdkRequests.abortRequest(mpu));

        // The abort removed the in-progress upload: nothing was committed and
        // no encrypted (.s3enc) backend blob was left behind, on either the
        // wrapper or the underlying delegate.
        assertThat(encryptedBlobStore.list(containerName).contents()).isEmpty();
        assertThat(blobStore.list(containerName).contents()).isEmpty();

        // The upload no longer exists, so completing it now fails rather than
        // resurrecting the object from a dangling upload.
        assertThatThrownBy(() ->
            encryptedBlobStore.completeMultipartUpload(mpu, completeRequest))
            .isInstanceOf(RuntimeException.class);
    }

    @Test
    public void testBlobNotEncryptedRanges() throws Exception {

        var tests = new String[] {
            "123456789A12345", // lower then the AES block
            "123456789A1234567", // one byte bigger then the AES block
            "123456789A123456123456789B123456123456789C" +
                "1234123456789A123456123456789B123456123456789C1234"
        };

        var blobNames = new HashMap<String, String>();
        for (String content : tests) {
            String blobName = TestUtils.createRandomBlobName();
            InputStream is = new ByteArrayInputStream(
                content.getBytes(StandardCharsets.UTF_8));
            blobStore.putBlob(
                makeRequest(containerName, blobName, content.length()), is);
            blobNames.put(content, blobName);
        }

        var rand = new Random();
        for (int run = 0; run < 20; run++) {
            for (String content : tests) {
                String blobName = blobNames.get(content);

                int offset = rand.nextInt(content.length() - 1);
                logger.debug("content {} with offset {}", content, offset);

                var blob = encryptedBlobStore.getBlob(rangeRequest(
                    containerName, blobName, "bytes=" + offset + "-"));

                try (InputStream blobIs = blob) {
                    var reader = new BufferedReader(
                        new InputStreamReader(blobIs));
                    String plaintext = reader.lines().collect(
                        Collectors.joining());
                    logger.debug("plaintext {} with offset {}", plaintext,
                        offset);
                    assertThat(plaintext).isEqualTo(content.substring(offset));
                }

                int tail = rand.nextInt(content.length());
                if (tail == 0) {
                    tail++;
                }
                logger.debug("content {} with tail {}", content, tail);

                blob = encryptedBlobStore.getBlob(rangeRequest(
                    containerName, blobName, "bytes=-" + tail));

                try (InputStream blobIs = blob) {
                    var reader = new BufferedReader(
                        new InputStreamReader(blobIs));
                    String plaintext = reader.lines().collect(
                        Collectors.joining());
                    logger.debug("plaintext {} with tail {}", plaintext, tail);
                    assertThat(plaintext).isEqualTo(
                        content.substring(content.length() - tail));
                }

                offset = 1;
                int end = content.length() - 2;
                logger.debug("content {} with range {}-{}", content, offset,
                    end);

                blob = encryptedBlobStore.getBlob(rangeRequest(
                    containerName, blobName,
                    "bytes=" + offset + "-" + end));

                try (InputStream blobIs = blob) {
                    var reader = new BufferedReader(
                        new InputStreamReader(blobIs));
                    String plaintext = reader.lines().collect(
                        Collectors.joining());
                    logger.debug("plaintext {} with range {}-{}", plaintext,
                        offset, end);
                    assertThat(plaintext).isEqualTo(
                        content.substring(offset, end + 1));
                }
            }
        }
    }

    @Test
    public void testEncryptContent() throws Exception {
        var tests = new String[] {
            "1", // only 1 char
            "123456789A12345", // lower then the AES block
            "123456789A1234567", // one byte bigger then the AES block
            "123456789A123456123456789B123456123456789C1234"
        };

        for (String content : tests) {
            String blobName = TestUtils.createRandomBlobName();
            String contentType = "plain/text";

            InputStream is = new ByteArrayInputStream(
                content.getBytes(StandardCharsets.UTF_8));
            encryptedBlobStore.putBlob(
                makeRequest(containerName, blobName, content.length())
                    .toBuilder().contentType(contentType).build(), is);

            var blob = encryptedBlobStore.getBlob(containerName, blobName);

            try (InputStream blobIs = blob) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String plaintext = reader.lines().collect(Collectors.joining());
                logger.debug("plaintext {}", plaintext);
                assertThat(plaintext).isEqualTo(content);
            }

            blob = blobStore.getBlob(containerName,
                blobName + Constants.S3_ENC_SUFFIX);

            try (InputStream blobIs = blob) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String encrypted = reader.lines().collect(Collectors.joining());
                logger.debug("encrypted {}", encrypted);
                assertThat(content).isNotEqualTo(encrypted);
            }

            assertThat(encryptedBlobStore.blobExists(containerName,
                blobName)).isTrue();

            // NTFS has no permission bits for the store to keep an ACL in
            if (blobStore.supportsBlobAccessControls() &&
                    !TestUtils.filesystemOnWindows()) {
                TestUtils.allowAcls(blobStore, containerName);
                ObjectCannedACL access =
                    encryptedBlobStore.getBlobAccess(containerName, blobName);
                assertThat(access).isEqualTo(ObjectCannedACL.PRIVATE);

                encryptedBlobStore.setBlobAccess(containerName, blobName,
                    ObjectCannedACL.PUBLIC_READ);
                access = encryptedBlobStore.getBlobAccess(containerName,
                    blobName);
                assertThat(access).isEqualTo(ObjectCannedACL.PUBLIC_READ);
            }
        }
    }

    @Test
    public void testEncryptContentWithOptions() throws Exception {
        var tests = new String[] {
            "1", // only 1 char
            "123456789A12345", // lower then the AES block
            "123456789A1234567", // one byte bigger then the AES block
            "123456789A123456123456789B123456123456789C1234"
        };

        for (String content : tests) {
            String blobName = TestUtils.createRandomBlobName();
            String contentType = "plain/text; charset=utf-8";

            InputStream is = new ByteArrayInputStream(
                content.getBytes(StandardCharsets.UTF_8));
            encryptedBlobStore.putBlob(
                makeRequest(containerName, blobName, content.length())
                    .toBuilder().contentType(contentType).build(), is);

            var blob = encryptedBlobStore.getBlob(containerName, blobName);

            try (InputStream blobIs = blob) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String plaintext = reader.lines().collect(Collectors.joining());
                logger.debug("plaintext {}", plaintext);
                assertThat(content).isEqualTo(plaintext);
            }

            blob = blobStore.getBlob(containerName,
                blobName + Constants.S3_ENC_SUFFIX);

            try (InputStream blobIs = blob) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String encrypted = reader.lines().collect(Collectors.joining());
                logger.debug("encrypted {}", encrypted);
                assertThat(content).isNotEqualTo(encrypted);
            }

            // the stored object, read from the store it is stored in
            var metadata =
                blobStore.blobMetadata(containerName,
                    blobName + Constants.S3_ENC_SUFFIX);
            assertThat(contentType).isEqualTo(
                metadata.contentType());

            encryptedBlobStore.copyBlob(CopyObjectRequest.builder()
                .sourceBucket(containerName).sourceKey(blobName)
                .destinationBucket(containerName)
                .destinationKey(blobName + "-copy")
                .build());

            blob = blobStore.getBlob(containerName,
                blobName + Constants.S3_ENC_SUFFIX);

            try (InputStream blobIs = blob) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String encrypted = reader.lines().collect(Collectors.joining());
                logger.debug("encrypted {}", encrypted);
                assertThat(content).isNotEqualTo(encrypted);
            }

            blob =
                encryptedBlobStore.getBlob(containerName, blobName + "-copy");

            try (InputStream blobIs = blob) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String plaintext = reader.lines().collect(Collectors.joining());
                logger.debug("plaintext {}", plaintext);
                assertThat(content).isEqualTo(plaintext);
            }
        }
    }

    @Test
    public void testEncryptMultipartContent() throws Exception {
        String blobName = TestUtils.createRandomBlobName();

        var content = new ByteArrayOutputStream();
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            TestUtils.createRequest(containerName, blobName));

        int partNumber = 1;
        for (int size : new int[] {partSize, partSize, LAST_PART_SIZE}) {
            byte[] bytes = filler(content.size(), size);
            content.writeBytes(bytes);
            TestUtils.uploadPart(encryptedBlobStore, mpu, partNumber++,
                new ByteArrayInputStream(bytes), bytes.length);
        }

        var mpus =
            encryptedBlobStore.listMultipartUploads(containerName);
        assertThat(mpus.size()).isEqualTo(1);

        var parts = encryptedBlobStore.listMultipartUpload(mpu);
        assertThat(mpus.get(0).uploadId()).isEqualTo(mpu.id());

        encryptedBlobStore.completeMultipartUpload(mpu,
            TestUtils.completeRequest(mpu, parts));

        try (InputStream blobIs = encryptedBlobStore.getBlob(
                containerName, blobName)) {
            assertThat(blobIs.readAllBytes()).isEqualTo(content.toByteArray());
        }

        try (InputStream blobIs = blobStore.getBlob(containerName,
                blobName + Constants.S3_ENC_SUFFIX)) {
            assertThat(blobIs.readAllBytes()).isNotEqualTo(
                content.toByteArray());
        }
    }

    @Test
    public void testReadPartial() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        String content =
            "123456789A123456123456789B123456123456789" +
                "C123456789D123456789E12345";
        InputStream is = new ByteArrayInputStream(
            content.getBytes(StandardCharsets.UTF_8));
        encryptedBlobStore.putBlob(
            makeRequest(containerName, blobName, content.length()), is);

        for (int offset = 0; offset < 60; offset++) {
            logger.debug("Test with offset {}", offset);

            var blob = encryptedBlobStore.getBlob(rangeRequest(
                containerName, blobName, "bytes=" + offset + "-"));

            try (InputStream blobIs = blob) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String plaintext = reader.lines().collect(Collectors.joining());
                logger.debug("plaintext {}", plaintext);
                assertThat(plaintext).isEqualTo(content.substring(offset));
            }

            // RFC 7233: bytes=offset- should report bytes offset-(L-1)/L.
            long expectedEndRange = content.length() - 1L;
            assertThat(blob.response().contentRange())
                .isEqualTo("bytes " + offset + "-" + expectedEndRange + "/" + content.length());
        }
    }

    @Test
    public void testReadTail() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        String content =
            "123456789A123456123456789B123456123456789C" +
                "123456789D123456789E12345";
        InputStream is = new ByteArrayInputStream(
            content.getBytes(StandardCharsets.UTF_8));
        encryptedBlobStore.putBlob(
            makeRequest(containerName, blobName, content.length()), is);

        for (int length = 1; length < 60; length++) {
            logger.debug("Test with length {}", length);

            var blob = encryptedBlobStore.getBlob(rangeRequest(
                containerName, blobName, "bytes=-" + length));

            try (InputStream blobIs = blob) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String plaintext = reader.lines().collect(Collectors.joining());
                logger.debug("plaintext {}", plaintext);
                assertThat(plaintext).isEqualTo(
                    content.substring(content.length() - length));
            }

            // RFC 7233: bytes=-N should report the actual byte range, not 0-N.
            long expectedStart = (long) content.length() - length;
            long expectedEnd = content.length() - 1L;
            assertThat(blob.response().contentRange())
                .isEqualTo("bytes " + expectedStart + "-" + expectedEnd + "/" + content.length());
        }
    }

    @Test
    public void testReadPartialWithRandomEnd() throws Exception {

        String blobName = TestUtils.createRandomBlobName();
        String content =
            "123456789A123456-123456789B123456-123456789C123456-" +
                "123456789D123456-123456789E123456";
        InputStream is = new ByteArrayInputStream(
            content.getBytes(StandardCharsets.UTF_8));
        encryptedBlobStore.putBlob(
            makeRequest(containerName, blobName, content.length()), is);

        var rand = new Random();
        for (int offset = 0; offset < 50; offset++) {
            for (int sample = 0; sample < 3; sample++) {
                int end = offset + rand.nextInt(20) + 2;
                int size = end - offset + 1;

                logger.debug("Test with offset {} and end {} size {}",
                    offset, end, size);

                var blob = encryptedBlobStore.getBlob(rangeRequest(
                    containerName, blobName,
                    "bytes=" + offset + "-" + end));

                try (InputStream blobIs = blob) {
                    var reader = new BufferedReader(
                        new InputStreamReader(blobIs));
                    String plaintext = reader.lines().collect(
                        Collectors.joining());
                    logger.debug("plaintext {}", plaintext);
                    assertThat(plaintext).hasSize(size);
                    assertThat(plaintext).isEqualTo(
                        content.substring(offset, end + 1));
                }

                assertThat(blob.response().contentRange())
                    .isEqualTo("bytes " + offset + "-" + end + "/" + content.length());
            }
        }
    }

    @Test
    public void testReadOverLengthRange() throws Exception {
        String content =
            "123456789A123456-123456789B123456-123456789C123456-" +
                "123456789D123456-123456789E123456";
        int length = content.length();

        // An explicit range bytes=A-B whose end runs past the object returns
        // only the bytes up to the end; Content-Length and Content-Range must
        // report what is actually sent, not the over-large requested end.
        for (int offset : new int[] {0, 10, 40}) {
            String blobName = TestUtils.createRandomBlobName();
            InputStream is = new ByteArrayInputStream(
                content.getBytes(StandardCharsets.UTF_8));
            encryptedBlobStore.putBlob(
                makeRequest(containerName, blobName, length), is);

            var got = encryptedBlobStore.getBlob(rangeRequest(
                containerName, blobName,
                "bytes=" + offset + "-" + (length + 1000)));

            try (InputStream blobIs = got) {
                var reader = new BufferedReader(new InputStreamReader(blobIs));
                String plaintext = reader.lines().collect(Collectors.joining());
                assertThat(plaintext).isEqualTo(content.substring(offset));
            }

            assertThat(got.response().contentLength())
                .isEqualTo((long) length - offset);
            assertThat(got.response().contentRange())
                .isEqualTo("bytes " + offset + "-" + (length - 1) +
                    "/" + length);
        }
    }

    @Test
    public void testReadOverLengthTail() throws Exception {
        String content =
            "123456789A123456-123456789B123456-123456789C123456-" +
                "123456789D123456-123456789E123456";
        int length = content.length();

        // A suffix range bytes=-N whose N exceeds the object returns the whole
        // object with Content-Range starting at 0, not a negative offset.
        String blobName = TestUtils.createRandomBlobName();
        InputStream is = new ByteArrayInputStream(
            content.getBytes(StandardCharsets.UTF_8));
        encryptedBlobStore.putBlob(
            makeRequest(containerName, blobName, length), is);

        var got = encryptedBlobStore.getBlob(rangeRequest(
            containerName, blobName, "bytes=-" + (length + 1000)));

        try (InputStream blobIs = got) {
            var reader = new BufferedReader(new InputStreamReader(blobIs));
            String plaintext = reader.lines().collect(Collectors.joining());
            assertThat(plaintext).isEqualTo(content);
        }

        assertThat(got.response().contentLength())
            .isEqualTo((long) length);
        assertThat(got.response().contentRange())
            .isEqualTo("bytes 0-" + (length - 1) + "/" + length);
    }

    @Test
    public void testMultipartReadPartial() throws Exception {
        var multipart = uploadMultipartContent();
        byte[] content = multipart.content;

        for (int offset : readOffsets(content.length)) {
            logger.debug("Test with offset {}", offset);

            try (InputStream blobIs = encryptedBlobStore.getBlob(rangeRequest(
                    containerName, multipart.blobName,
                    "bytes=" + offset + "-"))) {
                assertThat(blobIs.readAllBytes()).isEqualTo(
                    Arrays.copyOfRange(content, offset, content.length));
            }
        }
    }

    @Test
    public void testMultipartReadTail() throws Exception {
        var multipart = uploadMultipartContent();
        byte[] content = multipart.content;

        // The same places the arithmetic turns, counted from the other end.
        for (int offset : readOffsets(content.length)) {
            int length = content.length - offset;
            if (length == 0) {
                continue;
            }
            logger.debug("Test with length {}", length);

            try (InputStream blobIs = encryptedBlobStore.getBlob(rangeRequest(
                    containerName, multipart.blobName, "bytes=-" + length))) {
                assertThat(blobIs.readAllBytes()).isEqualTo(
                    Arrays.copyOfRange(content, content.length - length,
                        content.length));
            }
        }
    }

    @Test
    public void testMultipartReadPartialWithRandomEnd() throws Exception {
        var multipart = uploadMultipartContent();
        byte[] content = multipart.content;

        var rand = new Random();
        for (int offset : readOffsets(content.length)) {
            if (offset + 2 >= content.length) {
                continue;
            }
            for (int sample = 0; sample < 3; sample++) {
                int end = Math.min(content.length - 1,
                    offset + rand.nextInt(60) + 2);
                logger.debug("Test with offset {} and end {} size {}",
                    offset, end, end - offset + 1);

                try (InputStream blobIs = encryptedBlobStore.getBlob(
                        rangeRequest(containerName, multipart.blobName,
                            "bytes=" + offset + "-" + end))) {
                    assertThat(blobIs.readAllBytes()).isEqualTo(
                        Arrays.copyOfRange(content, offset, end + 1));
                }
            }
        }
    }

    /**
     * The size a completion states is the plaintext's, while a store that
     * judges it has the ciphertext to count: aws-s3 refused every completion
     * that stated one, as the CRT behind aws s3 cp does.
     */
    @Test
    public void testCompletionStatesTheStoredSize() throws Exception {
        var stated = new ArrayList<Long>();
        BlobStore recording = new ForwardingBlobStore(blobStore) {
            @Override
            public CompleteMultipartUploadResponse completeMultipartUpload(
                    MultipartUpload mpu,
                    CompleteMultipartUploadRequest request) {
                stated.add(request.mpuObjectSize());
                stated.add(request.mpuObjectSize() == null ? null :
                        delegate().listMultipartUpload(mpu).stream()
                                .mapToLong(part -> part.size()).sum());
                return super.completeMultipartUpload(mpu, request);
            }
        };
        BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
            recording, encryptionProperties);
        for (boolean states : new boolean[] {false, true}) {
            String blobName = TestUtils.createRandomBlobName();
            MultipartUpload mpu = encrypted.initiateMultipartUpload(
                TestUtils.createRequest(containerName, blobName));
            long size = 0;
            for (int i = 1; i <= 3; ++i) {
                byte[] bytes = filler(0, i == 3 ? LAST_PART_SIZE : partSize);
                TestUtils.uploadPart(encrypted, mpu, i,
                    new ByteArrayInputStream(bytes), bytes.length);
                size += bytes.length;
            }
            Long objectSize = states ? size : null;
            stated.clear();
            encrypted.completeMultipartUpload(mpu, TestUtils.completeRequest(
                mpu, encrypted.listMultipartUpload(mpu)).toBuilder()
                    .mpuObjectSize(objectSize).build());

            assertThat(stated.get(0)).isEqualTo(stated.get(1));
            assertThat(stated.get(0) == null).isEqualTo(!states);
            assertThat(encrypted.blobMetadata(containerName, blobName)
                .contentLength()).isEqualTo(size);
        }
    }

    /**
     * A store that keeps checksums itself, as S3 does, refuses a part that
     * comes without the one its upload was created with.  The parts it is
     * handed carry none, so it must not be told of the algorithm; a store
     * that only records it still is.
     */
    @Test
    public void testChecksumAlgorithmIsKeptFromAStoreThatJudgesIt()
            throws Exception {
        for (boolean judges : new boolean[] {false, true}) {
            var created = new ArrayList<CreateMultipartUploadRequest>();
            BlobStore recording = new ForwardingBlobStore(blobStore) {
                @Override
                public MultipartUpload initiateMultipartUpload(
                        CreateMultipartUploadRequest request) {
                    created.add(request);
                    return super.initiateMultipartUpload(request);
                }

                @Override
                public boolean judgesCompletionChecksum() {
                    return judges;
                }
            };
            BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
                recording, encryptionProperties);
            String blobName = TestUtils.createRandomBlobName();
            MultipartUpload mpu = encrypted.initiateMultipartUpload(
                TestUtils.createRequest(containerName, blobName).toBuilder()
                    .checksumAlgorithm(ChecksumAlgorithm.SHA256)
                    .checksumType(ChecksumType.COMPOSITE)
                    .build());
            encrypted.abortMultipartUpload(mpu,
                AbortMultipartUploadRequest.builder().build());

            assertThat(created).hasSize(1);
            assertThat(created.get(0).checksumAlgorithm()).isEqualTo(
                judges ? null : ChecksumAlgorithm.SHA256);
            assertThat(created.get(0).checksumType()).isEqualTo(
                judges ? null : ChecksumType.COMPOSITE);
        }
    }

    @Test
    public void testReadConditional() {
        String blobName = TestUtils.createRandomBlobName();
        String content = "Hello world.";
        InputStream is = new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));

        encryptedBlobStore.putBlob(
            makeRequest(containerName, blobName, content.length()), is);

        var blob = encryptedBlobStore.getBlob(containerName, blobName);
        String etag = blob.response().eTag();

        var conditionalRequest = GetObjectRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .ifNoneMatch(etag)
                .build();
        var e = Assertions.assertThrows(AwsServiceException.class,
            () -> encryptedBlobStore.getBlob(conditionalRequest));
        // The nio2 backends report If-None-Match misses as 304 directly while
        // the SDK backends report 412 and rely on the frontend remapping
        // GET and HEAD requests to 304.
        assertThat(e.statusCode()).isIn(304, 412);
    }

    @Test
    public void testReadDoubleZeroRange() throws IOException {
        String blobName = TestUtils.createRandomBlobName();
        String content = "Hello world.";
        InputStream is = new ByteArrayInputStream(content.getBytes(StandardCharsets.UTF_8));

        encryptedBlobStore.putBlob(
            makeRequest(containerName, blobName, content.length()), is);

        var result = encryptedBlobStore.getBlob(rangeRequest(
                containerName, blobName, "bytes=0-0"));
        assertThat(result.readAllBytes().length).isEqualTo(1);

        assertThat(result.response().contentRange())
            .isEqualTo("bytes 0-0/" + content.length());
    }

    /**
     * The store below is asked for the ciphertext a range needs and no
     * more.  A range that began at byte 0 used to be read through to the end
     * of the object whatever its own end, and what the client never took
     * was still the backend's to send: over S3 a one byte read of a large
     * object downloaded all of it, on a connection held until it had.
     */
    @Test
    public void testRangeReadsOnlyWhatItNeeds() throws Exception {
        var ranges = new ArrayList<SdkRequests.ByteRange>();
        Consumer<SdkRequests.ByteRange> narrow = read -> {
            assertThat(read).isNotNull();
            assertThat(read.last() - read.first()).isBetween(0L, 1024L);
        };
        BlobStore recording = new ForwardingBlobStore(blobStore) {
            @Override
            public ResponseInputStream<GetObjectResponse> getBlob(
                GetObjectRequest request) {

                ranges.add(SdkRequests.parseRange(request.range()));
                return super.getBlob(request);
            }
        };
        BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
            recording, encryptionProperties);

        String blobName = TestUtils.createRandomBlobName();
        byte[] single = filler(0, 64 * 1024);
        encrypted.putBlob(
            makeRequest(containerName, blobName, single.length),
            new ByteArrayInputStream(single));
        var multipart = uploadMultipartContent();

        var blobs = Map.of(blobName, single,
            multipart.blobName, multipart.content);
        long[] farPastTheEnd = {Long.MAX_VALUE - 1, Long.MAX_VALUE};
        for (var blob : blobs.entrySet()) {
            String name = blob.getKey();
            byte[] content = blob.getValue();

            for (int end : new int[] {0, 15, 16, 99}) {
                ranges.clear();
                String range = "bytes=0-" + end;
                try (var is = encrypted.getBlob(rangeRequest(
                        containerName, name, range))) {
                    assertThat(is.readAllBytes()).as(range).isEqualTo(
                        Arrays.copyOf(content, end + 1));
                }
                assertThat(ranges).as(range).isNotEmpty().allSatisfy(narrow);
            }

            // An end past the last byte reads to the last byte, however
            // far past: the arithmetic on it must not overflow.
            for (long start : new long[] {0, 5}) {
                for (long end : farPastTheEnd) {
                    String range = SdkRequests.range(start, end);
                    try (var is = encrypted.getBlob(rangeRequest(
                            containerName, name, range))) {
                        assertThat(is.readAllBytes()).as(range).isEqualTo(
                            Arrays.copyOfRange(content, (int) start,
                                content.length));
                    }
                }
            }

            // A range with nothing of the object in it is refused here,
            // not handed down as a range of the ciphertext: that one
            // may run backwards, which a backend is free to ignore and
            // answer with everything it holds.
            long beyond = content.length + 1000L;
            for (String range : List.of(
                    "bytes=-0",
                    "bytes=" + content.length + "-",
                    "bytes=" + content.length + "-" + content.length,
                    "bytes=" + beyond + "-",
                    "bytes=" + beyond + "-" + beyond)) {
                ranges.clear();
                var e = Assertions.assertThrows(AwsServiceException.class,
                    () -> encrypted.getBlob(rangeRequest(
                        containerName, name, range)), range);
                assertThat(e.statusCode()).as(range).isEqualTo(416);
                assertThat(ranges).as(range).allSatisfy(narrow);
            }
        }
    }

    /**
     * The last bytes of an empty object are all of it, which S3 answers 200
     * with no Content-Range, as it does a read that names no range.
     */
    @Test
    public void testSuffixRangeOfAnEmptyObject() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(makeRequest(containerName, blobName, 0),
            new ByteArrayInputStream(new byte[0]));

        for (String range : List.of("bytes=-1", "bytes=-5",
                "bytes=-1000")) {
            try (var blob = encryptedBlobStore.getBlob(rangeRequest(
                    containerName, blobName, range))) {
                assertThat(blob.response().contentRange()).as(range).isNull();
                assertThat(blob.response().contentLength()).as(range)
                    .isZero();
                assertThat(blob.readAllBytes()).as(range).isEmpty();
            }
        }
    }

    /**
     * A range that starts at or past the end of the plaintext selects no
     * bytes and is answered 416.  The store below cannot refuse it, since
     * the padded ciphertext still holds bytes where the plaintext has
     * ended.  Nor may a read that fails while it is being set up leave the
     * store's response open: on a store that pools connections each one
     * left behind is a connection lost.
     */
    @Test
    public void testReadRangePastTheEnd() throws Exception {
        var open = new AtomicInteger();
        var truncated = new AtomicBoolean();
        BlobStore counting = new ForwardingBlobStore(blobStore) {
            @Override
            public ResponseInputStream<GetObjectResponse> getBlob(
                GetObjectRequest request) {

                var blob = super.getBlob(request);
                open.incrementAndGet();
                return SdkResponses.getResponse(blob.response(),
                    new FilterInputStream(blob) {
                        private boolean closed;

                        @Override
                        public int read(byte[] b, int off, int len)
                                throws IOException {
                            return truncated.get() ? -1 :
                                    super.read(b, off, len);
                        }

                        @Override
                        public void close() throws IOException {
                            if (!closed) {
                                closed = true;
                                open.decrementAndGet();
                            }
                            super.close();
                        }
                    });
            }
        };
        BlobStore encrypted = EncryptedBlobStore.newEncryptedBlobStore(
            counting, encryptionProperties);

        var lengths = new HashMap<String, Integer>();
        for (int length : new int[] {0, 5, LAST_PART_SIZE}) {
            String blobName = TestUtils.createRandomBlobName();
            encryptedBlobStore.putBlob(
                makeRequest(containerName, blobName, length),
                new ByteArrayInputStream(filler(0, length)));
            lengths.put(blobName, length);
        }
        var multipart = uploadMultipartContent();
        lengths.put(multipart.blobName, multipart.content.length);

        for (var entry : lengths.entrySet()) {
            String blobName = entry.getKey();
            int length = entry.getValue();
            var ranges = new String[] {
                "bytes=" + length + "-",
                "bytes=" + length + "-" + length,
                "bytes=" + (length + 1) + "-",
                "bytes=" + (length + 1) + "-" + (length + 1),
                "bytes=" + (length + 17) + "-" + (length + 40),
                "bytes=" + (length + 1000) + "-",
                "bytes=-0"
            };
            for (String range : ranges) {
                assertThatThrownBy(() -> encrypted.getBlob(rangeRequest(
                        containerName, blobName, range)))
                    .as("%s of %s bytes", range, length)
                    .isInstanceOfSatisfying(AwsServiceException.class,
                        e -> assertThat(e.statusCode()).isEqualTo(416));
                assertThat(open).as("%s of %s bytes", range, length)
                    .hasValue(0);
            }

            // The request's conditions are judged before its range, as the
            // stores themselves judge them.
            String eTag;
            try (var blob = encrypted.getBlob(containerName, blobName)) {
                eTag = blob.response().eTag();
            }
            assertThatThrownBy(() -> encrypted.getBlob(
                    GetObjectRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .ifNoneMatch(eTag)
                        .range("bytes=" + (length + 1) + "-")
                        .build()))
                .isInstanceOfSatisfying(AwsServiceException.class,
                    e -> assertThat(e.statusCode()).isIn(304, 412));
            assertThat(open).hasValue(0);

            if (length > 0) {
                String lastByte = "bytes=" + (length - 1) + "-";
                try (var blob = encrypted.getBlob(rangeRequest(
                        containerName, blobName, lastByte))) {
                    assertThat(blob.readAllBytes()).hasSize(1);
                }
                assertThat(open).hasValue(0);

                // the same read of an answer that ends before the bytes
                // decryption has to skip
                truncated.set(true);
                assertThatThrownBy(() -> encrypted.getBlob(rangeRequest(
                        containerName, blobName, lastByte)))
                    .isInstanceOf(UncheckedIOException.class);
                truncated.set(false);
                assertThat(open).hasValue(0);
            }
        }
    }
}
