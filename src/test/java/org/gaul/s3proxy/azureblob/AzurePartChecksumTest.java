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

package org.gaul.s3proxy.azureblob;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Properties;

import com.azure.core.http.HttpClient;
import com.azure.core.util.BinaryData;
import com.azure.storage.blob.BlobServiceClientBuilder;
import com.azure.storage.common.StorageSharedKeyCredential;
import com.google.common.base.Suppliers;
import com.google.common.io.Resources;
import com.google.common.primitives.Bytes;

import org.gaul.s3proxy.TestUtils;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Constants;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.blobstore.TrailingChecksum;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.ChecksumAlgorithm;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;

/**
 * A multipart upload on Azure keeps the CRC each part was uploaded with in
 * the part's block ID, and completing it gives the object the checksum S3
 * gives it -- made from those CRCs, never from the ones the completion
 * names -- and keeps it for later reads.  Run against Azurite, on the
 * azureblob lane.
 */
public final class AzurePartChecksumTest {
    private static final String KEY = "key";

    private final Properties properties = new Properties();
    private BlobStore blobStore;
    private String container;

    @BeforeEach
    public void setUp() throws IOException {
        assumeTrue(TestUtils.testBlobStoreProvider().equals("azureblob"));
        try (InputStream is = Resources.asByteSource(Resources.getResource(
                System.getProperty("s3proxy.test.conf"))).openStream()) {
            properties.load(is);
        }
        blobStore = new AzureBlobStore(
                Suppliers.ofInstance(new Credentials(
                        properties.getProperty(Constants.PROPERTY_IDENTITY),
                        properties.getProperty(Constants.PROPERTY_CREDENTIAL))),
                properties.getProperty(Constants.PROPERTY_ENDPOINT),
                /*eTagMode=*/ "opaque", /*auth=*/ null, /*versioning=*/ false,
                /*perBucket=*/ false, HttpClient.createDefault());
        container = TestUtils.createRandomContainerName();
        blobStore.createContainer(container);
    }

    @AfterEach
    public void tearDown() {
        if (blobStore != null) {
            blobStore.deleteContainer(container);
            blobStore.close();
        }
    }

    @Test
    public void testFullObjectChecksumIsKept() throws Exception {
        var mpu = initiate(ChecksumAlgorithm.CRC64_NVME,
                ChecksumType.FULL_OBJECT);
        byte[] part1 = bytes("first part");
        byte[] part2 = bytes("second");
        uploadPart(mpu, 1, part1, FlexChecksum.CRC64NVME);
        uploadPart(mpu, 2, part2, FlexChecksum.CRC64NVME);

        String whole = crc(FlexChecksum.CRC64NVME, Bytes.concat(part1, part2));
        var response = blobStore.completeMultipartUpload(mpu,
                complete(part(1), part(2)));
        assertThat(response.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(response.checksumCRC64NVME()).isEqualTo(whole);

        var metadata = blobStore.blobMetadata(container, KEY);
        assertThat(metadata.metadata()).containsEntry(
                FlexChecksum.CRC64NVME.metadataKey(), whole);
        assertThat(metadata.metadata()).doesNotContainKey(
                "s3proxy_upload_checksum");
    }

    @Test
    public void testCompositeChecksumIsKept() throws Exception {
        var mpu = initiate(ChecksumAlgorithm.CRC32_C, ChecksumType.COMPOSITE);
        byte[] part1 = bytes("first part");
        byte[] part2 = new byte[0];
        uploadPart(mpu, 1, part1, FlexChecksum.CRC32C);
        uploadPart(mpu, 2, part2, FlexChecksum.CRC32C);

        var composite = FlexChecksum.CRC32C.newChecksum();
        for (byte[] part : List.of(part1, part2)) {
            composite.update(Base64.getDecoder().decode(
                    crc(FlexChecksum.CRC32C, part)));
        }
        String expected = Base64.getEncoder().encodeToString(
                composite.getChecksumBytes()) + "-2";

        var response = blobStore.completeMultipartUpload(mpu,
                complete(part(1, FlexChecksum.CRC32C, crc(
                        FlexChecksum.CRC32C, part1)), part(2)));
        assertThat(response.checksumType()).isEqualTo(ChecksumType.COMPOSITE);
        assertThat(response.checksumCRC32C()).isEqualTo(expected);
        assertThat(blobStore.blobMetadata(container, KEY).metadata())
                .containsEntry(FlexChecksum.CRC32C.metadataKey(), expected);
    }

    /** The checksum a completion states for the object is held to it. */
    @Test
    public void testStatedChecksumIsJudged() throws Exception {
        var mpu = initiate(ChecksumAlgorithm.CRC64_NVME,
                ChecksumType.FULL_OBJECT);
        byte[] part1 = bytes("first part");
        uploadPart(mpu, 1, part1, FlexChecksum.CRC64NVME);

        assertThatThrownBy(() -> blobStore.completeMultipartUpload(mpu,
                complete(part(1)).toBuilder()
                        .checksumCRC64NVME(crc(FlexChecksum.CRC64NVME,
                                bytes("other")))
                        .build()))
                .isInstanceOfSatisfying(S3Exception.class, e -> {
                    assertThat(e.statusCode()).isEqualTo(400);
                    assertThat(e.awsErrorDetails().errorCode())
                            .isEqualTo("BadDigest");
                });

        String whole = crc(FlexChecksum.CRC64NVME, part1);
        var response = blobStore.completeMultipartUpload(mpu,
                complete(part(1)).toBuilder().checksumCRC64NVME(whole)
                        .build());
        assertThat(response.checksumCRC64NVME()).isEqualTo(whole);
    }

    /**
     * A part whose CRC came as a trailer, or not at all, leaves nothing to
     * make the object's checksum from, or to hold a stated one to.
     */
    @Test
    public void testPartWithoutCrcLeavesNoChecksum() throws Exception {
        var mpu = initiate(ChecksumAlgorithm.CRC64_NVME,
                ChecksumType.FULL_OBJECT);
        byte[] part1 = bytes("first part");
        uploadPart(mpu, 1, part1, FlexChecksum.CRC64NVME);
        uploadPart(mpu, 2, bytes("second"), /*algorithm=*/ null);

        assertThatThrownBy(() -> blobStore.completeMultipartUpload(mpu,
                complete(part(1), part(2)).toBuilder()
                        .checksumCRC64NVME(crc(FlexChecksum.CRC64NVME,
                                part1))
                        .build()))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(501));

        var response = blobStore.completeMultipartUpload(mpu,
                complete(part(1), part(2)));
        assertThat(response.checksumCRC64NVME()).isNull();
        assertThat(blobStore.blobMetadata(container, KEY).metadata())
                .doesNotContainKey(FlexChecksum.CRC64NVME.metadataKey());
    }

    /**
     * A part sent again with other content leaves both blocks staged, and
     * the part's checksum in the completion picks the one it names.
     */
    @Test
    public void testPartSentAgainIsPickedByItsChecksum() throws Exception {
        var mpu = initiate(ChecksumAlgorithm.CRC64_NVME,
                ChecksumType.FULL_OBJECT);
        byte[] first = bytes("first try");
        byte[] second = bytes("second try");
        uploadPart(mpu, 1, first, FlexChecksum.CRC64NVME);
        uploadPart(mpu, 1, second, FlexChecksum.CRC64NVME);

        assertThatThrownBy(() -> blobStore.completeMultipartUpload(mpu,
                complete(part(1))))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("InvalidRequest"));
        assertThatThrownBy(() -> blobStore.completeMultipartUpload(mpu,
                complete(part(1, FlexChecksum.CRC64NVME,
                        crc(FlexChecksum.CRC64NVME, bytes("neither"))))))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("InvalidPart"));

        String secondCrc = crc(FlexChecksum.CRC64NVME, second);
        var response = blobStore.completeMultipartUpload(mpu,
                complete(part(1, FlexChecksum.CRC64NVME, secondCrc)));
        assertThat(response.checksumCRC64NVME()).isEqualTo(secondCrc);
        try (var is = blobStore.getBlob(container, KEY)) {
            assertThat(is.readAllBytes()).isEqualTo(second);
        }
    }

    /** A part named with a checksum other than its own is not the part. */
    @Test
    public void testWrongPartChecksumIsInvalidPart() throws Exception {
        var mpu = initiate(ChecksumAlgorithm.CRC64_NVME,
                ChecksumType.FULL_OBJECT);
        uploadPart(mpu, 1, bytes("first part"), FlexChecksum.CRC64NVME);

        assertThatThrownBy(() -> blobStore.completeMultipartUpload(mpu,
                complete(part(1, FlexChecksum.CRC64NVME,
                        crc(FlexChecksum.CRC64NVME, bytes("other"))))))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("InvalidPart"));
    }

    /**
     * Blocks staged by an upload begun before the CRCs were kept still
     * complete, alongside parts staged since.
     */
    @Test
    public void testEarlierBlocksStillComplete() throws Exception {
        var mpu = initiate(/*algorithm=*/ null, /*type=*/ null);
        byte[] part1 = bytes("staged before");
        byte[] part2 = bytes("staged after");
        new BlobServiceClientBuilder()
                .endpoint(properties.getProperty(Constants.PROPERTY_ENDPOINT))
                .credential(new StorageSharedKeyCredential(
                        properties.getProperty(Constants.PROPERTY_IDENTITY),
                        properties.getProperty(Constants.PROPERTY_CREDENTIAL)))
                .buildClient()
                .getBlobContainerClient(container)
                .getBlobClient(KEY)
                .getBlockBlobClient()
                .stageBlock(Base64.getEncoder().encodeToString(
                        (mpu.id() + ":00001").getBytes(
                                StandardCharsets.UTF_8)),
                        BinaryData.fromBytes(part1));
        uploadPart(mpu, 2, part2, FlexChecksum.CRC32);

        assertThat(blobStore.listMultipartUpload(mpu)).hasSize(2);
        blobStore.completeMultipartUpload(mpu, complete(part(1), part(2)));
        try (var is = blobStore.getBlob(container, KEY)) {
            assertThat(is.readAllBytes()).isEqualTo(Bytes.concat(part1, part2));
        }
    }

    /**
     * A CRC sent as a trailer is recorded once the part is in, and a part
     * sent again with the same bytes is the same part.
     */
    @Test
    public void testTrailerCrcIsKept() throws Exception {
        var mpu = initiate(ChecksumAlgorithm.CRC64_NVME,
                ChecksumType.FULL_OBJECT);
        byte[] part1 = bytes("first part");
        byte[] part2 = bytes("second");
        uploadPartWithTrailer(mpu, 1, part1, FlexChecksum.CRC64NVME);
        uploadPartWithTrailer(mpu, 1, part1, FlexChecksum.CRC64NVME);
        uploadPartWithTrailer(mpu, 2, part2, FlexChecksum.CRC64NVME);

        String whole = crc(FlexChecksum.CRC64NVME,
                Bytes.concat(part1, part2));
        var response = blobStore.completeMultipartUpload(mpu,
                complete(part(1), part(2)).toBuilder()
                        .checksumCRC64NVME(whole).build());
        assertThat(response.checksumCRC64NVME()).isEqualTo(whole);
        assertThat(blobStore.blobMetadata(container, KEY).metadata())
                .containsEntry(FlexChecksum.CRC64NVME.metadataKey(), whole);
        try (var is = blobStore.getBlob(container, KEY)) {
            assertThat(is.readAllBytes()).isEqualTo(
                    Bytes.concat(part1, part2));
        }
    }

    /** Trailer and header CRCs mix within one upload. */
    @Test
    public void testTrailerAndHeaderCrcsMix() throws Exception {
        var mpu = initiate(ChecksumAlgorithm.CRC32_C,
                ChecksumType.FULL_OBJECT);
        byte[] part1 = bytes("first part");
        byte[] part2 = bytes("second");
        uploadPart(mpu, 1, part1, FlexChecksum.CRC32C);
        uploadPartWithTrailer(mpu, 2, part2, FlexChecksum.CRC32C);

        var response = blobStore.completeMultipartUpload(mpu,
                complete(part(1), part(2, FlexChecksum.CRC32C,
                        crc(FlexChecksum.CRC32C, part2))));
        assertThat(response.checksumCRC32C()).isEqualTo(
                crc(FlexChecksum.CRC32C, Bytes.concat(part1, part2)));
    }

    /**
     * A part sent again with other bytes, each time with a trailer, is
     * picked by the checksum the completion names, as with headers.
     */
    @Test
    public void testTrailerPartSentAgainIsPickedByItsChecksum()
            throws Exception {
        var mpu = initiate(ChecksumAlgorithm.CRC64_NVME,
                ChecksumType.FULL_OBJECT);
        byte[] first = bytes("first try");
        byte[] second = bytes("second try");
        uploadPartWithTrailer(mpu, 1, first, FlexChecksum.CRC64NVME);
        uploadPartWithTrailer(mpu, 1, second, FlexChecksum.CRC64NVME);

        assertThatThrownBy(() -> blobStore.completeMultipartUpload(mpu,
                complete(part(1))))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("InvalidRequest"));
        var response = blobStore.completeMultipartUpload(mpu,
                complete(part(1, FlexChecksum.CRC64NVME,
                        crc(FlexChecksum.CRC64NVME, second))));
        assertThat(response.checksumCRC64NVME()).isEqualTo(
                crc(FlexChecksum.CRC64NVME, second));
        try (var is = blobStore.getBlob(container, KEY)) {
            assertThat(is.readAllBytes()).isEqualTo(second);
        }
    }

    private void uploadPartWithTrailer(MultipartUpload mpu, int partNumber,
            byte[] content, FlexChecksum algorithm) {
        blobStore.uploadMultipartPart(mpu, UploadPartRequest.builder()
                .bucket(container).key(KEY).uploadId(mpu.id())
                .partNumber(partNumber)
                .contentLength((long) content.length).build(),
                new Trailed(content, algorithm, crc(algorithm, content)));
    }

    /**
     * A body whose CRC, like an aws-chunked trailer, is known only once it
     * has been read to its end.
     */
    private static final class Trailed extends ByteArrayInputStream
            implements TrailingChecksum {
        private final FlexChecksum algorithm;
        private final String value;

        Trailed(byte[] content, FlexChecksum algorithm, String value) {
            super(content);
            this.algorithm = algorithm;
            this.value = value;
        }

        @Override
        public FlexChecksum trailingAlgorithm() {
            return algorithm;
        }

        @Override
        public synchronized @Nullable String trailingValue() {
            return available() == 0 ? value : null;
        }
    }

    private MultipartUpload initiate(@Nullable ChecksumAlgorithm algorithm,
            @Nullable ChecksumType type) {
        return blobStore.initiateMultipartUpload(
                CreateMultipartUploadRequest.builder()
                        .bucket(container).key(KEY)
                        .checksumAlgorithm(algorithm)
                        .checksumType(type)
                        .build());
    }

    private void uploadPart(MultipartUpload mpu, int partNumber,
            byte[] content, @Nullable FlexChecksum algorithm) {
        var request = UploadPartRequest.builder()
                .bucket(container).key(KEY).uploadId(mpu.id())
                .partNumber(partNumber)
                .contentLength((long) content.length);
        if (algorithm != null) {
            algorithm.setOn(request, crc(algorithm, content));
        }
        blobStore.uploadMultipartPart(mpu, request.build(),
                new ByteArrayInputStream(content));
    }

    private static CompletedPart part(int partNumber) {
        return CompletedPart.builder().partNumber(partNumber).build();
    }

    private static CompletedPart part(int partNumber,
            FlexChecksum algorithm, String value) {
        var builder = CompletedPart.builder().partNumber(partNumber);
        algorithm.setOn(builder, value);
        return builder.build();
    }

    private CompleteMultipartUploadRequest complete(CompletedPart... parts) {
        return CompleteMultipartUploadRequest.builder()
                .bucket(container).key(KEY)
                .multipartUpload(m -> m.parts(parts))
                .build();
    }

    private static String crc(FlexChecksum algorithm, byte[] content) {
        var checksum = algorithm.newChecksum();
        checksum.update(content, 0, content.length);
        return Base64.getEncoder().encodeToString(checksum.getChecksumBytes());
    }

    private static byte[] bytes(String content) {
        return content.getBytes(StandardCharsets.UTF_8);
    }

}
