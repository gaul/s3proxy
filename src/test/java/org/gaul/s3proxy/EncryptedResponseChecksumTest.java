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

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Properties;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.gaul.s3proxy.middleware.EncryptedBlobStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

public final class EncryptedResponseChecksumTest {
    private static final String BUCKET = "checksum-test";
    private static final String KEY = "report";
    private static final String BACKEND_CHECKSUM = "backend-digest";
    private static final byte[] CONTENT =
            "plaintext-report".getBytes(StandardCharsets.UTF_8);

    private BlobStore backend;
    private BlobStore encrypted;

    @BeforeEach
    public void setUp() throws Exception {
        backend = new ForwardingBlobStore(TestUtils.createTransientBlobStore()) {
            @Override
            public HeadObjectResponse blobMetadata(HeadObjectRequest request) {
                return super.blobMetadata(request).toBuilder()
                        .checksumCRC32(BACKEND_CHECKSUM)
                        .checksumCRC32C(BACKEND_CHECKSUM)
                        .checksumCRC64NVME(BACKEND_CHECKSUM)
                        .checksumSHA1(BACKEND_CHECKSUM)
                        .checksumSHA256(BACKEND_CHECKSUM)
                        .checksumSHA512(BACKEND_CHECKSUM)
                        .checksumMD5(BACKEND_CHECKSUM)
                        .checksumType(ChecksumType.FULL_OBJECT)
                        .build();
            }

            @Override
            public ResponseInputStream<GetObjectResponse> getBlob(
                    GetObjectRequest request) {
                var object = super.getBlob(request);
                return SdkResponses.getResponse(object.response().toBuilder()
                        .checksumCRC32(BACKEND_CHECKSUM)
                        .checksumCRC32C(BACKEND_CHECKSUM)
                        .checksumCRC64NVME(BACKEND_CHECKSUM)
                        .checksumSHA1(BACKEND_CHECKSUM)
                        .checksumSHA256(BACKEND_CHECKSUM)
                        .checksumSHA512(BACKEND_CHECKSUM)
                        .checksumMD5(BACKEND_CHECKSUM)
                        .checksumType(ChecksumType.FULL_OBJECT)
                        .build(), object);
            }
        };
        backend.createContainer(BUCKET);
        var properties = new Properties();
        properties.setProperty(
                S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_PASSWORD,
                "test-password");
        properties.setProperty(
                S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_SALT, "test-salt");
        encrypted = EncryptedBlobStore.newEncryptedBlobStore(backend,
                properties);
    }

    @AfterEach
    public void tearDown() throws Exception {
        backend.close();
    }

    private static void put(BlobStore store) {
        store.putBlob(PutObjectRequest.builder().bucket(BUCKET).key(KEY)
                        .contentLength((long) CONTENT.length).build(),
                new ByteArrayInputStream(CONTENT));
    }

    @Test
    public void testDecryptedGetDoesNotAdvertiseCiphertextChecksums()
            throws Exception {
        put(encrypted);
        try (var object = encrypted.getBlob(GetObjectRequest.builder()
                .bucket(BUCKET).key(KEY).build())) {
            assertThat(object.readAllBytes()).isEqualTo(CONTENT);
            var response = object.response();
            assertThat(Arrays.asList(response.checksumCRC32(),
                    response.checksumCRC32C(), response.checksumCRC64NVME(),
                    response.checksumSHA1(), response.checksumSHA256(),
                    response.checksumSHA512(), response.checksumMD5()))
                    .containsOnlyNulls();
            assertThat(response.checksumTypeAsString()).isNull();
        }
    }

    @Test
    public void testDecryptedHeadDoesNotAdvertiseCiphertextChecksums() {
        put(encrypted);
        var response = encrypted.blobMetadata(BUCKET, KEY);
        assertThat(response.contentLength()).isEqualTo(CONTENT.length);
        assertThat(Arrays.asList(response.checksumCRC32(),
                response.checksumCRC32C(), response.checksumCRC64NVME(),
                response.checksumSHA1(), response.checksumSHA256(),
                response.checksumSHA512(), response.checksumMD5()))
                .containsOnlyNulls();
        assertThat(response.checksumTypeAsString()).isNull();
    }

    @Test
    public void testPlaintextObjectsKeepTheirNativeChecksums() throws Exception {
        put(backend);
        var head = encrypted.blobMetadata(BUCKET, KEY);
        assertThat(head.checksumCRC64NVME()).isEqualTo(BACKEND_CHECKSUM);
        assertThat(head.checksumType()).isEqualTo(ChecksumType.FULL_OBJECT);
        try (var object = encrypted.getBlob(GetObjectRequest.builder()
                .bucket(BUCKET).key(KEY).build())) {
            assertThat(object.readAllBytes()).isEqualTo(CONTENT);
            assertThat(object.response().checksumCRC64NVME())
                    .isEqualTo(BACKEND_CHECKSUM);
            assertThat(object.response().checksumType())
                    .isEqualTo(ChecksumType.FULL_OBJECT);
        }
    }
}
