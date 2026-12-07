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

import java.nio.ByteBuffer;
import java.util.Base64;
import java.util.zip.CRC32;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ChecksumMode;

public final class EncryptedHandlerChecksumTest {
    @Test
    public void testPlaintextChecksumSurvivesEncryptedUpload() throws Exception {
        Assumptions.assumeFalse(Quirks.NO_PERSISTED_METADATA.contains(
                TestUtils.testBlobStoreProvider()),
                "the store keeps no user metadata, where the checksum is");
        var info = TestUtils.startS3Proxy("s3proxy-encryption.conf");
        var blobStore = info.getBlobStore();
        var container = TestUtils.createRandomContainerName();
        try (var client = S3Client.builder()
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(info.getS3Identity(),
                                info.getS3Credential())))
                .region(Region.US_EAST_1)
                .endpointOverride(info.getEndpoint())
                .forcePathStyle(true)
                .build()) {
            blobStore.createContainer(container);
            var content = TestUtils.randomByteSource().slice(0, 1024).read();
            var crc32 = new CRC32();
            crc32.update(content);
            var checksum = Base64.getEncoder().encodeToString(
                    ByteBuffer.allocate(4).putInt((int) crc32.getValue())
                            .array());

            client.putObject(b -> b.bucket(container).key("report")
                            .checksumCRC32(checksum),
                    RequestBody.fromBytes(content));

            try (var object = client.getObject(b -> b.bucket(container)
                    .key("report").checksumMode(ChecksumMode.ENABLED))) {
                assertThat(object.response().checksumCRC32())
                        .isEqualTo(checksum);
                assertThat(object.readAllBytes()).isEqualTo(content);
            }
            var head = client.headObject(b -> b.bucket(container).key("report")
                    .checksumMode(ChecksumMode.ENABLED));
            assertThat(head.checksumCRC32()).isEqualTo(checksum);
        } finally {
            info.getS3Proxy().stop();
            blobStore.deleteContainer(container);
            blobStore.close();
        }
    }
}
