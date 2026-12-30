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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.sun.net.httpserver.HttpServer;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.UploadNames;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.Delete;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * Azure resolves the path that names a blob after decoding it, so a key can
 * name a blob of another container.  Azurite keeps such a key as it is, and
 * so cannot show it; what the service does was measured, and this asks that
 * no request goes out for a key it would take for another.
 */
public final class AzureKeyNameTest {
    private static final List<String> MISTAKEN = List.of(
            // each landed in the container "other"
            "../other/secret", "x/../../other/secret", "..\\other\\secret",
            "x\\..\\..\\other\\secret",
            // each landed under another name in its own
            "a/./b", "a/../b", "a\\b", "a/.../b", "a./b", "a/ ../b", "a.",
            "a..", "./a",
            // Azure's own refusals, and what resolves to nothing
            "a/..", "..", ".",
            // the names multipart uploads are kept under
            ".s3proxy./stubs/x", ".s3proxy\\stubs\\x");

    private static final List<String> KEPT = List.of(
            "a", ".a", "..a", "a.b", "a/.b/c", "a/..b/c..d/e", "a//b", "/a",
            "a/", "%2e%2e/other/secret", "x/..%2f..%2fother/secret",
            "a/.. /b", "a/..;/b", "a/\uff0e\uff0e/b", "a/\u2025/b");

    private final List<String> requests =
            Collections.synchronizedList(new ArrayList<String>());

    private HttpServer server;

    @BeforeEach
    public void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress(
                InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            requests.add(exchange.getRequestMethod() + " " +
                    exchange.getRequestURI());
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    public void tearDown() {
        server.stop(0);
    }

    @Test
    public void testStorable() {
        assertThat(MISTAKEN).noneMatch(AzureBlobStore::isStorable);
        assertThat(KEPT).allMatch(AzureBlobStore::isStorable);
    }

    /** Refused by every operation that names an object, unsent. */
    @Test
    public void testMistakenKeysAreNotSent() {
        for (boolean versioning : new boolean[] {false, true}) {
            try (BlobStore blobStore = store(versioning)) {
                for (String key : MISTAKEN) {
                    assertKeyRefused(blobStore, key);
                }
            }
        }
        assertThat(requests).isEmpty();
    }

    private static void assertKeyRefused(BlobStore blobStore, String key) {
        assertRefused(key, () -> blobStore.getBlob(GetObjectRequest.builder()
                .bucket("container").key(key).build()));
        assertRefused(key, () -> blobStore.blobMetadata(
                HeadObjectRequest.builder()
                        .bucket("container").key(key).build()));
        assertRefused(key, () -> blobStore.blobExists("container", key));
        assertRefused(key, () -> blobStore.putBlob(PutObjectRequest.builder()
                .bucket("container").key(key).contentLength(0L).build(),
                new ByteArrayInputStream(new byte[0])));
        assertRefused(key, () -> blobStore.copyBlob(
                CopyObjectRequest.builder()
                        .sourceBucket("container").sourceKey(key)
                        .destinationBucket("container")
                        .destinationKey("copy").build()));
        assertRefused(key, () -> blobStore.copyBlob(
                CopyObjectRequest.builder()
                        .sourceBucket("container").sourceKey("key")
                        .destinationBucket("container")
                        .destinationKey(key).build()));
        assertRefused(key, () -> blobStore.removeBlob(
                DeleteObjectRequest.builder()
                        .bucket("container").key(key).build()));
        var deleted = blobStore.removeBlobs(DeleteObjectsRequest.builder()
                .bucket("container").delete(Delete.builder().objects(
                        ObjectIdentifier.builder().key(key).build()).build())
                .build());
        assertThat(deleted.deleted()).as(key).isEmpty();
        assertThat(deleted.errors()).as(key).hasSize(1);
        var create = CreateMultipartUploadRequest.builder()
                .bucket("container").key(key).build();
        assertRefused(key, () -> blobStore.initiateMultipartUpload(create));
        // an ID of the right shape is anyone's to make up
        var mpu = new MultipartUpload(UploadNames.newUploadId(key), create);
        assertRefused(key, () -> blobStore.listMultipartUpload(mpu));
        assertRefused(key, () -> blobStore.abortMultipartUpload(mpu,
                SdkRequests.abortRequest(mpu)));
    }

    private static void assertRefused(String key, ThrowingCallable call) {
        assertThatThrownBy(call).as(key).isInstanceOfSatisfying(
                S3Exception.class,
                e -> assertThat(e.statusCode()).as(key).isEqualTo(400));
    }

    private BlobStore store(boolean versioning) {
        return new AzureBlobStore(
                () -> new Credentials("", "", "sv=2026-02-06&sig=fake"),
                "http://127.0.0.1:" + server.getAddress().getPort() +
                        "/account",
                /*eTagMode=*/ "opaque", /*auth=*/ null, versioning);
    }
}
