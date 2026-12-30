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

package org.gaul.s3proxy.gcloudsdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.blobstore.MD5;
import org.gaul.s3proxy.blobstore.UploadNames;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * What GCS refuses is answered as the refusal it was.  GCS is a stand-in
 * that answers every request with one status.
 */
public final class GCloudRefusalTranslationTest {
    private static final byte[] CONTENT =
            "content".getBytes(StandardCharsets.UTF_8);

    private volatile int status;
    private HttpServer server;

    @BeforeEach
    public void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress(
                InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", this::handle);
        server.start();
    }

    @AfterEach
    public void tearDown() {
        server.stop(0);
    }

    /**
     * A refusal that left the store as GCS threw it was answered 500
     * InternalError, whatever GCS had said.
     */
    @Test
    public void testForbiddenIsAccessDenied() {
        status = 403;
        var mpu = new MultipartUpload(UploadNames.newUploadId("key"),
                CreateMultipartUploadRequest.builder()
                        .bucket("bucket").key("key").build());
        try (BlobStore blobStore = store()) {
            assertAccessDenied(() -> blobStore.blobExists("bucket", "key"));
            assertAccessDenied(() -> blobStore.getContainerAccess("bucket"));
            assertAccessDenied(() -> blobStore.list());
            assertAccessDenied(() -> blobStore.listMultipartUploads(
                    "bucket"));
            assertAccessDenied(() -> blobStore.listMultipartUpload(mpu));
            assertAccessDenied(() -> blobStore.abortMultipartUpload(mpu,
                    AbortMultipartUploadRequest.builder().bucket("bucket")
                            .key("key").uploadId(mpu.id()).build()));
            assertAccessDenied(() -> blobStore.putBlob(put()
                    .ifNoneMatch("*").build(),
                    new ByteArrayInputStream(CONTENT)));
            assertAccessDenied(() -> blobStore.putBlob(put()
                    .ifMatch("\"0123456789abcdef\"").build(),
                    new ByteArrayInputStream(CONTENT)));
        }
    }

    /**
     * GCS says "invalid" of a body that does not hash to its md5 and of
     * whatever else it refuses with 400.  Any 400 of a write that carried
     * a Content-MD5 was answered BadDigest, which its sender may retry,
     * though the body had hashed to it.
     */
    @Test
    public void testBadRequestIsNotBadDigest() {
        status = 400;
        String md5 = Base64.getEncoder().encodeToString(MD5.hash(CONTENT));
        try (BlobStore blobStore = store()) {
            // sent whole, and through a session
            for (Long length : new Long[] {(long) CONTENT.length, null}) {
                assertThatThrownBy(() -> blobStore.putBlob(put()
                        .contentMD5(md5).contentLength(length).build(),
                        new ByteArrayInputStream(CONTENT)))
                        .as("length %s", length)
                        .isInstanceOfSatisfying(S3Exception.class, e -> {
                            assertThat(e.statusCode()).isEqualTo(400);
                            assertThat(e.awsErrorDetails().errorCode())
                                    .isEqualTo("InvalidRequest");
                        });
            }
            // a body that does not hash to it still is
            assertThatThrownBy(() -> blobStore.putBlob(put()
                    .contentMD5(md5).contentLength(3L).build(),
                    new ByteArrayInputStream(new byte[3])))
                    .isInstanceOfSatisfying(S3Exception.class, e ->
                            assertThat(e.awsErrorDetails().errorCode())
                                    .isEqualTo("BadDigest"));
        }
    }

    private static PutObjectRequest.Builder put() {
        return PutObjectRequest.builder().bucket("bucket").key("key")
                .contentLength((long) CONTENT.length);
    }

    /** The frontend names a bare 403 AccessDenied. */
    private static void assertAccessDenied(ThrowingCallable request) {
        assertThatThrownBy(request).isInstanceOfSatisfying(
                S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(403));
    }

    private BlobStore store() {
        return new GCloudBlobStore(Suppliers.ofInstance(
                new Credentials("project", /*credential=*/ "")),
                "http://127.0.0.1:" + server.getAddress().getPort());
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (var in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
        // only a write is refused as invalid; the bucket is there to read
        if (status == 400 && exchange.getRequestMethod().equals("GET")) {
            byte[] bucket = "{\"kind\":\"storage#bucket\",\"name\":\"bucket\"}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type",
                    "application/json");
            exchange.sendResponseHeaders(200, bucket.length);
            try (var out = exchange.getResponseBody()) {
                out.write(bucket);
            }
            return;
        }
        byte[] body = ("{\"error\":{\"code\":" + status +
                ",\"message\":\"refused\",\"errors\":[{\"reason\":" +
                "\"" + (status == 403 ? "forbidden" : "invalid") +
                "\"}]}}").getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type",
                "application/json");
        exchange.sendResponseHeaders(status, body.length);
        try (var out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
