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

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import com.sun.net.httpserver.HttpExchange;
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

import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.GetBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.ListBucketsRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * Each operation answers Azure's error with S3's.  Passed on as it came, an
 * Azure error is a 500 InternalError, which tells a client neither that the
 * bucket is missing nor that it should slow down.  The requests here are
 * answered by a stand-in that refuses every one of them, but for reads of
 * the blob "source".
 */
public final class AzureErrorTranslationTest {
    private HttpServer server;
    private int status;
    private String code;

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

    @Test
    public void testThrottledIsSlowDown() {
        status = 503;
        code = "ServerBusy";
        for (boolean versioning : new boolean[] {false, true}) {
            try (BlobStore blobStore = store(versioning)) {
                var calls = new LinkedHashMap<String, ThrowingCallable>();
                calls.put("list", blobStore::list);
                calls.put("list a page", () -> blobStore.list(
                        ListBucketsRequest.builder().maxBuckets(1).build()));
                calls.put("blobExists",
                        () -> blobStore.blobExists("container", "key"));
                calls.put("setContainerAccess",
                        () -> blobStore.setContainerAccess("container",
                                BucketCannedACL.PRIVATE));
                calls.put("listMultipartUploads",
                        () -> blobStore.listMultipartUploads("container"));
                calls.put("abortMultipartUpload",
                        () -> blobStore.abortMultipartUpload(upload(),
                                SdkRequests.abortRequest(upload())));
                calls.put("removeBlob", () -> blobStore.removeBlob(
                        DeleteObjectRequest.builder()
                                .bucket("container").key("key").build()));
                if (versioning) {
                    calls.put("getBucketVersioning",
                            () -> blobStore.getBucketVersioning(
                                    GetBucketVersioningRequest.builder()
                                            .bucket("container").build()));
                }
                assertAnswered(calls, versioning, 503, "SlowDown");
            }
        }
    }

    @Test
    public void testMissingContainerIsNoSuchBucket() {
        status = 404;
        code = "ContainerNotFound";
        for (boolean versioning : new boolean[] {false, true}) {
            try (BlobStore blobStore = store(versioning)) {
                var calls = new LinkedHashMap<String, ThrowingCallable>();
                calls.put("setContainerAccess",
                        () -> blobStore.setContainerAccess("container",
                                BucketCannedACL.PUBLIC_READ));
                calls.put("listMultipartUploads",
                        () -> blobStore.listMultipartUploads("container"));
                for (String ifNoneMatch : new String[] {null, "*"}) {
                    calls.put("copyBlob, If-None-Match " + ifNoneMatch,
                            () -> blobStore.copyBlob(CopyObjectRequest
                                    .builder()
                                    .sourceBucket("container")
                                    .sourceKey("source")
                                    .destinationBucket("missing")
                                    .destinationKey("key")
                                    .ifNoneMatch(ifNoneMatch)
                                    .build()));
                }
                assertAnswered(calls, versioning, 404, "NoSuchBucket");
            }
        }
    }

    private static void assertAnswered(Map<String, ThrowingCallable> calls,
            boolean versioning, int expectedStatus, String expectedCode) {
        for (var call : calls.entrySet()) {
            assertThatThrownBy(call.getValue())
                    .as("%s, versioning %s", call.getKey(), versioning)
                    .isInstanceOfSatisfying(S3Exception.class, e -> {
                        assertThat(e.statusCode()).isEqualTo(expectedStatus);
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo(expectedCode);
                    });
        }
    }

    private static MultipartUpload upload() {
        return new MultipartUpload(UploadNames.newUploadId("key"),
                CreateMultipartUploadRequest.builder()
                        .bucket("container").key("key").build());
    }

    private BlobStore store(boolean versioning) {
        return new AzureBlobStore(
                () -> new Credentials("", "", "sv=2026-02-06&sig=fake"),
                "http://127.0.0.1:" + server.getAddress().getPort() +
                        "/account",
                /*eTagMode=*/ "opaque", /*auth=*/ null, versioning);
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange; var in = exchange.getRequestBody()) {
            in.readAllBytes();
            var headers = exchange.getResponseHeaders();
            headers.set("x-ms-version", "2026-02-06");
            if (exchange.getRequestURI().getPath().equals(
                    "/account/container/source")) {
                headers.set("ETag", "\"0x1\"");
                headers.set("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT");
                headers.set("x-ms-blob-type", "BlockBlob");
                exchange.sendResponseHeaders(200, -1);
                return;
            }
            headers.set("x-ms-error-code", code);
            headers.set("Content-Type", "application/xml");
            if (exchange.getRequestMethod().equals("HEAD")) {
                exchange.sendResponseHeaders(status, -1);
                return;
            }
            byte[] body = ("<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
                    "<Error><Code>" + code + "</Code><Message>refused" +
                    "</Message></Error>").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
        }
    }
}
