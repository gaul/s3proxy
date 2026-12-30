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

package org.gaul.s3proxy.openstackswift;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;

import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.ListBucketsRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

/**
 * Swift throttling or unable to serve answers 429, 498 -- what its ratelimit
 * middleware sends unless configured otherwise -- or 502, 503 or 504.  Each
 * was passed on and became a 500 InternalError; S3 answers 503 SlowDown or
 * ServiceUnavailable, and SlowDown is what tells a client to back off.  A
 * stand-in answers tempauth and every other request with the status under
 * test.
 */
public final class OpenStackSwiftUnavailableTest {
    private static final String ACCOUNT = "/v1/AUTH_account";

    private HttpServer server;
    private volatile int status;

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
    public void testThrottledOrUnavailableIs503() {
        for (int throttled : new int[] {429, 498, 502, 503, 504}) {
            status = throttled;
            String expected = throttled == 429 || throttled == 498 ?
                    "SlowDown" : "ServiceUnavailable";
            try (BlobStore blobStore = store()) {
                assertThatThrownBy(() -> blobStore.createContainer(
                        "bucket"))
                        .as("%d", throttled)
                        .isInstanceOfSatisfying(AwsServiceException.class,
                                e -> {
                                    assertThat(e.statusCode())
                                            .isEqualTo(503);
                                    assertThat(S3Exceptions.errorCode(e))
                                            .isEqualTo(expected);
                                });
            }
        }
    }

    /**
     * A refusal no case above names is judged by its status.  Each was
     * passed on raw and answered 500 InternalError: a 400 for user metadata
     * past Swift's limits, which are narrower than S3's, say.
     */
    @Test
    public void testRefusalIsTranslatedByStatus() {
        for (var entry : List.of(
                Map.entry(400, "InvalidRequest"),
                Map.entry(413, "EntityTooLarge"),
                Map.entry(422, "BadDigest"))) {
            status = entry.getKey();
            try (BlobStore blobStore = store()) {
                assertThatThrownBy(() -> blobStore.createContainer(
                        "bucket"))
                        .as("%d", status)
                        .isInstanceOfSatisfying(AwsServiceException.class,
                                e -> {
                                    assertThat(e.statusCode())
                                            .isEqualTo(400);
                                    assertThat(S3Exceptions.errorCode(e))
                                            .isEqualTo(entry.getValue());
                                });
            }
        }
    }

    /**
     * openstack4j tells a caller nothing of the status of most requests, and
     * the store took what was missing from the answer for a container or an
     * object that was: NoSuchBucket for a bucket Swift could not look up,
     * and success for the delete of one.
     */
    @Test
    public void testUnavailableIsNotAbsent() {
        status = 503;
        try (BlobStore blobStore = store()) {
            Map<String, ThrowingCallable> calls = Map.ofEntries(
                    Map.entry("list buckets", blobStore::list),
                    Map.entry("list buckets by page", () -> blobStore.list(
                            ListBucketsRequest.builder().build())),
                    Map.entry("head bucket", () -> blobStore.headBucket(
                            HeadBucketRequest.builder().bucket("bucket")
                                    .build())),
                    Map.entry("bucket exists",
                            () -> blobStore.containerExists("bucket")),
                    Map.entry("bucket access",
                            () -> blobStore.getContainerAccess("bucket")),
                    Map.entry("set bucket access",
                            () -> blobStore.setContainerAccess("bucket",
                                    BucketCannedACL.PRIVATE)),
                    Map.entry("delete bucket", () -> blobStore.deleteBucket(
                            DeleteBucketRequest.builder().bucket("bucket")
                                    .build())),
                    Map.entry("list objects",
                            () -> blobStore.list("bucket")),
                    Map.entry("get", () -> blobStore.getBlob(
                            GetObjectRequest.builder().bucket("bucket")
                                    .key("key").build())),
                    Map.entry("get if match", () -> blobStore.getBlob(
                            GetObjectRequest.builder().bucket("bucket")
                                    .key("key").ifMatch("etag").build())),
                    Map.entry("head", () -> blobStore.blobMetadata("bucket",
                            "key")),
                    Map.entry("exists", () -> blobStore.blobExists("bucket",
                            "key")),
                    Map.entry("put", () -> blobStore.putBlob(
                            PutObjectRequest.builder().bucket("bucket")
                                    .key("key").contentLength(1L)
                                    .contentMD5("AAAAAAAAAAAAAAAAAAAAAA==")
                                    .build(),
                            new ByteArrayInputStream(new byte[1]))),
                    Map.entry("copy", () -> blobStore.copyBlob(
                            CopyObjectRequest.builder()
                                    .sourceBucket("bucket").sourceKey("key")
                                    .destinationBucket("bucket")
                                    .destinationKey("copy").build())),
                    Map.entry("delete", () -> blobStore.removeBlob(
                            DeleteObjectRequest.builder().bucket("bucket")
                                    .key("key").build())),
                    Map.entry("create upload",
                            () -> blobStore.initiateMultipartUpload(
                                    CreateMultipartUploadRequest.builder()
                                            .bucket("bucket").key("key")
                                            .build())),
                    Map.entry("list uploads",
                            () -> blobStore.listMultipartUploads("bucket")));
            for (var call : calls.entrySet()) {
                assertThatThrownBy(call.getValue())
                        .as(call.getKey())
                        .isInstanceOfSatisfying(AwsServiceException.class,
                                e -> {
                                    assertThat(e.statusCode())
                                            .as(call.getKey())
                                            .isEqualTo(503);
                                    assertThat(S3Exceptions.errorCode(e))
                                            .as(call.getKey())
                                            .isEqualTo("ServiceUnavailable");
                                });
            }
        }
    }

    private BlobStore store() {
        return new OpenStackSwiftBlobStore(
                Suppliers.ofInstance(new Credentials("account:user", "key")),
                endpoint() + "/auth/v1.0", "account", "Default", "Default",
                /*region=*/ "");
    }

    private String endpoint() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    /** Answers tempauth, and every other request with the status. */
    private void handle(HttpExchange exchange) throws IOException {
        try (var in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
        var headers = exchange.getResponseHeaders();
        if (exchange.getRequestURI().getPath().equals("/auth/v1.0")) {
            headers.set("X-Auth-Token", "token");
            headers.set("X-Storage-Url", endpoint() + ACCOUNT);
            exchange.sendResponseHeaders(200, -1);
        } else {
            headers.set("Content-Type", "text/plain");
            exchange.sendResponseHeaders(status, -1);
        }
        exchange.close();
    }
}
