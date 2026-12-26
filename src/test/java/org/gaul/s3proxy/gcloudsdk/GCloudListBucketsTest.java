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

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.Bucket;
import software.amazon.awssdk.services.s3.model.BucketAlreadyOwnedByYouException;
import software.amazon.awssdk.services.s3.model.ListBucketsRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * GCS fails a listing of buckets 404 when one of them is deleted while it is
 * made.  fake-gcs-server does not, so this stands in for it.
 */
public final class GCloudListBucketsTest {
    private final AtomicInteger requests = new AtomicInteger();
    /** Which requests are refused, counted from one. */
    private final Set<Integer> refused =
            Collections.synchronizedSet(new HashSet<Integer>());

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

    @Test
    public void testListWhileBucketIsDeleted() {
        // the first page, and then the second of the listing begun again
        refused.add(1);
        refused.add(3);
        try (BlobStore blobStore = store()) {
            assertThat(blobStore.list().buckets()).extracting(Bucket::name)
                    .containsExactly("first", "second");
        }
        assertThat(requests).hasValue(5);
    }

    @Test
    public void testListPageWhileBucketIsDeleted() {
        refused.add(1);
        refused.add(3);
        try (BlobStore blobStore = store()) {
            var response = blobStore.list(
                    ListBucketsRequest.builder().maxBuckets(1).build());
            assertThat(response.buckets()).extracting(Bucket::name)
                    .containsExactly("first");
            assertThat(response.continuationToken()).isEqualTo("second");

            response = blobStore.list(ListBucketsRequest.builder()
                    .maxBuckets(1).continuationToken("second").build());
            assertThat(response.buckets()).extracting(Bucket::name)
                    .containsExactly("second");
            assertThat(response.continuationToken()).isNull();
        }
        assertThat(requests).hasValue(4);
    }

    /** Asking who has a bucket whose name is taken lists buckets too. */
    @Test
    public void testCreateOwnBucketWhileBucketIsDeleted() {
        refused.add(1);
        try (BlobStore blobStore = store()) {
            assertThatThrownBy(() -> blobStore.createContainer("second"))
                    .isInstanceOf(BucketAlreadyOwnedByYouException.class);
        }
    }

    /** One to try again, and not NoSuchBucket. */
    @Test
    public void testListRefusedEveryTime() {
        for (int i = 1; i <= 100; ++i) {
            refused.add(i);
        }
        try (BlobStore blobStore = store()) {
            assertThatThrownBy(blobStore::list)
                    .isInstanceOfSatisfying(S3Exception.class,
                            s3e -> assertThat(s3e.statusCode()).isEqualTo(503));
        }
        assertThat(requests).hasValue(5);
    }

    private BlobStore store() {
        return new GCloudBlobStore(Suppliers.ofInstance(
                new Credentials("project", /*credential=*/ "")),
                "http://127.0.0.1:" + server.getAddress().getPort());
    }

    /** Answers buckets.list, a bucket to a page, and buckets.insert. */
    private void handle(HttpExchange exchange) throws IOException {
        try (var in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
        String query = exchange.getRequestURI().getQuery();
        int status;
        String response;
        if (exchange.getRequestMethod().equals("POST")) {
            status = 409;
            response = "{\"error\":{\"code\":409,\"message\":\"conflict\"}}";
        } else if (refused.contains(requests.incrementAndGet())) {
            status = 404;
            response = "{\"error\":{\"code\":404,\"message\":" +
                    "\"The specified bucket does not exist.\"}}";
        } else {
            boolean second = query.contains("pageToken=second");
            status = 200;
            response = """
                    {"kind":"storage#buckets",%s\
                    "items":[{"kind":"storage#bucket","name":"%s"}]}"""
                    .formatted(second ? "" : "\"nextPageToken\":\"second\",",
                            second ? "second" : "first");
        }
        byte[] body = response.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type",
                "application/json; charset=UTF-8");
        exchange.sendResponseHeaders(status, body.length);
        try (var out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
