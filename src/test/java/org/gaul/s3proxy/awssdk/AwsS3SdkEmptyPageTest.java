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

package org.gaul.s3proxy.awssdk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.ListObjectsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * A listing of no keys is still the backend's to answer.  Answered without
 * asking, max-keys=0 said a bucket that is not there, or that the caller
 * may not list, was there and empty; S3 answers NoSuchBucket (measured on
 * S3, 2026-12-28).  The backend is a listener that has no buckets.
 */
public final class AwsS3SdkEmptyPageTest {
    private final AtomicInteger requests = new AtomicInteger();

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
    public void testListNoKeysOfAMissingBucket() {
        try (BlobStore blobStore = store()) {
            assertThatThrownBy(() -> blobStore.list(ListObjectsV2Request
                    .builder().bucket("missing").maxKeys(0).build()))
                    .isInstanceOfSatisfying(S3Exception.class, e ->
                            assertThat(e.statusCode()).isEqualTo(404));
            assertThatThrownBy(() -> blobStore.listV1(ListObjectsRequest
                    .builder().bucket("missing").maxKeys(0).build()))
                    .isInstanceOfSatisfying(S3Exception.class, e ->
                            assertThat(e.statusCode()).isEqualTo(404));
        }
        assertThat(requests.get()).isEqualTo(2);
    }

    private BlobStore store() {
        return new AwsS3SdkBlobStore(Suppliers.ofInstance(
                new Credentials("identity", "credential")),
                "http://127.0.0.1:" + server.getAddress().getPort(),
                "us-east-1", /*conditionalWrites=*/ "native",
                /*chunkedEncodingEnabled=*/ "true",
                /*stripETagQuotes=*/ "false");
    }

    private void handle(HttpExchange exchange) throws IOException {
        requests.incrementAndGet();
        try (var in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
        byte[] body = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error>" +
                "<Code>NoSuchBucket</Code><Message>The specified bucket" +
                " does not exist</Message></Error>")
                .getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/xml");
        exchange.sendResponseHeaders(404, body.length);
        try (var out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
