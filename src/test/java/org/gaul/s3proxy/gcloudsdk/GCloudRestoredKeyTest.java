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
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * A key whose live object was deleted by its version ID holds the newest
 * generation left, to a conditional write as to a read.  GCS judges its own
 * preconditions by the live object alone, and so let If-None-Match: * write
 * over one.  Answered by a stand-in for a versioned bucket in which "from"
 * is live, "restored" has one noncurrent generation, "deleted" has a delete
 * marker for its newest, and "empty" has nothing.
 */
public final class GCloudRestoredKeyTest {
    private static final String OBJECT = """
            {"kind":"storage#object","bucket":"bucket","name":"%s",\
            "generation":"7","metageneration":"1","size":"1",\
            "etag":"CAE=","md5Hash":"xvmCfRHTDFg+uRtCA6yhcQ==",\
            "metadata":{"s3proxy_delete_marker":"%s"},\
            "updated":"2026-01-01T00:00:00.000Z"}""";
    private static final String ETAG = "c6f9827d11d30c583eb91b4203aca171";

    /** The query of each copy asked for. */
    private final List<String> rewrites =
            Collections.synchronizedList(new ArrayList<String>());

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
    public void testExists() {
        try (BlobStore blobStore = store()) {
            assertThat(blobStore.blobExists("bucket", "restored")).isTrue();
            assertThat(blobStore.blobExists("bucket", "deleted")).isFalse();
            assertThat(blobStore.blobExists("bucket", "empty")).isFalse();
        }
    }

    @Test
    public void testIfNoneMatch() {
        try (BlobStore blobStore = store()) {
            assertPreconditionFailed(() -> copy(blobStore, "restored",
                    /*ifMatch=*/ null, "*"));
            assertPreconditionFailed(() -> copy(blobStore, "restored",
                    /*ifMatch=*/ null, ETAG));
            assertThat(rewrites).isEmpty();

            copy(blobStore, "deleted", /*ifMatch=*/ null, "*");
            copy(blobStore, "empty", /*ifMatch=*/ null, "*");
            assertThat(rewrites).hasSize(2).allSatisfy(query ->
                    assertThat(query).contains("ifGenerationMatch=0"));
        }
    }

    /** What is matched is not live, so nothing may be when it is written. */
    @Test
    public void testIfMatch() {
        try (BlobStore blobStore = store()) {
            assertPreconditionFailed(() -> copy(blobStore, "restored",
                    "0".repeat(32), /*ifNoneMatch=*/ null));
            assertThat(rewrites).isEmpty();

            copy(blobStore, "restored", ETAG, /*ifNoneMatch=*/ null);
            assertThat(rewrites).hasSize(1).allSatisfy(query ->
                    assertThat(query).contains("ifGenerationMatch=0"));
        }
    }

    private static void copy(BlobStore blobStore, String key, String ifMatch,
            String ifNoneMatch) {
        blobStore.copyBlob(CopyObjectRequest.builder()
                .sourceBucket("bucket").sourceKey("from")
                .destinationBucket("bucket").destinationKey(key)
                .ifMatch(ifMatch).ifNoneMatch(ifNoneMatch).build());
    }

    private static void assertPreconditionFailed(ThrowingCallable call) {
        assertThatThrownBy(call).isInstanceOfSatisfying(S3Exception.class,
                e -> assertThat(e.statusCode()).isEqualTo(412));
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
        String path = exchange.getRequestURI().getPath();
        String query = String.valueOf(exchange.getRequestURI().getQuery());
        String response;
        int status = 200;
        if (path.contains("/rewriteTo/")) {
            rewrites.add(query);
            response = "{\"kind\":\"storage#rewriteResponse\"," +
                    "\"done\":true,\"totalBytesRewritten\":\"1\"," +
                    "\"objectSize\":\"1\",\"resource\":" +
                    OBJECT.formatted("to", false) + "}";
        } else if (path.endsWith("/o")) {
            String item = "";
            if (query.contains("versions=true")) {
                if (query.contains("prefix=restored")) {
                    item = OBJECT.formatted("restored", false);
                } else if (query.contains("prefix=deleted")) {
                    item = OBJECT.formatted("deleted", true);
                }
            }
            response = "{\"kind\":\"storage#objects\",\"items\":[" + item +
                    "]}";
        } else if (path.endsWith("/o/from")) {
            response = OBJECT.formatted("from", false);
        } else if (path.contains("/o/")) {
            status = 404;
            response = "{\"error\":{\"code\":404,\"message\":\"none\"}}";
        } else {
            response = "{\"kind\":\"storage#bucket\",\"name\":\"bucket\"," +
                    "\"versioning\":{\"enabled\":true}}";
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
