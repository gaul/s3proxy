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
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import com.google.common.base.Splitter;
import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.gaul.s3proxy.blobstore.UploadNames;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.DeleteBucketRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * DeleteBucket removes the uploads in progress first, since GCS deletes only
 * an empty bucket.  A bucket holding nothing but noncurrent generations beside
 * them looked empty, so the uploads were gone by the time GCS refused it.
 * Answered by a stand-in for objects.list and buckets.delete, as the emulator
 * the other tests run against keeps no generations.
 */
public final class GCloudDeleteBucketTest {
    private static final String STUB = GCloudBlobStore.stubName("target",
            UploadNames.newUploadId("target"));

    /** The names listed only with versions=true. */
    private final List<String> noncurrent = new CopyOnWriteArrayList<>();
    private final List<String> live = new CopyOnWriteArrayList<>();
    /** Every request but the listings. */
    private final List<String> writes = new CopyOnWriteArrayList<>();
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
    public void testNoncurrentVersionKeepsTheUploads() {
        // one on either side of the names the uploads are kept under
        for (String name : List.of("!before", "after")) {
            noncurrent.clear();
            noncurrent.add(name);
            live.clear();
            live.add(STUB);
            try (BlobStore blobStore = store()) {
                assertThatThrownBy(() -> delete(blobStore)).as(name)
                        .isInstanceOfSatisfying(S3Exception.class, e ->
                                assertThat(S3Exceptions.errorCode(e))
                                        .isEqualTo("BucketNotEmpty"));
            }
            assertThat(writes).as(name).isEmpty();
        }
    }

    @Test
    public void testEmptyBucketIsDeleted() {
        try (BlobStore blobStore = store()) {
            delete(blobStore);
        }
        assertThat(writes).containsExactly("DELETE /storage/v1/b/bucket");
    }

    private static void delete(BlobStore blobStore) {
        var unused = blobStore.deleteBucket(DeleteBucketRequest.builder()
                .bucket("bucket").build());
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
        if (!path.equals("/storage/v1/b/bucket/o")) {
            writes.add(exchange.getRequestMethod() + " " + path);
            boolean empty = live.isEmpty() && noncurrent.isEmpty();
            answer(exchange, empty ? 204 : 409, empty ? "" :
                    "{\"error\":{\"code\":409,\"message\":\"not empty\"}}");
            return;
        }
        String prefix = "";
        String start = "";
        String end = "\uffff";
        var names = new ArrayList<>(live);
        for (String parameter : Splitter.on('&').split(
                exchange.getRequestURI().getRawQuery())) {
            String value = URLDecoder.decode(parameter.substring(
                    parameter.indexOf('=') + 1), StandardCharsets.UTF_8);
            if (parameter.startsWith("prefix=")) {
                prefix = value;
            } else if (parameter.startsWith("startOffset=")) {
                start = value;
            } else if (parameter.startsWith("endOffset=")) {
                end = value;
            } else if (parameter.equals("versions=true")) {
                names.addAll(noncurrent);
            }
        }
        var items = new ArrayList<String>();
        for (String name : names) {
            if (name.startsWith(prefix) && name.compareTo(start) >= 0 &&
                    name.compareTo(end) < 0) {
                items.add("{\"kind\":\"storage#object\",\"bucket\":" +
                        "\"bucket\",\"name\":\"" + name +
                        "\",\"generation\":\"1\",\"size\":\"0\"}");
            }
        }
        answer(exchange, 200, "{\"kind\":\"storage#objects\",\"items\":[" +
                String.join(",", items) + "]}");
    }

    private static void answer(HttpExchange exchange, int status, String body)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, status == 204 ? -1 :
                bytes.length);
        try (var out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
