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

import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.blobstore.UploadNames;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.ListPartsRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * An upload whose stub is gone was aborted, completed or never begun.  Its
 * parts listed as none, as those of an upload that had yet to take one do,
 * where S3 answers NoSuchUpload (measured on S3, 2026-12-28).  Only a
 * completion reads on, to look for the object the upload may have become.
 * GCS is a stand-in that holds nothing.
 */
public final class GCloudMissingUploadTest {
    private HttpServer server;

    @BeforeEach
    public void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress(
                InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", GCloudMissingUploadTest::handle);
        server.start();
    }

    @AfterEach
    public void tearDown() {
        server.stop(0);
    }

    @Test
    public void testListPartsOfAMissingUpload() {
        var mpu = new MultipartUpload(UploadNames.newUploadId("key"),
                CreateMultipartUploadRequest.builder()
                        .bucket("bucket").key("key").build());
        try (BlobStore blobStore = store()) {
            assertThatThrownBy(() -> blobStore.listParts(mpu,
                    ListPartsRequest.builder().bucket("bucket").key("key")
                            .uploadId(mpu.id()).build()))
                    .isInstanceOfSatisfying(S3Exception.class, e -> {
                        assertThat(e.statusCode()).isEqualTo(404);
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("NoSuchUpload");
                    });
            // a completion is left to look for the finished object
            assertThat(blobStore.listMultipartUploadForCompletion(mpu)
                    .parts()).isEmpty();
        }
    }

    private BlobStore store() {
        return new GCloudBlobStore(Suppliers.ofInstance(
                new Credentials("project", /*credential=*/ "")),
                "http://127.0.0.1:" + server.getAddress().getPort());
    }

    /** No object is there to get, and a listing has no items. */
    private static void handle(HttpExchange exchange) throws IOException {
        try (var in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
        boolean listing = exchange.getRequestURI().getPath().endsWith("/o");
        byte[] body = (listing ? "{\"kind\":\"storage#objects\"}" :
                "{\"error\":{\"code\":404,\"message\":\"No such object\"," +
                "\"errors\":[{\"reason\":\"notFound\"}]}}")
                .getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type",
                "application/json");
        exchange.sendResponseHeaders(listing ? 200 : 404, body.length);
        try (var out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
