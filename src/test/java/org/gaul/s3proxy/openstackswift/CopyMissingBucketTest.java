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

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;

import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.NoSuchBucketException;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;

/**
 * Swift answers a copy 404 whether its source, the source's container or the
 * destination's is missing.  All of them were reported as the source.
 */
public final class CopyMissingBucketTest {
    private static final String ACCOUNT = "/v1/AUTH_account";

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
    public void testMissing() {
        try (BlobStore blobStore = new OpenStackSwiftBlobStore(
                Suppliers.ofInstance(new Credentials("account:user", "key")),
                endpoint() + "/auth/v1.0", "account", "Default", "Default",
                /*region=*/ "")) {
            for (String ifMatch : new String[] {null, "\"etag\""}) {
                assertNoSuchBucket(blobStore, "bucket", "missing", ifMatch);
                assertNoSuchBucket(blobStore, "missing", "bucket", ifMatch);
                assertThatThrownBy(() -> blobStore.copyBlob(
                        copy("bucket", "bucket", ifMatch)))
                        .isInstanceOf(NoSuchKeyException.class);
            }
        }
    }

    private static void assertNoSuchBucket(BlobStore blobStore, String from,
            String to, String ifMatch) {
        assertThatThrownBy(() -> blobStore.copyBlob(copy(from, to, ifMatch)))
                .isInstanceOfSatisfying(NoSuchBucketException.class,
                        e -> assertThat(e.getMessage()).contains("missing"));
    }

    private static CopyObjectRequest copy(String from, String to,
            String ifMatch) {
        return CopyObjectRequest.builder()
                .sourceBucket(from).sourceKey("source")
                .destinationBucket(to).destinationKey("copy")
                .copySourceIfMatch(ifMatch)
                .build();
    }

    private String endpoint() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    /** Answers tempauth, and has one container with nothing in it. */
    private void handle(HttpExchange exchange) throws IOException {
        var headers = exchange.getResponseHeaders();
        String path = exchange.getRequestURI().getPath();
        if (path.equals("/auth/v1.0")) {
            headers.set("X-Auth-Token", "token");
            headers.set("X-Storage-Url", endpoint() + ACCOUNT);
            exchange.sendResponseHeaders(200, -1);
        } else {
            exchange.sendResponseHeaders(
                    path.equals(ACCOUNT + "/bucket") ? 204 : 404, -1);
        }
        exchange.close();
    }
}
