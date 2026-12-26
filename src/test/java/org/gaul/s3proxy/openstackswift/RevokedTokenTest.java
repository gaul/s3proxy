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
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

/**
 * A token may stop working before it said it would: revoked, or lost with the
 * cache tempauth keeps them in.  Every request then failed until the time it
 * had named.  A stand-in issues a new token at each authentication, by
 * tempauth or by Keystone, and takes only the last.
 */
public final class RevokedTokenTest {
    private static final String ACCOUNT = "/v1/AUTH_account";

    private final Map<String, String> objects = new ConcurrentHashMap<>();
    private final AtomicInteger tokens = new AtomicInteger();
    private final AtomicInteger refusals = new AtomicInteger();
    private volatile boolean refuseAll;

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
    public void testRequestIsRepeatedWithANewToken() {
        for (String auth : List.of("/auth/v1.0", "/v3")) {
            try (BlobStore blobStore = store(auth)) {
                objects.put("key", "content");
                assertThat(blobStore.blobExists("bucket", "key")).isTrue();

                revoke();
                assertThat(blobStore.blobExists("bucket", "key"))
                        .as(auth).isTrue();
                revoke();
                assertThat(blobStore.list("bucket").contents())
                        .as(auth).hasSize(1);
                revoke();
                assertThat(blobStore.blobMetadata("bucket", "key")
                        .contentLength()).as(auth).isEqualTo(7);
                revoke();
                assertThat(blobStore.containerExists("bucket"))
                        .as(auth).isTrue();

                // and the new token is kept
                int issued = tokens.get();
                int refused = refusals.get();
                assertThat(blobStore.blobExists("bucket", "key")).isTrue();
                assertThat(blobStore.list("bucket").contents()).hasSize(1);
                assertThat(tokens.get()).as(auth).isEqualTo(issued);
                assertThat(refusals.get()).as(auth).isEqualTo(refused);
            }
        }
    }

    /**
     * The body has been read by the time the token is refused.  Repeated
     * without it, as openstack4j did with a Keystone token, the write stored
     * an empty object and answered success.
     */
    @Test
    public void testWriteIsNotRepeatedWithoutItsBody() {
        for (String auth : List.of("/auth/v1.0", "/v3")) {
            objects.clear();
            try (BlobStore blobStore = store(auth)) {
                assertThat(blobStore.containerExists("bucket")).isTrue();

                revoke();
                assertThatThrownBy(() -> put(blobStore))
                        .as(auth)
                        .isInstanceOfSatisfying(AwsServiceException.class,
                                e -> {
                                    assertThat(e.statusCode())
                                            .isEqualTo(503);
                                    assertThat(S3Exceptions.errorCode(e))
                                            .isEqualTo("ServiceUnavailable");
                                });
                assertThat(objects).as(auth).isEmpty();

                // which tells the client to try again
                put(blobStore);
                assertThat(objects).as(auth).containsEntry("key", "content");
            }
        }
    }

    /** A new token refused as well is not asked for without end. */
    @Test
    public void testNewTokenRefusedToo() {
        refuseAll = true;
        try (BlobStore blobStore = store("/auth/v1.0")) {
            assertThatThrownBy(() -> blobStore.blobExists("bucket", "key"))
                    .isInstanceOfSatisfying(AwsServiceException.class,
                            e -> assertThat(e.statusCode()).isEqualTo(403));
        }
        assertThat(refusals.get()).isEqualTo(2);
    }

    /** Stops the last token working; its expiry stays a day away. */
    private void revoke() {
        tokens.incrementAndGet();
    }

    private static void put(BlobStore blobStore) {
        blobStore.putBlob(PutObjectRequest.builder()
                .bucket("bucket").key("key").contentLength(7L).build(),
                new ByteArrayInputStream("content".getBytes(
                        StandardCharsets.UTF_8)));
    }

    private BlobStore store(String auth) {
        return new OpenStackSwiftBlobStore(
                Suppliers.ofInstance(new Credentials("user", "key")),
                endpoint() + auth, "account", "Default", "Default",
                /*region=*/ "");
    }

    private String endpoint() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private void handle(HttpExchange exchange) throws IOException {
        byte[] body = exchange.getRequestBody().readAllBytes();
        String path = exchange.getRequestURI().getPath();
        var headers = exchange.getResponseHeaders();
        headers.set("Content-Type", "application/json");
        if (path.equals("/auth/v1.0")) {
            headers.set("X-Auth-Token", "token" + tokens.incrementAndGet());
            headers.set("X-Auth-Token-Expires", "86400");
            headers.set("X-Storage-Url", endpoint() + ACCOUNT);
            respond(exchange, 200, "");
        } else if (path.equals("/v3/auth/tokens")) {
            headers.set("X-Subject-Token",
                    "token" + tokens.incrementAndGet());
            respond(exchange, 201, """
                    {"token": {"issued_at": "2026-01-01T00:00:00.000000Z",
                     "expires_at": "2099-01-01T00:00:00.000000Z",
                     "project": {"id": "p", "name": "account",
                      "domain": {"id": "default", "name": "Default"}},
                     "catalog": [{"id": "swift", "name": "swift",
                      "type": "object-store", "endpoints": [{"id": "swift",
                       "interface": "public", "region": "RegionOne",
                       "region_id": "RegionOne", "url": "%s"}]}]}}
                    """.formatted(endpoint() + ACCOUNT));
        } else if (refuseAll || !("token" + tokens.get()).equals(
                exchange.getRequestHeaders().getFirst("X-Auth-Token"))) {
            refusals.incrementAndGet();
            respond(exchange, 401, "");
        } else if (path.equals(ACCOUNT + "/bucket")) {
            headers.set("X-Container-Object-Count", "1");
            respond(exchange, 200, "[{\"name\": \"key\", \"bytes\": 7," +
                    " \"hash\": \"etag\", \"content_type\": \"text/plain\"," +
                    " \"last_modified\": \"2026-01-01T00:00:00.000000\"}]");
        } else {
            String key = path.substring((ACCOUNT + "/bucket/").length());
            headers.set("ETag", "etag");
            if (exchange.getRequestMethod().equals("PUT")) {
                objects.put(key, new String(body, StandardCharsets.UTF_8));
                respond(exchange, 201, "");
            } else {
                String content = objects.get(key);
                respond(exchange, content == null ? 404 : 200,
                        content == null ? "" : content);
            }
        }
    }

    private static void respond(HttpExchange exchange, int status,
            String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        if (exchange.getRequestMethod().equals("HEAD")) {
            exchange.getResponseHeaders().set("Content-Length",
                    Integer.toString(bytes.length));
            exchange.sendResponseHeaders(status, -1);
        } else {
            exchange.sendResponseHeaders(status,
                    bytes.length == 0 ? -1 : bytes.length);
            if (bytes.length > 0) {
                exchange.getResponseBody().write(bytes);
            }
        }
        exchange.close();
    }
}
