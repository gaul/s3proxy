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
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import com.azure.core.http.HttpHeaderName;
import com.azure.core.http.HttpHeaders;
import com.azure.storage.common.StorageSharedKeyCredential;
import com.google.common.base.Supplier;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * An account key does not expire, but it is rotated, and a deployment that
 * rotates it hands the store a supplier.  These check which key signed each
 * request, by signing what the server received with each key in turn, rather
 * than what the service answers -- which is refused here on purpose.
 */
public final class AzureSharedKeyCredentialTest {
    private static final String ACCOUNT = "devstoreaccount1";
    private static final String OLD_KEY = key("old");
    private static final String NEW_KEY = key("new");

    /** Which key signed each request: OLD_KEY, NEW_KEY or "neither". */
    private final List<String> signers =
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

    /** A rotated key signs the next request, the store unchanged. */
    @Test
    public void testRotatedKeySignsTheNextRequest() {
        var key = new AtomicReference<>(OLD_KEY);
        Supplier<Credentials> creds = () -> new Credentials(ACCOUNT,
                key.get());

        try (BlobStore blobStore = store(creds)) {
            listRefusedByTheServer(blobStore);
            key.set(NEW_KEY);
            listRefusedByTheServer(blobStore);
        }

        assertThat(signers).containsExactly(OLD_KEY, NEW_KEY);
    }

    /** A supplier that names no key leaves the last one signing. */
    @Test
    public void testEmptyKeyKeepsTheLastOne() {
        var key = new AtomicReference<>(OLD_KEY);
        Supplier<Credentials> creds = () -> new Credentials(ACCOUNT,
                key.get());

        try (BlobStore blobStore = store(creds)) {
            key.set("");
            listRefusedByTheServer(blobStore);
        }

        assertThat(signers).containsExactly(OLD_KEY);
    }

    /**
     * Lists once, expecting the refusal the handler answers with: the
     * request is made for the sake of the signature it carries.
     */
    private static void listRefusedByTheServer(BlobStore blobStore) {
        assertThat(catchThrowable(blobStore::list)).isNotNull();
    }

    private BlobStore store(Supplier<Credentials> creds) {
        return new AzureBlobStore(creds, "http://127.0.0.1:" +
                server.getAddress().getPort() + "/" + ACCOUNT);
    }

    private static String key(String name) {
        return Base64.getEncoder().encodeToString(
                ("account key " + name).getBytes(StandardCharsets.UTF_8));
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (var in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
        var url = URI.create("http://127.0.0.1:" +
                server.getAddress().getPort() +
                exchange.getRequestURI().getRawPath() +
                (exchange.getRequestURI().getRawQuery() == null ? "" :
                        "?" + exchange.getRequestURI().getRawQuery()))
                .toURL();
        var headers = new HttpHeaders();
        for (Map.Entry<String, List<String>> entry :
                exchange.getRequestHeaders().entrySet()) {
            headers.set(HttpHeaderName.fromString(entry.getKey()),
                    entry.getValue());
        }
        // Java 27's HTTP client sends no Content-Length with an empty GET,
        // where 25's sends 0.  Both sign as an empty field, but the SDK's
        // signer spells a missing one "null".
        if (headers.getValue(HttpHeaderName.CONTENT_LENGTH) == null) {
            headers.set(HttpHeaderName.CONTENT_LENGTH, "0");
        }
        String authorization = exchange.getRequestHeaders().getFirst(
                "Authorization");
        String signer = "neither";
        for (String candidate : List.of(OLD_KEY, NEW_KEY)) {
            if (new StorageSharedKeyCredential(ACCOUNT, candidate)
                    .generateAuthorizationHeader(url,
                            exchange.getRequestMethod(), headers,
                            /*logStringToSign=*/ false)
                    .equals(authorization)) {
                signer = candidate;
            }
        }
        signers.add(signer);

        byte[] body = ("<?xml version=\"1.0\" encoding=\"utf-8\"?><Error>" +
                "<Code>AuthenticationFailed</Code><Message>signature seen" +
                "</Message></Error>").getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("x-ms-error-code",
                "AuthenticationFailed");
        exchange.sendResponseHeaders(403, body.length);
        try (var out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
