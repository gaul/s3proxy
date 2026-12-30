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

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import com.google.common.base.Suppliers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.gaul.s3proxy.S3Proxy;
import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * An anonymous read of an object on S3 is judged by the store, which finds
 * the object, reads its ACL and then its bytes pinned to it.  The frontend
 * asked for the same ACL first, a fourth request to the service for every
 * anonymous GET and HEAD.  Refusing a private object still costs what
 * refusing a missing one does, so the time taken tells them no more apart
 * than the status does.
 */
public final class AwsS3SdkAnonymousReadTest {
    private static final String ALL_USERS_READ =
            "<Grant><Grantee xmlns:xsi=" +
            "\"http://www.w3.org/2001/XMLSchema-instance\"" +
            " xsi:type=\"Group\"><URI>" +
            "http://acs.amazonaws.com/groups/global/AllUsers" +
            "</URI></Grantee><Permission>READ</Permission></Grant>";
    private static final byte[] BODY =
            "hello".getBytes(StandardCharsets.UTF_8);

    private final HttpClient httpClient = HttpClient.newHttpClient();
    /** The requests the service was sent, in order. */
    private final List<String> requests = new CopyOnWriteArrayList<>();
    private HttpServer server;
    private BlobStore blobStore;
    private S3Proxy s3Proxy;
    private String baseUri;

    @BeforeEach
    public void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress(
                InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", this::handle);
        server.start();
        blobStore = new AwsS3SdkBlobStore(
                Suppliers.ofInstance(new Credentials("identity",
                        "credential")),
                "http://127.0.0.1:" + server.getAddress().getPort(),
                "us-east-1", /*conditionalWrites=*/ "native",
                /*chunkedEncodingEnabled=*/ "true",
                /*stripETagQuotes=*/ "false");
        s3Proxy = S3Proxy.builder()
                .stopTimeout(0)
                .blobStore(blobStore)
                .awsAuthentication(AuthenticationType.AWS_V2_OR_V4,
                        "identity", "credential")
                .endpoint(URI.create("http://127.0.0.1:0"))
                .build();
        s3Proxy.start();
        while (!s3Proxy.getState().equals("STARTED")) {
            Thread.sleep(10);
        }
        baseUri = "http://127.0.0.1:" + s3Proxy.getPort() + "/bucket/";
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
        if (blobStore != null) {
            blobStore.close();
        }
        server.stop(0);
    }

    @Test
    public void testPublicGetAsksForTheAclOnce() throws Exception {
        HttpResponse<String> response = send("GET", "public");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("hello");
        assertThat(requests).containsExactly(
                "HEAD /bucket/public",
                "GET /bucket/public?acl",
                "GET /bucket/public");
    }

    @Test
    public void testPublicHeadAsksForTheAclOnce() throws Exception {
        assertThat(send("HEAD", "public").statusCode()).isEqualTo(200);
        assertThat(requests).containsExactly(
                "HEAD /bucket/public",
                "GET /bucket/public?acl",
                "HEAD /bucket/public");
    }

    @Test
    public void testPrivateAndMissingCostTheSame() throws Exception {
        for (String method : new String[] {"GET", "HEAD"}) {
            requests.clear();
            assertThat(send(method, "private").statusCode()).as(method)
                    .isEqualTo(403);
            assertThat(requests).as(method).containsExactly(
                    "HEAD /bucket/private",
                    "GET /bucket/private?acl");

            requests.clear();
            assertThat(send(method, "missing").statusCode()).as(method)
                    .isEqualTo(403);
            assertThat(requests).as(method).containsExactly(
                    "HEAD /bucket/missing",
                    "GET /bucket?acl");
        }
        assertThat(send("GET", "missing").body())
                .contains("<Code>AccessDenied</Code>");
    }

    private HttpResponse<String> send(String method, String key)
            throws Exception {
        return httpClient.send(HttpRequest.newBuilder(URI.create(baseUri + key))
                        .method(method, HttpRequest.BodyPublishers.noBody())
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (var in = exchange.getRequestBody()) {
            in.readAllBytes();
        }
        String method = exchange.getRequestMethod();
        String path = exchange.getRequestURI().getPath();
        String query = exchange.getRequestURI().getQuery();
        boolean acl = query != null && query.contains("acl");
        requests.add(method + " " + path + (acl ? "?acl" : ""));
        var headers = exchange.getResponseHeaders();
        if (acl) {
            byte[] body = aclPolicy(path.equals("/bucket/public") ?
                    ALL_USERS_READ : "");
            headers.set("Content-Type", "application/xml");
            exchange.sendResponseHeaders(200, body.length);
            try (var out = exchange.getResponseBody()) {
                out.write(body);
            }
            return;
        }
        if (path.equals("/bucket/missing")) {
            byte[] body = method.equals("HEAD") ? new byte[0] :
                    ("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error>" +
                    "<Code>NoSuchKey</Code><Message>none</Message></Error>")
                    .getBytes(StandardCharsets.UTF_8);
            headers.set("Content-Type", "application/xml");
            exchange.sendResponseHeaders(404,
                    body.length == 0 ? -1 : body.length);
            try (var out = exchange.getResponseBody()) {
                out.write(body);
            }
            return;
        }
        headers.set("ETag", "\"5d41402abc4b2a76b9719d911017c592\"");
        headers.set("Content-Type", "text/plain");
        headers.set("Last-Modified", "Sat, 28 Nov 2026 00:00:00 GMT");
        if (method.equals("HEAD")) {
            headers.set("Content-Length", Integer.toString(BODY.length));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
            return;
        }
        exchange.sendResponseHeaders(200, BODY.length);
        try (var out = exchange.getResponseBody()) {
            out.write(BODY);
        }
    }

    private static byte[] aclPolicy(String grants) {
        return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                "<AccessControlPolicy" +
                " xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">" +
                "<Owner><ID>owner</ID></Owner><AccessControlList>" +
                "<Grant><Grantee xmlns:xsi=" +
                "\"http://www.w3.org/2001/XMLSchema-instance\"" +
                " xsi:type=\"CanonicalUser\"><ID>owner</ID></Grantee>" +
                "<Permission>FULL_CONTROL</Permission></Grant>" +
                grants + "</AccessControlList></AccessControlPolicy>")
                .getBytes(StandardCharsets.UTF_8);
    }
}
