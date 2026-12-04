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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import com.google.common.base.Splitter;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
import software.amazon.awssdk.services.s3.model.S3Exception;

public final class AzureVersionListingTest {
    private static final int VERSIONS = 24;

    private final AtomicInteger listed = new AtomicInteger();
    private final AtomicBoolean denyList = new AtomicBoolean();
    private final AtomicBoolean includeDeleteMarker = new AtomicBoolean();
    private HttpServer server;

    @BeforeEach
    public void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress(
                InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", this::handleList);
        server.start();
    }

    @AfterEach
    public void tearDown() {
        server.stop(0);
    }

    @Test
    public void testPagesThroughOneKeyWithoutRereadingItsHistory() {
        try (BlobStore store = store()) {
            var request = ListObjectVersionsRequest.builder()
                    .bucket("container").maxKeys(4);
            var sizes = new ArrayList<Long>();
            for (int pageNumber = 0;
                    pageNumber <= VERSIONS / 4; ++pageNumber) {
                var page = store.listVersions(request.build());
                page.versions().forEach(version -> {
                    sizes.add(version.size());
                    assertThat(version.isLatest()).isEqualTo(
                            version.size() >= VERSIONS);
                });
                if (!page.isTruncated()) {
                    break;
                }
                var last = page.versions().get(page.versions().size() - 1);
                assertThat(page.nextKeyMarker()).isEqualTo(last.key());
                assertThat(page.nextVersionIdMarker())
                        .isEqualTo(last.versionId());
                request.keyMarker(last.key()).versionIdMarker(last.versionId());
            }
            var expected = new ArrayList<>(IntStream.range(0, VERSIONS)
                    .mapToObj(i -> (long) (VERSIONS - i)).toList());
            expected.add(VERSIONS + 1L);
            assertThat(sizes).containsExactlyElementsOf(expected);
            // Initial scan, cached pages, and scans across the key boundary.
            assertThat(listed.get()).isLessThanOrEqualTo(3 * VERSIONS + 7);
        }
    }

    @Test
    public void testColdResumeStopsAfterFindingTheMarker() {
        try (BlobStore firstStore = store(); BlobStore secondStore = store()) {
            var request = ListObjectVersionsRequest.builder()
                    .bucket("container").maxKeys(13);
            var first = firstStore.listVersions(request.build());
            listed.set(0);
            var resumed = secondStore.listVersions(request.maxKeys(4)
                    .keyMarker(first.nextKeyMarker())
                    .versionIdMarker(first.nextVersionIdMarker()).build());
            assertThat(resumed.versions()).extracting(ObjectVersion::size)
                    .containsExactly(11L, 10L, 9L, 8L);
            assertThat(resumed.versions()).noneMatch(ObjectVersion::isLatest);
            assertThat(resumed.isTruncated()).isTrue();
            assertThat(listed.get()).isLessThanOrEqualTo(13);
        }
    }

    @Test
    public void testResumedPageStillRequiresAzureListPermission() {
        includeDeleteMarker.set(true);
        try (BlobStore store = store()) {
            var request = ListObjectVersionsRequest.builder()
                    .bucket("container").maxKeys(4);
            var first = store.listVersions(request.build());
            request.keyMarker(first.nextKeyMarker())
                    .versionIdMarker(first.nextVersionIdMarker());
            listed.set(0);
            var resumed = store.listVersions(request.build());
            assertThat(resumed.versions()).extracting(ObjectVersion::size)
                    .containsExactly(20L, 19L, 17L);
            assertThat(resumed.deleteMarkers()).singleElement().satisfies(
                    marker -> {
                        assertThat(marker.versionId()).isEqualTo(
                                "2026-01-01T00:00:18.0000000Z");
                        assertThat(marker.isLatest()).isFalse();
                    });
            assertThat(listed.get()).isEqualTo(1);

            denyList.set(true);
            assertThatThrownBy(() -> store.listVersions(request.build()))
                    .isInstanceOfSatisfying(S3Exception.class, exception ->
                            assertThat(exception.statusCode()).isEqualTo(403));
        }
    }

    private BlobStore store() {
        return new AzureBlobStore(
                () -> new Credentials("", "", "sv=2026-02-06&sig=fake"),
                "http://127.0.0.1:" + server.getAddress().getPort() +
                        "/account",
                /*eTagMode=*/ "opaque", /*auth=*/ null, /*versioning=*/ true);
    }

    /** List Blobs returns versions oldest first and splits a key across pages. */
    private void handleList(HttpExchange exchange) throws IOException {
        var query = new HashMap<String, String>();
        for (String parameter : Splitter.on('&').split(
                exchange.getRequestURI().getRawQuery())) {
            var pair = Splitter.on('=').limit(2).splitToList(parameter);
            query.put(pair.get(0), URLDecoder.decode(pair.get(1),
                    StandardCharsets.UTF_8));
        }
        var headers = exchange.getResponseHeaders();
        headers.set("Content-Type", "application/xml");
        headers.set("x-ms-version", "2026-02-06");
        if (denyList.get()) {
            headers.set("x-ms-error-code", "AuthorizationFailure");
            send(exchange, 403, "<Error><Code>AuthorizationFailure</Code>" +
                    "<Message>Denied</Message></Error>");
            return;
        }
        send(exchange, 200, listing(query));
    }

    private String listing(Map<String, String> query) {
        String marker = query.getOrDefault("marker", "");
        int start = marker.isEmpty() ? 1 : Integer.parseInt(marker);
        if ("next".equals(query.get("startFrom"))) {
            start = VERSIONS + 1;
        }
        int limit = Math.min(8,
                Integer.parseInt(query.getOrDefault("maxresults", "5000")));
        int end = Math.min(start + limit, VERSIONS + 2);
        var entries = new StringBuilder();
        for (int i = start; i < end; ++i) {
            String metadata = includeDeleteMarker.get() && i == 18 ?
                    "<Metadata><s3proxy_delete_marker>true" +
                            "</s3proxy_delete_marker></Metadata>" : "";
            entries.append("""
                    <Blob><Name>%s</Name>
                    <VersionId>2026-01-01T00:00:%02d.0000000Z</VersionId>
                    <IsCurrentVersion>%s</IsCurrentVersion>
                    %s
                    <Properties>
                    <Last-Modified>Thu, 01 Jan 2026 00:00:00 GMT</Last-Modified>
                    <Etag>0x1</Etag><Content-Length>%d</Content-Length>
                    <BlobType>BlockBlob</BlobType></Properties></Blob>
                    """.formatted(i <= VERSIONS ? "key" : "next", i,
                            i >= VERSIONS, metadata, i));
        }
        listed.addAndGet(end - start);
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
                "<EnumerationResults ContainerName=\"container\"><Blobs>" +
                entries + "</Blobs><NextMarker>" +
                (end <= VERSIONS + 1 ? Integer.toString(end) : "") +
                "</NextMarker></EnumerationResults>";
    }

    private static void send(HttpExchange exchange, int status, String text)
            throws IOException {
        byte[] body = text.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, body.length);
        try (var out = exchange.getResponseBody()) {
            out.write(body);
        }
    }
}
