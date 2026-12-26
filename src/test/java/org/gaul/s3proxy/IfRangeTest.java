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

package org.gaul.s3proxy;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;

import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * If-Range asks for a part of an object only while it is the one the caller
 * already has some of.  It was ignored, so that a download resumed after an
 * overwrite was sent the rest of another object with a 206.  Every answer
 * expected here is the one S3 gave to the same request.
 */
public final class IfRangeTest {
    private static final String CONTENT = "0123456789";

    private S3Proxy s3Proxy;
    private URI uri;
    private final HttpClient httpClient = HttpClient.newHttpClient();

    @BeforeEach
    public void setUp() throws Exception {
        BlobStore blobStore = TestUtils.createTransientBlobStore();
        blobStore.createContainer("bucket");
        s3Proxy = S3Proxy.builder()
                .stopTimeout(0)
                .blobStore(blobStore)
                .awsAuthentication(AuthenticationType.NONE, null, null)
                .endpoint(URI.create("http://127.0.0.1:0"))
                .build();
        s3Proxy.start();
        while (!s3Proxy.getState().equals("STARTED")) {
            Thread.sleep(10);
        }
        uri = URI.create("http://127.0.0.1:" + s3Proxy.getPort() +
                "/bucket/key");
        assertThat(httpClient.send(HttpRequest.newBuilder(uri)
                .PUT(HttpRequest.BodyPublishers.ofString(CONTENT)).build(),
                HttpResponse.BodyHandlers.ofString()).statusCode())
                .isEqualTo(200);
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
    }

    @Test
    public void testETag() throws Exception {
        String eTag = header("ETag");
        for (String same : List.of(eTag, "W/" + eTag)) {
            assertPart(get("bytes=0-1", same));
        }
        for (String other : List.of("\"0123\"", "W/\"0123\"",
                eTag.replace("\"", ""), "*", "neither")) {
            assertWhole(get("bytes=0-1", other));
        }
    }

    @Test
    public void testDate() throws Exception {
        String lastModified = header("Last-Modified");
        assertPart(get("bytes=0-1", lastModified));
        assertPart(get("bytes=0-1", plusSeconds(lastModified, 1)));
        assertWhole(get("bytes=0-1", plusSeconds(lastModified, -86400)));
    }

    /** A range only the caller's own object could have answered. */
    @Test
    public void testRangePastTheEnd() throws Exception {
        HttpResponse<String> response = get("bytes=50-60", header("ETag"));
        assertThat(response.statusCode()).isEqualTo(416);
        assertThat(response.body()).contains("InvalidRange");

        assertWhole(get("bytes=50-60", "\"0123\""));
    }

    private static void assertPart(HttpResponse<String> response) {
        assertThat(response.statusCode()).isEqualTo(206);
        assertThat(response.headers().firstValue("Content-Range"))
                .hasValue("bytes 0-1/10");
        assertThat(response.body()).isEqualTo("01");
    }

    private static void assertWhole(HttpResponse<String> response) {
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("Content-Range")).isEmpty();
        assertThat(response.body()).isEqualTo(CONTENT);
    }

    private static String plusSeconds(String httpDate, long seconds) {
        var format = DateTimeFormatter.RFC_1123_DATE_TIME;
        return format.format(Instant.from(format.parse(httpDate))
                .plusSeconds(seconds).atZone(ZoneOffset.UTC));
    }

    private String header(String name) throws Exception {
        return httpClient.send(HttpRequest.newBuilder(uri)
                .method("HEAD", HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.discarding()).headers()
                .firstValue(name).orElseThrow();
    }

    private HttpResponse<String> get(String range, String ifRange)
            throws Exception {
        return httpClient.send(HttpRequest.newBuilder(uri)
                .header("Range", range).header("If-Range", ifRange)
                .GET().build(), HttpResponse.BodyHandlers.ofString());
    }
}
