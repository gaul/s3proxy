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
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;

/**
 * An x-amz- header the proxy does not know asks for something it will not
 * do, and a signed request carrying one is refused.  An unsigned one was
 * answered success without it, so that an append to an object in a
 * public-write bucket replaced the object.
 */
public final class AnonymousUnknownHeaderTest {
    private static final String CONTAINER = "public-container";

    private final BlobStore blobStore = TestUtils.createTransientBlobStore();
    private final HttpClient httpClient = HttpClient.newHttpClient();
    private S3Proxy s3Proxy;

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
    }

    @Test
    public void testUnknownHeaderIsRefused() throws Exception {
        start(/*ignoreUnknownHeaders=*/ false);
        assertThat(send("PUT", "first").statusCode()).isEqualTo(200);

        for (String header : List.of("x-amz-write-offset-bytes",
                "x-amz-grant-read", "X-Amz-Website-Redirect-Location")) {
            HttpResponse<String> response = send("PUT", "second", header, "5");
            assertThat(response.statusCode()).as(header).isEqualTo(501);
            assertThat(response.body()).as(header).contains("NotImplemented");
        }
        assertThat(read()).isEqualTo("first");
    }

    /** What the proxy knows, and what names no feature, is still taken. */
    @Test
    public void testKnownHeadersAreTaken() throws Exception {
        start(/*ignoreUnknownHeaders=*/ false);
        assertThat(send("PUT", "first", "x-amz-meta-color", "blue",
                "x-amz-user-agent", "aws-sdk-js", "x-other", "1")
                .statusCode()).isEqualTo(200);
        blobStore.setBlobAccess(CONTAINER, "key",
                ObjectCannedACL.PUBLIC_READ);
        assertThat(send("GET", "", "x-amz-user-agent", "aws-sdk-js").body())
                .isEqualTo("first");
    }

    @Test
    public void testUnknownHeaderIsIgnoredWhereAsked() throws Exception {
        start(/*ignoreUnknownHeaders=*/ true);
        assertThat(send("PUT", "first", "x-amz-grant-read", "5")
                .statusCode()).isEqualTo(200);
        assertThat(read()).isEqualTo("first");
    }

    private void start(boolean ignoreUnknownHeaders) throws Exception {
        blobStore.createContainer(CONTAINER);
        blobStore.setContainerAccess(CONTAINER,
                BucketCannedACL.PUBLIC_READ_WRITE);
        s3Proxy = S3Proxy.builder()
                .stopTimeout(0)
                .blobStore(blobStore)
                .awsAuthentication(AuthenticationType.AWS_V2_OR_V4,
                        "identity", "credential")
                .ignoreUnknownHeaders(ignoreUnknownHeaders)
                .endpoint(URI.create("http://127.0.0.1:0"))
                .build();
        s3Proxy.start();
        while (!s3Proxy.getState().equals("STARTED")) {
            Thread.sleep(10);
        }
    }

    private String read() throws Exception {
        try (var content = blobStore.getBlob(CONTAINER, "key")) {
            return new String(content.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private HttpResponse<String> send(String method, String body,
            String... headers) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" +
                        s3Proxy.getPort() + "/" + CONTAINER + "/key"))
                .method(method, HttpRequest.BodyPublishers.ofString(body));
        if (headers.length > 0) {
            builder.headers(headers);
        }
        return httpClient.send(builder.build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
