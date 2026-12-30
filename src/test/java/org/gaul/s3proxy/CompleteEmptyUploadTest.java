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

import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Completing an upload that no part was sent to answered NoSuchUpload, though
 * it is there and stays open.  Each answer expected here is S3's.
 */
public final class CompleteEmptyUploadTest {
    private S3Proxy s3Proxy;
    private String uri;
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
        uri = "http://127.0.0.1:" + s3Proxy.getPort() + "/bucket/key";
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
    }

    @Test
    public void testOpenUpload() throws Exception {
        String uploadId = initiate("");
        // an upload of a key that begins with this one is another's
        initiate("2");
        String part = "<Part><PartNumber>1</PartNumber>" +
                "<ETag>\"d41d8cd98f00b204e9800998ecf8427e\"</ETag></Part>";
        assertRefused(uploadId, part, 400, "InvalidPart");
        assertRefused(uploadId, "", 400, "MalformedXML");

        // and neither closed it
        assertThat(httpClient.send(HttpRequest.newBuilder(URI.create(
                uri + "?uploadId=" + uploadId)).DELETE().build(),
                HttpResponse.BodyHandlers.ofString()).statusCode())
                .isEqualTo(204);
        assertRefused(uploadId, part, 404, "NoSuchUpload");
    }

    private void assertRefused(String uploadId, String parts, int status,
            String code) throws Exception {
        HttpResponse<String> response = post("?uploadId=" + uploadId,
                "<CompleteMultipartUpload>" + parts +
                "</CompleteMultipartUpload>");
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(response.body()).contains("<Code>" + code + "</Code>");
    }

    private String initiate(String suffix) throws Exception {
        String body = post(suffix + "?uploads", "").body();
        return body.substring(body.indexOf("<UploadId>") + 10,
                body.indexOf("</UploadId>"));
    }

    private HttpResponse<String> post(String query, String body)
            throws Exception {
        return httpClient.send(HttpRequest.newBuilder(
                URI.create(uri + query))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
