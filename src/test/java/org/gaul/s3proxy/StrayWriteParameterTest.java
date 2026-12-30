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

import com.google.common.io.ByteSource;

import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.BucketCannedACL;

/**
 * A PUT naming a parameter of another operation is refused rather than done
 * as the PutObject or CopyObject left once the parameter is ignored: a client
 * that lost the uploadId of a part replaced the finished object with it.  The
 * answers are those measured on S3.
 */
public final class StrayWriteParameterTest {
    private static final String CONTAINER = "container";

    private final HttpClient httpClient = HttpClient.newHttpClient();
    private BlobStore blobStore;
    private S3Proxy s3Proxy;

    @BeforeEach
    public void setUp() throws Exception {
        blobStore = TestUtils.createTransientBlobStore();
        blobStore.createContainer(CONTAINER);
        for (String key : List.of("key", "source")) {
            TestUtils.putBlob(blobStore, CONTAINER, key, ByteSource.wrap(
                    key.getBytes(StandardCharsets.UTF_8)));
        }
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
    }

    @Test
    public void testPutObject() throws Exception {
        start(AuthenticationType.NONE);
        assertStrayParametersRefused();
    }

    @Test
    public void testCopyObject() throws Exception {
        start(AuthenticationType.NONE);
        assertStrayParametersRefused("x-amz-copy-source",
                "/" + CONTAINER + "/source");
    }

    /** An unsigned write to a public bucket is dispatched on its own. */
    @Test
    public void testAnonymousPutObject() throws Exception {
        blobStore.setContainerAccess(CONTAINER,
                BucketCannedACL.PUBLIC_READ_WRITE);
        start(AuthenticationType.AWS_V2_OR_V4);
        assertStrayParametersRefused();
    }

    /** The operations that take a version ID still do. */
    @Test
    public void testAclTakesAVersionId() throws Exception {
        start(AuthenticationType.NONE);
        assertThat(put("acl&versionId=null", "x-amz-acl", "private").body())
                .doesNotContain("does not accept a version-id");
    }

    private void assertStrayParametersRefused(String... headers)
            throws Exception {
        for (String query : List.of("partNumber=1", "versionId=null",
                "partNumber=1&uploadId=unknown&versionId=null")) {
            HttpResponse<String> response = put(query, headers);

            assertThat(response.statusCode()).as(query).isEqualTo(400);
            assertThat(response.body()).as(query)
                    .contains("<Code>InvalidArgument</Code>");
            try (var blob = blobStore.getBlob(CONTAINER, "key")) {
                assertThat(blob.readAllBytes()).as(query).isEqualTo(
                        "key".getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    private HttpResponse<String> put(String query, String... headers)
            throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" +
                s3Proxy.getPort() + "/" + CONTAINER + "/key?" + query))
                .PUT(headers.length == 0 ?
                        HttpRequest.BodyPublishers.ofString("part") :
                        HttpRequest.BodyPublishers.noBody());
        if (headers.length > 0) {
            request.headers(headers);
        }
        return httpClient.send(request.build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private void start(AuthenticationType authentication) throws Exception {
        s3Proxy = S3Proxy.builder()
                .stopTimeout(0)
                .blobStore(blobStore)
                .awsAuthentication(authentication, "identity", "credential")
                .endpoint(URI.create("http://127.0.0.1:0"))
                .build();
        s3Proxy.start();
        while (!s3Proxy.getState().equals("STARTED")) {
            Thread.sleep(10);
        }
    }
}
