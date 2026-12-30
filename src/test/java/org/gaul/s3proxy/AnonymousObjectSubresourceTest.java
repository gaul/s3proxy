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
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;

import com.google.common.io.ByteSource;

import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.ObjectCannedACL;

/**
 * A public-read ACL grants the object and none of its subresources, so an
 * unsigned request for one is refused, whether the frontend asks for the
 * object's ACL first or leaves the store to judge the read by itself.
 */
public final class AnonymousObjectSubresourceTest {
    private static final String KEY = "object";
    private static final String CONTENT = "public content";

    private final HttpClient httpClient = HttpClient.newHttpClient();
    private BlobStore blobStore;
    private String containerName;

    @BeforeEach
    public void setUp() throws Exception {
        assumeTrue(!TestUtils.filesystemOnWindows());
        blobStore = TestUtils.createTestBlobStore();
        assumeTrue(blobStore.supportsBlobAccessControls());
        containerName = TestUtils.createRandomContainerName();
        blobStore.createContainer(containerName);
        TestUtils.allowAcls(blobStore, containerName);
        TestUtils.putBlob(blobStore, containerName, KEY, ByteSource.wrap(
                CONTENT.getBytes(StandardCharsets.UTF_8)));
        blobStore.setBlobAccess(containerName, KEY,
                ObjectCannedACL.PUBLIC_READ);
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (blobStore != null && containerName != null) {
            blobStore.removeBlob(containerName, KEY);
            blobStore.deleteContainer(containerName);
        }
    }

    @Test
    public void testSubresourcesAreRefused() throws Exception {
        for (boolean judges : new boolean[] {false, true}) {
            var store = new ForwardingBlobStore(blobStore) {
                @Override
                public boolean judgesPublicRead() {
                    return judges;
                }
            };
            S3Proxy s3Proxy = S3Proxy.builder()
                    .stopTimeout(0)
                    .blobStore(store)
                    .awsAuthentication(AuthenticationType.AWS_V2_OR_V4,
                            "identity", "credential")
                    .endpoint(URI.create("http://127.0.0.1:0"))
                    .build();
            s3Proxy.start();
            try {
                while (!s3Proxy.getState().equals("STARTED")) {
                    Thread.sleep(10);
                }
                HttpResponse<String> object = get(s3Proxy, "");
                assertThat(object.statusCode()).isEqualTo(200);
                assertThat(object.body()).isEqualTo(CONTENT);

                for (String query : List.of("?acl", "?attributes",
                        "?tagging", "?uploadId=upload")) {
                    HttpResponse<String> response = get(s3Proxy, query);
                    assertThat(response.statusCode())
                            .as("%s, store judges: %s", query, judges)
                            .isEqualTo(403);
                    assertThat(response.body())
                            .contains("<Code>AccessDenied</Code>");
                }
            } finally {
                s3Proxy.stop();
            }
        }
    }

    private HttpResponse<String> get(S3Proxy s3Proxy, String query)
            throws Exception {
        return httpClient.send(HttpRequest.newBuilder(URI.create(
                "http://127.0.0.1:" + s3Proxy.getPort() + "/" +
                containerName + "/" + KEY + query)).build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
