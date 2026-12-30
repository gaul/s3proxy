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

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

import com.google.common.base.Suppliers;

import org.gaul.s3proxy.S3Proxy;
import org.gaul.s3proxy.TestUtils;
import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Credentials;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

/**
 * An object written before its bucket was versioned is the null version, and
 * keeps its own ACL when another version is written over it.  An unsigned
 * read of {@code ?versionId=null} was judged on the current version's ACL
 * instead, so a public version put over a private object made the private
 * one readable by anyone.
 */
public final class AwsS3SdkAnonymousNullVersionTest {
    private static final String BUCKET = "bucket";

    private final HttpClient httpClient = HttpClient.newHttpClient();
    private S3Proxy service;
    private BlobStore blobStore;
    private S3Proxy s3Proxy;

    @BeforeEach
    public void setUp() throws Exception {
        // another S3Proxy stands in for the service, keeping real versions
        BlobStore backing = TestUtils.createTransientBlobStore();
        backing.createContainer(BUCKET);
        service = start(backing);
        blobStore = new AwsS3SdkBlobStore(
                Suppliers.ofInstance(new Credentials("identity",
                        "credential")),
                "http://127.0.0.1:" + service.getPort(),
                "us-east-1", /*conditionalWrites=*/ "native",
                /*chunkedEncodingEnabled=*/ "true",
                /*stripETagQuotes=*/ "false");
        s3Proxy = start(blobStore);
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
        if (blobStore != null) {
            blobStore.close();
        }
        if (service != null) {
            service.stop();
        }
    }

    @Test
    public void testNullVersionIsJudgedOnItsOwnAcl() throws Exception {
        put("private", "null private", ObjectCannedACL.PRIVATE);
        put("public", "null public", ObjectCannedACL.PUBLIC_READ);
        blobStore.putBucketVersioning(BUCKET, BucketVersioningStatus.ENABLED);
        put("private", "current public", ObjectCannedACL.PUBLIC_READ);
        put("public", "current private", ObjectCannedACL.PRIVATE);

        HttpResponse<String> refused = send("GET", "private?versionId=null");
        assertThat(refused.statusCode()).isEqualTo(403);
        assertThat(refused.body()).contains("<Code>AccessDenied</Code>");
        assertThat(send("HEAD", "private?versionId=null").statusCode())
                .isEqualTo(403);
        assertThat(send("GET", "private").body()).isEqualTo("current public");

        HttpResponse<String> served = send("GET", "public?versionId=null");
        assertThat(served.statusCode()).isEqualTo(200);
        assertThat(served.body()).isEqualTo("null public");
        assertThat(send("HEAD", "public?versionId=null").statusCode())
                .isEqualTo(200);
        assertThat(send("GET", "public").statusCode()).isEqualTo(403);
    }

    private static S3Proxy start(BlobStore blobStore) throws Exception {
        S3Proxy proxy = S3Proxy.builder()
                .stopTimeout(0)
                .blobStore(blobStore)
                .awsAuthentication(AuthenticationType.AWS_V2_OR_V4,
                        "identity", "credential")
                .endpoint(URI.create("http://127.0.0.1:0"))
                .build();
        proxy.start();
        while (!proxy.getState().equals("STARTED")) {
            Thread.sleep(10);
        }
        return proxy;
    }

    private void put(String key, String content, ObjectCannedACL acl) {
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        blobStore.putBlob(PutObjectRequest.builder()
                        .bucket(BUCKET).key(key).acl(acl)
                        .contentLength((long) bytes.length).build(),
                new ByteArrayInputStream(bytes));
    }

    private HttpResponse<String> send(String method, String target)
            throws Exception {
        return httpClient.send(HttpRequest.newBuilder(URI.create(
                        "http://127.0.0.1:" + s3Proxy.getPort() + "/" +
                        BUCKET + "/" + target))
                        .method(method, HttpRequest.BodyPublishers.noBody())
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
