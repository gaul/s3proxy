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
import java.util.Random;

import com.google.common.io.ByteSource;

import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;

/**
 * What an unsigned request may ask of a public-read bucket.  A bucket ACL
 * granting READ carries exactly s3:ListBucket, s3:ListBucketVersions and
 * s3:ListBucketMultipartUploads -- the mapping AWS documents for an ACL
 * permission granted on a bucket -- so those three listings are answered and
 * nothing else is.  Reading an encryption or versioning configuration answers
 * to a permission no ACL grant carries; both were served here, and
 * ?uploads was not served at all but answered a plain object listing, which
 * tells the caller about a different thing than it asked for.
 */
public final class AnonymousBucketSubresourceTest {
    private static final String KEY = "object";
    private static final String CONTENT = "content";

    private S3Proxy s3Proxy;
    private BlobStore blobStore;
    private String publicBucket;
    private String privateBucket;
    private String baseUri;
    private final HttpClient httpClient = HttpClient.newHttpClient();

    @BeforeEach
    public void setUp() throws Exception {
        blobStore = TestUtils.createTransientBlobStore();
        var random = new Random();
        publicBucket = "public-" + random.nextInt(Integer.MAX_VALUE);
        privateBucket = "private-" + random.nextInt(Integer.MAX_VALUE);
        blobStore.createContainer(publicBucket);
        blobStore.createContainer(privateBucket);
        blobStore.setContainerAccess(publicBucket,
                BucketCannedACL.PUBLIC_READ);
        TestUtils.putBlob(blobStore, publicBucket, KEY,
                ByteSource.wrap(CONTENT.getBytes(StandardCharsets.UTF_8)));
        // The object carries its own public-read grant, so a request for it
        // reaches the subresource cases below rather than stopping at the
        // access check ahead of them.
        blobStore.setBlobAccess(publicBucket, KEY,
                ObjectCannedACL.PUBLIC_READ);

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
        baseUri = "http://127.0.0.1:" + s3Proxy.getPort() + "/";
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
    }

    /** ListBucket, the plain listing READ carries. */
    @Test
    public void testPlainListingIsAnswered() throws Exception {
        HttpResponse<String> response = get(publicBucket);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("<ListBucketResult");
        assertThat(response.body()).contains(KEY);
    }

    /** ListBucketVersions, which READ carries as well. */
    @Test
    public void testVersionsIsAnswered() throws Exception {
        HttpResponse<String> response = get(publicBucket + "?versions");
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("<ListVersionsResult");
    }

    /**
     * ListBucketMultipartUploads, the third.  It used to fall through to the
     * plain listing, answering an object list to a request for uploads.
     */
    @Test
    public void testUploadsIsAnswered() throws Exception {
        HttpResponse<String> response = get(publicBucket + "?uploads");
        System.err.println("anonymous ?uploads: " + response.statusCode() +
                " " + response.body());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("<ListMultipartUploadsResult");
        assertThat(response.body()).doesNotContain("<ListBucketResult");
    }

    /** GetBucketVersioning answers to a permission no ACL grant carries. */
    @Test
    public void testVersioningIsRefused() throws Exception {
        HttpResponse<String> response = get(publicBucket + "?versioning");
        System.err.println("anonymous ?versioning: " + response.statusCode() +
                " " + response.body());
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("AccessDenied");
        // Refused rather than quietly answered with the object listing.
        assertThat(response.body()).doesNotContain("<ListBucketResult");
    }

    /** And neither does GetBucketEncryption. */
    @Test
    public void testEncryptionIsRefused() throws Exception {
        HttpResponse<String> response = get(publicBucket + "?encryption");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("AccessDenied");
        assertThat(response.body()).doesNotContain("<ListBucketResult");
    }

    /** Reading the bucket ACL answers to READ_ACP, which READ does not
     *  carry.  It used to answer the object listing instead. */
    @Test
    public void testBucketAclIsRefused() throws Exception {
        HttpResponse<String> response = get(publicBucket + "?acl");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("AccessDenied");
        assertThat(response.body()).doesNotContain("<ListBucketResult");
    }

    /** GetBucketLocation answers to a permission no ACL grant carries. */
    @Test
    public void testBucketLocationIsRefused() throws Exception {
        HttpResponse<String> response = get(publicBucket + "?location");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).doesNotContain("<ListBucketResult");
    }

    /** So does GetBucketPolicy. */
    @Test
    public void testBucketPolicyIsRefused() throws Exception {
        HttpResponse<String> response = get(publicBucket + "?policy");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).doesNotContain("<ListBucketResult");
    }

    /**
     * An object ACL answers to the object's READ_ACP, which public-read does
     * not grant.  Each of these used to answer the object's own bytes.
     */
    @Test
    public void testObjectAclIsRefused() throws Exception {
        HttpResponse<String> response = get(publicBucket + "/" + KEY + "?acl");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("AccessDenied");
        assertThat(response.body()).doesNotContain(CONTENT);
    }

    /**
     * GetObjectAttributes needs s3:GetObject and s3:GetObjectAttributes; an
     * object ACL granting READ carries only the first.
     */
    @Test
    public void testObjectAttributesIsRefused() throws Exception {
        HttpResponse<String> response = get(
                publicBucket + "/" + KEY + "?attributes");
        System.err.println("anonymous ?attributes: " + response.statusCode() +
                " " + response.body());
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).doesNotContain(CONTENT);
    }

    /**
     * GetObjectTagging answers to s3:GetObjectTagging, which no ACL grant
     * carries, and GetBucketTagging to s3:GetBucketTagging.  Both were 501
     * before S3Proxy answered them.
     */
    @Test
    public void testTaggingIsRefused() throws Exception {
        HttpResponse<String> response = get(
                publicBucket + "/" + KEY + "?tagging");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).doesNotContain(CONTENT);
        response = get(publicBucket + "?tagging");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).doesNotContain("<ListBucketResult");
    }

    /** ListParts answers to s3:ListMultipartUploadParts. */
    @Test
    public void testObjectListPartsIsRefused() throws Exception {
        HttpResponse<String> response = get(
                publicBucket + "/" + KEY + "?uploadId=nonexistent");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).doesNotContain(CONTENT);
    }

    /** The object itself is still readable, which is what READ carries. */
    @Test
    public void testObjectItselfIsAnswered() throws Exception {
        HttpResponse<String> response = get(publicBucket + "/" + KEY);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(CONTENT);
    }

    /** A private bucket answers none of them. */
    @Test
    public void testPrivateBucketRefusesEveryListing() throws Exception {
        String[] queries = {
            "", "?versions", "?uploads", "?versioning", "?encryption",
            "?acl", "?location", "?policy", "?tagging",
        };
        for (String query : queries) {
            HttpResponse<String> response = get(privateBucket + query);
            assertThat(response.statusCode())
                    .withFailMessage("private bucket answered %s with %d",
                            query, response.statusCode())
                    .isEqualTo(403);
        }
    }

    /**
     * A subresource S3Proxy does not implement is refused, as it is for a
     * signed request, and not read as the object or listing beside it.
     */
    @Test
    public void testUnsupportedSubresourceIsNotTheObject() throws Exception {
        assertThat(get(publicBucket + "/" + KEY + "?torrent").statusCode())
                .isEqualTo(501);
        // The object lock subresources answer to permissions no ACL
        // grants, so an unsigned request is refused them outright, whether
        // or not the store behind keeps locks.
        for (String query : new String[] {"?retention", "?legal-hold"}) {
            assertThat(get(publicBucket + "/" + KEY + query).statusCode())
                    .isEqualTo(403);
        }
        assertThat(get(publicBucket + "?object-lock").statusCode())
                .isEqualTo(403);
        for (String query : new String[] {"?lifecycle", "?cors"}) {
            assertThat(get(publicBucket + query).statusCode())
                    .isEqualTo(501);
        }
    }

    /**
     * Nor written or deleted as one: on a bucket anyone may write to, a
     * DELETE of an object's tagging deleted the object and a PUT of it
     * replaced the object with the tagging document.
     */
    @Test
    public void testUnsupportedSubresourceWriteLeavesObject()
            throws Exception {
        blobStore.setContainerAccess(publicBucket,
                BucketCannedACL.PUBLIC_READ_WRITE);
        String object = publicBucket + "/" + KEY;

        // Writing tags answers to s3:PutObjectTagging, which no ACL grants,
        // whether or not the store keeps tags.
        assertThat(send("DELETE", object + "?tagging", "").statusCode())
                .isEqualTo(403);
        assertThat(send("PUT", object + "?tagging",
                "<Tagging><TagSet/></Tagging>").statusCode()).isEqualTo(403);
        // S3's object annotations, which did the same until refused
        assertThat(send("DELETE", object + "?annotation&annotationName=n",
                "").statusCode()).isEqualTo(501);
        assertThat(send("PUT", object + "?annotation&annotationName=n",
                "payload").statusCode()).isEqualTo(501);
        assertThat(send("PUT", object + "?renameObject", "").statusCode())
                .isEqualTo(501);
        // nor one S3Proxy has never heard of, or one another operation takes
        for (String query : List.of("?s3-feature-from-the-future", "?acl",
                "?attributes")) {
            assertThat(send("DELETE", object + query, "").statusCode())
                    .as(query).isEqualTo(501);
        }
        for (String query : List.of("?s3-feature-from-the-future",
                "?attributes", "?versioning")) {
            assertThat(send("PUT", object + query, "replaced").statusCode())
                    .as(query).isEqualTo(501);
        }
        // and a put naming tags answers to the same permission
        assertThat(httpClient.send(HttpRequest.newBuilder(
                        URI.create(baseUri + object))
                        .header("x-amz-tagging", "k=v")
                        .PUT(HttpRequest.BodyPublishers.ofString("replaced"))
                        .build(),
                HttpResponse.BodyHandlers.ofString()).statusCode())
                .isEqualTo(403);
        assertThat(get(object).body()).isEqualTo(CONTENT);
    }

    /**
     * Bucket WRITE lets a caller delete an object, not remove one of its
     * versions for good.
     */
    @Test
    public void testVersionDeleteIsRefused() throws Exception {
        blobStore.setContainerAccess(publicBucket,
                BucketCannedACL.PUBLIC_READ_WRITE);
        String object = publicBucket + "/" + KEY;

        assertThat(send("DELETE", object + "?versionId=null", "")
                .statusCode()).isEqualTo(403);
        assertThat(get(object).body()).isEqualTo(CONTENT);

        // the plain delete is still what WRITE grants
        assertThat(send("DELETE", object, "").statusCode()).isEqualTo(204);
        assertThat(get(object).statusCode()).isEqualTo(404);
    }

    private HttpResponse<String> send(String method, String pathAndQuery,
            String body) throws Exception {
        return httpClient.send(
                HttpRequest.newBuilder(URI.create(baseUri + pathAndQuery))
                        .method(method,
                                HttpRequest.BodyPublishers.ofString(body))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> get(String pathAndQuery) throws Exception {
        return httpClient.send(
                HttpRequest.newBuilder(URI.create(baseUri + pathAndQuery))
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }
}
