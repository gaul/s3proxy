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

package org.gaul.s3proxy.middleware;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import com.google.common.io.ByteSource;

import org.gaul.s3proxy.S3Proxy;
import org.gaul.s3proxy.S3ProxyConstants;
import org.gaul.s3proxy.TestUtils;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.awscore.retry.AwsRetryStrategy;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.DeleteBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketTaggingResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.GetBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetBucketTaggingResponse;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.PutBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutBucketTaggingResponse;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.Tag;
import software.amazon.awssdk.services.s3.model.Tagging;

/**
 * Tags are forwarded to the store beneath, which may keep them (aws-s3),
 * so each middleware that renames a bucket or a key must rename it on the
 * way down too.  One that did not would ask after a bucket or key the store
 * has never heard of: an object that is there would read as missing, and a
 * write would land on another object's tags.  The store here keeps tags
 * beside a transient one and refuses any bucket or key that store lacks.
 */
public final class TaggingMiddlewareTest {
    private static final String BUCKET = "front";
    private static final String KEY = "a/object";

    private static final Tagging TAGGING = Tagging.builder()
            .tagSet(Tag.builder().key("k").value("v").build())
            .build();

    private static BlobStore wrap(Properties properties) throws Exception {
        return Middlewares.wrap(new TagKeepingBlobStore(
                TestUtils.createTransientBlobStore()),
                properties, unused -> {
                    throw new UnsupportedOperationException();
                });
    }

    private static void assertTagging(Properties properties)
            throws Exception {
        assertTagging(properties, /*bucketTags=*/ true);
    }

    private static void assertTagging(Properties properties,
            boolean bucketTags) throws Exception {
        BlobStore blobStore = wrap(properties);
        blobStore.createContainer(BUCKET);
        TestUtils.putBlob(blobStore, BUCKET, KEY, ByteSource.wrap(
                "content".getBytes(StandardCharsets.UTF_8)));

        assertThat(blobStore.getObjectTagging(GetObjectTaggingRequest
                .builder().bucket(BUCKET).key(KEY).build()).tagSet())
                .isEmpty();
        assertThatThrownBy(() -> blobStore.getObjectTagging(
                GetObjectTaggingRequest.builder().bucket(BUCKET)
                        .key("a/missing").build()))
                .isInstanceOf(NoSuchKeyException.class);
        assertThatThrownBy(() -> blobStore.getBucketTagging(
                GetBucketTaggingRequest.builder().bucket(BUCKET).build()))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("NoSuchTagSet"));

        assertThat(blobStore.supportsTagging()).isTrue();
        var unused = blobStore.putObjectTagging(PutObjectTaggingRequest
                .builder().bucket(BUCKET).key(KEY).tagging(TAGGING).build());
        assertThat(blobStore.getObjectTagging(GetObjectTaggingRequest
                .builder().bucket(BUCKET).key(KEY).build()).tagSet())
                .isEqualTo(TAGGING.tagSet());
        var unused2 = blobStore.deleteObjectTagging(DeleteObjectTaggingRequest
                .builder().bucket(BUCKET).key(KEY).build());
        assertThat(blobStore.getObjectTagging(GetObjectTaggingRequest
                .builder().bucket(BUCKET).key(KEY).build()).tagSet())
                .isEmpty();
        assertThatThrownBy(() -> blobStore.putObjectTagging(
                PutObjectTaggingRequest.builder().bucket(BUCKET)
                        .key("a/missing").tagging(TAGGING).build()))
                .isInstanceOf(NoSuchKeyException.class);

        var putBucket = PutBucketTaggingRequest.builder().bucket(BUCKET)
                .tagging(TAGGING).build();
        if (!bucketTags) {
            assertThatThrownBy(() -> blobStore.putBucketTagging(putBucket))
                    .isInstanceOf(UnsupportedOperationException.class);
            assertThatThrownBy(() -> blobStore.deleteBucketTagging(
                    DeleteBucketTaggingRequest.builder()
                            .bucket(BUCKET).build()))
                    .isInstanceOf(UnsupportedOperationException.class);
            return;
        }
        var unused3 = blobStore.putBucketTagging(putBucket);
        assertThat(blobStore.getBucketTagging(GetBucketTaggingRequest
                .builder().bucket(BUCKET).build()).tagSet())
                .isEqualTo(TAGGING.tagSet());
        var unused4 = blobStore.deleteBucketTagging(DeleteBucketTaggingRequest
                .builder().bucket(BUCKET).build());
        assertThatThrownBy(() -> blobStore.getBucketTagging(
                GetBucketTaggingRequest.builder().bucket(BUCKET).build()))
                .isInstanceOf(S3Exception.class);
    }

    @Test
    public void testAlias() throws Exception {
        var properties = new Properties();
        properties.setProperty(S3ProxyConstants.PROPERTY_ALIAS_BLOBSTORE +
                "." + BUCKET, "back");
        assertTagging(properties);
    }

    @Test
    public void testPrefix() throws Exception {
        var properties = new Properties();
        properties.setProperty(S3ProxyConstants.PROPERTY_PREFIX_BLOBSTORE +
                "." + BUCKET, "team/");
        // The tags are the backend bucket's, which other prefixes share.
        assertTagging(properties, /*bucketTags=*/ false);
    }

    /**
     * Over HTTP, the client of one prefix leaves the tags of the backend
     * bucket alone, and those of a bucket without a prefix are its own.
     */
    @Test
    public void testPrefixKeepsTheBackendBucketTags() throws Exception {
        String other = "other";
        var backend = new TagKeepingBlobStore(
                TestUtils.createTransientBlobStore());
        backend.createContainer(BUCKET);
        backend.createContainer(other);
        var unused = backend.putBucketTagging(PutBucketTaggingRequest
                .builder().bucket(BUCKET).tagging(TAGGING).build());
        var s3Proxy = S3Proxy.builder()
                .stopTimeout(0)
                .endpoint(URI.create("http://127.0.0.1:0"))
                .blobStore(PrefixBlobStore.newPrefixBlobStore(backend,
                        Map.of(BUCKET, "team/")))
                .build();
        s3Proxy.start();
        try (S3Client client = S3Client.builder()
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create("identity", "credential")))
                .region(Region.US_EAST_1)
                .endpointOverride(URI.create(
                        "http://127.0.0.1:" + s3Proxy.getPort()))
                .serviceConfiguration(S3Configuration.builder()
                        .pathStyleAccessEnabled(true)
                        .build())
                .overrideConfiguration(c -> c.retryStrategy(
                        AwsRetryStrategy.doNotRetry()))
                .build()) {
            var tagging = Tagging.builder()
                    .tagSet(Tag.builder().key("mine").value("now").build())
                    .build();
            assertThatThrownBy(() -> client.putBucketTagging(b -> b
                    .bucket(BUCKET).tagging(tagging)))
                    .isInstanceOfSatisfying(S3Exception.class, e ->
                            assertThat(e.statusCode()).isEqualTo(501));
            assertThatThrownBy(() -> client.deleteBucketTagging(b -> b
                    .bucket(BUCKET)))
                    .isInstanceOfSatisfying(S3Exception.class, e ->
                            assertThat(e.statusCode()).isEqualTo(501));
            assertThat(backend.getBucketTagging(GetBucketTaggingRequest
                    .builder().bucket(BUCKET).build()).tagSet())
                    .isEqualTo(TAGGING.tagSet());

            client.putBucketTagging(b -> b.bucket(other).tagging(tagging));
            assertThat(backend.getBucketTagging(GetBucketTaggingRequest
                    .builder().bucket(other).build()).tagSet())
                    .isEqualTo(tagging.tagSet());
        } finally {
            s3Proxy.stop();
        }
    }

    @Test
    public void testRegex() throws Exception {
        var properties = new Properties();
        properties.setProperty(S3ProxyConstants.PROPERTY_REGEX_BLOBSTORE +
                ".match.a", "^a/");
        properties.setProperty(S3ProxyConstants.PROPERTY_REGEX_BLOBSTORE +
                ".replace.a", "b/");
        assertTagging(properties);
    }

    @Test
    public void testSharded() throws Exception {
        var properties = new Properties();
        properties.setProperty(S3ProxyConstants.PROPERTY_SHARDED_BLOBSTORE +
                "." + BUCKET + ".shards", "2");
        // A sharded bucket is several beneath, with no one tag set.
        assertTagging(properties, /*bucketTags=*/ false);
    }

    @Test
    public void testEncrypted() throws Exception {
        var properties = new Properties();
        properties.setProperty(S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE,
                "true");
        properties.setProperty(
                S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_PASSWORD,
                "password");
        properties.setProperty(
                S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_SALT, "salt");
        assertTagging(properties);
    }

    /**
     * Keeps tags beside the store it wraps, by the bucket and key it is
     * asked about, and refuses any that store does not have.
     */
    private static final class TagKeepingBlobStore extends ForwardingBlobStore {
        private final Map<String, List<Tag>> tags = new HashMap<>();

        TagKeepingBlobStore(BlobStore blobStore) {
            super(blobStore);
        }

        private String object(String bucket, String key) {
            var unused = delegate().blobMetadata(bucket, key);
            return bucket + "/" + key;
        }

        private String bucket(String bucket) {
            var unused = delegate().headBucket(HeadBucketRequest.builder()
                    .bucket(bucket).build());
            return bucket;
        }

        @Override
        public boolean supportsTagging() {
            return true;
        }

        @Override
        public GetObjectTaggingResponse getObjectTagging(
                GetObjectTaggingRequest request) {
            return GetObjectTaggingResponse.builder()
                    .tagSet(tags.getOrDefault(
                            object(request.bucket(), request.key()),
                            List.of()))
                    .build();
        }

        @Override
        public PutObjectTaggingResponse putObjectTagging(
                PutObjectTaggingRequest request) {
            tags.put(object(request.bucket(), request.key()),
                    request.tagging().tagSet());
            return PutObjectTaggingResponse.builder().build();
        }

        @Override
        public DeleteObjectTaggingResponse deleteObjectTagging(
                DeleteObjectTaggingRequest request) {
            tags.remove(object(request.bucket(), request.key()));
            return DeleteObjectTaggingResponse.builder().build();
        }

        @Override
        public GetBucketTaggingResponse getBucketTagging(
                GetBucketTaggingRequest request) {
            List<Tag> tagSet = tags.get(bucket(request.bucket()));
            if (tagSet == null) {
                throw S3Exceptions.noSuchTagSet(request.bucket());
            }
            return GetBucketTaggingResponse.builder().tagSet(tagSet).build();
        }

        @Override
        public PutBucketTaggingResponse putBucketTagging(
                PutBucketTaggingRequest request) {
            tags.put(bucket(request.bucket()), request.tagging().tagSet());
            return PutBucketTaggingResponse.builder().build();
        }

        @Override
        public DeleteBucketTaggingResponse deleteBucketTagging(
                DeleteBucketTaggingRequest request) {
            tags.remove(bucket(request.bucket()));
            return DeleteBucketTaggingResponse.builder().build();
        }
    }
}
