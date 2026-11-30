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

import java.nio.charset.StandardCharsets;
import java.util.Properties;

import com.google.common.io.ByteSource;

import org.gaul.s3proxy.S3ProxyConstants;
import org.gaul.s3proxy.TestUtils;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.GetBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * Reading tags is forwarded to the store beneath, which may keep them
 * (aws-s3), so each middleware that renames a bucket or a key must rename
 * it on the way down too.  One that did not would ask after a bucket or key
 * the store has never heard of, and an object that is there would read as
 * missing.  The transient store keeps no tags, so every object here reads
 * as the empty set and every bucket as NoSuchTagSet.
 */
public final class TaggingMiddlewareTest {
    private static final String BUCKET = "front";
    private static final String KEY = "a/object";

    private static BlobStore wrap(Properties properties) throws Exception {
        return Middlewares.wrap(TestUtils.createTransientBlobStore(),
                properties, unused -> {
                    throw new UnsupportedOperationException();
                });
    }

    private static void assertTagging(Properties properties)
            throws Exception {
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
        assertTagging(properties);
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
        assertTagging(properties);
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
}
