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
import java.util.AbstractMap.SimpleEntry;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Pattern;

import com.google.common.collect.ImmutableBiMap;
import com.google.common.io.ByteSource;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.gaul.s3proxy.S3ProxyConstants;
import org.gaul.s3proxy.TestUtils;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;

/**
 * The middlewares that rename buckets or keys turn versioning off, and the
 * frontend then makes no call that needs it.  One made anyway, by an
 * embedder, is refused rather than forwarded with the names untranslated,
 * where it would act on another bucket or another key.
 */
public final class VersioningMiddlewareTest {
    private static final String BUCKET = "bucket";
    private static final String KEY = "key";

    private static Map<String, BlobStore> wrappers(BlobStore backend)
            throws Exception {
        var encryption = new Properties();
        encryption.setProperty(
                S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_PASSWORD,
                "password");
        encryption.setProperty(
                S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_SALT, "salt");
        return Map.of(
                "alias", AliasBlobStore.newAliasBlobStore(backend,
                        ImmutableBiMap.of(BUCKET, "backend")),
                "sharded", ShardedBlobStore.newShardedBlobStore(backend,
                        Map.of(BUCKET, 4), Map.of()),
                "regex", RegexBlobStore.newRegexBlobStore(backend, List.of(
                        new SimpleEntry<>(Pattern.compile("^key$"), "other"))),
                "encrypted", EncryptedBlobStore.newEncryptedBlobStore(
                        backend, encryption),
                "prefix", PrefixBlobStore.newPrefixBlobStore(backend,
                        Map.of(BUCKET, "tenant/")));
    }

    /** A store holding, under the names a client uses, what is not its. */
    private static BlobStore backend() throws Exception {
        BlobStore backend = TestUtils.createTransientBlobStore();
        backend.createContainer(BUCKET);
        put(backend);
        return backend;
    }

    private static void put(BlobStore blobStore) throws Exception {
        TestUtils.putBlob(blobStore, BUCKET, KEY, ByteSource.wrap(
                "content".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    public void testRenamingMiddlewaresRefuseVersioning() throws Exception {
        BlobStore backend = backend();
        assertThat(backend.supportsVersioning()).isTrue();
        backend.putBucketVersioning(BUCKET, BucketVersioningStatus.ENABLED);
        put(backend);
        String versionId = backend.blobMetadata(BUCKET, KEY).versionId();
        assertThat(versionId).isNotNull();

        for (var entry : wrappers(backend).entrySet()) {
            String name = entry.getKey();
            BlobStore wrapper = entry.getValue();
            assertThat(wrapper.supportsVersioning()).as(name).isFalse();
            assertRefused(name, () -> wrapper.getBucketVersioning(BUCKET));
            assertRefused(name, () -> wrapper.putBucketVersioning(BUCKET,
                    BucketVersioningStatus.SUSPENDED));
            assertRefused(name, () -> wrapper.listVersions(
                    ListObjectVersionsRequest.builder()
                            .bucket(BUCKET).build()));
            assertRefused(name, () -> wrapper.getBlobAccess(BUCKET, KEY,
                    versionId));
            assertRefused(name, () -> wrapper.setBlobAccess(BUCKET, KEY,
                    ObjectCannedACL.PUBLIC_READ, versionId));
        }
        assertThat(backend.getBucketVersioning(BUCKET))
                .isEqualTo(BucketVersioningStatus.ENABLED);
        assertThat(backend.getBlobAccess(BUCKET, KEY, versionId))
                .isEqualTo(ObjectCannedACL.PRIVATE);
    }

    /** Naming no version is the current one, under its translated name. */
    @Test
    public void testNoVersionTranslatesTheName() throws Exception {
        for (String name : wrappers(backend()).keySet()) {
            BlobStore backend = TestUtils.createTransientBlobStore();
            BlobStore wrapper = wrappers(backend).get(name);
            wrapper.createContainer(BUCKET);
            put(wrapper);
            // then, beneath, an object under the name the client uses
            if (!backend.containerExists(BUCKET)) {
                backend.createContainer(BUCKET);
            }
            put(backend);

            wrapper.setBlobAccess(BUCKET, KEY, ObjectCannedACL.PUBLIC_READ,
                    /*versionId=*/ null);
            assertThat(wrapper.getBlobAccess(BUCKET, KEY)).as(name)
                    .isEqualTo(ObjectCannedACL.PUBLIC_READ);
            assertThat(wrapper.getBlobAccess(BUCKET, KEY,
                    /*versionId=*/ null)).as(name)
                    .isEqualTo(ObjectCannedACL.PUBLIC_READ);
            assertThat(backend.getBlobAccess(BUCKET, KEY)).as(name)
                    .isEqualTo(ObjectCannedACL.PRIVATE);
        }
    }

    /** A wrapper that keeps versioning passes the calls on as before. */
    @Test
    public void testMiddlewareWithVersioningPassesTheCallsOn()
            throws Exception {
        BlobStore backend = backend();
        BlobStore noCache = NoCacheBlobStore.newNoCacheBlobStore(backend);
        noCache.putBucketVersioning(BUCKET, BucketVersioningStatus.ENABLED);
        put(backend);
        String versionId = backend.blobMetadata(BUCKET, KEY).versionId();
        put(backend);

        noCache.setBlobAccess(BUCKET, KEY, ObjectCannedACL.PUBLIC_READ,
                versionId);
        assertThat(noCache.getBlobAccess(BUCKET, KEY, versionId))
                .isEqualTo(ObjectCannedACL.PUBLIC_READ);
        assertThat(noCache.getBlobAccess(BUCKET, KEY))
                .isEqualTo(ObjectCannedACL.PRIVATE);
        assertThat(noCache.listVersions(ListObjectVersionsRequest.builder()
                .bucket(BUCKET).build()).versions()).hasSize(3);
    }

    private static void assertRefused(String name, ThrowingCallable call) {
        assertThatThrownBy(call).as(name)
                .isInstanceOf(UnsupportedOperationException.class);
    }
}
