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

package org.gaul.s3proxy.nio2blob;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

/**
 * S3 lists keys by their UTF-8 bytes.  In Java's order for strings a
 * character past U+FFFF, such as an emoji, comes before U+E000 to U+FFFF, so
 * a client merging a listing with another store's, as a sync does, took keys
 * for missing.
 */
public final class Nio2ListingOrderTest {
    private static final String CONTAINER = "container";
    /** As S3 lists them, measured. */
    private static final List<String> KEYS = List.of("a", "\ud7ff",
            "\ue000", "\uff01", "\ud83d\ude00", "\ud83d\ude00/b");

    private TransientNio2BlobStore store;

    @BeforeEach
    public void setUp() {
        store = new TransientNio2BlobStore();
        store.createContainer(CONTAINER);
    }

    private void write(String key) {
        store.putBlob(PutObjectRequest.builder()
                        .bucket(CONTAINER).key(key).contentLength(0L).build(),
                new ByteArrayInputStream(new byte[0]));
    }

    @Test
    public void testObjects() {
        // the last is a file in a directory of the name before it
        var keys = List.copyOf(KEYS.subList(0, 5));
        keys.forEach(this::write);
        for (int maxKeys : new int[] {1, 2, 1000}) {
            var names = new ArrayList<String>();
            String token = null;
            do {
                var page = store.list(ListObjectsV2Request.builder()
                        .bucket(CONTAINER).maxKeys(maxKeys)
                        .continuationToken(token).build());
                page.contents().forEach(object -> names.add(object.key()));
                token = page.nextContinuationToken();
            } while (token != null);
            assertThat(names).as("maxKeys " + maxKeys)
                    .containsExactlyElementsOf(keys);
        }
    }

    /** A V1 page names the last of its keys and prefixes as its marker. */
    @Test
    public void testMarkerAmongPrefixes() {
        write("\uff01");
        write("\ud83d\ude00/b");
        write("\ud83d\ude01");
        var page = store.listV1(ListObjectsRequest.builder()
                .bucket(CONTAINER).delimiter("/").maxKeys(2).build());
        assertThat(page.nextMarker()).isEqualTo("\ud83d\ude00/");
    }

    @Test
    public void testVersions() {
        store.putBucketVersioning(CONTAINER, BucketVersioningStatus.ENABLED);
        var keys = List.copyOf(KEYS.subList(0, 5));
        keys.forEach(this::write);
        for (int maxKeys : new int[] {1, 2, 1000}) {
            var names = new ArrayList<String>();
            String keyMarker = null;
            String versionIdMarker = null;
            do {
                var page = store.listVersions(
                        ListObjectVersionsRequest.builder()
                                .bucket(CONTAINER).maxKeys(maxKeys)
                                .keyMarker(keyMarker)
                                .versionIdMarker(versionIdMarker).build());
                page.versions().forEach(version -> names.add(version.key()));
                keyMarker = page.nextKeyMarker();
                versionIdMarker = page.nextVersionIdMarker();
            } while (keyMarker != null);
            assertThat(names).as("maxKeys " + maxKeys)
                    .containsExactlyElementsOf(keys);
        }
    }
}
