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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * A directory marker was written and listed with an ETag but read back
 * without one, so that a read's conditions passed unjudged and a write
 * conditional on the ETag it had been given was refused.
 */
public final class Nio2DirectoryMarkerETagTest {
    private static final String CONTAINER = "container";
    private static final String KEY = "dir/";
    private static final String OTHER = "\"0123456789abcdef\"";

    private final AbstractNio2BlobStore blobStore =
            new TransientNio2BlobStore();
    private String eTag;

    @BeforeEach
    public void setUp() {
        blobStore.createContainer(CONTAINER);
        put(null);
        eTag = blobStore.list(CONTAINER).contents().get(0).eTag();
    }

    @Test
    public void testReadReportsTheListedETag() {
        assertThat(eTag).contains("d41d8cd98f00b204e9800998ecf8427e");
        assertThat(blobStore.blobMetadata(CONTAINER, KEY).eTag())
                .isEqualTo(eTag);
        assertThat(blobStore.getBlob(CONTAINER, KEY).response().eTag())
                .isEqualTo(eTag);
    }

    @Test
    public void testReadConditions() {
        var request = GetObjectRequest.builder().bucket(CONTAINER).key(KEY);
        assertThat(blobStore.getBlob(request.ifMatch(eTag).build()))
                .isNotNull();
        assertStatus(412, () -> blobStore.getBlob(
                request.ifMatch(OTHER).build()));
        request.ifMatch(null);
        assertThat(blobStore.getBlob(request.ifNoneMatch(OTHER).build()))
                .isNotNull();
        assertStatus(304, () -> blobStore.getBlob(
                request.ifNoneMatch(eTag).build()));
    }

    @Test
    public void testWriteConditions() {
        put(eTag);
        assertStatus(412, () -> put(OTHER));
    }

    private void put(String ifMatch) {
        blobStore.putBlob(PutObjectRequest.builder()
                .bucket(CONTAINER).key(KEY)
                .contentLength(0L).ifMatch(ifMatch).build(),
                new ByteArrayInputStream(new byte[0]));
    }

    private static void assertStatus(int status, Runnable call) {
        assertThatThrownBy(call::run).isInstanceOfSatisfying(
                S3Exception.class,
                e -> assertThat(e.statusCode()).isEqualTo(status));
    }
}
