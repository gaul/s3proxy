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
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * If-Match was judged when a write began and not again when its body had
 * arrived and it replaced the object.  Two writers that each named the ETag
 * they had read were then both answered 200, and what the first to finish
 * wrote was lost -- the update the condition is there to prevent.
 */
public final class Nio2ConditionalWriteRaceTest {
    private static final String CONTAINER = "container";
    private static final String KEY = "key";

    @TempDir
    private Path root;
    private FilesystemNio2BlobStore blobStore;

    @BeforeEach
    public void setUp() {
        blobStore = new FilesystemNio2BlobStore(root.toString());
        blobStore.createContainer(CONTAINER);
    }

    @Test
    public void testIfMatchHoldsWhenTheBodyHasArrived() throws Exception {
        String eTag = put("original", null, null);
        // a writer whose body arrives only after another write has landed
        var slow = bodyAfter("slow", () -> put("fast", eTag, null));
        assertThatThrownBy(() -> blobStore.putBlob(PutObjectRequest.builder()
                .bucket(CONTAINER).key(KEY).ifMatch(eTag)
                .contentLength(4L).build(), slow))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(412));
        assertThat(content()).isEqualTo("fast");
    }

    @Test
    public void testIfNoneMatchHoldsWhenTheBodyHasArrived() throws Exception {
        put("original", null, null);
        String[] eTag = new String[1];
        var slow = bodyAfter("slow", () -> eTag[0] = put("fast", null, null));
        // the ETag of what the other write stores is that of "fast"
        String fast = put("fast", null, null);
        put("original", null, null);
        assertThatThrownBy(() -> blobStore.putBlob(PutObjectRequest.builder()
                .bucket(CONTAINER).key(KEY).ifNoneMatch(fast)
                .contentLength(4L).build(), slow))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(412));
        assertThat(eTag[0]).isEqualTo(fast);
        assertThat(content()).isEqualTo("fast");
    }

    /** A condition that still holds once the body is in lets the write be. */
    @Test
    public void testIfMatchThatHolds() throws Exception {
        String eTag = put("original", null, null);
        put("replaced", eTag, null);
        assertThat(content()).isEqualTo("replaced");
    }

    private String put(String content, String ifMatch, String ifNoneMatch) {
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        return blobStore.putBlob(PutObjectRequest.builder()
                .bucket(CONTAINER).key(KEY).ifMatch(ifMatch)
                .ifNoneMatch(ifNoneMatch)
                .contentLength((long) bytes.length).build(),
                new ByteArrayInputStream(bytes)).eTag();
    }

    private String content() throws Exception {
        try (var is = blobStore.getBlob(CONTAINER, KEY)) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /** A body that runs something before its first byte is read. */
    private static InputStream bodyAfter(String content, Runnable first) {
        return new ByteArrayInputStream(content.getBytes(
                StandardCharsets.UTF_8)) {
            private boolean ran;

            @Override
            public synchronized int read(byte[] b, int off, int len) {
                if (!ran) {
                    ran = true;
                    first.run();
                }
                return super.read(b, off, len);
            }

            @Override
            public synchronized int read() {
                if (!ran) {
                    ran = true;
                    first.run();
                }
                return super.read();
            }
        };
    }
}
