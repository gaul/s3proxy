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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import com.google.common.io.ByteSource;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.gaul.s3proxy.TestUtils;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * A key with a leading slash resolves to an absolute path, which was refused
 * only where it left the bucket.  One spelling the bucket's own path came
 * back into it: a DELETE of {@code /bucket/} removed the bucket, and on a
 * filesystem the store's base directory after it, while a longer one reached
 * another key's object or a part of another client's upload.
 */
public final class Nio2AbsoluteKeyTest {
    private static final String CONTAINER = "container";
    private static final ByteSource CONTENT = ByteSource.wrap(
            "content".getBytes(StandardCharsets.UTF_8));

    @TempDir
    private Path temporary;
    private Path root;
    /** Each store, by the path a client would spell its bucket with. */
    private Map<String, AbstractNio2BlobStore> stores;

    @BeforeEach
    public void setUp() throws Exception {
        root = Files.createDirectories(temporary.resolve("parent/base"));
        stores = Map.of(
                "/" + CONTAINER, new TransientNio2BlobStore(),
                // begins with a drive rather than a slash on Windows
                root.resolve(CONTAINER).toString().replace('\\', '/'),
                new FilesystemNio2BlobStore(root.toString()));
        stores.values().forEach(store -> store.createContainer(CONTAINER));
    }

    @Test
    public void testDeleteDoesNotRemoveTheBucket() {
        stores.forEach((path, store) -> {
            assertRefused(() -> store.removeBlob(CONTAINER, path + "/"));
            assertRefused(() -> store.removeBlob(CONTAINER, path));

            assertThat(store.containerExists(CONTAINER)).as(path).isTrue();
        });
        assertThat(root).isDirectory();
    }

    @Test
    public void testKeyDoesNotReachAnotherObject() throws Exception {
        for (var entry : stores.entrySet()) {
            var store = entry.getValue();
            String key = entry.getKey() + "/victim";
            TestUtils.putBlob(store, CONTAINER, "victim", CONTENT);

            assertRefused(() -> TestUtils.putBlob(store, CONTAINER, key,
                    ByteSource.wrap(new byte[] {1})));
            assertRefused(() -> store.removeBlob(CONTAINER, key));
            assertRefused(() -> store.blobMetadata(CONTAINER, key));
            assertRefused(() -> store.getBlob(CONTAINER, key));

            try (var in = store.getBlob(CONTAINER, "victim")) {
                assertThat(in.readAllBytes()).isEqualTo(CONTENT.read());
            }
        }
    }

    /** The names multipart uploads rest under are looked for at the front. */
    @Test
    public void testKeyDoesNotReachMultipartBookkeeping() {
        stores.forEach((path, store) -> {
            var mpu = store.initiateMultipartUpload(
                    CreateMultipartUploadRequest.builder()
                            .bucket(CONTAINER).key("victim").build());

            assertRefused(() -> TestUtils.putBlob(store, CONTAINER,
                    path + "/.s3proxy-mpus/" + mpu.id() + "-victim-1",
                    CONTENT));

            assertThat(store.listMultipartUpload(mpu)).as(path).isEmpty();
        });
    }

    /** No key begins so, and a listing of one named keys it does not match. */
    @Test
    public void testAbsolutePrefixIsRefused() throws Exception {
        for (var entry : stores.entrySet()) {
            var store = entry.getValue();
            TestUtils.putBlob(store, CONTAINER, "dir/object", CONTENT);
            for (String prefix : List.of("/", "/dir", "/dir/")) {
                assertRefused(() -> store.list(ListObjectsV2Request.builder()
                        .bucket(CONTAINER).prefix(entry.getKey() + prefix)
                        .build()));
            }
        }
    }

    private static void assertRefused(ThrowingCallable call) {
        assertThatThrownBy(call)
                .isInstanceOf(S3Exception.class)
                .matches(e -> S3Exceptions.errorCode((S3Exception) e)
                        .equals("InvalidArgument"));
    }
}
