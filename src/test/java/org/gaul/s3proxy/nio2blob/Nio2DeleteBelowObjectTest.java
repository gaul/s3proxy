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
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import software.amazon.awssdk.services.s3.model.PutObjectRequest;

/**
 * No key can lie beneath an object on a filesystem, so one named there is
 * absent, and deleting an absent key succeeds.  The filesystem reports it as
 * "Not a directory" rather than as no such file, which was answered 500.
 */
public final class Nio2DeleteBelowObjectTest {
    private static final String CONTAINER = "container";

    @TempDir
    private Path root;

    @Test
    public void testFilesystem() {
        deleteBelowObject(new FilesystemNio2BlobStore(root.toString()));
    }

    @Test
    public void testTransient() {
        deleteBelowObject(new TransientNio2BlobStore());
    }

    private static void deleteBelowObject(AbstractNio2BlobStore blobStore) {
        blobStore.createContainer(CONTAINER);
        blobStore.putBlob(PutObjectRequest.builder()
                .bucket(CONTAINER).key("dir/a")
                .contentLength(1L).build(),
                new ByteArrayInputStream(new byte[1]));

        for (String key : List.of("dir/a/b", "dir/a/b/", "dir/a/b/c")) {
            blobStore.removeBlob(CONTAINER, key);
            assertThat(blobStore.blobExists(CONTAINER, key)).as(key)
                    .isFalse();
        }

        assertThat(blobStore.blobExists(CONTAINER, "dir/a")).isTrue();
    }
}
