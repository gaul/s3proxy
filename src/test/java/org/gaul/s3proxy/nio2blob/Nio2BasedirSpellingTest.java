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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Object;

/**
 * Every path of the store is normalized before it is checked to lie under
 * the base directory.  The base directory itself was not, so one spelled
 * with a dot segment, as ./data is, contained nothing by that check: the
 * store started and then refused every bucket as leading outside it.
 */
public final class Nio2BasedirSpellingTest {
    private static final byte[] CONTENT = "content".getBytes(
            StandardCharsets.UTF_8);

    @TempDir
    private Path root;

    @Test
    public void testBasedirWithDotSegments() throws Exception {
        Files.createDirectory(root.resolve("data"));
        Files.createDirectory(root.resolve("other"));
        for (String basedir : List.of(root + "/data/.",
                root + "/other/../data", root + "/./data")) {
            var blobStore = new FilesystemNio2BlobStore(basedir);
            blobStore.createContainer("container");
            blobStore.putBlob(PutObjectRequest.builder()
                    .bucket("container").key("dir/key")
                    .contentLength((long) CONTENT.length).build(),
                    new ByteArrayInputStream(CONTENT));
            assertThat(blobStore.list("container").contents())
                    .as(basedir).extracting(S3Object::key)
                    .containsExactly("dir/key");
            assertThat(root.resolve("data/container/dir/key")).exists();
            blobStore.removeBlob("container", "dir/key");
            blobStore.deleteContainer("container");
        }
    }
}
