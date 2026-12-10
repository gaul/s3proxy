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
import java.util.ArrayList;
import java.util.List;

import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Object;

/**
 * S3 has a common prefix only because a key lies under it.  A directory
 * holding no object -- made on the disk, or left when the files under it
 * were removed there -- was listed as one by delimiter while a listing
 * without one showed nothing under it, so a client deleting the "folder"
 * key by key deleted nothing and saw it again (#1300).
 */
public final class Nio2EmptyDirectoryPrefixTest {
    private static final String CONTAINER = "container";
    private static final byte[] CONTENT = "content".getBytes(
            StandardCharsets.UTF_8);

    @TempDir
    private Path root;
    private FilesystemNio2BlobStore blobStore;
    private Path container;

    @BeforeEach
    public void setUp() {
        blobStore = new FilesystemNio2BlobStore(root.toString());
        blobStore.createContainer(CONTAINER);
        container = root.resolve(CONTAINER);
    }

    @Test
    public void testDirectoriesAloneAreNoPrefix() throws Exception {
        Files.createDirectories(container.resolve("skel/aa/bb"));
        Files.createDirectories(container.resolve("skel/cc/dd"));

        assertThat(keys(null, "/")).isEmpty();
        assertThat(keys("skel/", "/")).isEmpty();
        assertThat(keys("skel/", null)).isEmpty();
    }

    @Test
    public void testObjectAtDepthMakesEachDirectoryAPrefix() throws Exception {
        put("deep/a/b/key");
        // beside an empty tree, which still is none
        Files.createDirectories(container.resolve("deep/empty/x"));

        assertThat(keys(null, "/")).containsExactly("deep/");
        assertThat(keys("deep/", "/")).containsExactly("deep/a/");
        assertThat(keys("deep/a/", "/")).containsExactly("deep/a/b/");
        assertThat(keys("deep/", null)).containsExactly("deep/a/b/key");
    }

    @Test
    public void testDirectoryMarkerMakesAPrefix() throws Exception {
        put("marked/sub/");
        Files.createDirectories(container.resolve("marked/sub/empty"));

        assertThat(keys(null, "/")).containsExactly("marked/");
        assertThat(keys("marked/", "/")).containsExactly("marked/sub/");
        assertThat(keys("marked/", null)).containsExactly("marked/sub/");
    }

    @Test
    public void testSlashKeyIsStillAPrefix() {
        put("/");

        assertThat(keys(null, "/")).containsExactly("/");
        assertThat(keys(null, null)).containsExactly("/");
    }

    @Test
    public void testPagingSkipsEmptyDirectories() throws Exception {
        var expected = new ArrayList<String>();
        for (int i = 0; i < 10; ++i) {
            if (i % 3 == 0) {
                put("dir%02d/key".formatted(i));
                expected.add("dir%02d/".formatted(i));
            } else {
                Files.createDirectories(
                        container.resolve("dir%02d/empty".formatted(i)));
            }
        }

        var listed = new ArrayList<String>();
        String token = null;
        do {
            var page = blobStore.list(ListObjectsV2Request.builder()
                    .bucket(CONTAINER).delimiter("/").maxKeys(2)
                    .continuationToken(token).build());
            page.commonPrefixes().forEach(p -> listed.add(p.prefix()));
            token = page.nextContinuationToken();
        } while (token != null);
        assertThat(listed).containsExactlyElementsOf(expected);
    }

    private void put(String key) {
        byte[] content = key.endsWith("/") ? new byte[0] : CONTENT;
        blobStore.putBlob(PutObjectRequest.builder()
                        .bucket(CONTAINER).key(key)
                        .contentLength((long) content.length).build(),
                new ByteArrayInputStream(content));
    }

    private List<String> keys(@Nullable String prefix,
            @Nullable String delimiter) {
        var page = blobStore.list(ListObjectsV2Request.builder()
                .bucket(CONTAINER).prefix(prefix).delimiter(delimiter)
                .build());
        var keys = new ArrayList<String>();
        page.contents().stream().map(S3Object::key).forEach(keys::add);
        page.commonPrefixes().forEach(p -> keys.add(p.prefix()));
        return keys;
    }
}
