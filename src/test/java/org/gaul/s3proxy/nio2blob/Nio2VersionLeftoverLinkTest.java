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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import com.google.common.jimfs.Configuration;
import com.google.common.jimfs.Jimfs;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;

/**
 * A versioned write links the current version into the versions directory,
 * then renames its own file over the key.  A process that dies in between
 * leaves the current version under a second name, as the newest archived
 * version: listed twice, and back as soon as it was deleted.
 */
public final class Nio2VersionLeftoverLinkTest {
    private static final String CONTAINER = "container";
    private static final String KEY = "key";
    private static final byte[] CONTENT =
            "content".getBytes(StandardCharsets.UTF_8);

    private FileSystem fileSystem;
    private Path containerPath;
    private AbstractNio2BlobStore store;
    private String older;
    private String current;

    /** A versioning store over a filesystem the test looks into. */
    private static final class Nio2Store extends AbstractNio2BlobStore {
        Nio2Store(Path root) {
            super(root);
        }

        @Override
        public boolean supportsVersioning() {
            return true;
        }
    }

    @BeforeEach
    public void setUp() throws IOException {
        fileSystem = Jimfs.newFileSystem(Configuration.unix().toBuilder()
                .setAttributeViews("posix", "user")
                .setWorkingDirectory("/")
                .build());
        store = new Nio2Store(fileSystem.getPath("/"));
        store.createContainer(CONTAINER);
        store.putBucketVersioning(CONTAINER, BucketVersioningStatus.ENABLED);
        containerPath = fileSystem.getPath("/", CONTAINER);
        older = put();
        current = put();
        // what the write that died left: the current version linked under
        // a name past every other the key has
        var keyDir = archivedNames().get(0).getParent();
        Files.createLink(keyDir.resolve("9999999999999999"),
                containerPath.resolve(KEY));
    }

    @AfterEach
    public void tearDown() throws IOException {
        fileSystem.close();
    }

    @Test
    public void testCurrentVersionListsOnce() {
        assertThat(versionIds()).containsExactly(current, older);
    }

    @Test
    public void testDeletedCurrentVersionStaysDeleted() {
        store.removeBlob(DeleteObjectRequest.builder()
                .bucket(CONTAINER).key(KEY).versionId(current).build());

        assertThat(versionIds()).containsExactly(older);
    }

    @Test
    public void testNextWriteRemovesSecondName() throws IOException {
        String newest = put();

        assertThat(versionIds()).containsExactly(newest, current, older);
        assertThat(archivedNames()).hasSize(2);
    }

    private String put() {
        return store.putBlob(PutObjectRequest.builder()
                        .bucket(CONTAINER).key(KEY)
                        .contentLength((long) CONTENT.length)
                        .build(),
                new ByteArrayInputStream(CONTENT)).versionId();
    }

    private List<String> versionIds() {
        return store.listVersions(ListObjectVersionsRequest.builder()
                        .bucket(CONTAINER).build()).versions().stream()
                .map(ObjectVersion::versionId)
                .toList();
    }

    /** The files of the key's archived versions. */
    private List<Path> archivedNames() throws IOException {
        try (var keyDirs = Files.list(
                containerPath.resolve(".s3proxy-versions"))) {
            var keyDir = keyDirs.findFirst().orElseThrow();
            try (var names = Files.list(keyDir)) {
                return names.toList();
            }
        }
    }
}
