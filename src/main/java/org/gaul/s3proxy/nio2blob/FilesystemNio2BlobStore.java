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

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;

public final class FilesystemNio2BlobStore extends AbstractNio2BlobStore {
    /** Whether the base directory keeps what a version is told apart by. */
    private final boolean versions;

    public FilesystemNio2BlobStore(String baseDir) {
        // cannot be closed
        super(FileSystems.getDefault().getPath(baseDir));
        if (!Files.exists(getRoot())) {
            throw new RuntimeException(
                    new NoSuchFileException(getRoot().toString()));
        }
        versions = supportsUserAttributes(getRoot());
    }

    /**
     * A version is told apart from the object of a key, and from every other
     * version of it, by the user extended attributes on its file alone, so
     * a base directory that keeps none answers no and every versioning
     * request is a 501.  There is no other place for them: a file beside
     * each version would be one more name for POSIX clients to see, and to
     * leave behind when they move or delete the object.
     */
    @Override
    public boolean supportsVersioning() {
        return versions;
    }
}
