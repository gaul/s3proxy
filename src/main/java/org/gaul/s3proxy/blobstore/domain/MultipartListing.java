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

package org.gaul.s3proxy.blobstore.domain;

import java.util.List;

import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.Part;

/**
 * The parts of an upload, listed for a completion of it.  A store that reads
 * more than the parts to complete an upload may answer with a listing of its
 * own that carries what it read, and complete from that rather than read the
 * upload a second time; anything else completes as though nothing had been
 * listed.
 */
public interface MultipartListing {
    /** The parts, in ascending part-number order. */
    List<Part> parts();

    /**
     * The checksum algorithm the upload was created with, where the store
     * read its record along with the parts, or null.
     * {@link org.gaul.s3proxy.blobstore.BlobStore#multipartChecksumAlgorithm}
     * answers the same for a store that reads it on its own.
     */
    default @Nullable FlexChecksum checksumAlgorithm() {
        return null;
    }

    /**
     * The checksum type the upload was created with, where the store read
     * its record along with the parts, or null.
     * {@link org.gaul.s3proxy.blobstore.BlobStore#multipartChecksumType}
     * answers the same for a store that reads it on its own.
     */
    default @Nullable ChecksumType checksumType() {
        return null;
    }

    /** A listing that carries the parts and nothing else. */
    static MultipartListing of(List<Part> parts) {
        List<Part> copy = List.copyOf(parts);
        return () -> copy;
    }
}
