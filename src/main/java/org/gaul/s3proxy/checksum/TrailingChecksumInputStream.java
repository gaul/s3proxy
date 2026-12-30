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

package org.gaul.s3proxy.checksum;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;

import org.gaul.s3proxy.blobstore.TrailingChecksum;
import org.jspecify.annotations.Nullable;

/**
 * A part's body, as the store reads it, that answers for the checksum
 * trailer of the aws-chunked request underneath once it has been read.
 */
public final class TrailingChecksumInputStream extends FilterInputStream
        implements TrailingChecksum {
    // FilterInputStream declares in as nullable
    private final InputStream delegate;
    private final ChunkedInputStream chunked;
    private final FlexChecksum algorithm;

    public TrailingChecksumInputStream(InputStream is,
            ChunkedInputStream chunked, FlexChecksum algorithm) {
        super(is);
        this.delegate = is;
        this.chunked = chunked;
        this.algorithm = algorithm;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        return delegate.read(b, off, len);
    }

    @Override
    public FlexChecksum trailingAlgorithm() {
        return algorithm;
    }

    @Override
    public @Nullable String trailingValue() {
        return chunked.trailerValue();
    }
}
