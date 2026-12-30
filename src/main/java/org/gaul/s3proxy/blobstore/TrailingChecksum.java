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

package org.gaul.s3proxy.blobstore;

import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;

/**
 * A body handed to {@link BlobStore#uploadMultipartPart} whose flexible
 * checksum follows it, as an aws-chunked trailer, rather than arriving as
 * a header on the request.  The frontend checks the body against the
 * trailer before it hands over the last byte, so a store that has read the
 * body to its end and stored it may record the value as the part's.  A
 * wrapper that changes the bytes on their way to the store must not pass
 * this on.
 */
public interface TrailingChecksum {
    /** The algorithm the request said its trailer would carry. */
    FlexChecksum trailingAlgorithm();

    /**
     * The checksum the trailer carried, base64 as on the wire, once the
     * body has been read to its end; null before.
     */
    @Nullable String trailingValue();
}
