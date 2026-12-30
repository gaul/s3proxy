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

package org.gaul.s3proxy.crypto;

import java.io.IOException;

import org.jspecify.annotations.Nullable;

/**
 * An encrypted object was overwritten between two of the backend reads that
 * serve one request.  What the first learned of it -- its size, its part
 * paddings -- does not describe what the second returned, so the request has
 * to start over.
 */
public final class ObjectReplacedException extends IOException {
    private static final long serialVersionUID = 1L;

    public ObjectReplacedException(String blobName,
            @Nullable Throwable cause) {
        super("Encrypted object " + blobName +
                " was replaced while it was being read.", cause);
    }
}
