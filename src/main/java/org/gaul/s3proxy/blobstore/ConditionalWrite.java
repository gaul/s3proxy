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

/**
 * The writes S3 conditions on If-Match and If-None-Match, for {@link
 * BlobStore#checkWriteConditions}: a store may judge them for some and not
 * for others.
 */
public enum ConditionalWrite {
    PUT("Conditional writes are not supported by this backend."),
    COPY("Conditional copies are not supported by this backend."),
    COMPLETE("Conditional writes are not supported by this backend.");

    private final String refusal;

    ConditionalWrite(String refusal) {
        this.refusal = refusal;
    }

    /** What a store that judges no condition on this write answers. */
    public String refusal() {
        return refusal;
    }
}
