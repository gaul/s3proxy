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

package org.gaul.s3proxy;

import java.util.Set;

public final class Quirks {
    /** Blobstores which do not support blob-level access control. */
    public static final Set<String> NO_BLOB_ACCESS_CONTROL = Set.of(
            "azureblob",
            "openstack-swift"
    );

    /** Blobstores which do not support the Cache-Control header. */
    public static final Set<String> NO_CACHE_CONTROL_SUPPORT = Set.of(
            "google-cloud-storage",
            "openstack-swift",
            "sftp"
    );

    /** Blobstores which do not support the Content-Encoding header. */
    public static final Set<String> NO_CONTENT_ENCODING = Set.of(
            "google-cloud-storage",
            "sftp"
    );

    /** Blobstores which do not support the Content-Language header. */
    public static final Set<String> NO_CONTENT_LANGUAGE = Set.of(
            "openstack-swift",
            "sftp"
    );

    /**
     * Blobstores which store only the object bytes.  SFTP servers offer no
     * portable user extended attributes, so everything the nio2 stores keep
     * in xattrs -- content metadata, user metadata, ETags, checksums,
     * storage class, and directory-marker identity -- does not survive the
     * write, and reads report defaults instead.
     */
    public static final Set<String> NO_PERSISTED_METADATA = Set.of(
            "sftp"
    );

    /**
     * The stores built on AbstractNio2BlobStore.  They share path and
     * listing semantics -- directory markers, the reserved "/" key,
     * relative-path rejection -- which the nio2-specific tests pin on
     * every member.
     */
    public static final Set<String> NIO2_BACKENDS = Set.of(
            "filesystem",
            "sftp",
            "transient"
    );

    /**
     * Stores that keep an upload's parts as blobs of their own, beside a
     * stub recording the upload, in the container: the parts can be read
     * back to verify a completion's checksums, and the stub keeps what the
     * upload was created with until completion, as Azure's and GCS's do.
     * Before the stores kept that record themselves the handler wrote it,
     * under {@link org.gaul.s3proxy.blobstore.Constants#MULTIPART_STUB_PREFIX},
     * and such stubs left behind are still hidden from listings.
     */
    public static final Set<String> MULTIPART_REQUIRES_STUB = Set.of(
            "filesystem",
            "sftp",
            "transient"
    );

    /**
     * Blobstores that evaluate If-None-Match as they write the blob, so
     * S3Proxy must not check the condition itself beforehand.  If-Match is not
     * among them: it needs a compare-and-swap the filesystem cannot offer.
     */
    public static final Set<String> NATIVE_IF_NONE_MATCH = Set.of(
            "filesystem",
            "transient"
    );

    /**
     * Blobstores whose write answers an If-Match naming an ETag by itself,
     * down to the object that is not there: S3 calls that NoSuchKey rather
     * than a condition that failed, and a member says the same.  The others
     * are asked whether the object exists before the write, which costs a
     * round trip and leaves a window between the looking and the writing.
     * S3 answers NoSuchKey itself on PutObject, CopyObject and
     * CompleteMultipartUpload, a current delete marker included; GCS has no
     * ETag condition, but its store reads the object to emulate one and
     * answers the same.
     * If-Match: * belongs to none of them -- Azure documents the wildcard
     * for If-None-Match alone and S3 refuses it as NotImplemented -- so
     * S3Proxy settles that form itself whoever is underneath.
     */
    public static final Set<String> NATIVE_IF_MATCH = Set.of(
            "aws-s3",
            "azureblob",
            "google-cloud-storage"
    );

    /**
     * Blobstores whose copyBlob judges If-Match and If-None-Match against
     * the destination in the request that writes it.  Swift's copy takes
     * neither.
     */
    public static final Set<String> NATIVE_CONDITIONAL_COPY = Set.of(
            "aws-s3",
            "azureblob",
            "google-cloud-storage"
    );

    /**
     * Blobstores whose completeMultipartUpload evaluates the conditional
     * headers itself.  This is not the same set as for a plain put: Swift's
     * manifest PUT only honours If-None-Match: *, so it cannot answer a
     * condition naming an ETag.  GCS resolves a named ETag to the matching
     * generation and pins the compose to it, the way its plain put does.
     */
    public static final Set<String> NATIVE_CONDITIONAL_COMPLETE = Set.of(
            "aws-s3",
            "azureblob",
            "filesystem",
            "google-cloud-storage",
            "transient"
    );

    /**
     * Blobstores whose delete evaluates the conditions itself, atomically
     * with the removal.  The others leave them to the frontend, which can
     * only compare against a read of its own and so is limited to stores
     * this process is the only writer of.  Which conditions a member
     * honors is its own affair: S3 forwards all three and answers for
     * them, while Azure conditions a delete on the ETag alone.
     */
    public static final Set<String> NATIVE_CONDITIONAL_DELETE = Set.of(
            "aws-s3",
            "azureblob"
    );

    /**
     * Blobstores that judge a flexible checksum a write carries, and so
     * refuse to keep a body that does not match the value asserted for it.
     * Elsewhere the value travels as user metadata alone, for the read side
     * to answer with: S3Proxy checks the bytes wherever the store will not,
     * but a check of its own can only refuse the request, not unmake a
     * write the store has already taken.  A part is offered its checksum
     * whoever holds it, since ListParts says whether it was kept.
     */
    public static final Set<String> NATIVE_CHECKSUMS = Set.of(
            "aws-s3"
    );

    /** Blobstores with opaque ETags. */
    public static final Set<String> OPAQUE_ETAG = Set.of(
            "azureblob",
            "google-cloud-storage"
    );

    /**
     * Blobstores that cannot grant anonymous writes: Azure public access is
     * read-only by definition and Swift write ACLs cannot name a referrer.
     * Both refuse public-read-write rather than grant half of it.
     */
    public static final Set<String> NO_PUBLIC_WRITE_ACCESS = Set.of(
            "azureblob",
            "openstack-swift"
    );

    private Quirks() {
        throw new AssertionError("Intentionally unimplemented");
    }
}
