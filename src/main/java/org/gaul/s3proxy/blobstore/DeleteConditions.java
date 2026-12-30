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

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * A conditional delete judged against the object's own metadata, for a
 * store whose backend cannot judge it, following Ceph RGW: delete stays
 * idempotent, so an absent object satisfies any condition, and the
 * conditions guard only an object that exists.  HTTP dates carry whole
 * seconds, so the stored time is compared at that granularity.
 */
public final class DeleteConditions {
    private DeleteConditions() {
        throw new AssertionError("intentionally unimplemented");
    }

    /** Whether the request names any condition. */
    public static boolean any(DeleteObjectRequest request) {
        return any(request.ifMatch(), request.ifMatchSize(),
                request.ifMatchLastModifiedTime());
    }

    public static boolean any(@Nullable String ifMatch,
            @Nullable Long ifMatchSize, @Nullable Instant ifMatchTime) {
        return ifMatch != null || ifMatchSize != null || ifMatchTime != null;
    }

    /**
     * Judges the request's conditions against what {@code store} reports
     * for the object, and deletes it through {@code store} without them
     * when they hold.  A request naming a version is judged against that
     * version and removes it.  A version already gone is nothing to delete,
     * which answers as a delete that found nothing; a delete marker has no
     * ETag, size or time to compare, and removing it -- how S3 undeletes a
     * key -- is what the request asked for.  Atomic only as far as the
     * caller makes it, by holding off writes for the duration.
     */
    public static DeleteObjectResponse judgeAndDelete(BlobStore store,
            DeleteObjectRequest request) {
        HeadObjectResponse metadata;
        try {
            metadata = store.blobMetadataIfPresent(HeadObjectRequest.builder()
                    .bucket(request.bucket())
                    .key(request.key())
                    .versionId(request.versionId())
                    .build());
        } catch (S3Exception se) {
            if ("NoSuchVersion".equals(S3Exceptions.errorCode(se))) {
                return DeleteObjectResponse.builder().build();
            }
            if (se.statusCode() != 405) {
                throw se;
            }
            metadata = null;
        }
        check(metadata, request.ifMatch(), request.ifMatchSize(),
                request.ifMatchLastModifiedTime());
        return store.removeBlob(request.toBuilder()
                .ifMatch(null)
                .ifMatchSize(null)
                .ifMatchLastModifiedTime(null)
                .build());
    }

    /**
     * Throws 412 PreconditionFailed unless the object, null when absent,
     * meets every condition named.
     */
    public static void check(@Nullable HeadObjectResponse metadata,
            @Nullable String ifMatch, @Nullable Long ifMatchSize,
            @Nullable Instant ifMatchTime) {
        if (metadata == null) {
            return;
        }
        if (ifMatch != null && !ifMatch.equals("*")) {
            String eTag = metadata.eTag();
            if (eTag == null || !unquote(ifMatch).equals(unquote(eTag))) {
                throw S3Exceptions.fromStatusCode(412);
            }
        }
        if (ifMatchSize != null &&
                !ifMatchSize.equals(metadata.contentLength())) {
            throw S3Exceptions.fromStatusCode(412);
        }
        if (ifMatchTime != null) {
            Instant lastModified = metadata.lastModified();
            if (lastModified == null ||
                    !lastModified.truncatedTo(ChronoUnit.SECONDS).equals(
                            ifMatchTime.truncatedTo(ChronoUnit.SECONDS))) {
                throw S3Exceptions.fromStatusCode(412);
            }
        }
    }

    private static String unquote(String eTag) {
        return eTag.length() >= 2 && eTag.startsWith("\"") &&
                eTag.endsWith("\"") ?
                eTag.substring(1, eTag.length() - 1) : eTag;
    }
}
