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

import static java.util.Objects.requireNonNull;

import java.util.Base64;
import java.util.List;

import com.google.common.hash.HashCode;

import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.awscore.AwsRequest;
import software.amazon.awssdk.awscore.AwsRequestOverrideConfiguration;
import software.amazon.awssdk.core.interceptor.ExecutionAttribute;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompletedMultipartUpload;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.DeleteBucketRequest;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.Tag;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.utils.http.SdkHttpUtils;

/**
 * Helpers for the SDK request types the {@link BlobStore} SPI consumes.
 * Requests carry the Range header verbatim, e.g. bytes=0-9; backends that
 * emulate ranges parse it with {@link #parseRange}.
 */
public final class SdkRequests {
    private static final ExecutionAttribute<Boolean> ONLY_IF_PUBLIC_READ_MARK =
            new ExecutionAttribute<>("S3ProxyOnlyIfPublicRead");

    /**
     * Rides on a read made for a caller who presented no credentials, as
     * its override configuration: only an object granting AllUsers READ may
     * answer it.  The frontend asks {@link BlobStore#getBlobAccess} first,
     * but that and the read are two calls, and the object under a key can
     * be replaced between them by one with an ACL of its own.  A store that
     * can judge the object it opens therefore refuses such a read with a
     * 403 unless that object is public-read; a store that cannot leaves the
     * frontend's answer standing.  An execution attribute never reaches the
     * wire, and survives a middleware's {@code toBuilder()}.
     */
    public static final AwsRequestOverrideConfiguration ONLY_IF_PUBLIC_READ =
            AwsRequestOverrideConfiguration.builder()
                    .putExecutionAttribute(ONLY_IF_PUBLIC_READ_MARK, true)
                    .build();

    private SdkRequests() {
        throw new AssertionError("intentionally not implemented");
    }

    /** Whether a read carries {@link #ONLY_IF_PUBLIC_READ}. */
    public static boolean onlyIfPublicRead(AwsRequest request) {
        return request.overrideConfiguration()
                .flatMap(configuration -> configuration.executionAttributes()
                        .getOptionalAttribute(ONLY_IF_PUBLIC_READ_MARK))
                .orElse(false);
    }

    /**
     * One bytes= range.  A suffix range bytes=-N is (null, N); an open
     * range bytes=A- is (A, null).
     */
    public record ByteRange(@Nullable Long first, @Nullable Long last) {
        /**
         * Whether this range asks for the whole of an object of
         * {@code size} bytes that is empty: a suffix of any length but
         * zero.  HTTP counts it satisfiable, the whole representation
         * standing in for a suffix longer than it, and S3 answers the
         * empty object with a 200 and no Content-Range, since none can
         * name a range of no bytes.  bytes=-0 selects nothing and stays
         * unsatisfiable.  A store reads such a range as no range at all.
         */
        public boolean wholeOfEmpty(long size) {
            return size == 0 && first == null && last != null && last > 0;
        }

        /**
         * The first and last byte this range names of an object of
         * {@code size} bytes, or null where it names the whole of an empty
         * one.  Throws the 416 InvalidRange shape where it names none.
         */
        @Nullable
        public ByteRange within(long size) {
            if (wholeOfEmpty(size)) {
                return null;
            }
            long from = first != null ? first :
                    Math.max(0, size - requireNonNull(last));
            long to = first == null || last == null ? size - 1 :
                    Math.min(last, size - 1);
            if (from > to) {
                throw S3Exceptions.fromStatusCode(416);
            }
            return new ByteRange(from, to);
        }

        /** The Content-Range of a range {@link #within} answered. */
        public String contentRange(long size) {
            return "bytes " + first + "-" + last + "/" + size;
        }
    }

    /** Formats a closed range request header. */
    public static String range(long first, long last) {
        return "bytes=" + first + "-" + last;
    }

    /**
     * A request's canned ACL normalized to the two states the SPI
     * supports: PUBLIC_READ, or PRIVATE for anything else including none.
     */
    public static ObjectCannedACL aclOrPrivate(
            @Nullable ObjectCannedACL acl) {
        return acl == ObjectCannedACL.PUBLIC_READ ? acl :
                ObjectCannedACL.PRIVATE;
    }

    /**
     * A part request's Content-MD5 as the bytes it names, or null when the
     * request carries none.  The frontend has already rejected anything
     * that does not decode to an MD5.
     */
    @Nullable
    public static HashCode contentMD5(UploadPartRequest request) {
        String contentMD5 = request.contentMD5();
        return contentMD5 == null ? null : HashCode.fromBytes(
                Base64.getDecoder().decode(contentMD5));
    }

    /**
     * A tag set as x-amz-tagging spells it, a URL query of keys and values,
     * or null for no tags, which is what leaves a write untagged.
     */
    public static @Nullable String taggingHeader(List<Tag> tags) {
        if (tags.isEmpty()) {
            return null;
        }
        var header = new StringBuilder();
        for (Tag tag : tags) {
            if (header.length() > 0) {
                header.append('&');
            }
            header.append(SdkHttpUtils.urlEncode(tag.key()))
                    .append('=')
                    .append(SdkHttpUtils.urlEncode(tag.value()));
        }
        return header.toString();
    }

    /** A request to delete {@code bucket} that asks nothing more. */
    public static DeleteBucketRequest deleteBucketRequest(String bucket) {
        return DeleteBucketRequest.builder().bucket(bucket).build();
    }

    /** A request to abort {@code mpu} that asks nothing more. */
    public static AbortMultipartUploadRequest abortRequest(
            MultipartUpload mpu) {
        return AbortMultipartUploadRequest.builder()
                .bucket(mpu.containerName())
                .key(mpu.blobName())
                .uploadId(mpu.id())
                .build();
    }

    /** An unconditional completion request asserting {@code parts}. */
    public static CompleteMultipartUploadRequest completeRequest(
            MultipartUpload mpu, List<CompletedPart> parts) {
        return CompleteMultipartUploadRequest.builder()
                .bucket(mpu.containerName())
                .key(mpu.blobName())
                .uploadId(mpu.id())
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(parts)
                        .build())
                .build();
    }

    /**
     * Parses a request's Range header, or returns null when there is none.
     * Throws the 416 InvalidRange shape on a range no backend can serve:
     * bad syntax, multiple ranges, or negative offsets.
     */
    @Nullable
    public static ByteRange parseRange(@Nullable String range) {
        if (range == null) {
            return null;
        }
        if (!range.startsWith("bytes=")) {
            throw S3Exceptions.fromStatusCode(416);
        }
        String spec = range.substring("bytes=".length());
        if (spec.indexOf(',') != -1 || spec.indexOf('-') == -1) {
            throw S3Exceptions.fromStatusCode(416);
        }
        String[] firstLast = spec.split("-", 2);
        try {
            Long first = firstLast[0].isEmpty() ? null :
                    Long.parseLong(firstLast[0]);
            Long last = firstLast[1].isEmpty() ? null :
                    Long.parseLong(firstLast[1]);
            if ((first == null && last == null) ||
                    (first != null && first < 0) ||
                    (last != null && last < 0)) {
                throw S3Exceptions.fromStatusCode(416);
            }
            return new ByteRange(first, last);
        } catch (NumberFormatException nfe) {
            throw S3Exceptions.fromStatusCode(416, nfe);
        }
    }
}
