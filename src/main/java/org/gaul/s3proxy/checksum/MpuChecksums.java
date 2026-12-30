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

import static java.util.Objects.requireNonNull;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

import jakarta.servlet.http.HttpServletRequest;

import org.gaul.s3proxy.AwsHttpHeaders;
import org.gaul.s3proxy.CompleteMultipartUploadRequest;
import org.gaul.s3proxy.S3ErrorCode;
import org.gaul.s3proxy.S3ProxyException;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.checksums.SdkChecksum;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;

/**
 * The flexible-checksum bookkeeping of a multipart upload: which algorithm
 * the completion request's parts declare, the true per-part digests re-read
 * from the hidden part blobs of stub backends, and the composite or
 * full-object checksum the finished object reports.
 */
public final class MpuChecksums {
    /** Values of x-amz-checksum-type. */
    public static final String COMPOSITE = "COMPOSITE";
    public static final String FULL_OBJECT = "FULL_OBJECT";

    private MpuChecksums() {
    }

    /**
     * Which kind of checksum a stored value is.  Only a composite carries the
     * "-&lt;partCount&gt;" suffix, base64 having no use for a hyphen.
     */
    public static String checksumType(String value) {
        return value.indexOf('-') >= 0 ? COMPOSITE : FULL_OBJECT;
    }

    /**
     * Reject malformed x-amz-checksum-* request header values before
     * considering their meaning.  A valid value is either a bare base64
     * digest of the algorithm's length or a composite
     * "&lt;base64&gt;-&lt;partCount&gt;".  Base64 never contains '-', so its
     * presence always marks the composite suffix.  A digest that is not
     * valid base64 of the right length is 400 BadDigest, the same answer a
     * well formed digest that does not match the body gets; a malformed
     * part count describes the request rather than the digest and stays
     * 400 InvalidRequest.
     */
    public static void validateHeaderValues(HttpServletRequest request) {
        for (FlexChecksum checksum : FlexChecksum.values()) {
            String value = request.getHeader(checksum.header());
            if (value == null) {
                continue;
            }
            String base64Part = value;
            int dash = value.indexOf('-');
            if (dash >= 0) {
                base64Part = value.substring(0, dash);
                int count;
                try {
                    count = Integer.parseInt(value.substring(dash + 1));
                } catch (NumberFormatException nfe) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                            "Value for " + checksum.header() +
                            " header is invalid.", nfe, Map.of());
                }
                if (count < 1 || count > 10_000) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                            "Value for " + checksum.header() +
                            " header is invalid.");
                }
            }
            checksum.decodeValue(base64Part);
        }
    }

    /**
     * The algorithm of the x-amz-checksum-* header a CompleteMultipartUpload
     * carries, which states the finished object's checksum, or null when it
     * carries none.  More than one is refused, as S3 does.
     */
    @Nullable
    public static FlexChecksum headerAlgorithm(HttpServletRequest request) {
        FlexChecksum found = null;
        for (FlexChecksum checksum : FlexChecksum.values()) {
            if (request.getHeader(checksum.header()) != null) {
                if (found != null) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                            "Expecting a single x-amz-checksum- header." +
                            " Multiple checksum Types are not allowed.");
                }
                found = checksum;
            }
        }
        return found;
    }

    /**
     * The algorithm a CompleteMultipartUpload is held to.  The header leads:
     * it is the part of a presigned completion the signature covers, while
     * the XML is whatever the holder of the URL sends, so the XML naming no
     * checksum, or another algorithm's, must not let the header go unread.
     * Parts that name another algorithm than the header are refused.
     */
    @Nullable
    public static FlexChecksum algorithm(HttpServletRequest request,
            CompleteMultipartUploadRequest cmu) {
        FlexChecksum header = headerAlgorithm(request);
        FlexChecksum parts = algorithm(cmu);
        if (header != null && parts != null && header != parts) {
            throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                    "The " + header.header() + " header does not match" +
                    " the " + parts.lower() + " checksums of the parts.");
        }
        return header != null ? header : parts;
    }

    /**
     * The single checksum algorithm the CompleteMultipartUpload request's
     * parts declare, null when no part carries a checksum, rejecting a mix
     * of algorithms.
     */
    @Nullable
    public static FlexChecksum algorithm(CompleteMultipartUploadRequest cmu) {
        if (cmu.parts() == null) {
            return null;
        }
        FlexChecksum algorithm = null;
        for (CompleteMultipartUploadRequest.Part part : cmu.parts()) {
            for (FlexChecksum candidate : FlexChecksum.values()) {
                if (candidate.value(part) != null) {
                    if (algorithm != null && algorithm != candidate) {
                        throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                                "More than one checksum algorithm was" +
                                " supplied for the parts.");
                    }
                    algorithm = candidate;
                }
            }
        }
        return algorithm;
    }

    /**
     * Compute each referenced part's true checksum by re-reading the hidden
     * part blobs of a store that {@link BlobStore#readsMultipartParts}, so
     * the result matches the uploaded content rather than the per-part
     * values the completion request asserts.  S3 holds a part to the value
     * asserted for it as it does to the ETag, so one that is not the part's
     * own is 400 InvalidPart, unless the store keeps other bytes than the
     * client sent.
     * The length comes back too, since combining CRCs into a full-object
     * checksum needs it.  The parts are read through the upload, as they
     * were written, so that every middleware in between finds them where it
     * put them; every referenced part has a digest in the result.
     */
    public static Map<Integer, PartChecksum> hashPartContents(
            BlobStore blobStore, MultipartUpload mpu, FlexChecksum algorithm,
            CompleteMultipartUploadRequest cmu) throws IOException {
        var digests = new HashMap<Integer, PartChecksum>();
        // deduplicate by part number (last wins), as compute does
        SortedMap<Integer, CompleteMultipartUploadRequest.Part> sorted =
                new TreeMap<>();
        for (CompleteMultipartUploadRequest.Part part :
                requireNonNull(cmu.parts())) {
            sorted.put(part.partNumber(), part);
        }
        boolean asUploaded = blobStore.keepsMultipartPartContent();
        for (var entry : sorted.entrySet()) {
            int partNumber = entry.getKey();
            String value = algorithm.value(entry.getValue());
            byte[] asserted = value == null ? null :
                    algorithm.decodeValue(value);
            ResponseInputStream<GetObjectResponse> blob;
            try {
                blob = blobStore.getMultipartPart(mpu, partNumber);
            } catch (NoSuchKeyException nske) {
                // The part was listed a moment ago, so it has gone since.
                // Its content is the only thing that vouches for the
                // checksum; the value the request asserts is not.
                throw new S3ProxyException(S3ErrorCode.INVALID_PART, nske);
            }
            SdkChecksum digest = algorithm.newChecksum();
            long length = 0;
            try (InputStream partIs = blob) {
                byte[] buffer = new byte[16384];
                while (true) {
                    int count = partIs.read(buffer);
                    if (count == -1) {
                        break;
                    }
                    digest.update(buffer, 0, count);
                    length += count;
                }
            }
            byte[] actual = digest.getChecksumBytes();
            if (asUploaded && asserted != null &&
                    !MessageDigest.isEqual(asserted, actual)) {
                throw new S3ProxyException(S3ErrorCode.INVALID_PART);
            }
            digests.put(partNumber, new PartChecksum(actual, length));
        }
        return digests;
    }

    /**
     * Whether the upload asked for a checksum describing the whole object
     * rather than the parts.  A store that records the choice made at
     * initiation answers {@code recorded}; backends without one have only the
     * completion request to go on, where a value carrying no
     * "-&lt;partCount&gt;" suffix is the weaker hint that a full object was
     * meant -- weaker because a composite may be spelled without its suffix
     * too, so a store that records the choice is believed ahead of it.
     */
    public static boolean fullObjectUpload(@Nullable ChecksumType recorded,
            HttpServletRequest request, FlexChecksum algorithm) {
        if (!algorithm.supportsFullObject()) {
            return false;
        } else if (!algorithm.supportsComposite()) {
            return true;
        }
        if (recorded == ChecksumType.FULL_OBJECT) {
            return true;
        } else if (recorded == ChecksumType.COMPOSITE) {
            return false;
        }
        String type = request.getHeader(AwsHttpHeaders.CHECKSUM_TYPE);
        if (type != null) {
            return type.equalsIgnoreCase(FULL_OBJECT);
        }
        String provided = request.getHeader(algorithm.header());
        return provided != null && provided.indexOf('-') < 0;
    }

    /**
     * Refuse a composite completion that leaves a part's checksum out, as
     * {@link #compute} does, before anything reads the parts.
     */
    public static void requirePartChecksums(
            CompleteMultipartUploadRequest cmu, FlexChecksum algorithm) {
        SortedMap<Integer, CompleteMultipartUploadRequest.Part> sorted =
                new TreeMap<>();
        for (CompleteMultipartUploadRequest.Part part :
                requireNonNull(cmu.parts())) {
            sorted.put(part.partNumber(), part);
        }
        for (var entry : sorted.entrySet()) {
            if (algorithm.value(entry.getValue()) == null) {
                throw missingPartChecksum(algorithm, entry.getKey());
            }
        }
    }

    private static S3ProxyException missingPartChecksum(
            FlexChecksum algorithm, int partNumber) {
        return new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                "The upload was created using a " + algorithm.lower() +
                " checksum. The complete request must include the" +
                " checksum for each part. It was missing for part " +
                partNumber + " in the request.");
    }

    /**
     * Enforce the per-part flexible checksums carried by a
     * CompleteMultipartUpload request and compute the composite checksum S3
     * returns for the finished object.  Modern AWS SDKs attach a per-part
     * checksum for every part when the upload was created with a checksum
     * algorithm; S3 rejects the completion when those checksums are missing
     * from some parts or are malformed.  Returns the composite checksum
     * (base64(hash(concatenated part digests)) plus a "-&lt;partCount&gt;"
     * suffix), preferring the true digests in {@code partChecksums} over the
     * client-asserted values.
     */
    @Nullable
    public static Result compute(HttpServletRequest request,
            CompleteMultipartUploadRequest cmu, FlexChecksum algorithm,
            @Nullable Map<Integer, PartChecksum> partChecksums,
            Map<Integer, Long> partSizes, boolean fullObject) {
        // Deduplicate by part number (last wins) and sort ascending so the
        // parts are folded together in canonical order.
        SortedMap<Integer, CompleteMultipartUploadRequest.Part> sorted =
                new TreeMap<>();
        for (CompleteMultipartUploadRequest.Part part :
                requireNonNull(cmu.parts())) {
            sorted.put(part.partNumber(), part);
        }

        // Every part must supply the checksum, matching S3's requirement that
        // a checksum-initiated upload include a per-part checksum for each
        // part.  A composite hashes the concatenated part digests; a full
        // object folds the part CRCs into the CRC of the whole.
        SdkChecksum composite = algorithm.newChecksum();
        byte[] combined = null;
        for (var entry : sorted.entrySet()) {
            String value = algorithm.value(entry.getValue());
            PartChecksum part = partChecksums != null ?
                    partChecksums.get(entry.getKey()) : null;
            if (value == null && fullObject) {
                // S3 asks no part checksums of a full-object upload.  The
                // parts as stored still give the whole object's; a store
                // that cannot show them gives none here, and is either
                // judging the header itself or was refused it.
                if (part == null) {
                    return null;
                }
            } else if (value == null) {
                throw missingPartChecksum(algorithm, entry.getKey());
            }
            byte[] digest = part != null ? part.digest() :
                    algorithm.decodeValue(requireNonNull(value));
            if (!fullObject) {
                composite.update(digest);
                continue;
            }
            long length = part != null ? part.length() :
                    partSizes.getOrDefault(entry.getKey(), -1L);
            if (length < 0) {
                // without the part's length the CRCs cannot be folded, so
                // report no checksum rather than a wrong one
                return null;
            }
            combined = combined == null ? digest :
                    algorithm.combine(combined, digest, length);
        }

        String computed;
        if (fullObject) {
            if (combined == null) {
                return null;
            }
            computed = algorithm.encodeRaw(combined);
        } else {
            computed = algorithm.encodeRaw(composite.getChecksumBytes()) +
                    "-" + sorted.size();
        }

        // If the client asserted the expected checksum on the completion
        // request, validate our computation against it.  S3 reads this
        // header only as the finished object's checksum -- never as the
        // request body's, even alongside x-amz-sdk-checksum-algorithm -- and
        // takes a composite with the "-<partCount>" suffix left off, which
        // is how minio-go spells it.
        String provided = request.getHeader(algorithm.header());
        if (provided != null && !matches(provided, computed)) {
            throw new S3ProxyException(S3ErrorCode.BAD_DIGEST);
        }

        return new Result(algorithm, computed);
    }

    /**
     * Whether the checksum a completion states for the object is the one
     * computed for it.  S3 takes a composite with its "-&lt;partCount&gt;"
     * suffix left off, which is how minio-go spells it.
     */
    public static boolean matches(String provided, String computed) {
        int dash = computed.lastIndexOf('-');
        return provided.equals(computed) ||
                (dash >= 0 && provided.equals(computed.substring(0, dash)));
    }

    /**
     * The checksum of an upload made from the CRCs its store recorded for
     * the parts as they were uploaded, in part-number order: the CRC of the
     * whole object folded from them, or the composite hashed from them with
     * its "-&lt;partCount&gt;" suffix.  Only valid when the algorithm
     * {@link FlexChecksum#supportsFullObject}.
     */
    public static String fromRecordedParts(FlexChecksum algorithm,
            boolean fullObject, List<PartChecksum> parts) {
        if (fullObject) {
            byte[] combined = null;
            for (PartChecksum part : parts) {
                combined = combined == null ? part.digest() :
                        algorithm.combine(combined, part.digest(),
                                part.length());
            }
            return algorithm.encodeRaw(combined != null ? combined :
                    algorithm.newChecksum().getChecksumBytes());
        }
        SdkChecksum composite = algorithm.newChecksum();
        for (PartChecksum part : parts) {
            composite.update(part.digest());
        }
        return algorithm.encodeRaw(composite.getChecksumBytes()) + "-" +
                parts.size();
    }

    /** The computed checksum of a completed multipart object. */
    public record Result(FlexChecksum algorithm, String value) {
    }

    /** An uploaded part's true digest and length. */
    @SuppressWarnings("ArrayRecordComponent")
    public record PartChecksum(byte[] digest, long length) {
    }
}
