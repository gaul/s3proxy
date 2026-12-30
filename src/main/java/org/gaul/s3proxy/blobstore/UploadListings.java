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

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

import com.google.common.base.Strings;

import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.services.s3.model.CommonPrefix;
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsRequest;
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsResponse;
import software.amazon.awssdk.services.s3.model.ListPartsRequest;
import software.amazon.awssdk.services.s3.model.ListPartsResponse;
import software.amazon.awssdk.services.s3.model.MultipartUpload;
import software.amazon.awssdk.services.s3.model.Part;

/**
 * One page of ListMultipartUploads cut from every upload a store has, for
 * the stores that can only enumerate them: what the request selects, in
 * S3's order, with the uploads of a key the delimiter folds counted once
 * as a common prefix.
 *
 * <p>A page that ends in a common prefix names that prefix as its next key
 * marker, and the next page resumes after every key folded into it.  S3
 * itself does not: its next key marker is the last upload's key, or empty
 * when a page holds only a prefix, so the prefix comes again on the next
 * page and a client paging one entry at a time never gets past it
 * (measured on S3 and on LocalStack, which copies it, 2026-11-24).  A
 * client that follows the markers it is given finishes here either way.
 *
 * <p>Likewise one page of ListParts, for the stores that can only list
 * every part of an upload.
 */
public final class UploadListings {
    /** S3 answers at most this many entries a page. */
    public static final int MAX_UPLOADS = 1000;

    /** S3 answers at most this many parts a page. */
    public static final int MAX_PARTS = 1000;

    private UploadListings() {
        throw new AssertionError("intentionally unimplemented");
    }

    /**
     * By key, as S3 lists them, and within a key by upload ID, which is
     * the order the upload-id-marker resumes in.  S3 orders a key's
     * uploads by when they were initiated; a store whose IDs do not sort
     * that way differs only there.
     */
    private static Comparator<MultipartUpload> byKey(
            Comparator<String> keyOrder) {
        return Comparator.comparing(MultipartUpload::key, keyOrder)
                .thenComparing(MultipartUpload::uploadId);
    }

    public static ListMultipartUploadsResponse page(
            Collection<MultipartUpload> uploads,
            ListMultipartUploadsRequest request) {
        return page(uploads, request, KeyOrder.UTF_8);
    }

    private static ListMultipartUploadsResponse page(
            Collection<MultipartUpload> uploads,
            ListMultipartUploadsRequest request,
            Comparator<String> keyOrder) {
        String prefix = Strings.nullToEmpty(request.prefix());
        String delimiter = Strings.emptyToNull(request.delimiter());
        String keyMarker = Strings.emptyToNull(request.keyMarker());
        // S3 ignores the upload-id-marker without a key-marker
        String uploadIdMarker = keyMarker == null ? null :
                Strings.emptyToNull(request.uploadIdMarker());
        int maxUploads = maxUploads(request);

        var selected = uploads.stream()
                .filter(upload -> upload.key().startsWith(prefix))
                .sorted(byKey(keyOrder))
                .toList();

        var page = new ArrayList<MultipartUpload>();
        var prefixes = new ArrayList<CommonPrefix>();
        String lastPrefix = null;
        String nextKeyMarker = null;
        String nextUploadIdMarker = null;
        boolean truncated = false;
        for (var upload : selected) {
            String key = upload.key();
            String rolled = rollUp(key, prefix, delimiter);
            if (keyMarker != null) {
                int compare = keyOrder.compare(key, keyMarker);
                if (compare < 0 || (compare == 0 && (uploadIdMarker == null ||
                        upload.uploadId().compareTo(uploadIdMarker) <= 0))) {
                    continue;
                }
                // A marker that is a common prefix resumes after every key
                // folded into it, which all sort after the prefix itself.
                if (keyMarker.equals(rolled)) {
                    continue;
                }
            }
            if (rolled != null && rolled.equals(lastPrefix)) {
                continue;
            }
            if (page.size() + prefixes.size() == maxUploads) {
                truncated = true;
                break;
            }
            if (rolled != null) {
                prefixes.add(CommonPrefix.builder().prefix(rolled).build());
                lastPrefix = rolled;
                nextKeyMarker = rolled;
                nextUploadIdMarker = null;
            } else {
                page.add(upload);
                nextKeyMarker = key;
                nextUploadIdMarker = upload.uploadId();
            }
        }

        var response = ListMultipartUploadsResponse.builder()
                .uploads(page)
                .commonPrefixes(prefixes)
                .isTruncated(truncated);
        if (truncated) {
            response.nextKeyMarker(nextKeyMarker)
                    .nextUploadIdMarker(nextUploadIdMarker);
        }
        return response.build();
    }

    /**
     * One page cut from a store's listing of its uploads in S3's order,
     * started where the request's markers point -- see
     * {@link UploadNames#startName} -- and read no further than the page
     * and the entry after it.  A group of keys the backend folded itself
     * comes as one upload whose key is the group's common prefix.  The
     * uploads the backend cannot list in order, the few whose keys are too
     * long to name a stub by, are added whole.
     *
     * @param keyOrder the order the backend lists keys in: the page is cut
     *     by the order the next one resumes in, or it skips what the two
     *     place differently
     */
    public static ListMultipartUploadsResponse pageFromOrdered(
            Iterable<MultipartUpload> ordered,
            Collection<MultipartUpload> unordered,
            ListMultipartUploadsRequest request,
            Comparator<String> keyOrder) {
        String prefix = Strings.nullToEmpty(request.prefix());
        String delimiter = Strings.emptyToNull(request.delimiter());
        // the page, the entry after it, and one the markers pass over
        int wanted = maxUploads(request) + 2;
        var candidates = new ArrayList<MultipartUpload>(unordered);
        int entries = 0;
        String lastEntry = null;
        for (var upload : ordered) {
            candidates.add(upload);
            String rolled = rollUp(upload.key(), prefix, delimiter);
            String entry = rolled != null ? rolled :
                    upload.key() + UploadNames.SEPARATOR + upload.uploadId();
            if (!entry.equals(lastEntry)) {
                ++entries;
                lastEntry = entry;
            }
            // Stopped here rather than on asking for the next, which could
            // have the backend send a page more only to be looked at.  The
            // last entry only tells there is more, so a group of keys it
            // starts need not be read through.
            if (entries == wanted) {
                break;
            }
        }
        return page(candidates, request, keyOrder);
    }

    /** The page length a request asks for, no more than S3 answers. */
    public static int maxUploads(ListMultipartUploadsRequest request) {
        return request.maxUploads() == null ? MAX_UPLOADS :
                Math.min(request.maxUploads(), MAX_UPLOADS);
    }

    /**
     * One page of ListParts cut from every part of an upload, given in
     * ascending part-number order: the parts numbered after the request's
     * part-number marker, at most its max-parts of them.  As on S3, the next
     * marker is the last part on the page, whether or not more follow, and 0
     * when the page holds none (measured on S3 for LocalStack's snapshots,
     * 2026-02-21).
     */
    public static ListPartsResponse partsPage(List<Part> parts,
            ListPartsRequest request) {
        int marker = request.partNumberMarker() == null ? 0 :
                request.partNumberMarker();
        int maxParts = maxParts(request);
        var page = new ArrayList<Part>();
        boolean truncated = false;
        for (Part part : parts) {
            if (part.partNumber() <= marker) {
                continue;
            }
            if (page.size() == maxParts) {
                truncated = true;
                break;
            }
            page.add(part);
        }
        return ListPartsResponse.builder()
                .bucket(request.bucket())
                .key(request.key())
                .uploadId(request.uploadId())
                .partNumberMarker(marker)
                .nextPartNumberMarker(page.isEmpty() ? 0 :
                        page.get(page.size() - 1).partNumber())
                .maxParts(maxParts)
                .isTruncated(truncated)
                .parts(page)
                .build();
    }

    /** The page length a request asks for, no more than S3 answers. */
    public static int maxParts(ListPartsRequest request) {
        return request.maxParts() == null ? MAX_PARTS :
                Math.min(request.maxParts(), MAX_PARTS);
    }

    /**
     * The common prefix a key folds into: the key up to and including the
     * first delimiter after the request's prefix, or null for a key the
     * delimiter leaves alone.
     */
    public static @Nullable String rollUp(String key, String prefix,
            @Nullable String delimiter) {
        if (delimiter == null) {
            return null;
        }
        int at = key.indexOf(delimiter, prefix.length());
        return at < 0 ? null : key.substring(0, at + delimiter.length());
    }
}
