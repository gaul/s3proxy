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

package org.gaul.s3proxy.middleware;

import static com.google.common.base.Preconditions.checkArgument;
import static java.util.Objects.requireNonNull;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.spec.KeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ExecutionException;
import java.util.regex.Matcher;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import com.google.common.base.CharMatcher;
import com.google.common.base.Strings;
import com.google.common.base.Throwables;
import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import com.google.common.collect.ImmutableList;
import com.google.common.util.concurrent.UncheckedExecutionException;

import org.gaul.s3proxy.S3ProxyConstants;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.CustomerKeys;
import org.gaul.s3proxy.blobstore.DeleteConditions;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.ChecksumValidatingInputStream;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.gaul.s3proxy.crypto.Constants;
import org.gaul.s3proxy.crypto.Decryption;
import org.gaul.s3proxy.crypto.Encryption;
import org.gaul.s3proxy.crypto.ObjectReplacedException;
import org.gaul.s3proxy.crypto.PartPadding;
import org.gaul.s3proxy.crypto.PartPaddings;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.CommonPrefix;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CopyObjectResponse;
import software.amazon.awssdk.services.s3.model.CopyObjectResult;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.GetObjectAclRequest;
import software.amazon.awssdk.services.s3.model.GetObjectAclResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.MetadataDirective;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.TaggingDirective;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

@SuppressWarnings("UnstableApiUsage")
public final class EncryptedBlobStore extends ForwardingBlobStore {
    /** Marks a continuation token minted by {@link #listGroupingHere}. */
    private static final String GROUPING_TOKEN_PREFIX = "s3enc-";

    /**
     * How often a read starts over because the object was overwritten under
     * it.  Each turn loses only to a write that landed during it, so more
     * than a few means a key written without pause.
     */
    private static final int MAX_READ_ATTEMPTS = 5;

    /**
     * The part paddings of the objects most recently read.  Finding them
     * costs a backend read per part, and a client fetching a large object
     * asks for it in many ranged chunks, so an object walked once serves
     * every chunk of that download instead of paying the walk again for
     * each.  An overwrite lands under a different key, since the identity
     * below carries the ETag, size and modification time the walk was made
     * against; the bound counts paddings rather than objects, an object of
     * a thousand parts being a thousand times the object to hold.
     */
    private final Cache<String, PartPaddings> partPaddings =
            CacheBuilder.newBuilder()
                    .maximumWeight(100_000)
                    .<String, PartPaddings>weigher(
                        (key, paddings) -> paddings.size() + 1)
                    .build();

    /**
     * The plaintext sizes of the objects most recently listed whose ETag
     * does not state their part count.  Such a size is only found by reading
     * the object's final padding, and a listing names up to a thousand
     * objects, so
     * without this every listing of a bucket pays a backend read per key
     * again -- a thousand round trips, held on the request's thread, for a
     * request that costs its sender nothing.  Named by the same identity as
     * above, so a replaced object is counted afresh; the bound counts the
     * characters of the identities held, since that is what an entry weighs
     * and a key may be a kilobyte long.
     */
    private final Cache<String, Long> listedSizes =
            CacheBuilder.newBuilder()
                    .maximumWeight(16 << 20)
                    .<String, Long>weigher(
                        (identity, size) -> identity.length())
                    .build();

    private SecretKeySpec secretKey;

    private EncryptedBlobStore(BlobStore blobStore, Properties properties)
            throws IllegalArgumentException {
        super(blobStore);

        String password = properties.getProperty(
            S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_PASSWORD);
        checkArgument(!Strings.isNullOrEmpty(password),
            "Password for encrypted blobstore is not set");

        String salt = properties.getProperty(
            S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_SALT);
        checkArgument(!Strings.isNullOrEmpty(salt),
            "Salt for encrypted blobstore is not set");
        initStore(password, salt);
    }

    public static BlobStore newEncryptedBlobStore(BlobStore blobStore,
        Properties properties) throws IOException {
        return new EncryptedBlobStore(blobStore, properties);
    }

    private void initStore(String password, String salt)
            throws IllegalArgumentException {
        try {
            SecretKeyFactory factory =
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            KeySpec spec =
                new PBEKeySpec(password.toCharArray(), salt.getBytes(), 65536,
                    128);
            SecretKey tmp = factory.generateSecret(spec);
            secretKey = new SecretKeySpec(tmp.getEncoded(), "AES");
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException(e);
        }
    }

    private ListObjectsV2Response filteredList(String container,
            ListObjectsV2Response page) {
        var builder = ImmutableList.<S3Object>builder();
        for (S3Object object : page.contents()) {
            builder.add(clientObject(container, object));
        }

        return page.toBuilder()
                .contents(builder.build())
                .build();
    }

    /**
     * A listed object as the client knows it: an encrypted blob drops the
     * .s3enc suffix and reports the plaintext size rather than the padded
     * stored size.
     */
    private S3Object clientObject(String container, S3Object object) {
        if (!isEncrypted(object.key())) {
            return object;
        }
        return object.toBuilder()
                .key(removeEncryptedSuffix(object.key()))
                .size(plaintextSize(container, object))
                .build();
    }

    /** The key a stored name is listed under. */
    private String clientKey(String storedName) {
        return isEncrypted(storedName) ?
                removeEncryptedSuffix(storedName) : storedName;
    }

    /**
     * Whether a delimiter can match where a stored name's suffix is: inside
     * ".s3enc", or across the join between the key and it.  The backend
     * groups stored names, so with such a delimiter it folds the object
     * "report" -- stored "report.s3enc" -- into a common prefix "report."
     * and the object is gone from the listing.
     */
    private static boolean delimiterMeetsSuffix(String delimiter) {
        String suffix = Constants.S3_ENC_SUFFIX;
        if (delimiter.isEmpty()) {
            return false;
        }
        if (suffix.contains(delimiter)) {
            return true;
        }
        for (int i = 1; i < suffix.length(); ++i) {
            if (delimiter.endsWith(suffix.substring(0, i))) {
                return true;
            }
        }
        return false;
    }

    /** The common prefix a key falls under, or null when it is listed. */
    private static @Nullable String commonPrefixOf(String key, String prefix,
            String delimiter) {
        if (!key.startsWith(prefix)) {
            return null;
        }
        int index = key.indexOf(delimiter, prefix.length());
        return index < 0 ? null :
                key.substring(0, index + delimiter.length());
    }

    /**
     * Lists with the delimiter applied here, to the keys, rather than by
     * the backend to the stored names.  The backend is listed flat and
     * resumed by start-after, so the continuation token this answers is its
     * own: the last stored name it consumed.
     */
    private ListObjectsV2Response listGroupingHere(
            ListObjectsV2Request request) {
        String container = request.bucket();
        String delimiter = requireNonNull(request.delimiter());
        String prefix = Strings.nullToEmpty(request.prefix());
        int maxKeys = request.maxKeys() == null ? 1000 : request.maxKeys();

        String after = request.startAfter();
        // the group the previous page ended in, already reported there
        String skipPrefix = null;
        if (after != null) {
            // A start-after that is itself a common prefix is how a V1
            // listing resumes after one: the whole group is behind it.
            if (after.equals(commonPrefixOf(after, prefix, delimiter))) {
                skipPrefix = after;
            } else {
                after = blobNameWithSuffix(after);
            }
        }
        String token = request.continuationToken();
        if (token != null) {
            // as S3 answers a token it never issued
            var foreign = S3Exceptions.invalidArgument(
                    "The continuation token provided is incorrect");
            if (!token.startsWith(GROUPING_TOKEN_PREFIX)) {
                throw foreign;
            }
            try {
                after = new String(Base64.getUrlDecoder().decode(
                        token.substring(GROUPING_TOKEN_PREFIX.length())),
                        StandardCharsets.UTF_8);
            } catch (IllegalArgumentException iae) {
                // The prefix, but no base64 after it: not one this store
                // minted either.  Uncaught, it reached the client as a 500.
                throw foreign;
            }
            skipPrefix = commonPrefixOf(clientKey(after), prefix, delimiter);
        }

        var contents = ImmutableList.<S3Object>builder();
        var prefixes = new LinkedHashSet<String>();
        int count = 0;
        String lastConsumed = null;
        boolean truncated = false;
        while (maxKeys > 0 && !truncated) {
            var page = delegate().list(ListObjectsV2Request.builder()
                    .bucket(container)
                    .prefix(request.prefix())
                    .startAfter(after)
                    .build());
            for (S3Object object : page.contents()) {
                String group = commonPrefixOf(clientKey(object.key()),
                        prefix, delimiter);
                boolean reported = group != null && (group.equals(
                        skipPrefix) || prefixes.contains(group));
                if (!reported) {
                    if (count == maxKeys) {
                        truncated = true;
                        break;
                    }
                    ++count;
                    if (group != null) {
                        prefixes.add(group);
                    } else {
                        contents.add(clientObject(container, object));
                    }
                }
                lastConsumed = object.key();
            }
            if (truncated || page.contents().isEmpty() ||
                    !Boolean.TRUE.equals(page.isTruncated())) {
                break;
            }
            after = page.contents().get(page.contents().size() - 1).key();
        }

        return ListObjectsV2Response.builder()
                .name(container)
                .prefix(request.prefix())
                .delimiter(delimiter)
                .maxKeys(maxKeys)
                .keyCount(count)
                .contents(contents.build())
                .commonPrefixes(prefixes.stream()
                        .map(group -> CommonPrefix.builder()
                                .prefix(group).build())
                        .toList())
                .isTruncated(truncated)
                .nextContinuationToken(!truncated || lastConsumed == null ?
                        null : GROUPING_TOKEN_PREFIX +
                        Base64.getUrlEncoder().encodeToString(
                                lastConsumed.getBytes(StandardCharsets.UTF_8)))
                .build();
    }

    /**
     * The plaintext size of a listed encrypted object: the stored size less
     * the padding, counted from the eTag's part suffix or, failing that, by
     * reading the final part padding -- the same fallbacks blobMetadata
     * takes.  The read is made once for an object and remembered, so that
     * listing it again costs nothing, and listings of the same object that
     * arrive together wait on the one read rather than each making their
     * own.
     *
     * <p>That read is made for one object on behalf of a page of them, so
     * a read the store refuses must not become the listing's answer: one
     * object deleted since the page was drawn up, or resting under a
     * customer key this store has no way to present, would take the whole
     * bucket's listing with it, and whoever may write to the bucket could
     * put it there.  Such an object is listed at the size of one written in
     * a single piece.
     */
    private long plaintextSize(String container, S3Object object) {
        long blobSize = requireNonNull(object.size());
        Matcher matcher =
            Constants.MPU_ETAG_SUFFIX_PATTERN.matcher(object.eTag());
        if (matcher.find()) {
            int parts = Integer.parseInt(requireNonNull(matcher.group(1)));
            return blobSize - (long) Constants.PADDING_BLOCK_SIZE * parts;
        }
        // Smaller than one padding it cannot be encrypted, which is how
        // PartPaddings.read serves it, and there is no padding to range for.
        if (blobSize < Constants.PADDING_BLOCK_SIZE) {
            return blobSize;
        }
        // NUL-joined for the reason partPaddingsOf gives.
        String identity = String.join("\0", container, object.key(),
                object.eTag(), String.valueOf(blobSize),
                String.valueOf(object.lastModified()));
        try {
            return listedSizes.get(identity, () -> {
                PartPadding lastPartPadding = PartPaddings.readLast(
                        delegate(), container, object.key(), blobSize);
                if (lastPartPadding.getPart() <= 1) {
                    return blobSize - Constants.PADDING_BLOCK_SIZE;
                }
                // the last part's number is not how many parts there are
                return walkedPlaintextSize(container, object.key(),
                        HeadObjectResponse.builder()
                                .contentLength(blobSize)
                                .eTag(object.eTag())
                                .lastModified(object.lastModified())
                                .build());
            });
        } catch (ExecutionException | UncheckedExecutionException e) {
            Throwable cause = requireNonNull(e.getCause());
            // A 4xx is the store's answer about this one object, and is not
            // remembered, nor is one replaced since the page was drawn up;
            // anything else is the store failing, which still fails the
            // listing.
            if (cause instanceof ObjectReplacedException ||
                    (cause instanceof S3Exception se &&
                    se.statusCode() / 100 == 4)) {
                return blobSize - Constants.PADDING_BLOCK_SIZE;
            }
            Throwables.throwIfUnchecked(cause);
            throw new RuntimeException(cause);
        }
    }

    /**
     * The plaintext size of a multipart object, found by walking its
     * paddings.  The last padding names its part's number, and that is not
     * how many parts there are: an upload of parts 1 and 5 has two.  Taking
     * the number for the count subtracted a padding block for each part
     * that was never uploaded, so HEAD and listings reported fewer bytes
     * than a GET went on to serve.
     */
    private long walkedPlaintextSize(String container, String storedName,
            HeadObjectResponse head) throws IOException {
        return partPaddingsOf(container, storedName, head)
                .getUnencryptedSize();
    }

    private boolean isEncrypted(String blobName) {
        return blobName.endsWith(Constants.S3_ENC_SUFFIX);
    }

    private String removeEncryptedSuffix(String blobName) {
        return blobName.substring(0,
            blobName.length() - Constants.S3_ENC_SUFFIX.length());
    }

    /**
     * A write's user metadata less the keys this store keeps its own
     * bookkeeping under.  blobMetadata believes what it finds there -- the
     * part count is subtracted from the stored size unexamined -- and only
     * releases through 3.3.0 ever wrote them, so one arriving now is a
     * client's: left in place, whoever may write an object decides the size
     * every HEAD of it reports, or with a count that is no number makes HEAD
     * and all that rests on it fail.  They are dropped here rather than where
     * requests are parsed because what reaches this store is what it later
     * reads back: UserMetadataReplacerBlobStore sits above it and can map
     * another spelling onto a reserved key.  Metadata names are case
     * insensitive, so any spelling is dropped.
     */
    private static Map<String, String> withoutReservedMetadata(
            Map<String, String> metadata) {
        if (metadata.keySet().stream().noneMatch(
                EncryptedBlobStore::isReservedMetadataKey)) {
            // untouched, a request that stated no metadata still states none
            return metadata;
        }
        var kept = new LinkedHashMap<String, String>(metadata);
        kept.keySet().removeIf(EncryptedBlobStore::isReservedMetadataKey);
        return kept;
    }

    private static boolean isReservedMetadataKey(String key) {
        String prefix = Constants.METADATA_PREFIX;
        return key.regionMatches(/*ignoreCase=*/ true, 0, prefix, 0,
                prefix.length());
    }

    /**
     * The plaintext size of an encrypted object's HEAD: the stored size
     * less the padding, counted from the parts metadata, the eTag's part
     * suffix or, failing both, by reading the final part padding.
     */
    private long plaintextHeadSize(String container, String storedName,
            HeadObjectResponse head) throws ObjectReplacedException {
        long blobSize = requireNonNull(head.contentLength());
        String partsMetadata = head.metadata().get(
                Constants.METADATA_ENCRYPTION_PARTS);
        if (partsMetadata != null) {
            int parts = Integer.parseInt(partsMetadata);
            return blobSize - (long) Constants.PADDING_BLOCK_SIZE * parts;
        }
        Matcher matcher = Constants.MPU_ETAG_SUFFIX_PATTERN.matcher(
                requireNonNull(head.eTag()));
        if (matcher.find()) {
            int parts = Integer.parseInt(requireNonNull(matcher.group(1)));
            return blobSize - (long) Constants.PADDING_BLOCK_SIZE * parts;
        }
        try {
            if (PartPaddings.readLast(delegate(), container, storedName,
                    blobSize).getPart() <= 1) {
                return blobSize - Constants.PADDING_BLOCK_SIZE;
            }
            return walkedPlaintextSize(container, storedName, head);
        } catch (ObjectReplacedException e) {
            throw e;
        } catch (IOException e) {
            throw new UncheckedIOException(
                "Failed to read part-padding from encrypted blob", e);
        }
    }

    /**
     * The paddings of one encrypted object, walked at most once while any
     * request still holds the answer.  Concurrent readers of the same object
     * -- the several chunks a download has in flight at once -- wait on the
     * one walk rather than each starting their own.
     */
    private PartPaddings partPaddingsOf(String container, String blobName,
            HeadObjectResponse meta) throws IOException {
        // An object answering no ETag cannot be told apart from the
        // one that replaced it at the same size and second, and a
        // remembered walk of the first would decrypt the second with
        // the wrong IVs.  Walk it every time instead, as this always
        // did.
        String eTag = meta.eTag();
        if (eTag == null) {
            return PartPaddings.read(delegate(), meta, container,
                    blobName);
        }
        // NUL joins the identity because it is the one byte neither a
        // bucket nor a key may contain, so no two objects share one.
        String identity = String.join("\0", container, blobName, eTag,
                String.valueOf(meta.contentLength()),
                String.valueOf(meta.lastModified()));
        try {
            return partPaddings.get(identity, () -> PartPaddings.read(
                    delegate(), meta, container, blobName));
        } catch (ExecutionException | UncheckedExecutionException e) {
            Throwable cause = requireNonNull(e.getCause());
            if (cause instanceof IOException ioe) {
                throw ioe;
            }
            Throwables.throwIfUnchecked(cause);
            throw new UncheckedIOException(new IOException(cause));
        }
    }

    /**
     * The name the object of this key is stored under, allowing for one
     * written before encryption was turned on, which rests under the key
     * itself.  That allowance stops at a key ending in the suffix: the
     * unsuffixed name of "X.s3enc" is where the object of key "X" is stored,
     * so falling back to it would hand that object to a request for a key
     * that does not exist -- its ciphertext to a GET, and the object itself
     * to a DELETE.  Such a key names its suffixed form or nothing.
     */
    private String blobNameWithSuffix(String container, String name) {
        String nameWithSuffix = blobNameWithSuffix(name);
        if (isEncrypted(name) ||
                delegate().blobExists(container, nameWithSuffix)) {
            name = nameWithSuffix;
        }
        return name;
    }

    /**
     * The name an object of this key is stored under.  Applied to every key
     * arriving from a client, without first asking whether the key already
     * looks stored: {@link #isEncrypted} answers whether a name ends in the
     * suffix, which is not the same question as whether this store has
     * already added one, and a client key may legitimately end in ".s3enc".
     * Suffixing only the keys that did not would map "X" and "X.s3enc" onto
     * the same stored object, so writing one silently replaced the other,
     * deleting one deleted the other, and only "X" was ever listed.  Since
     * the reverse direction removes exactly one suffix, adding exactly one
     * here is what makes the two invert: "X" is stored as "X.s3enc" and
     * "X.s3enc" as "X.s3enc.s3enc", each naming only itself.
     */
    private String blobNameWithSuffix(String name) {
        return name + Constants.S3_ENC_SUFFIX;
    }

    /**
     * Removes the object a key was stored as before encryption was turned
     * on, which the key's encrypted form replaces.  Every lookup prefers the
     * suffixed name and falls back to the key itself, so an older object
     * left there is hidden only for as long as the encrypted one exists:
     * deleting that one would bring the older back, content and ACL both,
     * and until then it rests in the store unencrypted and is listed beside
     * its replacement.  A key ending in the suffix has no such form -- its
     * unsuffixed name is where another key is stored; see {@link
     * #blobNameWithSuffix(String, String)}.
     */
    private void removeUnencryptedBlob(String container, String name) {
        if (isEncrypted(name)) {
            return;
        }
        try {
            if (delegate().blobExists(container, name)) {
                delegate().removeBlob(container, name);
            }
        } catch (S3Exception se) {
            // A store may refuse a name it takes with the suffix on -- the
            // filesystem ones refuse a key whose last segment is "." -- and
            // a name nothing can be stored under holds no older object.
            if (se.statusCode() != 400) {
                throw se;
            }
        }
    }

    /**
     * Refuse a write that would rest an object under a customer key.  This
     * store reads what it wrote with no caller's key to present -- the
     * padding behind a listed size, the stored name behind a delete, the
     * metadata before a read -- and a backend that performs SSE-C answers
     * none of those without the key.  Such an object could not be listed,
     * read back or deleted through this store, so it is not written.
     */
    private static void checkNoCustomerKey(@Nullable String algorithm,
            @Nullable String key, @Nullable String keyMD5) {
        if (algorithm != null || key != null || keyMD5 != null) {
            throw S3Exceptions.notImplemented("Server-side encryption" +
                    " with customer-provided keys is not supported.");
        }
    }

    /**
     * Reads an object, which takes several reads of the backend: its size,
     * the paddings that hold its IVs, and its ciphertext.  An overwrite that
     * lands between them leaves one object's IVs to decrypt another's bytes,
     * which AES does without complaint, so a read that finds the object
     * replaced starts over with the new one.
     */
    @Override
    public ResponseInputStream<GetObjectResponse> getBlob(
        GetObjectRequest request) {
        for (int attempt = 1;; ++attempt) {
            try {
                return getBlobOnce(request);
            } catch (ObjectReplacedException ore) {
                if (attempt == MAX_READ_ATTEMPTS) {
                    throw S3Exceptions.slowDown(ore);
                }
            }
        }
    }

    private ResponseInputStream<GetObjectResponse> getBlobOnce(
        GetObjectRequest request) throws ObjectReplacedException {

        // adjust the blob name
        String containerName = request.bucket();
        String blobName = blobNameWithSuffix(request.key());

        // get the metadata to determine the blob size; a plaintext blob
        // has no suffixed name, which is the absence this reads for
        HeadObjectResponse meta = delegate().blobMetadataIfPresent(
                containerName, blobName);

        try {
            // we have a blob that ends with .s3enc
            if (meta != null) {
                // init defaults
                long offset = 0;
                long end = 0;
                long length = -1;

                var range = SdkRequests.parseRange(request.range());
                if (range != null) {
                    if (range.first() == null) {
                        // handle to read from the end
                        end = requireNonNull(range.last());
                        length = end;
                    } else if (range.last() == null) {
                        // handle to read from an offset till the end
                        offset = range.first();
                    } else {
                        // handle to read from an offset
                        offset = range.first();
                        end = range.last();
                        length = end - offset + 1;
                    }
                }

                // init decryption
                PartPaddings paddings = partPaddingsOf(containerName,
                    blobName, meta);
                Decryption decryption = new Decryption(secretKey, paddings,
                    offset, length);

                var delegateRequest = request.toBuilder()
                        .key(blobName);
                boolean unsatisfiable = false;
                if (decryption.isEncrypted() && range != null) {
                    // A range that starts at or past the end of the plaintext
                    // selects no bytes, which S3 answers 416.  The backend
                    // cannot say so for us: it compares the range computed
                    // below with the padded ciphertext, which still holds
                    // bytes there, and decrypting those fails.
                    long decryptedSize = decryption.getUnencryptedSize();
                    long first = range.first() != null ? offset :
                            Math.max(0, decryptedSize - end);
                    unsatisfiable = first >= decryptedSize;

                    long startAt = decryption.getStartAt();
                    long endAt = decryption.getEncryptedSize();

                    if (offset == 0 && end > 0 && length == end) {
                        // handle to read from the end
                        startAt = decryption.calculateTail();
                    } else if (range.first() != null &&
                            range.last() != null) {
                        // handle to read up to an end, from byte 0 as from
                        // any other offset: reading on to the end of the
                        // object has the store send all of it for one byte
                        endAt = decryption.calculateEndAt(end);
                    }

                    // replace the caller's range with our single computed one.
                    // An unsatisfiable one still asks the backend, so that
                    // the request's conditions are judged before its range,
                    // but for a single byte: none of the answer is used, and
                    // closing it may read all that was asked for.
                    delegateRequest.range(unsatisfiable ?
                            SdkRequests.range(0, 0) :
                            SdkRequests.range(startAt, endAt));
                }

                ResponseInputStream<GetObjectResponse> blob;
                try {
                    blob = delegate().getBlob(delegateRequest.build());
                } catch (S3Exception se) {
                    // The range asked for lies within the object the
                    // paddings describe, so it is another that lacks it.
                    if (se.statusCode() == 416 && decryption.isEncrypted()) {
                        throw new ObjectReplacedException(blobName, se);
                    }
                    throw se;
                }

                InputStream is;
                try {
                    long storedSize = requireNonNull(meta.contentLength());
                    paddings.checkSameObject(blob.response(), blobName,
                            storedSize);
                    Long whole = blob.response().contentLength();
                    if (range == null && whole != null &&
                            whole != storedSize) {
                        // what a read without a range says of the size
                        throw new ObjectReplacedException(blobName,
                                /*cause=*/ null);
                    }

                    if (unsatisfiable) {
                        // The refusal tells the plaintext's size, so the read
                        // is judged against the customer key first: a read
                        // the store answered was not refused for it there.
                        CustomerKeys.enforce(meta.sseCustomerKeyMD5(),
                                request.sseCustomerAlgorithm(),
                                request.sseCustomerKey(),
                                request.sseCustomerKeyMD5());
                        throw S3Exceptions.fromStatusCode(416);
                    }

                    // open the streams and pass them through the decryption
                    is = decryption.openStream(blob);
                } catch (IOException | RuntimeException e) {
                    // Nothing else closes the backend's response, and on a
                    // store that pools connections the one it holds is lost.
                    try {
                        blob.close();
                    } catch (IOException ioe) {
                        // The stream is being abandoned; ignore close
                        // failures.
                    }
                    throw e;
                }

                // adjust the content length if the blob is encrypted
                long contentLength = requireNonNull(
                    blob.response().contentLength());
                if (decryption.isEncrypted()) {
                    contentLength = decryption.getContentLength();
                }

                var responseBuilder = blob.response().toBuilder()
                        .contentLength(contentLength);
                if (decryption.isEncrypted()) {
                    // The backend's digest describes ciphertext, not this body.
                    responseBuilder = FlexChecksum.clearOn(responseBuilder);
                }
                if (range != null) {
                    long decryptedSize = decryption.getUnencryptedSize();
                    long startRange;
                    long endRange;
                    if (offset == 0 && end > 0 && length == end) {
                        // bytes=-N: last N bytes, clamped to the whole object
                        // when N exceeds the size
                        startRange = Math.max(0, decryptedSize - end);
                        endRange = decryptedSize - 1;
                    } else if (length < 0) {
                        // bytes=A-: from offset to end
                        startRange = offset;
                        endRange = decryptedSize - 1;
                    } else {
                        // bytes=A-B, with the end clamped to the last byte so
                        // an over-length range reports what is actually sent
                        startRange = offset;
                        endRange = Math.min(end, decryptedSize - 1);
                    }
                    responseBuilder.contentRange("bytes " + startRange + "-" +
                            endRange + "/" + decryptedSize);
                }
                return SdkResponses.getResponse(responseBuilder.build(), is);
            } else {
                // we suppose to return a unencrypted blob
                // since no metadata was found -- but never the stored form
                // of another key; see blobNameWithSuffix(String, String)
                if (isEncrypted(request.key())) {
                    request = request.toBuilder().key(blobName).build();
                }
                return delegate().getBlob(request);
            }

        } catch (ObjectReplacedException e) {
            throw e;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Judges a write's If-None-Match against an object written before
     * encryption was turned on.  The write goes to the suffixed name and the
     * store below resolves the condition there as it publishes, but the
     * condition is about the key, and such an object rests under the key
     * itself: see {@link #blobNameWithSuffix(String, String)}.  Without this
     * a write that may only create would replace what the key answers.
     * Looking ahead of the write is enough, since nothing this store writes
     * arrives under the bare name but a copy of another such object.
     */
    private void checkIfNoneMatch(String container, String name,
            @Nullable String ifNoneMatch) {
        if (ifNoneMatch == null) {
            return;
        }
        String stored = blobNameWithSuffix(container, name);
        if (isEncrypted(stored)) {
            // the name the write goes to, which the store below judges
            return;
        }
        HeadObjectResponse head = delegate().blobMetadataIfPresent(container,
                stored);
        if (head == null) {
            return;
        }
        String eTag = head.eTag();
        CharMatcher quote = CharMatcher.is('"');
        if (ifNoneMatch.equals("*") || (eTag != null &&
                quote.trimFrom(ifNoneMatch).equals(quote.trimFrom(eTag)))) {
            throw S3Exceptions.preconditionFailed(/*cause=*/ null);
        }
    }

    /**
     * Judges a write's If-Match against an object written before encryption
     * was turned on, which rests under the key itself, where the store below
     * finds nothing under the suffixed name the write goes to and answers
     * that there is no such key.
     *
     * @return whether such an object met the condition.  The write is then
     *     to go under If-None-Match "*" instead, so that it is refused if
     *     another write has replaced the object by the time it lands.
     */
    private boolean unencryptedBlobMeetsIfMatch(String container, String name,
            @Nullable String ifMatch) {
        if (ifMatch == null) {
            return false;
        }
        String stored = blobNameWithSuffix(container, name);
        if (isEncrypted(stored)) {
            // the name the write goes to, which the store below judges
            return false;
        }
        HeadObjectResponse head = delegate().blobMetadataIfPresent(container,
                stored);
        if (head == null) {
            return false;
        }
        String eTag = head.eTag();
        CharMatcher quote = CharMatcher.is('"');
        if (!ifMatch.equals("*") && (eTag == null ||
                !quote.trimFrom(ifMatch).equals(quote.trimFrom(eTag)))) {
            throw S3Exceptions.preconditionFailed(/*cause=*/ null);
        }
        return true;
    }

    @Override
    public PutObjectResponse putBlob(PutObjectRequest request,
        InputStream payload) {
        checkNoCustomerKey(request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        checkIfNoneMatch(request.bucket(), request.key(),
                request.ifNoneMatch());
        if (unencryptedBlobMeetsIfMatch(request.bucket(), request.key(),
                request.ifMatch())) {
            request = request.toBuilder().ifMatch(null).ifNoneMatch("*")
                    .build();
        }
        long contentLength = requireNonNull(request.contentLength());
        InputStream encrypted;
        try {
            // the store is not handed the MD5, so judge the plaintext here
            encrypted = new Encryption(secretKey,
                ChecksumValidatingInputStream.forContentMD5(payload,
                    request.contentMD5(), contentLength), 1).openStream();
        } catch (IOException | GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
        // adjust the encrypted content length by adding the padding block
        // size; drop the MD5 and the flexible checksums since encryption
        // changes the bytes they describe
        String key = request.key();
        PutObjectResponse response = delegate().putBlob(
                FlexChecksum.clearOn(request.toBuilder()
                .key(blobNameWithSuffix(key))
                .metadata(withoutReservedMetadata(request.metadata()))
                .contentLength(contentLength + Constants.PADDING_BLOCK_SIZE)
                .contentMD5(null))
                .build(), encrypted);
        removeUnencryptedBlob(request.bucket(), key);
        return response;
    }

    /**
     * Not recorded, as putBlob drops the checksums a request carries: the
     * stored object is the ciphertext, and its ETag is not the one the
     * frontend would vouch for the value with.
     */
    @Override
    public boolean recordChecksumMetadata(String container, String name,
            String eTag, String metadataKey, String value) {
        return false;
    }

    @Override
    public CopyObjectResponse copyBlob(CopyObjectRequest request) {
        checkNoCustomerKey(request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());

        // replacement metadata is a client's, as a put's is
        request = request.toBuilder()
                .metadata(withoutReservedMetadata(request.metadata()))
                .build();

        // if we copy an encrypted blob
        // make sure to add suffix to the destination blob name
        // A source ending in the suffix is never read unsuffixed, which
        // would copy another key's ciphertext; absent, it stays absent.
        String blobName = blobNameWithSuffix(request.sourceKey());
        if (isEncrypted(request.sourceKey()) ||
                delegate().blobExists(request.sourceBucket(), blobName)) {
            checkIfNoneMatch(request.destinationBucket(),
                    request.destinationKey(), request.ifNoneMatch());
            if (unencryptedBlobMeetsIfMatch(request.destinationBucket(),
                    request.destinationKey(), request.ifMatch())) {
                request = request.toBuilder().ifMatch(null).ifNoneMatch("*")
                        .build();
            }
            String destinationKey = request.destinationKey();
            CopyObjectResponse response = delegate().copyBlob(
                    request.toBuilder()
                    .sourceKey(blobName)
                    .destinationKey(blobNameWithSuffix(destinationKey))
                    .build());
            removeUnencryptedBlob(request.destinationBucket(),
                    destinationKey);
            return response;
        }

        return copyPlaintextBlob(request);
    }

    /**
     * Copies a source that rests in plaintext, one written before encryption
     * was turned on or by a store that does not encrypt.  The backend's own
     * copy would write the destination in plaintext too, and under the key
     * itself rather than its suffixed name, so the source is read and stored
     * again through {@link #putBlob}, as any other write is.
     */
    @SuppressWarnings("deprecation")
    private CopyObjectResponse copyPlaintextBlob(CopyObjectRequest request) {
        try (var source = getCopySource(request)) {
            GetObjectResponse metadata = source.response();
            // The source answers only to the key the copy-source fields
            // present, which the backend's own copy would have judged; the
            // aws-s3 backend's service judged the read already.
            CustomerKeys.enforce(metadata.sseCustomerKeyMD5(),
                    request.copySourceSSECustomerAlgorithm(),
                    request.copySourceSSECustomerKey(),
                    request.copySourceSSECustomerKeyMD5());

            var putRequest = PutObjectRequest.builder()
                    .bucket(request.destinationBucket())
                    .key(request.destinationKey())
                    .contentLength(requireNonNull(metadata.contentLength()))
                    // the destination's conditions, which putBlob judges
                    .ifMatch(request.ifMatch())
                    .ifNoneMatch(request.ifNoneMatch())
                    .acl(request.acl())
                    .storageClass(request.storageClassAsString())
                    .serverSideEncryption(
                            request.serverSideEncryptionAsString())
                    .ssekmsKeyId(request.ssekmsKeyId())
                    .ssekmsEncryptionContext(
                            request.ssekmsEncryptionContext())
                    .bucketKeyEnabled(request.bucketKeyEnabled())
                    .sseCustomerAlgorithm(request.sseCustomerAlgorithm())
                    .sseCustomerKey(request.sseCustomerKey())
                    .sseCustomerKeyMD5(request.sseCustomerKeyMD5());
            if (request.metadataDirective() == MetadataDirective.REPLACE) {
                putRequest.metadata(request.metadata())
                        .cacheControl(request.cacheControl())
                        .contentDisposition(request.contentDisposition())
                        .contentEncoding(request.contentEncoding())
                        .contentLanguage(request.contentLanguage())
                        .contentType(request.contentType())
                        .expires(request.expires());
            } else {
                putRequest.metadata(metadata.metadata())
                        .cacheControl(metadata.cacheControl())
                        .contentDisposition(metadata.contentDisposition())
                        .contentEncoding(metadata.contentEncoding())
                        .contentLanguage(metadata.contentLanguage())
                        .contentType(metadata.contentType())
                        .expires(metadata.expires());
            }
            // The copy's tags, which a backend copy would have carried and
            // a write of the bytes does not unless told.
            if (request.taggingDirective() == TaggingDirective.REPLACE) {
                putRequest.tagging(request.tagging());
            } else if (delegate().supportsTagging()) {
                putRequest.tagging(SdkRequests.taggingHeader(
                        delegate().getObjectTagging(
                                GetObjectTaggingRequest.builder()
                                        .bucket(request.sourceBucket())
                                        .key(request.sourceKey())
                                        .versionId(request.sourceVersionId())
                                        .build())
                                .tagSet()));
            }

            PutObjectResponse result = putBlob(putRequest.build(), source);
            return CopyObjectResponse.builder()
                    .copyObjectResult(CopyObjectResult.builder()
                            .eTag(result.eTag())
                            .build())
                    .versionId(result.versionId())
                    .serverSideEncryption(
                            result.serverSideEncryptionAsString())
                    .ssekmsKeyId(result.ssekmsKeyId())
                    .ssekmsEncryptionContext(result.ssekmsEncryptionContext())
                    .bucketKeyEnabled(result.bucketKeyEnabled())
                    .sseCustomerAlgorithm(result.sseCustomerAlgorithm())
                    .sseCustomerKeyMD5(result.sseCustomerKeyMD5())
                    .build();
        } catch (IOException ioe) {
            throw new UncheckedIOException(ioe);
        }
    }

    /** Opens a copy's source, subject to the copy-source conditions. */
    private ResponseInputStream<GetObjectResponse> getCopySource(
            CopyObjectRequest request) {
        try {
            return delegate().getBlob(GetObjectRequest.builder()
                    .bucket(request.sourceBucket())
                    .key(request.sourceKey())
                    .versionId(request.sourceVersionId())
                    .ifMatch(request.copySourceIfMatch())
                    .ifNoneMatch(request.copySourceIfNoneMatch())
                    .ifModifiedSince(request.copySourceIfModifiedSince())
                    .ifUnmodifiedSince(request.copySourceIfUnmodifiedSince())
                    .sseCustomerAlgorithm(
                            request.copySourceSSECustomerAlgorithm())
                    .sseCustomerKey(request.copySourceSSECustomerKey())
                    .sseCustomerKeyMD5(request.copySourceSSECustomerKeyMD5())
                    .build());
        } catch (S3Exception se) {
            // A read answers an unmet If-None-Match or If-Modified-Since
            // with 304, where a copy answers every unmet condition with 412.
            if (se.statusCode() == 304) {
                throw S3Exceptions.preconditionFailed(se);
            }
            throw se;
        }
    }

    @Override
    public DeleteObjectResponse removeBlob(DeleteObjectRequest request) {
        if (request.ifMatchSize() != null) {
            // The client's size is the plaintext's, and the store beneath
            // holds the ciphertext, so a delete conditioned on it is judged
            // here, against what this store reports.
            return DeleteConditions.judgeAndDelete(this, request);
        }
        String container = request.bucket();
        String key = request.key();
        String stored = blobNameWithSuffix(container, key);
        if (DeleteConditions.any(request)) {
            // The conditions are the encrypted form's, so the older object
            // goes only once it is known to have been deleted.
            DeleteObjectResponse response = delegate().removeBlob(
                    request.toBuilder().key(stored).build());
            if (!stored.equals(key)) {
                removeUnencryptedBlob(container, key);
            }
            return response;
        }
        if (!stored.equals(key)) {
            // The key has an encrypted form, so anything under the key
            // itself is the older object it replaced and goes with it --
            // and goes first, since it is the encrypted form that hides it.
            removeUnencryptedBlob(container, key);
        }
        return delegate().removeBlob(request.toBuilder()
                .key(stored)
                .build());
    }

    /** A size this store judges itself; see removeBlob. */
    @Override
    public void checkDeleteConditions(@Nullable String ifMatch,
            @Nullable Long ifMatchSize, @Nullable Instant ifMatchTime) {
        delegate().checkDeleteConditions(ifMatch, /*ifMatchSize=*/ null,
                ifMatchTime);
    }

    @Override
    public ObjectCannedACL getBlobAccess(String container, String name) {
        name = blobNameWithSuffix(container, name);
        return delegate().getBlobAccess(container, name);
    }

    @Override
    public GetObjectAclResponse getBlobAcl(GetObjectAclRequest request) {
        return delegate().getBlobAcl(request.toBuilder()
                .key(blobNameWithSuffix(request.bucket(), request.key()))
                .build());
    }

    @Override
    public GetObjectTaggingResponse getObjectTagging(
            GetObjectTaggingRequest request) {
        return delegate().getObjectTagging(request.toBuilder()
                .key(blobNameWithSuffix(request.bucket(), request.key()))
                .build());
    }

    @Override
    public PutObjectTaggingResponse putObjectTagging(
            PutObjectTaggingRequest request) {
        return delegate().putObjectTagging(request.toBuilder()
                .key(blobNameWithSuffix(request.bucket(), request.key()))
                .build());
    }

    @Override
    public DeleteObjectTaggingResponse deleteObjectTagging(
            DeleteObjectTaggingRequest request) {
        return delegate().deleteObjectTagging(request.toBuilder()
                .key(blobNameWithSuffix(request.bucket(), request.key()))
                .build());
    }

    @Override
    public boolean blobExists(String container, String name) {
        name = blobNameWithSuffix(container, name);
        return delegate().blobExists(container, name);
    }

    @Override
    public void setBlobAccess(String container, String name,
        ObjectCannedACL access) {
        name = blobNameWithSuffix(container, name);
        delegate().setBlobAccess(container, name, access);
    }

    @Override
    public ListObjectsV2Response list(ListObjectsV2Request request) {
        String delimiter = request.delimiter();
        if (delimiter != null && delimiterMeetsSuffix(delimiter)) {
            return listGroupingHere(request);
        }
        // start-after names a key, so it wants the suffix the stored object
        // carries.  A continuation token names nothing: it is the backend's
        // own bookmark, opaque to everything above it, and travels back down
        // exactly as it came.  Treating it as a key instead broke every
        // backend that does not spell its token as one -- S3 answers base64,
        // which a suffix leaves undecodable.
        String startAfter = request.startAfter();
        if (startAfter != null) {
            request = request.toBuilder()
                    .startAfter(blobNameWithSuffix(startAfter))
                    .build();
        }
        return filteredList(request.bucket(), delegate().list(request));
    }

    @Override
    public MultipartUpload initiateMultipartUpload(
        CreateMultipartUploadRequest request) {
        checkNoCustomerKey(request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        String key = request.key();
        var stored = request.toBuilder()
            .key(blobNameWithSuffix(key))
            .metadata(withoutReservedMetadata(request.metadata()));
        if (delegate().judgesCompletionChecksum()) {
            // Such a store holds each part to the algorithm the upload names,
            // and uploadMultipartPart drops the checksums a client sends, as
            // they describe the plaintext: S3 refuses every part of a
            // composite upload that comes without one.  Other stores only
            // record the algorithm, for the frontend to compute with.
            stored.checksumAlgorithm((String) null)
                .checksumType((String) null);
        }
        MultipartUpload created = delegate().initiateMultipartUpload(
            stored.build());
        // Answer under the key the caller named rather than the one the parts
        // are stored beneath, the way listMultipartUploads does.  A caller
        // hands this upload straight back to uploadMultipartPart, complete
        // and abort, so it has to arrive there in the one form
        // filterMultipartUpload can transform: the client's.  Returning the
        // stored form instead left that method to tell the two apart by
        // looking at the name, which a client key ending in ".s3enc" defeats.
        return new MultipartUpload(created.id(),
            created.request().toBuilder().key(key).build(),
            created.response());
    }

    @Override
    public List<software.amazon.awssdk.services.s3.model.MultipartUpload>
            listMultipartUploads(String container) {
        var filtered = new ArrayList<
                software.amazon.awssdk.services.s3.model.MultipartUpload>();
        // filter the list uploads by removing the .s3enc suffix
        for (var mpu : delegate().listMultipartUploads(container)) {
            String blobName = mpu.key();
            if (isEncrypted(blobName)) {
                filtered.add(mpu.toBuilder()
                        .key(removeEncryptedSuffix(blobName))
                        .build());
            } else {
                filtered.add(mpu);
            }
        }
        return filtered;
    }

    @Override
    public List<Part> listMultipartUpload(MultipartUpload mpu) {
        mpu = filterMultipartUpload(mpu);
        List<Part> parts = delegate().listMultipartUpload(mpu);
        List<Part> filteredParts = new ArrayList<>();

        // fix wrong multipart size due to the part padding
        for (Part part : parts) {
            Part newPart = SdkResponses.part(
                part.partNumber(),
                part.size() - Constants.PADDING_BLOCK_SIZE,
                part.eTag(),
                part.lastModified()
            );
            filteredParts.add(newPart);
        }
        return filteredParts;
    }

    @Override
    public UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
        UploadPartRequest request, InputStream is) {

        checkNoCustomerKey(request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        mpu = filterMultipartUpload(mpu);
        InputStream encrypted;
        try {
            // pass the stream through the encryption; the store is not
            // handed the MD5, so judge the plaintext here
            encrypted = new Encryption(secretKey,
                ChecksumValidatingInputStream.forContentMD5(is,
                    request.contentMD5(), request.contentLength()),
                request.partNumber()).openStream();
        } catch (IOException | GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
        // adjust the encrypted content length by adding the padding block
        // size; also drop the MD5 and the flexible checksums since
        // encryption changes the bytes they describe
        return delegate().uploadMultipartPart(mpu,
            FlexChecksum.clearOn(request.toBuilder()
                .contentLength(request.contentLength() +
                    Constants.PADDING_BLOCK_SIZE)
                .contentMD5(null))
            .build(), encrypted);
    }

    /**
     * One part of an upload in progress, decrypted.  The IV it was encrypted
     * under rests in the padding behind its ciphertext, so the part is read
     * twice: once for the padding, once for the plaintext.
     */
    @Override
    public @Nullable FlexChecksum multipartChecksumAlgorithm(
            MultipartUpload mpu) {
        return delegate().multipartChecksumAlgorithm(
                filterMultipartUpload(mpu));
    }

    @Override
    public @Nullable ChecksumType multipartChecksumType(MultipartUpload mpu) {
        return delegate().multipartChecksumType(filterMultipartUpload(mpu));
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getMultipartPart(
        MultipartUpload mpu, int partNumber) {

        mpu = filterMultipartUpload(mpu);
        try {
            var stored = delegate().getMultipartPart(mpu, partNumber);
            var paddings = PartPaddings.readPart(stored,
                requireNonNull(stored.response().contentLength()),
                "part " + partNumber + " of upload " + mpu.id());
            var decryption = new Decryption(secretKey, paddings, 0, -1);

            var blob = delegate().getMultipartPart(mpu, partNumber);
            var response = blob.response();
            if (decryption.isEncrypted()) {
                response = response.toBuilder()
                    .contentLength(decryption.getContentLength())
                    .build();
            }
            return SdkResponses.getResponse(response,
                decryption.openStream(blob));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * The upload restated under the name its parts are stored beneath.  The
     * key arrives as the client spelled it -- the handler rebuilds the upload
     * from the request URI for every part, completion and abort, and the
     * upload initiateMultipartUpload returned is read only for its id -- so
     * this suffixes unconditionally, for the reason {@link
     * #blobNameWithSuffix(String)} gives.  A store that assembles the object
     * itself takes its metadata from this request at completion, so the
     * reserved keys leave it here as they do every other write.
     */
    private MultipartUpload filterMultipartUpload(MultipartUpload mpu) {
        String blobName = mpu.blobName();
        return new MultipartUpload(mpu.id(), mpu.request().toBuilder()
            .key(blobNameWithSuffix(blobName))
            .metadata(withoutReservedMetadata(mpu.request().metadata()))
            .build(),
            mpu.response());
    }

    @Override
    public CompleteMultipartUploadResponse completeMultipartUpload(
        MultipartUpload mpu, CompleteMultipartUploadRequest request) {

        String key = request.key();
        checkIfNoneMatch(request.bucket(), key, request.ifNoneMatch());
        if (unencryptedBlobMeetsIfMatch(request.bucket(), key,
                request.ifMatch())) {
            request = request.toBuilder().ifMatch(null).ifNoneMatch("*")
                    .build();
        }
        // The client's size is the plaintext's, and a store beneath that
        // judges it does so by what it holds: a padding more for each part.
        Long objectSize = request.mpuObjectSize();
        if (objectSize != null && request.multipartUpload() != null) {
            objectSize += (long) Constants.PADDING_BLOCK_SIZE *
                    request.multipartUpload().parts().size();
        }
        CompleteMultipartUploadResponse response =
            delegate().completeMultipartUpload(filterMultipartUpload(mpu),
                request.toBuilder()
                    .key(blobNameWithSuffix(key))
                    .mpuObjectSize(objectSize)
                    .build());
        removeUnencryptedBlob(request.bucket(), key);
        return response;
    }

    @Override
    public AbortMultipartUploadResponse abortMultipartUpload(
            MultipartUpload mpu, AbortMultipartUploadRequest request) {
        // Reconstruct the upload under the encrypted (.s3enc) name, the same
        // transform uploadMultipartPart and completeMultipartUpload apply, so
        // the abort targets the object initiateMultipartUpload created rather
        // than the plaintext key -- otherwise the real upload is left dangling
        // on backends that key uploads by object name.
        return delegate().abortMultipartUpload(filterMultipartUpload(mpu),
                request);
    }

    @Override
    public HeadObjectResponse blobMetadata(HeadObjectRequest request) {
        for (int attempt = 1;; ++attempt) {
            try {
                return blobMetadataOnce(request);
            } catch (ObjectReplacedException ore) {
                if (attempt == MAX_READ_ATTEMPTS) {
                    throw S3Exceptions.slowDown(ore);
                }
            }
        }
    }

    private HeadObjectResponse blobMetadataOnce(HeadObjectRequest request)
            throws ObjectReplacedException {

        String container = request.bucket();
        String stored = blobNameWithSuffix(container, request.key());
        HeadObjectResponse head = delegate().blobMetadata(
                HeadObjectRequest.builder()
                        .bucket(container)
                        .key(stored)
                        // what SdkRequests.ONLY_IF_PUBLIC_READ rides on
                        .overrideConfiguration(
                                request.overrideConfiguration().orElse(null))
                        .build());
        // report the plaintext size only for an encrypted blob that is
        // not a multipart stub
        if (isEncrypted(stored)) {
            var builder = FlexChecksum.clearOn(head.toBuilder());
            if (!head.metadata().containsKey(
                    Constants.METADATA_IS_ENCRYPTED_MULTIPART)) {
                builder.contentLength(plaintextHeadSize(container, stored,
                        head));
            }
            head = builder.build();
        }
        return head;
    }
    // Disable versioning: versioned reads would return ciphertext and
    // suffixed names.
    // The store beneath records checksums of ciphertext, not of what the
    // client sent.
    @Override
    public boolean judgesCompletionChecksum() {
        return false;
    }

    @Override
    public boolean supportsVersioning() {
        return false;
    }

}
