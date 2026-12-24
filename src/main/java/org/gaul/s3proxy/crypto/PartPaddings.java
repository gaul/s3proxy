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

import static java.util.Objects.requireNonNull;

import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.NavigableMap;
import java.util.TreeMap;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * The padding blocks of one encrypted object, and the sizes they add up to.
 *
 * <p>Each part is stored as its ciphertext followed by a 64-byte padding
 * block naming that part's IV and plaintext size, so a part's padding can
 * only be found once the sizes of every part after it are known.  Reading
 * them therefore means walking backwards from the end of the object, one
 * backend read per part -- a cost that belongs to the object rather than to
 * any one request, which is why this is a value a caller can hold on to and
 * hand to every {@link Decryption} of the same object.
 *
 * <p>Parts are numbered from the end: 1 is the last part of the object and
 * {@link #size} the first, the order the walk discovers them in and the
 * order {@link DecryptionInputStream} steps through them.
 */
public final class PartPaddings {
    /** The most parts S3 allows in one object, and so the most paddings. */
    private static final int MAX_PARTS = 10_000;

    private final NavigableMap<Integer, PartPadding> parts;
    private final long unencryptedSize;
    private final long encryptedSize;
    private final boolean encrypted;
    private final @Nullable String eTag;

    private PartPaddings(NavigableMap<Integer, PartPadding> parts,
            long unencryptedSize, long encryptedSize, boolean encrypted,
            @Nullable String eTag) {
        this.parts = parts;
        this.unencryptedSize = unencryptedSize;
        this.encryptedSize = encryptedSize;
        this.encrypted = encrypted;
        this.eTag = eTag;
    }

    private static PartPaddings notEncrypted(@Nullable String eTag) {
        return new PartPaddings(Collections.emptyNavigableMap(),
                /*unencryptedSize=*/ 0, /*encryptedSize=*/ 0,
                /*encrypted=*/ false, eTag);
    }

    /**
     * Refuse a part whose padding claims a length the object cannot hold.
     * The field is read from the stored object rather than from the request,
     * so a corrupt or forged padding steers the walk below: a negative length
     * leaves the accounting standing still or running backwards, which is a
     * loop that never ends and one backend read on every turn of it, and a
     * length past what remains ranges outside the object.  Refusing both
     * leaves every turn consuming at least one whole padding block, so the
     * walk ends after at most one read per block the object holds.
     *
     * @param remaining bytes not yet accounted for by the parts already read,
     *     which this part's ciphertext and its own padding must fit inside
     */
    private static void checkPartSize(long size, long remaining,
            String blobName) throws IOException {
        if (size < 0) {
            throw malformed(blobName, "a part of negative length " + size);
        }
        if (size > remaining - Constants.PADDING_BLOCK_SIZE) {
            throw malformed(blobName, "a part of length " + size +
                    " with only " + remaining + " bytes left to hold it");
        }
    }

    private static IOException malformed(String blobName, String detail) {
        return new IOException("Encrypted object " + blobName +
                " has malformed part padding: " + detail + ".");
    }

    /**
     * Whether a read answered an object of this many stored bytes, as far as
     * its response says: a range that names no total says nothing.
     */
    private static boolean isOfSize(GetObjectResponse response, long size) {
        String contentRange = response.contentRange();
        if (contentRange == null) {
            return true;
        }
        String total = contentRange.substring(contentRange.indexOf('/') + 1);
        return total.equals("*") || total.equals(String.valueOf(size));
    }

    /**
     * Opens the padding block that begins at {@code startAt} of an object of
     * {@code objectSize} bytes, for the caller to consume and close.  Where
     * it lies was worked out from that size, so an object of another size,
     * or one too short to hold the range, has replaced it.
     */
    private static ResponseInputStream<GetObjectResponse> openPadding(
            BlobStore blobStore, String container, String blobName,
            long objectSize, long startAt) throws IOException {
        ResponseInputStream<GetObjectResponse> blob;
        try {
            blob = requireNonNull(blobStore.getBlob(
                    GetObjectRequest.builder()
                            .bucket(container)
                            .key(blobName)
                            .range(SdkRequests.range(startAt, startAt +
                                    Constants.PADDING_BLOCK_SIZE - 1))
                            .build()));
        } catch (S3Exception se) {
            if (se.statusCode() == 416) {
                throw new ObjectReplacedException(blobName, se);
            }
            throw se;
        }
        if (!isOfSize(blob.response(), objectSize)) {
            blob.close();
            throw new ObjectReplacedException(blobName, /*cause=*/ null);
        }
        return blob;
    }

    /**
     * Reads the padding an object of {@code objectSize} bytes ends in.
     *
     * @throws ObjectReplacedException if the object is now of another size
     */
    public static PartPadding readLast(BlobStore blobStore, String container,
            String blobName, long objectSize) throws IOException {
        return PartPadding.readPartPadding(openPadding(blobStore, container,
                blobName, objectSize,
                objectSize - Constants.PADDING_BLOCK_SIZE));
    }

    /**
     * Reads an object's paddings, answering an unencrypted object where it
     * finds none.  A blob that does not exist or is smaller than a single
     * padding cannot be encrypted; an empty object encrypts to exactly one
     * 64-byte padding, so a 64-byte blob is still a (zero-length) encrypted
     * object and the delimiter below is what tells the two apart.
     *
     * @throws ObjectReplacedException if the object read is not the one
     *     {@code meta} describes, or is replaced during the walk
     */
    public static PartPaddings read(BlobStore blobStore,
            @Nullable HeadObjectResponse meta, String container,
            String blobName) throws IOException {
        Long metaSize = meta == null ? null : meta.contentLength();
        if (meta == null || metaSize == null ||
                metaSize < Constants.PADDING_BLOCK_SIZE) {
            return notEncrypted(/*eTag=*/ null);
        }

        // get the 64 byte of part padding from the end of the blob
        var blob = openPadding(blobStore, container, blobName, metaSize,
                metaSize - Constants.PADDING_BLOCK_SIZE);
        String eTag = blob.response().eTag();

        // read the padding structure
        PartPadding lastPartPadding = PartPadding.readPartPadding(blob);
        if (!lastPartPadding.getDelimiter().equals(Constants.DELIMITER)) {
            return notEncrypted(eTag);
        }

        checkPartSize(lastPartPadding.getSize(), metaSize, blobName);

        var partList = new TreeMap<Integer, PartPadding>();
        long unencryptedSize;
        long encryptedSize;

        // detect multipart
        if (lastPartPadding.getPart() > 1 &&
                metaSize >
                    (lastPartPadding.getSize() +
                        Constants.PADDING_BLOCK_SIZE)) {
            unencryptedSize = lastPartPadding.getSize();
            encryptedSize =
                lastPartPadding.getSize() + Constants.PADDING_BLOCK_SIZE;

            // note that parts are in reversed order
            int part = 1;

            // add the last part to the list
            partList.put(part, lastPartPadding);

            // loop part by part from end to the beginning
            // to build a list of all blocks
            while (encryptedSize < metaSize) {
                // What the parts read so far have not accounted for.  Less
                // than one padding block of it cannot be another part, and
                // ranging for one anyway would ask for a negative offset.
                long remaining = metaSize - encryptedSize;
                if (remaining < Constants.PADDING_BLOCK_SIZE) {
                    throw malformed(blobName, "a trailing " + remaining +
                            " bytes too short to be a part");
                }

                // An empty part costs the object no more than its padding
                // block, so a forged object can claim as many parts as it
                // has blocks, each a backend read and a padding held in
                // memory.  Stop at the most parts an upload can have.
                if (part == MAX_PARTS) {
                    throw malformed(blobName, "more than " + MAX_PARTS +
                            " parts");
                }

                // get the next block
                // rewind by the current encrypted block size
                // minus the encryption padding
                long startAt = remaining - Constants.PADDING_BLOCK_SIZE;
                long endAt = metaSize - encryptedSize - 1;
                blob = openPadding(blobStore, container, blobName, metaSize,
                        startAt);
                if (differs(eTag, blob.response().eTag())) {
                    blob.close();
                    throw new ObjectReplacedException(blobName,
                            /*cause=*/ null);
                }

                part++;

                // read the padding structure
                PartPadding partPadding = PartPadding.readPartPadding(blob);
                // Where the walk looks is steered by the sizes the paddings
                // after this one claim, so what it finds need not be a
                // padding: 64 zero bytes read as an empty part.  Every part
                // ends in the delimiter, not only the last.
                if (!partPadding.getDelimiter().equals(Constants.DELIMITER)) {
                    throw malformed(blobName, "bytes " + startAt + "-" +
                            endAt + " are not a padding");
                }
                checkPartSize(partPadding.getSize(), remaining, blobName);

                // add the part to the list
                partList.put(part, partPadding);

                // update the encrypted size
                encryptedSize = encryptedSize +
                    (partPadding.getSize() + Constants.PADDING_BLOCK_SIZE);
                unencryptedSize = unencryptedSize + partPadding.getSize();
            }
        } else {
            // The single part is all the object holds besides its padding.
            // Ranges are placed by that size while DecryptionInputStream
            // counts the part down from the one its padding claims, and
            // unlike the walk above, which ends only where its parts add up
            // to the object, nothing else holds the two together.  A part
            // claiming less would leave a read starting past its claimed end
            // with a negative count of bytes remaining, which never reaches
            // zero.
            unencryptedSize = metaSize - Constants.PADDING_BLOCK_SIZE;
            if (lastPartPadding.getSize() != unencryptedSize) {
                throw malformed(blobName, "a single part of length " +
                        lastPartPadding.getSize() + " in an object holding " +
                        unencryptedSize + " bytes");
            }

            // add the single part to the list
            partList.put(1, lastPartPadding);

            // update the encrypted size
            encryptedSize = metaSize;
        }

        return new PartPaddings(
                Collections.unmodifiableNavigableMap(partList),
                unencryptedSize, encryptedSize, /*encrypted=*/ true, eTag);
    }

    /**
     * Reads the padding of one part of an upload still in progress.  Until
     * the upload completes such a part rests as an object of its own, its
     * ciphertext followed by its padding and nothing else, so it decrypts as
     * the single-part object it is whatever part number its padding carries.
     * One that holds no padding answers an unencrypted part, as {@link #read}
     * does for an object.
     *
     * @param part the stored part from its first byte, consumed and closed
     * @param storedSize the length of {@code part}, padding included
     */
    public static PartPaddings readPart(InputStream part, long storedSize,
            String partName) throws IOException {
        PartPadding padding;
        try (part) {
            if (storedSize < Constants.PADDING_BLOCK_SIZE) {
                return notEncrypted(/*eTag=*/ null);
            }
            part.skipNBytes(storedSize - Constants.PADDING_BLOCK_SIZE);
            padding = PartPadding.readPartPadding(part);
        }
        if (!padding.getDelimiter().equals(Constants.DELIMITER)) {
            return notEncrypted(/*eTag=*/ null);
        }
        checkPartSize(padding.getSize(), storedSize, partName);

        var partList = new TreeMap<Integer, PartPadding>();
        partList.put(1, padding);
        return new PartPaddings(
                Collections.unmodifiableNavigableMap(partList),
                storedSize - Constants.PADDING_BLOCK_SIZE, storedSize,
                /*encrypted=*/ true, /*eTag=*/ null);
    }

    /** Whether two reads name different objects; one without an ETag may not. */
    private static boolean differs(@Nullable String eTag,
            @Nullable String other) {
        return eTag != null && other != null && !eTag.equals(other);
    }

    /**
     * Refuses a response that is not of the object these paddings were read
     * from, which decrypting with them would turn to rubbish.  The ETag is
     * compared with the one the paddings' own reads answered, not with a
     * HEAD's or a listing's, which a backend may spell otherwise.
     *
     * @param objectSize the stored size the paddings were looked for by
     * @throws ObjectReplacedException if the object has been replaced
     */
    public void checkSameObject(GetObjectResponse response, String blobName,
            long objectSize) throws ObjectReplacedException {
        if (differs(eTag, response.eTag()) ||
                !isOfSize(response, objectSize)) {
            throw new ObjectReplacedException(blobName, /*cause=*/ null);
        }
    }

    /** The paddings, numbered from the end of the object. */
    public NavigableMap<Integer, PartPadding> getParts() {
        return parts;
    }

    public long getUnencryptedSize() {
        return unencryptedSize;
    }

    public long getEncryptedSize() {
        return encryptedSize;
    }

    public boolean isEncrypted() {
        return encrypted;
    }

    /** How many paddings this holds, which is what makes it costly to keep. */
    public int size() {
        return parts.size();
    }
}
