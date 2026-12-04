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

package org.gaul.s3proxy.azureblob;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

import com.google.common.hash.Hashing;

import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;

/**
 * The IDs of the blocks a multipart upload stages its parts as.  A part is
 * a block of the upload's target blob, uncommitted until the upload
 * completes, and Azure keeps nothing of a block but its ID and its size:
 * the ID is where a part's number goes, and the CRC the part was uploaded
 * with, so that completing the upload can give the object the checksum S3
 * gives it -- the CRC of the whole object, folded from its parts' -- without
 * reading the parts back, which Azure cannot do for an uncommitted block.
 *
 * <p>An ID is 42 bytes before base64:
 * <pre>
 *   tag (20 hex) | part number (5 digits) | kind (1) | CRC (16 hex)
 * </pre>
 * The tag is the start of the SHA-256 of the upload ID, which tells one
 * upload's blocks from another's: every upload to a key stages its blocks
 * on the same blob.  The kind is {@code e} for a part of no bytes, which
 * Azure stages no block of and so is kept as a one-byte placeholder,
 * {@code -} for a part whose CRC is not known, and otherwise names the
 * algorithm of the CRC that follows.  The CRC is known only when the
 * client sent it as a header; one sent as a trailer arrives after the ID
 * was sent to Azure.  The CRC was checked against the part as it was
 * staged: a part that does not match it is refused before its last bytes
 * reach Azure, which stages no block from a short body.
 *
 * <p>Azure refuses a block whose ID is not as long as the IDs of the blocks
 * already staged on the blob, so the length is that of the IDs uploads used
 * before: their upload ID, a colon, or a semicolon for an empty part, and
 * the part number.  Uploads begun before this form still complete from
 * blocks of that form, alongside any staged in this one since.
 */
final class PartBlocks {
    private static final int TAG_LENGTH = 20;
    private static final int PART_NUMBER_LENGTH = 5;
    private static final int CRC_LENGTH = 16;
    /** How long every block ID of a part is before base64. */
    static final int LENGTH = TAG_LENGTH + PART_NUMBER_LENGTH + 1 +
            CRC_LENGTH;
    private static final char EMPTY = 'e';
    private static final char UNKNOWN = '-';
    private static final String LEGACY_CONTENT_SEPARATOR = ":";
    private static final String LEGACY_EMPTY_SEPARATOR = ";";

    private PartBlocks() {
        throw new AssertionError("intentionally unimplemented");
    }

    /**
     * A block staged for an upload, read back from its ID and size.  The
     * CRC is the part's under {@code algorithm}, or null where its kind
     * records none; an empty part's is the CRC of nothing under any
     * algorithm, which {@link #crc} answers.
     */
    @SuppressWarnings("ArrayRecordComponent")
    record Block(String id, int partNumber, long size, boolean empty,
            @Nullable FlexChecksum algorithm, byte @Nullable [] recordedCrc,
            boolean legacy) {
        /** The part's CRC under {@code wanted}, or null if not known. */
        byte @Nullable [] crc(FlexChecksum wanted) {
            if (empty) {
                return wanted.newChecksum().getChecksumBytes();
            }
            return wanted == algorithm ? recordedCrc : null;
        }

        /** The part's length: zero for the placeholder of an empty one. */
        long length() {
            return empty ? 0 : size;
        }
    }

    /** Whether the part's CRC under this algorithm fits in a block ID. */
    static boolean records(FlexChecksum algorithm) {
        return kind(algorithm) != UNKNOWN;
    }

    /**
     * The ID of a part with content, recording its CRC when it is given and
     * fits.
     */
    static String contentId(String uploadId, int partNumber,
            @Nullable FlexChecksum algorithm, byte @Nullable [] crc) {
        if (algorithm == null || crc == null || !records(algorithm)) {
            return encode(uploadId, partNumber, UNKNOWN, 0);
        }
        return encode(uploadId, partNumber, kind(algorithm), toLong(crc));
    }

    /** The ID of the placeholder of a part of no bytes. */
    static String emptyId(String uploadId, int partNumber) {
        return encode(uploadId, partNumber, EMPTY, 0);
    }

    /**
     * The block an ID names, when it is one of this upload's, in either
     * form; null for anything else staged on the blob, another upload's
     * blocks among them.
     */
    static @Nullable Block parse(String uploadId, String id, long size) {
        String raw;
        try {
            raw = new String(Base64.getDecoder().decode(id),
                    StandardCharsets.UTF_8);
        } catch (IllegalArgumentException iae) {
            return null;
        }
        if (raw.length() != LENGTH) {
            return null;
        }
        String legacyContent = uploadId + LEGACY_CONTENT_SEPARATOR;
        String legacyEmpty = uploadId + LEGACY_EMPTY_SEPARATOR;
        if (raw.startsWith(legacyContent) || raw.startsWith(legacyEmpty)) {
            Integer partNumber = partNumber(raw.substring(
                    legacyContent.length()));
            if (partNumber == null) {
                return null;
            }
            return new Block(id, partNumber, size,
                    raw.startsWith(legacyEmpty), /*algorithm=*/ null,
                    /*recordedCrc=*/ null, /*legacy=*/ true);
        }
        if (!raw.startsWith(tag(uploadId))) {
            return null;
        }
        Integer partNumber = partNumber(raw.substring(TAG_LENGTH,
                TAG_LENGTH + PART_NUMBER_LENGTH));
        if (partNumber == null) {
            return null;
        }
        char kind = raw.charAt(TAG_LENGTH + PART_NUMBER_LENGTH);
        String hex = raw.substring(TAG_LENGTH + PART_NUMBER_LENGTH + 1);
        long value;
        try {
            value = HexFormat.fromHexDigitsToLong(hex);
        } catch (IllegalArgumentException iae) {
            return null;
        }
        if (kind == EMPTY || kind == UNKNOWN) {
            return new Block(id, partNumber, size, kind == EMPTY,
                    /*algorithm=*/ null, /*recordedCrc=*/ null,
                    /*legacy=*/ false);
        }
        FlexChecksum algorithm = algorithm(kind);
        if (algorithm == null) {
            return null;
        }
        return new Block(id, partNumber, size, /*empty=*/ false, algorithm,
                toBytes(value, algorithm.newChecksum()
                        .getChecksumBytes().length),
                /*legacy=*/ false);
    }

    private static String encode(String uploadId, int partNumber, char kind,
            long crc) {
        String raw = tag(uploadId) + "%05d".formatted(partNumber) + kind +
                HexFormat.of().toHexDigits(crc);
        return Base64.getEncoder().encodeToString(
                raw.getBytes(StandardCharsets.UTF_8));
    }

    private static String tag(String uploadId) {
        return Hashing.sha256().hashString(uploadId, StandardCharsets.UTF_8)
                .toString().substring(0, TAG_LENGTH);
    }

    private static @Nullable Integer partNumber(String digits) {
        if (digits.length() != PART_NUMBER_LENGTH ||
                !digits.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return null;
        }
        return Integer.parseInt(digits);
    }

    private static char kind(FlexChecksum algorithm) {
        return switch (algorithm) {
        case CRC32 -> 'a';
        case CRC32C -> 'c';
        case CRC64NVME -> 'n';
        default -> UNKNOWN;
        };
    }

    private static @Nullable FlexChecksum algorithm(char kind) {
        return switch (kind) {
        case 'a' -> FlexChecksum.CRC32;
        case 'c' -> FlexChecksum.CRC32C;
        case 'n' -> FlexChecksum.CRC64NVME;
        default -> null;
        };
    }

    /** A big-endian wire digest of at most eight bytes as a value. */
    private static long toLong(byte[] digest) {
        long value = 0;
        for (byte b : digest) {
            value = (value << Byte.SIZE) | (b & 0xffL);
        }
        return value;
    }

    private static byte[] toBytes(long value, int length) {
        var buffer = ByteBuffer.allocate(Long.BYTES).putLong(value);
        byte[] bytes = new byte[length];
        System.arraycopy(buffer.array(), Long.BYTES - length, bytes, 0,
                length);
        return bytes;
    }
}
