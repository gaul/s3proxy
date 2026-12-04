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

import static java.util.Objects.requireNonNull;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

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
 * algorithm of the CRC that follows.  The CRC was checked against the part
 * as it was staged: a part that does not match it is refused before its
 * last bytes reach Azure, which stages no block from a short body.
 *
 * <p>A CRC the client sends as a header is known before the part is
 * staged, and goes in its ID.  One sent as an aws-chunked trailer arrives
 * after the ID has gone to Azure, so the part is staged as {@code p},
 * pending, under 16 random hex digits of its own, and once the trailer has
 * been checked a one-byte marker block records the CRC: its tag is that of
 * the upload ID and those digits, and the rest is the part number, kind and
 * CRC as above.  Each attempt at the part has its own digits, so a marker
 * names the bytes it was checked against and no other; a pending part
 * without one, its upload cut short after the part was staged, has no
 * known CRC.  Markers are never committed, and Azure discards them, like
 * every other uncommitted block, when the blob is next committed.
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
    private static final char PENDING = 'p';
    private static final SecureRandom RANDOM = new SecureRandom();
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

    /** Fresh digits naming one attempt at a part whose CRC is pending. */
    static String newAttempt() {
        return HexFormat.of().toHexDigits(RANDOM.nextLong());
    }

    /**
     * The ID of a part with content whose CRC will arrive after it, staged
     * under the digits of this attempt at it.
     */
    static String pendingId(String uploadId, int partNumber, String attempt) {
        return encode(tag(uploadId), partNumber, PENDING, attempt);
    }

    /**
     * The ID of the marker recording the CRC of the part staged under
     * {@link #pendingId} with the same attempt.
     */
    static String markerId(String uploadId, int partNumber, String attempt,
            FlexChecksum algorithm, byte[] crc) {
        return encode(tag(uploadId + "/" + attempt), partNumber,
                kind(algorithm), HexFormat.of().toHexDigits(toLong(crc)));
    }

    /**
     * The blocks of this upload among those staged on the blob, by ID and
     * size, each pending part with the CRC its marker records.  The
     * markers, and anything else staged there, are left out.
     */
    static List<Block> parseAll(String uploadId, Map<String, Long> staged) {
        // every 42-byte ID by its tag and part number, where a marker is
        // looked up
        var byPrefix = new HashMap<String, String>();
        for (String id : staged.keySet()) {
            String raw = decode(id);
            if (raw != null && raw.length() == LENGTH) {
                byPrefix.put(raw.substring(0, TAG_LENGTH + PART_NUMBER_LENGTH),
                        raw);
            }
        }
        var blocks = new ArrayList<Block>();
        for (var entry : staged.entrySet()) {
            Block block = parse(uploadId, entry.getKey(), entry.getValue());
            if (block == null) {
                continue;
            }
            String raw = requireNonNull(decode(entry.getKey()));
            if (!block.legacy() && raw.charAt(TAG_LENGTH +
                    PART_NUMBER_LENGTH) == PENDING) {
                String attempt = raw.substring(LENGTH - CRC_LENGTH);
                String marker = byPrefix.get(tag(uploadId + "/" + attempt) +
                        raw.substring(TAG_LENGTH,
                                TAG_LENGTH + PART_NUMBER_LENGTH));
                if (marker != null) {
                    block = withCrc(block, marker);
                }
            }
            blocks.add(block);
        }
        return blocks;
    }

    /** The pending block with the CRC its marker records, if it can. */
    private static Block withCrc(Block block, String marker) {
        FlexChecksum algorithm = algorithm(marker.charAt(
                TAG_LENGTH + PART_NUMBER_LENGTH));
        Long value = hexValue(marker.substring(LENGTH - CRC_LENGTH));
        if (algorithm == null || value == null) {
            return block;
        }
        return new Block(block.id(), block.partNumber(), block.size(),
                /*empty=*/ false, algorithm, toBytes(value,
                        algorithm.newChecksum().getChecksumBytes().length),
                /*legacy=*/ false);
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
        String raw = decode(id);
        if (raw == null || raw.length() != LENGTH) {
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
        Long value = hexValue(raw.substring(LENGTH - CRC_LENGTH));
        if (value == null) {
            return null;
        }
        if (kind == EMPTY || kind == UNKNOWN || kind == PENDING) {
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
        return encode(tag(uploadId), partNumber, kind,
                HexFormat.of().toHexDigits(crc));
    }

    private static String encode(String tag, int partNumber, char kind,
            String digits) {
        String raw = tag + "%05d".formatted(partNumber) + kind + digits;
        return Base64.getEncoder().encodeToString(
                raw.getBytes(StandardCharsets.UTF_8));
    }

    private static @Nullable String decode(String id) {
        try {
            return new String(Base64.getDecoder().decode(id),
                    StandardCharsets.UTF_8);
        } catch (IllegalArgumentException iae) {
            return null;
        }
    }

    private static @Nullable Long hexValue(String hex) {
        if (hex.length() != CRC_LENGTH) {
            return null;
        }
        try {
            return HexFormat.fromHexDigitsToLong(hex);
        } catch (IllegalArgumentException iae) {
            return null;
        }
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
