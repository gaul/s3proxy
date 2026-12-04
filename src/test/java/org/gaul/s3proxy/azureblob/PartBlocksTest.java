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

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.gaul.s3proxy.blobstore.UploadNames;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.junit.jupiter.api.Test;

public final class PartBlocksTest {
    private final String uploadId = UploadNames.newUploadId("key");

    /**
     * Azure refuses a block whose ID is not as long as the others staged
     * on the blob, and uploads begun before the CRCs were kept, or another
     * upload to the key, may have staged blocks of the earlier form there.
     */
    @Test
    public void testEveryFormIsAsLongAsTheEarlierOne() {
        int legacy = (uploadId + ":00001").length();
        assertThat(PartBlocks.LENGTH).isEqualTo(legacy);
        for (String id : List.of(
                PartBlocks.emptyId(uploadId, 1),
                PartBlocks.contentId(uploadId, 10_000, null, null),
                PartBlocks.contentId(uploadId, 2, FlexChecksum.CRC32,
                        crc(FlexChecksum.CRC32, "a")),
                PartBlocks.contentId(uploadId, 2, FlexChecksum.CRC64NVME,
                        crc(FlexChecksum.CRC64NVME, "a")))) {
            assertThat(Base64.getDecoder().decode(id)).hasSize(legacy);
        }
    }

    @Test
    public void testRecordedCrcReadsBack() {
        for (FlexChecksum algorithm : List.of(FlexChecksum.CRC32,
                FlexChecksum.CRC32C, FlexChecksum.CRC64NVME)) {
            byte[] crc = crc(algorithm, "content");
            String id = PartBlocks.contentId(uploadId, 7, algorithm, crc);
            var block = PartBlocks.parse(uploadId, id, 7);
            assertThat(block).as(algorithm.name()).isNotNull();
            assertThat(block.partNumber()).isEqualTo(7);
            assertThat(block.empty()).isFalse();
            assertThat(block.legacy()).isFalse();
            assertThat(block.crc(algorithm)).isEqualTo(crc);
            assertThat(block.length()).isEqualTo(7);
            // another algorithm's CRC is not known
            FlexChecksum other = algorithm == FlexChecksum.CRC32 ?
                    FlexChecksum.CRC32C : FlexChecksum.CRC32;
            assertThat(block.crc(other)).isNull();
        }
    }

    @Test
    public void testUnknownCrcAndEmptyPart() {
        var unknown = PartBlocks.parse(uploadId,
                PartBlocks.contentId(uploadId, 3, null, null), 5);
        assertThat(unknown).isNotNull();
        assertThat(unknown.crc(FlexChecksum.CRC64NVME)).isNull();

        // a hash does not fit, and is not recorded
        var sha = PartBlocks.parse(uploadId, PartBlocks.contentId(uploadId,
                3, FlexChecksum.SHA256, new byte[32]), 5);
        assertThat(sha).isNotNull();
        assertThat(sha.algorithm()).isNull();

        // an empty part is the CRC of nothing, under any algorithm, and of
        // no length though its placeholder holds a byte
        var empty = PartBlocks.parse(uploadId,
                PartBlocks.emptyId(uploadId, 4), 1);
        assertThat(empty).isNotNull();
        assertThat(empty.empty()).isTrue();
        assertThat(empty.length()).isZero();
        assertThat(empty.crc(FlexChecksum.CRC32C))
                .isEqualTo(crc(FlexChecksum.CRC32C, ""));
    }

    @Test
    public void testEarlierFormReadsBack() {
        var content = PartBlocks.parse(uploadId, encode(uploadId + ":00012"),
                9);
        assertThat(content).isNotNull();
        assertThat(content.legacy()).isTrue();
        assertThat(content.empty()).isFalse();
        assertThat(content.partNumber()).isEqualTo(12);
        assertThat(content.crc(FlexChecksum.CRC64NVME)).isNull();

        var empty = PartBlocks.parse(uploadId, encode(uploadId + ";00012"),
                1);
        assertThat(empty).isNotNull();
        assertThat(empty.legacy()).isTrue();
        assertThat(empty.empty()).isTrue();
    }

    /**
     * A part whose CRC came as a trailer is staged under an ID of its
     * attempt's own, and a marker naming that attempt records the CRC.
     */
    @Test
    public void testMarkerRecordsPendingCrc() {
        byte[] crc = crc(FlexChecksum.CRC64NVME, "content");
        String attempt = PartBlocks.newAttempt();
        String pending = PartBlocks.pendingId(uploadId, 5, attempt);
        String marker = PartBlocks.markerId(uploadId, 5, attempt,
                FlexChecksum.CRC64NVME, crc);
        assertThat(Base64.getDecoder().decode(pending))
                .hasSize(PartBlocks.LENGTH);
        assertThat(Base64.getDecoder().decode(marker))
                .hasSize(PartBlocks.LENGTH);

        // another attempt at the part, cut short before its marker, and
        // the marker of an attempt at another part
        String unmarked = PartBlocks.pendingId(uploadId, 5,
                PartBlocks.newAttempt());
        String otherPart = PartBlocks.markerId(uploadId, 6, attempt,
                FlexChecksum.CRC64NVME, crc(FlexChecksum.CRC64NVME, "x"));

        var blocks = PartBlocks.parseAll(uploadId, Map.of(pending, 7L,
                marker, 1L, unmarked, 9L, otherPart, 1L));
        assertThat(blocks).hasSize(2);
        var marked = blocks.stream()
                .filter(block -> block.id().equals(pending)).findFirst()
                .orElseThrow();
        assertThat(marked.partNumber()).isEqualTo(5);
        assertThat(marked.length()).isEqualTo(7);
        assertThat(marked.crc(FlexChecksum.CRC64NVME)).isEqualTo(crc);
        var cutShort = blocks.stream()
                .filter(block -> block.id().equals(unmarked)).findFirst()
                .orElseThrow();
        assertThat(cutShort.crc(FlexChecksum.CRC64NVME)).isNull();
    }

    /** Every upload to a key stages its blocks on the same blob. */
    @Test
    public void testAnotherUploadsBlocksAreNotParts() {
        String other = UploadNames.newUploadId("key");
        for (String id : List.of(
                PartBlocks.emptyId(other, 1),
                PartBlocks.contentId(other, 1, FlexChecksum.CRC32,
                        crc(FlexChecksum.CRC32, "a")),
                encode(other + ":00001"),
                encode(other + ";00001"),
                "not base64!",
                encode("short"))) {
            assertThat(PartBlocks.parse(uploadId, id, 1)).as(id).isNull();
        }
    }

    private static byte[] crc(FlexChecksum algorithm, String content) {
        var checksum = algorithm.newChecksum();
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        checksum.update(bytes, 0, bytes.length);
        return checksum.getChecksumBytes();
    }

    private static String encode(String raw) {
        return Base64.getEncoder().encodeToString(
                raw.getBytes(StandardCharsets.UTF_8));
    }
}
