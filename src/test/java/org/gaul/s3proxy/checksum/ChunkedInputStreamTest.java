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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.CRC32;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.gaul.s3proxy.S3ErrorCode;
import org.gaul.s3proxy.S3ProxyException;
import org.junit.jupiter.api.Test;

public final class ChunkedInputStreamTest {
    private static final int MAX_CHUNK_SIZE = 64 * 1024;
    private static final String EMPTY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    private static final String HMAC = "HmacSHA256";
    private static final String TIMESTAMP = "20260101T000000Z";
    private static final String SCOPE = "20260101/us-east-1/s3/aws4_request";
    private static final String SEED_SIGNATURE =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    public void emptyStreamReturnsEof() throws IOException {
        byte[] body = unsignedChunked(new byte[0][]);
        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE)) {
            assertThat(in.read()).isEqualTo(-1);
        }
    }

    @Test
    public void singleUnsignedChunkRoundTrips() throws IOException {
        byte[] payload = "hello, chunked world".getBytes(StandardCharsets.UTF_8);
        byte[] body = unsignedChunked(new byte[][] {payload});
        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE)) {
            assertThat(in.readAllBytes()).isEqualTo(payload);
        }
    }

    @Test
    public void multipleUnsignedChunksRoundTrip() throws IOException {
        byte[] one = "first".getBytes(StandardCharsets.UTF_8);
        byte[] two = "second".getBytes(StandardCharsets.UTF_8);
        byte[] three = "third".getBytes(StandardCharsets.UTF_8);
        byte[] body = unsignedChunked(new byte[][] {one, two, three});
        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE)) {
            assertThat(in.readAllBytes()).isEqualTo(
                    "firstsecondthird".getBytes(StandardCharsets.UTF_8));
        }
    }

    @Test
    public void readWithSmallBufferRoundTripsAcrossChunks() throws IOException {
        byte[] one = "first-chunk".getBytes(StandardCharsets.UTF_8);
        byte[] two = "second".getBytes(StandardCharsets.UTF_8);
        byte[] three = "third-chunk-data".getBytes(StandardCharsets.UTF_8);
        byte[] body = unsignedChunked(new byte[][] {one, two, three});
        byte[] expected = "first-chunksecondthird-chunk-data"
                .getBytes(StandardCharsets.UTF_8);

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE)) {
            // A zero-length read must consume nothing and return 0.
            assertThat(in.read(new byte[4], 0, 0)).isEqualTo(0);

            // Read through a buffer smaller than the chunks so the bulk-copy
            // path is exercised with len as the limiting bound and across
            // chunk boundaries.
            var out = new ByteArrayOutputStream();
            byte[] buf = new byte[3];
            int n;
            while ((n = in.read(buf, 0, buf.length)) != -1) {
                assertThat(n).isBetween(1, buf.length);
                out.write(buf, 0, n);
            }
            assertThat(out.toByteArray()).isEqualTo(expected);
        }
    }

    /**
     * Only the zero-length chunk says the body is over, so a stream that
     * stops before it is one that was cut short rather than one that ended.
     */
    @Test
    public void bodyWithoutItsFinalChunkIsRejected() throws IOException {
        var out = new ByteArrayOutputStream();
        appendUnsignedChunk(out, "hello".getBytes(StandardCharsets.UTF_8));

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                out.toByteArray()), MAX_CHUNK_SIZE)) {
            assertThatThrownBy(in::readAllBytes)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.INCOMPLETE_BODY);
        }
    }

    /**
     * Framing that is not aws-chunked is the sender's mistake and is
     * reported as one, where a bare IOException became a 500.
     */
    @Test
    public void malformedFramingIsTheClientsError() throws IOException {
        for (String body : List.of(
                // a size that is not hexadecimal
                "zz\r\nhello\r\n0\r\n\r\n",
                // one no int holds
                "fffffffff\r\nhello\r\n0\r\n\r\n",
                // one past the limit
                Integer.toHexString(MAX_CHUNK_SIZE + 1) + "\r\nhello",
                // a carriage return that begins no line ending
                "5\rhello\r\n0\r\n\r\n",
                // a header line that never ends
                "5;chunk-signature=" + "a".repeat(8192) + "\r\nhello",
                // a trailer where none was announced
                "5\r\nhello\r\nx-amz-checksum-crc32:AAAAAA==\r\n")) {
            try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                    body.getBytes(StandardCharsets.UTF_8)),
                    MAX_CHUNK_SIZE)) {
                assertThatThrownBy(in::readAllBytes)
                        .as(body.substring(0, Math.min(body.length(), 40)))
                        .isInstanceOf(IOException.class)
                        .hasCauseInstanceOf(S3ProxyException.class)
                        .cause()
                        .extracting(c -> ((S3ProxyException) c).getError())
                        .isEqualTo(S3ErrorCode.INVALID_REQUEST);
            }
        }
    }

    @Test
    public void chunkShorterThanItsHeaderIsRejected() throws IOException {
        byte[] body = "20\r\nhello".getBytes(StandardCharsets.UTF_8);

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE)) {
            assertThatThrownBy(in::readAllBytes)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.INCOMPLETE_BODY);
        }
    }

    /**
     * A chunk header is a few bytes that anyone may send, and the body is
     * decoded before the request is authorized, so announcing a chunk must
     * not reserve the memory for one: the buffer grows with what arrives.
     */
    @Test
    public void chunkBufferIsNotSizedFromItsHeader() throws IOException {
        int maxChunkSize = 16 * 1024 * 1024;
        var largestBuffer = new AtomicInteger();
        var body = new ByteArrayInputStream((Integer.toHexString(
                maxChunkSize) + "\r\nhello").getBytes(StandardCharsets.UTF_8)) {
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                largestBuffer.accumulateAndGet(b.length, Math::max);
                return super.read(b, off, len);
            }
        };

        try (var in = new ChunkedInputStream(body, maxChunkSize)) {
            assertThatThrownBy(in::read)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.INCOMPLETE_BODY);
            assertThat(largestBuffer.get()).isLessThanOrEqualTo(64 * 1024);
            // The chunk never arrived, so nothing of it is there to read.
            assertThatThrownBy(in::read).isInstanceOf(IOException.class);
        }
    }

    /**
     * Chunks larger than the buffer starts out, from a stream that hands
     * them over a little at a time, with a smaller one between them that
     * reuses the buffer.
     */
    @Test
    public void chunksLargerThanTheInitialBufferRoundTrip()
            throws IOException {
        byte[] one = new byte[200_000];
        byte[] two = new byte[1_000];
        byte[] three = new byte[1024 * 1024];
        var random = new Random(0);
        random.nextBytes(one);
        random.nextBytes(two);
        random.nextBytes(three);
        var expected = new ByteArrayOutputStream();
        expected.write(one);
        expected.write(two);
        expected.write(three);
        var body = new ByteArrayInputStream(
                unsignedChunked(new byte[][] {one, two, three})) {
            @Override
            public synchronized int read(byte[] b, int off, int len) {
                return super.read(b, off, Math.min(len, 10_007));
            }
        };

        try (var in = new ChunkedInputStream(body, three.length)) {
            assertThat(in.readAllBytes()).isEqualTo(expected.toByteArray());
        }
    }

    /** A body with no framing at all is missing the same chunk. */
    @Test
    public void emptyBodyIsRejected() throws IOException {
        try (var in = new ChunkedInputStream(
                new ByteArrayInputStream(new byte[0]), MAX_CHUNK_SIZE)) {
            assertThatThrownBy(in::read)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.INCOMPLETE_BODY);
        }
    }

    /**
     * Reading on past the end must keep answering EOF rather than looking
     * for another chunk header and finding the stream over.
     */
    @Test
    public void readAfterFinalChunkKeepsReturningEof() throws IOException {
        byte[] body = unsignedChunked(new byte[][] {
                "hello".getBytes(StandardCharsets.UTF_8)});
        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE)) {
            assertThat(in.readAllBytes()).isEqualTo(
                    "hello".getBytes(StandardCharsets.UTF_8));
            assertThat(in.read()).isEqualTo(-1);
            assertThat(in.read(new byte[4], 0, 4)).isEqualTo(-1);
        }
    }

    @Test
    public void chunkLargerThanMaxIsRejected() {
        byte[] tooBig = new byte[16];
        byte[] body = unsignedChunked(new byte[][] {tooBig});
        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                /*maxChunkSize=*/ 8)) {
            assertThatThrownBy(in::readAllBytes)
                    .isInstanceOf(IOException.class)
                    .hasMessageContaining("chunk size exceeds maximum");
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
    }

    @Test
    public void signedChunksRoundTrip() throws Exception {
        byte[] signingKey = deriveSigningKey("test-secret");
        byte[] payload = "signed payload".getBytes(StandardCharsets.UTF_8);
        byte[] body = signedChunked(new byte[][] {payload}, signingKey);
        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE, SEED_SIGNATURE, signingKey, HMAC, TIMESTAMP,
                SCOPE)) {
            assertThat(in.readAllBytes()).isEqualTo(payload);
        }
    }

    @Test
    public void signedChunksWithWrongSignatureAreRejected() throws Exception {
        byte[] signingKey = deriveSigningKey("test-secret");
        byte[] payload = "signed payload".getBytes(StandardCharsets.UTF_8);
        byte[] body = signedChunked(new byte[][] {payload}, signingKey);
        // Flip a bit in the signature for the first chunk by corrupting one
        // hex character on the chunk-signature line.
        int sigIdx = indexOf(body,
                "chunk-signature=".getBytes(StandardCharsets.UTF_8)) +
                "chunk-signature=".length();
        body[sigIdx] = body[sigIdx] == '0' ? (byte) '1' : (byte) '0';

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE, SEED_SIGNATURE, signingKey, HMAC, TIMESTAMP,
                SCOPE)) {
            assertThatThrownBy(in::readAllBytes)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.SIGNATURE_DOES_NOT_MATCH);
        }
    }

    @Test
    public void unsignedChunkedTrailerAfterZeroChunkValidates()
            throws IOException {
        byte[] payload = "trailer-after-zero".getBytes(StandardCharsets.UTF_8);
        byte[] body = unsignedChunkedWithTrailer(payload,
                "x-amz-checksum-crc32", crc32Base64(payload));

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE, "x-amz-checksum-crc32")) {
            assertThat(in.readAllBytes()).isEqualTo(payload);
        }
    }

    @Test
    public void unsignedChunkedTrailerAfterZeroChunkRejectsBadHash()
            throws IOException {
        byte[] payload = "trailer-after-zero".getBytes(StandardCharsets.UTF_8);
        byte[] body = unsignedChunkedWithTrailer(payload,
                "x-amz-checksum-crc32", "AAAAAA==");

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE, "x-amz-checksum-crc32")) {
            assertThatThrownBy(in::readAllBytes)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.BAD_DIGEST);
        }
    }

    @Test
    public void unsignedChunkedTrailerWithBadHashIsRejected() throws Exception {
        byte[] payload = "some payload".getBytes(StandardCharsets.UTF_8);
        // Build wire bytes: one chunk + trailer-line (with WRONG hash) +
        // zero-chunk.
        var out = new ByteArrayOutputStream();
        appendUnsignedChunk(out, payload);
        // Trailer line with deliberately wrong CRC32.
        out.write("x-amz-checksum-crc32:AAAAAA==\r\n"
                .getBytes(StandardCharsets.UTF_8));
        // The trailer parsing path sets currentLength=0 and returns -1;
        // no zero-chunk needed.

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                out.toByteArray()), MAX_CHUNK_SIZE,
                "x-amz-checksum-crc32")) {
            assertThatThrownBy(in::readAllBytes)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.BAD_DIGEST);
        }
    }

    @Test
    public void signedChunkedWithTrailerDecodesWithoutSigningKey()
            throws Exception {
        // STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER wire format: per-chunk
        // signatures plus a checksum trailer that follows the zero-length
        // chunk.  When the proxy runs with authorization=none it decodes this
        // body without a signing key, so it must still strip the chunk
        // framing instead of storing it verbatim.
        // Regression test for https://github.com/gaul/s3proxy/issues/922
        byte[] signingKey = deriveSigningKey("test-secret");
        byte[] payload = "fileContent-none".getBytes(StandardCharsets.UTF_8);

        var out = new ByteArrayOutputStream();
        String sig = chunkSignature(SEED_SIGNATURE, signingKey, payload);
        out.write((Integer.toHexString(payload.length) + ";chunk-signature=" +
                sig + "\r\n").getBytes(StandardCharsets.UTF_8));
        out.write(payload);
        out.write("\r\n".getBytes(StandardCharsets.UTF_8));
        String zeroSig = chunkSignature(sig, signingKey, new byte[0]);
        out.write(("0;chunk-signature=" + zeroSig + "\r\n")
                .getBytes(StandardCharsets.UTF_8));
        out.write(("x-amz-checksum-crc32:" + crc32Base64(payload) + "\r\n")
                .getBytes(StandardCharsets.UTF_8));
        out.write("\r\n".getBytes(StandardCharsets.UTF_8));

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                out.toByteArray()), MAX_CHUNK_SIZE, "x-amz-checksum-crc32")) {
            assertThat(in.readAllBytes()).isEqualTo(payload);
        }
    }

    /**
     * x-amz-trailer is a list.  A value that was more than one checksum's
     * name declared no checksum, and the trailing headers went unread: the
     * checksum the body carried was never compared with its bytes.
     */
    @Test
    public void trailerHeaderWithMoreThanAChecksumName() throws Exception {
        byte[] payload = "content".getBytes(StandardCharsets.UTF_8);
        for (String header : List.of("x-amz-checksum-crc32,x-other",
                "x-other, x-amz-checksum-crc32", " x-amz-checksum-crc32 ")) {
            try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                    unsignedChunkedWithTrailer(payload,
                            "x-amz-checksum-crc32", crc32Base64(payload))),
                    MAX_CHUNK_SIZE, header)) {
                assertThat(in.readAllBytes()).as(header).isEqualTo(payload);
                assertThat(in.trailerValue()).as(header)
                        .isEqualTo(crc32Base64(payload));
            }
            try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                    unsignedChunkedWithTrailer(payload,
                            "x-amz-checksum-crc32", "AAAAAA==")),
                    MAX_CHUNK_SIZE, header)) {
                assertThatThrownBy(in::readAllBytes).as(header)
                        .isInstanceOf(IOException.class)
                        .hasCauseInstanceOf(S3ProxyException.class)
                        .cause()
                        .extracting(c -> ((S3ProxyException) c).getError())
                        .isEqualTo(S3ErrorCode.BAD_DIGEST);
            }
        }
    }

    /** A checksum trailer is of the algorithm that was declared, or none. */
    @Test
    public void checksumTrailerThatWasNotDeclared() throws Exception {
        byte[] payload = "content".getBytes(StandardCharsets.UTF_8);
        for (String header : Arrays.asList("x-amz-checksum-sha256",
                "x-other", null)) {
            try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                    unsignedChunkedWithTrailer(payload,
                            "x-amz-checksum-crc32", crc32Base64(payload))),
                    MAX_CHUNK_SIZE, header)) {
                assertThatThrownBy(in::readAllBytes).as(header)
                        .isInstanceOf(IOException.class)
                        .hasCauseInstanceOf(S3ProxyException.class)
                        .cause()
                        .extracting(c -> ((S3ProxyException) c).getError())
                        .isEqualTo(S3ErrorCode.INVALID_REQUEST);
            }
        }
    }

    /**
     * The trailing headers of a signed body are signed whether or not
     * x-amz-trailer named a checksum this knows.
     */
    @Test
    public void signedTrailerIsVerifiedWithoutADeclaredChecksum()
            throws Exception {
        byte[] signingKey = deriveSigningKey("test-secret");
        byte[] payload = "content".getBytes(StandardCharsets.UTF_8);
        String trailer = "x-other:value";
        String sig = chunkSignature(SEED_SIGNATURE, signingKey, payload);
        String zeroSig = chunkSignature(sig, signingKey, new byte[0]);
        String trailerSignature = HexFormat.of().formatHex(hmac(signingKey,
                "AWS4-HMAC-SHA256-TRAILER\n" + TIMESTAMP + "\n" + SCOPE +
                "\n" + zeroSig + "\n" + sha256Hex((trailer + "\n").getBytes(
                        StandardCharsets.UTF_8))));

        for (String header : List.of("x-other", "")) {
            for (String signatureLine : List.of(
                    "x-amz-trailer-signature:" + trailerSignature + "\r\n",
                    "",
                    "x-amz-trailer-signature:" + zeroSig + "\r\n")) {
                var out = new ByteArrayOutputStream();
                out.write((Integer.toHexString(payload.length) +
                        ";chunk-signature=" + sig + "\r\n")
                        .getBytes(StandardCharsets.UTF_8));
                out.write(payload);
                out.write(("\r\n0;chunk-signature=" + zeroSig + "\r\n" +
                        trailer + "\r\n" + signatureLine + "\r\n")
                        .getBytes(StandardCharsets.UTF_8));
                try (var in = new ChunkedInputStream(
                        new ByteArrayInputStream(out.toByteArray()),
                        MAX_CHUNK_SIZE, SEED_SIGNATURE, signingKey, HMAC,
                        TIMESTAMP, SCOPE, header)) {
                    if (signatureLine.contains(trailerSignature)) {
                        assertThat(in.readAllBytes()).isEqualTo(payload);
                    } else {
                        assertThatThrownBy(in::readAllBytes)
                                .isInstanceOf(IOException.class)
                                .hasCauseInstanceOf(S3ProxyException.class)
                                .cause()
                                .extracting(c ->
                                        ((S3ProxyException) c).getError())
                                .isEqualTo(
                                        S3ErrorCode.SIGNATURE_DOES_NOT_MATCH);
                    }
                }
            }
        }
    }

    /** A trailer the request declared and the body never sent. */
    @Test
    public void declaredTrailerThatNeverArrives() throws Exception {
        byte[] payload = "content".getBytes(StandardCharsets.UTF_8);
        var out = new ByteArrayOutputStream();
        appendUnsignedChunk(out, payload);
        out.write("0\r\n\r\n".getBytes(StandardCharsets.UTF_8));

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                out.toByteArray()), MAX_CHUNK_SIZE, "x-amz-checksum-crc32")) {
            assertThatThrownBy(in::readAllBytes)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.INVALID_REQUEST);
        }
    }

    /** Trailers are held until the last, so there is an end to them. */
    @Test
    public void trailersWithoutEndAreRefused() throws Exception {
        byte[] line = ("x-t: " + "A".repeat(3900) + "\r\n")
                .getBytes(StandardCharsets.UTF_8);
        var out = new ByteArrayOutputStream();
        out.write("0\r\n".getBytes(StandardCharsets.UTF_8));
        for (int i = 0; i < 1000; ++i) {
            out.write(line);
        }

        var body = new ByteArrayInputStream(out.toByteArray());
        try (var in = new ChunkedInputStream(body, MAX_CHUNK_SIZE,
                "x-amz-checksum-crc32")) {
            assertThatThrownBy(in::readAllBytes)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.INVALID_REQUEST);
        }
        // refused early on, not once all of them were read
        assertThat(body.available()).isGreaterThan(900 * line.length);
    }

    /**
     * The trailer of a signed upload is signed too, against the signature
     * of the final chunk; one with no signature, or the wrong one, is
     * refused.  The SDK's own upload, which is what says the string signed
     * here is the right one, is in SignedTrailerTest.
     */
    @Test
    public void signedTrailerIsVerified() throws Exception {
        byte[] signingKey = deriveSigningKey("test-secret");
        byte[] payload = "content".getBytes(StandardCharsets.UTF_8);
        String trailer = "x-amz-checksum-crc32:" + crc32Base64(payload);
        String sig = chunkSignature(SEED_SIGNATURE, signingKey, payload);
        String zeroSig = chunkSignature(sig, signingKey, new byte[0]);
        String trailerSignature = HexFormat.of().formatHex(hmac(signingKey,
                "AWS4-HMAC-SHA256-TRAILER\n" + TIMESTAMP + "\n" + SCOPE +
                "\n" + zeroSig + "\n" + sha256Hex((trailer + "\n").getBytes(
                        StandardCharsets.UTF_8))));

        for (String signatureLine : List.of(
                "x-amz-trailer-signature:" + trailerSignature + "\r\n",
                "",
                "x-amz-trailer-signature:" + zeroSig + "\r\n")) {
            var out = new ByteArrayOutputStream();
            out.write((Integer.toHexString(payload.length) +
                    ";chunk-signature=" + sig + "\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            out.write(payload);
            out.write(("\r\n0;chunk-signature=" + zeroSig + "\r\n" +
                    trailer + "\r\n" + signatureLine + "\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                    out.toByteArray()), MAX_CHUNK_SIZE, SEED_SIGNATURE,
                    signingKey, HMAC, TIMESTAMP, SCOPE,
                    "x-amz-checksum-crc32")) {
                if (signatureLine.contains(trailerSignature)) {
                    assertThat(in.readAllBytes()).isEqualTo(payload);
                } else {
                    assertThatThrownBy(in::readAllBytes)
                            .isInstanceOf(IOException.class)
                            .hasCauseInstanceOf(S3ProxyException.class)
                            .cause()
                            .extracting(c ->
                                    ((S3ProxyException) c).getError())
                            .isEqualTo(S3ErrorCode.SIGNATURE_DOES_NOT_MATCH);
                }
            }
        }
    }

    // --- helpers ---

    private static byte[] unsignedChunked(byte[][] chunks) {
        var out = new ByteArrayOutputStream();
        try {
            for (byte[] chunk : chunks) {
                appendUnsignedChunk(out, chunk);
            }
            // zero-length terminator
            out.write("0\r\n\r\n".getBytes(StandardCharsets.UTF_8));
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        return out.toByteArray();
    }

    private static void appendUnsignedChunk(ByteArrayOutputStream out,
            byte[] chunk) throws IOException {
        out.write((Integer.toHexString(chunk.length) + "\r\n")
                .getBytes(StandardCharsets.UTF_8));
        out.write(chunk);
        out.write("\r\n".getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] signedChunked(byte[][] chunks, byte[] signingKey)
            throws Exception {
        return signedChunkedWithTrailer(chunks, signingKey, null, null);
    }

    private static byte[] signedChunkedWithTrailer(byte[][] chunks,
            byte[] signingKey, String trailerName, String trailerValue)
            throws Exception {
        var out = new ByteArrayOutputStream();
        String previousSignature = SEED_SIGNATURE;
        for (byte[] chunk : chunks) {
            String sig = chunkSignature(previousSignature, signingKey, chunk);
            out.write((Integer.toHexString(chunk.length) +
                    ";chunk-signature=" + sig + "\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            out.write(chunk);
            out.write("\r\n".getBytes(StandardCharsets.UTF_8));
            previousSignature = sig;
        }
        if (trailerName != null) {
            out.write((trailerName + ":" + trailerValue + "\r\n")
                    .getBytes(StandardCharsets.UTF_8));
        }
        // zero-length terminator
        String zeroSig = chunkSignature(previousSignature, signingKey,
                new byte[0]);
        out.write(("0;chunk-signature=" + zeroSig + "\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8));
        return out.toByteArray();
    }

    private static String chunkSignature(String previousSignature,
            byte[] signingKey, byte[] chunk) throws Exception {
        String chunkHash = sha256Hex(chunk);
        String stringToSign = "AWS4-HMAC-SHA256-PAYLOAD\n" +
                TIMESTAMP + "\n" +
                SCOPE + "\n" +
                previousSignature + "\n" +
                EMPTY_SHA256 + "\n" +
                chunkHash;
        Mac mac = Mac.getInstance(HMAC);
        mac.init(new SecretKeySpec(signingKey, HMAC));
        return HexFormat.of().formatHex(
                mac.doFinal(stringToSign.getBytes(StandardCharsets.UTF_8)));
    }

    private static byte[] deriveSigningKey(String secret) throws Exception {
        byte[] dateKey = hmac(("AWS4" + secret).getBytes(StandardCharsets.UTF_8),
                "20260101");
        byte[] dateRegionKey = hmac(dateKey, "us-east-1");
        byte[] dateRegionServiceKey = hmac(dateRegionKey, "s3");
        return hmac(dateRegionServiceKey, "aws4_request");
    }

    private static byte[] hmac(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance(HMAC);
        mac.init(new SecretKeySpec(key, HMAC));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    /**
     * Build a single-chunk aws-chunked body with a trailer line that
     * follows the zero-length chunk -- the wire format AWS SDKs actually
     * emit for STREAMING-UNSIGNED-PAYLOAD-TRAILER.
     */
    private static byte[] unsignedChunkedWithTrailer(byte[] payload,
            String trailerName, String trailerValue) {
        var out = new ByteArrayOutputStream();
        try {
            appendUnsignedChunk(out, payload);
            // zero-length chunk
            out.write("0\r\n".getBytes(StandardCharsets.UTF_8));
            out.write((trailerName + ":" + trailerValue + "\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            // empty terminator
            out.write("\r\n".getBytes(StandardCharsets.UTF_8));
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        return out.toByteArray();
    }

    private static String crc32Base64(byte[] bytes) {
        var crc = new CRC32();
        crc.update(bytes);
        return Base64.getEncoder().encodeToString(
                ByteBuffer.allocate(4).putInt((int) crc.getValue()).array());
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    /**
     * Bytes past the size a chunk's header gave are data the object would be
     * missing.  They were skipped, and the upload answered 200; S3 answers
     * IncompleteBody.
     */
    @Test
    public void chunkLongerThanItsHeaderIsRejected() throws IOException {
        byte[] body = "5\r\nhelloextra\r\n0\r\n\r\n".getBytes(
                StandardCharsets.UTF_8);

        try (var in = new ChunkedInputStream(new ByteArrayInputStream(body),
                MAX_CHUNK_SIZE)) {
            assertThatThrownBy(in::readAllBytes)
                    .isInstanceOf(IOException.class)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.INCOMPLETE_BODY);
        }
    }

    /**
     * A trailer is a header, whose name S3 reads in any case.  One spelled
     * X-Amz-Checksum-Crc32 was passed over, and the upload refused as having
     * no trailer.
     */
    @Test
    public void checksumTrailerIsReadInAnyCase() throws IOException {
        String chunk = "5\r\nhello\r\n0\r\n";
        try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                (chunk + "X-Amz-Checksum-Crc32:NhCmhg==\r\n\r\n")
                        .getBytes(StandardCharsets.UTF_8)),
                MAX_CHUNK_SIZE, "x-amz-checksum-crc32")) {
            assertThat(in.readAllBytes()).isEqualTo(
                    "hello".getBytes(StandardCharsets.UTF_8));
        }
        try (var in = new ChunkedInputStream(new ByteArrayInputStream(
                (chunk + "X-Amz-Checksum-Crc32:AAAAAA==\r\n\r\n")
                        .getBytes(StandardCharsets.UTF_8)),
                MAX_CHUNK_SIZE, "x-amz-checksum-crc32")) {
            assertThatThrownBy(in::readAllBytes)
                    .hasCauseInstanceOf(S3ProxyException.class)
                    .cause()
                    .extracting(c -> ((S3ProxyException) c).getError())
                    .isEqualTo(S3ErrorCode.BAD_DIGEST);
        }
    }
}
