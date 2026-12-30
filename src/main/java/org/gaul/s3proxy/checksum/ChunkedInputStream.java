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

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.gaul.s3proxy.S3ErrorCode;
import org.gaul.s3proxy.S3ProxyException;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.checksums.SdkChecksum;

/**
 * Parse an AWS v4 signature chunked stream.  Reference:
 * https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-streaming.html
 */
public final class ChunkedInputStream extends FilterInputStream {
    private static final int MAX_LINE_LENGTH = 4096;
    private static final String CHECKSUM_TRAILER_PREFIX =
            "x-amz-checksum-";
    /** The most the lines after the final chunk may come to.  They are held
     * until the last of them, and a request declares a checksum and its
     * signature there, a few hundred bytes. */
    private static final int MAX_TRAILER_LENGTH = 64 * 1024;
    private static final String TRAILER_SIGNATURE = "x-amz-trailer-signature";
    /** The most the chunk buffer grows to before any of a chunk has arrived,
     * however large a chunk its header announces. */
    private static final int INITIAL_CHUNK_BUFFER_SIZE = 64 * 1024;
    private static final String EMPTY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    /** Grow-only scratch holding the current chunk's first currentLength
     * bytes; clients send uniform chunk sizes, so reuse avoids an
     * allocation per chunk. */
    private byte[] chunk = new byte[0];
    private int currentIndex;
    private int currentLength;
    /** Created on the first chunk and reused; digest() and doFinal() reset
     * them. */
    @Nullable private MessageDigest sha256;
    @Nullable private Mac mac;
    /** Whether the zero-length chunk that ends the body has been read, which
     * is the only thing that makes end of stream here a complete body. */
    private boolean finished;
    @Nullable private String currentSignature;
    private final int maxChunkSize;
    @Nullable private final SdkChecksum checksum;
    /** The algorithm x-amz-trailer promised, null when none was. */
    @Nullable private final FlexChecksum trailerAlgorithm;
    /** Whether trailing headers follow the zero-length chunk, which is the
     * payload type's to say and not the x-amz-trailer header's: read only
     * when that header named a checksum, they went unread -- and in a
     * signed body unverified -- whenever it held anything else. */
    private final boolean trailers;
    /** The trailer's value, known only once the body it describes has gone
     * by, which is why the caller reads it back from here rather than from
     * the request. */
    @Nullable private String trailerValue;
    // FilterInputStream declares in as nullable
    private final InputStream delegate;
    private final byte @Nullable [] signingKey;
    @Nullable private final String hmacAlgorithm;
    @Nullable private final String timestamp;
    @Nullable private final String scope;
    @Nullable private String previousSignature;

    public ChunkedInputStream(InputStream is, int maxChunkSize) {
        super(is);
        this.delegate = is;
        this.maxChunkSize = maxChunkSize;
        checksum = null;
        trailerAlgorithm = null;
        trailers = false;
        signingKey = null;
        hmacAlgorithm = null;
        timestamp = null;
        scope = null;
    }

    /**
     * Construct a chunked stream whose body ends in trailing headers, as
     * one of the -TRAILER payload types does.
     *
     * @param trailer the x-amz-trailer header, null when there was none
     */
    public ChunkedInputStream(InputStream is, int maxChunkSize,
            @Nullable String trailer) {
        super(is);
        this.delegate = is;
        this.maxChunkSize = maxChunkSize;
        var algorithm = declaredChecksum(trailer);
        trailerAlgorithm = algorithm;
        checksum = algorithm == null ? null : algorithm.newChecksum();
        trailers = true;
        signingKey = null;
        hmacAlgorithm = null;
        timestamp = null;
        scope = null;
    }

    /**
     * Construct a chunked stream that verifies the per-chunk signature chain
     * used by STREAMING-AWS4-HMAC-SHA256-PAYLOAD.
     *
     * @param seedSignature the Authorization header signature (hex-encoded)
     * @param signingKey    the AWS SigV4 signing key
     * @param hmacAlgorithm HMAC algorithm name (e.g. "HmacSHA256")
     * @param timestamp     full ISO8601 request timestamp (x-amz-date)
     * @param scope         credential scope (date/region/service/aws4_request)
     */
    public ChunkedInputStream(InputStream is, int maxChunkSize,
            String seedSignature, byte[] signingKey, String hmacAlgorithm,
            String timestamp, String scope) {
        this(is, maxChunkSize, seedSignature, signingKey, hmacAlgorithm,
                timestamp, scope, /*trailer=*/ null);
    }

    /**
     * Construct a chunked stream that verifies the per-chunk signature chain
     * AND validates the flexible-checksum trailer used by
     * STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER.
     *
     * @param trailer the x-amz-trailer header of a body that ends in
     *     trailing headers, empty when it sent none; null for a body
     *     without trailing headers
     */
    public ChunkedInputStream(InputStream is, int maxChunkSize,
            String seedSignature, byte[] signingKey, String hmacAlgorithm,
            String timestamp, String scope, @Nullable String trailer) {
        super(is);
        this.delegate = is;
        this.maxChunkSize = maxChunkSize;
        var algorithm = declaredChecksum(trailer);
        trailerAlgorithm = algorithm;
        checksum = algorithm == null ? null : algorithm.newChecksum();
        trailers = trailer != null;
        this.signingKey = signingKey.clone();
        this.hmacAlgorithm = hmacAlgorithm;
        this.timestamp = timestamp;
        this.scope = scope;
        this.previousSignature = seedSignature;
    }

    /**
     * The checksum that x-amz-trailer names.  The header is a list, and a
     * value that was not one checksum's name and nothing else -- padded, or
     * with another name beside it -- used to declare no checksum at all,
     * so that the one the body carried was never compared.
     */
    @Nullable
    private static FlexChecksum declaredChecksum(@Nullable String trailer) {
        if (trailer == null) {
            return null;
        }
        for (String name : trailer.split(",", -1)) {
            var algorithm = FlexChecksum.fromHeaderName(name.trim());
            if (algorithm != null) {
                return algorithm;
            }
        }
        return null;
    }

    /** The algorithm of a checksum trailer, which is the declared one. */
    private void checkDeclared(String name) throws IOException {
        var algorithm = FlexChecksum.fromHeaderName(name.trim());
        if (algorithm == null) {
            throw malformed("unknown trailer: " + name);
        }
        if (checksum == null || algorithm != trailerAlgorithm) {
            throw malformed("unexpected trailer: " + name);
        }
    }

    @Override
    public int read() throws IOException {
        while (currentIndex == currentLength) {
            if (finished) {
                return -1;
            }
            String line = readLine(delegate);
            // A body that stops where the next chunk header belongs is one
            // the sender did not finish: aws-chunked says it is over with a
            // zero-length chunk, and without that this cannot tell an upload
            // that ended from one that was cut short.  Answering EOF here
            // stores whatever arrived as though it were the whole object.
            if (line == null || line.isEmpty()) {
                throw new IOException(new S3ProxyException(
                        S3ErrorCode.INCOMPLETE_BODY));
            }
            String[] parts = line.split(";", 2);
            if (isChecksumTrailer(parts[0])) {
                if (checksum == null) {
                    throw malformed("unexpected trailer: " + parts[0]);
                }
                String[] checksumParts = parts[0].split(":", 2);
                // A trailer carrying no value at all, which validateTrailerHash
                // already refuses on the other path that reads one.  Wrap the
                // S3ProxyException so that the handler answers 400 rather than
                // letting an index out of bounds become a 500.
                if (checksumParts.length != 2) {
                    throw new IOException(new S3ProxyException(
                            S3ErrorCode.INVALID_REQUEST));
                }
                // Trimmed because a client may pad the value -- minio-go
                // ends the line with a newline of its own, which S3 accepts.
                var expectedHash = checksumParts[1].trim();
                checkDeclared(checksumParts[0]);
                // getChecksumBytes answers in AWS wire order for every
                // algorithm, so the digest needs no reordering here.
                var actualHash = checksum.getChecksumBytes();
                if (!expectedHash.equals(Base64.getEncoder().encodeToString(actualHash))) {
                    throw new IOException(new S3ProxyException(S3ErrorCode.BAD_DIGEST));
                }
                trailerValue = expectedHash;
                currentLength = 0;
            } else {
                try {
                    currentLength = Integer.parseInt(parts[0], 16);
                } catch (NumberFormatException nfe) {
                    // also a size too large for an int to hold
                    currentLength = 0;
                    throw malformed("chunk size is not a hexadecimal" +
                            " number within range");
                }
                if (currentLength < 0 || currentLength > maxChunkSize) {
                    int size = currentLength;
                    currentLength = 0;
                    throw malformed("chunk size exceeds maximum: " + size);
                }
            }
            if (parts.length > 1) {
                String sigPart = parts[1];
                int eq = sigPart.indexOf('=');
                currentSignature = eq >= 0 ? sigPart.substring(eq + 1) : sigPart;
            } else {
                currentSignature = null;
            }
            // Nothing of the chunk is readable until all of it is here, so
            // a read that follows a failed one does not take the buffer to
            // hold the bytes the header announced.
            int length = currentLength;
            currentIndex = 0;
            currentLength = 0;
            readChunk(length);
            currentLength = length;
            if (checksum != null) {
                checksum.update(chunk, 0, currentLength);
            }
            if (signingKey != null) {
                verifyChunkSignature(chunk, currentLength, currentSignature);
            }
            if (currentLength == 0) {
                // AWS aws-chunked sends trailing-headers AFTER the zero-
                // length chunk, terminated by an empty line.  Drain and
                // validate them before signaling EOF.  The body is complete
                // either way by now, so a stream that stops among them is
                // one missing its terminator rather than one cut short.
                if (trailers) {
                    var signedTrailers = new StringBuilder();
                    String trailerSignature = null;
                    int trailerLength = 0;
                    while (true) {
                        String trailerLine = readLine(delegate);
                        if (trailerLine == null || trailerLine.isEmpty()) {
                            break;
                        }
                        trailerLength += trailerLine.length() + 2;
                        if (trailerLength > MAX_TRAILER_LENGTH) {
                            throw malformed("trailers too long");
                        }
                        String[] trailer = trailerLine.split(":", 2);
                        if (trailer.length == 2 && trailer[0].trim()
                                .equalsIgnoreCase(TRAILER_SIGNATURE)) {
                            trailerSignature = trailer[1].trim();
                            continue;
                        }
                        validateTrailerHash(trailerLine);
                        if (trailer.length == 2) {
                            signedTrailers.append(trailer[0].trim()
                                    .toLowerCase()).append(':')
                                    .append(trailer[1].trim()).append('\n');
                        }
                    }
                    // The request promised a checksum and the body ended
                    // without one.  Accepting that stores the object as
                    // though it had been verified.
                    if (checksum != null && trailerValue == null) {
                        throw malformed("the trailer the request declared" +
                                " was not sent");
                    }
                    if (signingKey != null) {
                        verifyTrailerSignature(signedTrailers.toString(),
                                trailerSignature);
                    }
                }
                finished = true;
                return -1;
            }
            // The line ending that closes the chunk.  Anything before it is
            // more than the header announced; skipped, it left the object
            // short of what the client sent, and reported it stored.
            String extra = readLine(delegate);
            if (extra != null && !extra.isEmpty()) {
                currentLength = 0;
                throw new IOException(new S3ProxyException(
                        S3ErrorCode.INCOMPLETE_BODY));
            }
        }
        return chunk[currentIndex++] & 0xFF;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        if (len == 0) {
            return 0;
        }
        // Read one byte through read() so the chunk (re)fill, per-chunk
        // signature verification, trailer validation, and EOF handling all
        // run exactly as before; this also consumes the first byte.
        int first = read();
        if (first == -1) {
            return -1;
        }
        b[off] = (byte) first;
        int total = 1;
        // Bulk-copy the remainder of the already-materialized chunk instead of
        // dispatching every byte through read().
        if (currentIndex < currentLength) {
            int n = Math.min(len - total, currentLength - currentIndex);
            System.arraycopy(chunk, currentIndex, b, off + total, n);
            currentIndex += n;
            total += n;
        }
        return total;
    }

    /**
     * Read the next chunk's bytes into the buffer.  The header that
     * announced them is a promise that costs its sender a few bytes, and a
     * body is decoded before anything has authorized the request -- a form
     * POST carries its policy inside it -- so the buffer is not sized from
     * the header.  It grows as the bytes arrive, and a request holds memory
     * in proportion to what it has sent rather than to what it says it will.
     */
    private void readChunk(int length) throws IOException {
        int filled = 0;
        while (filled < length) {
            if (filled == chunk.length) {
                chunk = Arrays.copyOf(chunk, (int) Math.min(length,
                        Math.max(INITIAL_CHUNK_BUFFER_SIZE,
                                2L * chunk.length)));
            }
            int count = delegate.read(chunk, filled,
                    Math.min(chunk.length, length) - filled);
            if (count == -1) {
                // The chunk header promised bytes the body does not carry.
                throw new IOException(new S3ProxyException(
                        S3ErrorCode.INCOMPLETE_BODY));
            }
            filled += count;
        }
    }

    private void verifyChunkSignature(byte[] data, int len,
            @Nullable String signature) throws IOException {
        if (signature == null) {
            throw new IOException(new S3ProxyException(
                    S3ErrorCode.SIGNATURE_DOES_NOT_MATCH));
        }
        String chunkHash;
        try {
            if (sha256 == null) {
                sha256 = MessageDigest.getInstance("SHA-256");
            }
            sha256.update(data, 0, len);
            chunkHash = HexFormat.of().formatHex(sha256.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        String stringToSign = "AWS4-HMAC-SHA256-PAYLOAD\n" +
                timestamp + "\n" +
                scope + "\n" +
                previousSignature + "\n" +
                EMPTY_SHA256 + "\n" +
                chunkHash;
        String expected;
        try {
            if (mac == null) {
                Mac newMac = Mac.getInstance(hmacAlgorithm);
                newMac.init(new SecretKeySpec(signingKey, hmacAlgorithm));
                mac = newMac;
            }
            expected = HexFormat.of().formatHex(
                    mac.doFinal(stringToSign.getBytes(StandardCharsets.UTF_8)));
        } catch (InvalidKeyException | NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        if (!constantTimeEquals(expected, signature)) {
            throw new IOException(new S3ProxyException(
                    S3ErrorCode.SIGNATURE_DOES_NOT_MATCH));
        }
        previousSignature = signature;
    }

    /**
     * Verifies x-amz-trailer-signature, which closes the chain the chunk
     * signatures form: it signs the trailing headers against the signature
     * of the final chunk.  Unverified, the trailer of a signed upload was
     * the one part of it anyone on the path could rewrite.
     */
    private void verifyTrailerSignature(String trailers,
            @Nullable String signature) throws IOException {
        if (signature == null) {
            throw new IOException(new S3ProxyException(
                    S3ErrorCode.SIGNATURE_DOES_NOT_MATCH));
        }
        String expected;
        try {
            if (sha256 == null) {
                sha256 = MessageDigest.getInstance("SHA-256");
            }
            String trailersHash = HexFormat.of().formatHex(sha256.digest(
                    trailers.getBytes(StandardCharsets.UTF_8)));
            String stringToSign = "AWS4-HMAC-SHA256-TRAILER\n" +
                    timestamp + "\n" +
                    scope + "\n" +
                    previousSignature + "\n" +
                    trailersHash;
            if (mac == null) {
                Mac newMac = Mac.getInstance(hmacAlgorithm);
                newMac.init(new SecretKeySpec(signingKey, hmacAlgorithm));
                mac = newMac;
            }
            expected = HexFormat.of().formatHex(
                    mac.doFinal(stringToSign.getBytes(StandardCharsets.UTF_8)));
        } catch (InvalidKeyException | NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
        if (!constantTimeEquals(expected, signature)) {
            throw new IOException(new S3ProxyException(
                    S3ErrorCode.SIGNATURE_DOES_NOT_MATCH));
        }
    }

    /**
     * The algorithm the request promised in x-amz-trailer, null when it
     * promised none.
     */
    @Nullable
    public FlexChecksum trailerAlgorithm() {
        return trailerAlgorithm;
    }

    /**
     * The base64 checksum the trailer carried, null until the body has been
     * read through to it.  It has been checked against the bytes that went
     * by, so a caller that reaches it holds the object's true checksum.
     */
    @Nullable
    public String trailerValue() {
        return trailerValue;
    }

    /**
     * If {@code line} is an x-amz-checksum-* trailer, validate the encoded
     * hash against the running hasher and remember it.  Other trailer lines
     * (e.g. x-amz-trailer-signature) are ignored.
     */
    private void validateTrailerHash(String line) throws IOException {
        String[] parts = line.split(":", 2);
        if (parts.length != 2 || !isChecksumTrailer(parts[0])) {
            return;
        }
        String expectedHash = parts[1].trim();
        checkDeclared(parts[0]);
        var actualHash = requireNonNull(checksum).getChecksumBytes();
        if (!expectedHash.equals(
                Base64.getEncoder().encodeToString(actualHash))) {
            throw new IOException(new S3ProxyException(S3ErrorCode.BAD_DIGEST));
        }
        trailerValue = expectedHash;
    }

    /** Whether a trailing header is a checksum, in any case, as on S3. */
    private static boolean isChecksumTrailer(String line) {
        return line.regionMatches(/*ignoreCase=*/ true, 0,
                CHECKSUM_TRAILER_PREFIX, 0, CHECKSUM_TRAILER_PREFIX.length());
    }

    /**
     * Framing that is not aws-chunked.  It is the client's doing, so it is
     * carried as the S3 error the handler unwraps and answers 400 for; a
     * bare IOException reads as the server's own failure and answers 500,
     * which a client retries.
     */
    private static IOException malformed(String detail) {
        return new IOException(new S3ProxyException(
                S3ErrorCode.INVALID_REQUEST,
                "The aws-chunked body is malformed: " + detail));
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a.length() != b.length()) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length(); i++) {
            diff |= a.charAt(i) ^ b.charAt(i);
        }
        return diff == 0;
    }

    /**
     * Read a \r\n terminated line from an InputStream.
     *
     * @return the line without its newline, or null at end of stream.  The
     *     two are distinct: a line with nothing on it terminates the
     *     trailing headers, while end of stream means the sender stopped,
     *     which is only ever complete after the zero-length chunk.  A line
     *     the stream ends in the middle of is no more complete than none at
     *     all, so it reads as end of stream too.
     */
    @Nullable
    private static String readLine(InputStream is) throws IOException {
        var builder = new StringBuilder();
        while (true) {
            int ch = is.read();
            if (ch == '\r') {
                ch = is.read();
                if (ch == '\n') {
                    break;
                } else {
                    throw malformed("unexpected char after \\r: " + ch);
                }
            } else if (ch == -1) {
                return null;
            }
            if (builder.length() >= MAX_LINE_LENGTH) {
                throw malformed("chunk header too long");
            }
            builder.append((char) ch);
        }
        return builder.toString();
    }
}
