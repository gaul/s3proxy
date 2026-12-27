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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.gaul.s3proxy.S3ProxyConstants;
import org.gaul.s3proxy.TestUtils;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;

/**
 * Reading an encrypted object takes several reads of the store beneath, and
 * an overwrite may land between any two of them.  The IVs of the object that
 * was there decrypt the one that is there now to rubbish, which nothing
 * notices: a GET answered 200 with it.  The overwrite here is made just
 * before a chosen read, for each of the reads a request makes.
 */
public final class EncryptedOverwriteRaceTest {
    private static final String CONTAINER = "container";
    private static final String KEY = "key";
    /** More backend reads than any request here makes. */
    private static final int READS = 8;

    /**
     * Objects by the plaintext of their parts: of one size as another, of
     * other sizes, and of one stored size with another number of parts.
     */
    private static final List<byte[][]> OBJECTS = List.of(
            parts(100), parts(100), parts(3000), parts(0), parts(5),
            parts(1000, 40), parts(1000, 40), parts(1104), parts(20, 20, 20));

    private static int seed;

    private BlobStore inner;
    private BlobStore writer;
    private BlobStore reader;
    /** The read before which the overwrite is made, counting down. */
    private final AtomicInteger countdown = new AtomicInteger();
    private final AtomicInteger open = new AtomicInteger();
    private volatile @Nullable Runnable overwrite;

    @BeforeEach
    public void setUp() throws Exception {
        inner = TestUtils.createTransientBlobStore();
        inner.createContainer(CONTAINER);
        var racing = new ForwardingBlobStore(inner) {
            @Override
            public ResponseInputStream<GetObjectResponse> getBlob(
                    GetObjectRequest request) {
                Runnable run = overwrite;
                if (run != null && countdown.getAndDecrement() == 0) {
                    run.run();
                }
                var blob = super.getBlob(request);
                open.incrementAndGet();
                var closed = new AtomicBoolean();
                return SdkResponses.getResponse(blob.response(),
                        new FilterInputStream(blob) {
                            @Override
                            public void close() throws IOException {
                                if (!closed.getAndSet(true)) {
                                    open.decrementAndGet();
                                }
                                super.close();
                            }
                        });
            }
        };
        var properties = new Properties();
        properties.setProperty(
                S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_PASSWORD,
                "Password1234567!");
        properties.setProperty(
                S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_SALT,
                "12345678");
        writer = EncryptedBlobStore.newEncryptedBlobStore(inner, properties);
        reader = EncryptedBlobStore.newEncryptedBlobStore(racing, properties);
    }

    @AfterEach
    public void tearDown() {
        inner.close();
    }

    /** A read answers all of the one object or all of the other. */
    @Test
    public void testGetAnswersOneObject() throws Exception {
        for (byte[][] before : OBJECTS) {
            for (byte[][] after : OBJECTS) {
                for (int read = 0; read < READS; ++read) {
                    for (String range : new String[] {
                        null, "bytes=0-9", "bytes=30-", "bytes=-15"}) {
                        String what = "%s of %s to %s before read %s"
                                .formatted(range, sizes(before),
                                        sizes(after), read);
                        write(before);
                        overwriteBefore(read, after);
                        byte[] body;
                        String contentRange;
                        Long length;
                        try (var blob = reader.getBlob(
                                GetObjectRequest.builder().bucket(CONTAINER)
                                        .key(KEY).range(range).build())) {
                            body = blob.readAllBytes();
                            length = blob.response().contentLength();
                            contentRange = blob.response().contentRange();
                        } catch (S3Exception se) {
                            // a range past the end of either object
                            assertThat(se.statusCode()).as(what)
                                    .isEqualTo(416);
                            assertThat(range).as(what).isNotNull();
                            assertThat(Math.min(join(before).length,
                                    join(after).length)).as(what)
                                    .isLessThanOrEqualTo(30);
                            continue;
                        } finally {
                            overwrite = null;
                        }
                        assertThat(length).as(what).isEqualTo(body.length);
                        assertThat(answer(body, contentRange)).as(what).isIn(
                                expected(join(before), range),
                                expected(join(after), range));
                        assertThat(open).as(what).hasValue(0);
                    }
                }
            }
        }
    }

    /** So does the size a HEAD or a listing reports. */
    @Test
    public void testSizesAreOfOneObject() throws Exception {
        for (byte[][] before : OBJECTS) {
            for (byte[][] after : OBJECTS) {
                for (int read = 0; read < READS; ++read) {
                    String what = "%s to %s before read %s".formatted(
                            sizes(before), sizes(after), read);
                    write(before);
                    overwriteBefore(read, after);
                    long size = reader.blobMetadata(HeadObjectRequest
                            .builder().bucket(CONTAINER).key(KEY).build())
                            .contentLength();
                    assertThat(size).as(what).isIn(
                            (long) join(before).length,
                            (long) join(after).length);

                    // the listing's own answer about an object since
                    // replaced is an estimate, but must be an answer
                    write(before);
                    overwriteBefore(read, after);
                    assertThat(reader.list(CONTAINER).contents()).as(what)
                            .extracting(S3Object::key).containsExactly(KEY);
                    overwrite = null;
                    assertThat(open).as(what).hasValue(0);
                }
            }
        }
    }

    /** A key written without pause is given up on, not read forever. */
    @Test
    public void testEndlessOverwritesAreRefused() throws Exception {
        write(parts(100));
        var writes = new AtomicInteger();
        overwrite = () -> {
            countdown.set(0);
            writes.incrementAndGet();
            write(parts(100 + writes.get()));
        };
        countdown.set(0);
        assertThatThrownBy(() -> reader.getBlob(CONTAINER, KEY))
                .isInstanceOfSatisfying(S3Exception.class,
                        e -> assertThat(e.statusCode()).isEqualTo(503));
        assertThat(writes.get()).isBetween(2, 20);
        assertThat(open).hasValue(0);
    }

    private void overwriteBefore(int read, byte[][] after) {
        countdown.set(read);
        overwrite = () -> write(after);
    }

    private void write(byte[][] parts) {
        if (parts.length == 1) {
            writer.putBlob(PutObjectRequest.builder().bucket(CONTAINER)
                    .key(KEY).contentLength((long) parts[0].length).build(),
                    new ByteArrayInputStream(parts[0]));
            return;
        }
        var mpu = writer.initiateMultipartUpload(
                TestUtils.createRequest(CONTAINER, KEY));
        for (int i = 0; i < parts.length; ++i) {
            try {
                TestUtils.uploadPart(writer, mpu, i + 1,
                        new ByteArrayInputStream(parts[i]), parts[i].length);
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        }
        writer.completeMultipartUpload(mpu, TestUtils.completeRequest(mpu,
                writer.listMultipartUpload(mpu)));
    }

    /** What a range of an object answers: its bytes and Content-Range. */
    private static List<Object> expected(byte[] content,
            @Nullable String range) {
        var parsed = SdkRequests.parseRange(range);
        if (parsed == null || parsed.wholeOfEmpty(content.length)) {
            return answer(content, null);
        }
        Long first = parsed.first();
        Long last = parsed.last();
        int start = first == null ? Math.max(0,
                content.length - last.intValue()) : first.intValue();
        int end = first == null || last == null ? content.length :
                Math.min(content.length, last.intValue() + 1);
        if (start >= end) {
            return List.of();
        }
        return answer(Arrays.copyOfRange(content, start, end),
                "bytes " + start + "-" + (end - 1) + "/" + content.length);
    }

    private static List<Object> answer(byte[] body,
            @Nullable String contentRange) {
        return List.of(Arrays.hashCode(body), body.length,
                String.valueOf(contentRange));
    }

    private static byte[] join(byte[][] parts) {
        var joined = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            joined.writeBytes(part);
        }
        return joined.toByteArray();
    }

    private static List<Integer> sizes(byte[][] parts) {
        var sizes = new ArrayList<Integer>();
        for (byte[] part : parts) {
            sizes.add(part.length);
        }
        return sizes;
    }

    /** Parts of these sizes, whose bytes no other call's share. */
    private static byte[][] parts(int... sizes) {
        var parts = new byte[sizes.length][];
        var random = new java.util.Random(++seed);
        for (int i = 0; i < sizes.length; ++i) {
            parts[i] = new byte[sizes[i]];
            random.nextBytes(parts[i]);
        }
        return parts;
    }
}
