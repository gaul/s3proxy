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

import static java.util.Objects.requireNonNull;

import java.io.ByteArrayInputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.MapMaker;
import com.google.common.io.ByteSource;
import com.google.common.primitives.Longs;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.DeleteConditions;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectsRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

final class NullBlobStore extends ForwardingBlobStore {
    private static final int MAX_PART_NUMBER = 10_000;

    /** One lock per upload ID, kept while something holds or awaits it. */
    private final ConcurrentMap<String, Lock> partLocks =
            new MapMaker().weakValues().makeMap();

    private NullBlobStore(BlobStore blobStore) {
        super(blobStore);
    }

    static BlobStore newNullBlobStore(BlobStore blobStore) {
        return new NullBlobStore(blobStore);
    }

    /**
     * The client's size is the content's, which this store does not keep:
     * the store beneath holds its length alone.  So a delete conditioned on
     * a size is judged here, against what this store reports.
     */
    @Override
    public DeleteObjectResponse removeBlob(DeleteObjectRequest request) {
        if (request.ifMatchSize() != null) {
            return DeleteConditions.judgeAndDelete(this, request);
        }
        return super.removeBlob(request);
    }

    @Override
    public void checkDeleteConditions(@Nullable String ifMatch,
            @Nullable Long ifMatchSize, @Nullable Instant ifMatchTime) {
        super.checkDeleteConditions(ifMatch, /*ifMatchSize=*/ null,
                ifMatchTime);
    }

    @Override
    public HeadObjectResponse blobMetadata(HeadObjectRequest request) {
        // with all the caller asked by: the mark of an anonymous read, on
        // which the store beneath refuses a private object, and the key of
        // one that is encrypted under the caller's
        try (var blob = getBlob(GetObjectRequest.builder()
                .bucket(request.bucket())
                .key(request.key())
                .versionId(request.versionId())
                .sseCustomerAlgorithm(request.sseCustomerAlgorithm())
                .sseCustomerKey(request.sseCustomerKey())
                .sseCustomerKeyMD5(request.sseCustomerKeyMD5())
                .overrideConfiguration(request.overrideConfiguration()
                        .orElse(null))
                .build())) {
            return SdkResponses.toHead(blob.response());
        } catch (IOException ioe) {
            throw new UncheckedIOException(ioe);
        }
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getBlob(
            GetObjectRequest request) {
        // Ranges apply to the virtual content, not the 8-byte length stub.
        var range = SdkRequests.parseRange(request.range());
        ResponseInputStream<GetObjectResponse> blob;
        if (range == null) {
            blob = super.getBlob(request);
        } else {
            blob = super.getBlob(request.toBuilder().range(null).build());
        }

        byte[] array;
        try (InputStream is = blob) {
            array = is.readAllBytes();
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }

        long fullLength = Longs.fromByteArray(array);
        var served = range == null ? null : range.within(fullLength);
        long length = served == null ? fullLength :
                requireNonNull(served.last()) -
                requireNonNull(served.first()) + 1;

        try {
            // the zeros are not what any stored checksum describes: the
            // store's is of the length stub, the persisted one of what the
            // client sent
            return SdkResponses.getResponse(
                    FlexChecksum.withoutChecksums(blob.response())
                            .contentLength(length)
                            .contentRange(served == null ? null :
                                    served.contentRange(fullLength))
                            .build(),
                    new NullByteSource().slice(0, length).openStream());
        } catch (IOException ioe) {
            throw new UncheckedIOException(ioe);
        }
    }

    @Override
    public ListObjectsV2Response list(ListObjectsV2Request request) {
        ListObjectsV2Response page = super.list(request);
        var contents = ImmutableList.<S3Object>builder();
        for (S3Object object : page.contents()) {
            contents.add(object.toBuilder().size(0L).build());
        }
        return page.toBuilder().contents(contents.build()).build();
    }

    @Override
    public PutObjectResponse putBlob(PutObjectRequest request,
            InputStream payload) {
        long length;
        try (InputStream is = payload) {
            length = is.transferTo(OutputStream.nullOutputStream());
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }

        byte[] array = Longs.toByteArray(length);

        // the length stands in for the content, so the MD5 and the flexible
        // checksums no longer describe what the store is given
        return super.putBlob(FlexChecksum.clearOn(request.toBuilder()
                        .contentLength((long) array.length)
                        .contentMD5(null))
                        .build(),
                new ByteArrayInputStream(array));
    }

    @Override
    public CompleteMultipartUploadResponse completeMultipartUpload(final MultipartUpload mpu,
            final CompleteMultipartUploadRequest request) {
        List<CompletedPart> parts = request.multipartUpload() == null ?
                List.of() : request.multipartUpload().parts();
        long length = 0;
        var sizeByPart = new java.util.HashMap<Integer, Long>();
        for (Part listed : listMultipartUpload(mpu)) {
            sizeByPart.put(listed.partNumber(), listed.size());
        }
        for (CompletedPart part : parts) {
            length += requireNonNull(sizeByPart.get(part.partNumber()));
        }

        byte[] array = Longs.toByteArray(length);

        // The object is assembled from a part of its own, holding the
        // logical length, in the upload the client created: the store beneath
        // has kept its metadata and headers, which the carrier here, built
        // from no more than the id and key, does not know.  The part takes
        // a number no other has, and a refused completion leaves the
        // client's as they were, to be completed again or aborted.  Only
        // an upload that uses every number has its last one written over.
        int spare = 1;
        while (sizeByPart.containsKey(spare) && spare < MAX_PART_NUMBER) {
            ++spare;
        }
        var part = super.uploadMultipartPart(mpu,
                UploadPartRequest.builder()
                        .bucket(mpu.containerName())
                        .key(mpu.blobName())
                        .uploadId(mpu.id())
                        .partNumber(spare)
                        .contentLength((long) array.length)
                        .sseCustomerAlgorithm(request.sseCustomerAlgorithm())
                        .sseCustomerKey(request.sseCustomerKey())
                        .sseCustomerKeyMD5(request.sseCustomerKeyMD5())
                        .build(),
                new ByteArrayInputStream(array));
        var response = super.completeMultipartUpload(mpu,
                SdkRequests.completeRequest(mpu, List.of(
                        CompletedPart.builder()
                                .partNumber(spare)
                                .eTag(part.eTag())
                                .build()))
                        .toBuilder()
                        .ifMatch(request.ifMatch())
                        .ifNoneMatch(request.ifNoneMatch())
                        .sseCustomerAlgorithm(request.sseCustomerAlgorithm())
                        .sseCustomerKey(request.sseCustomerKey())
                        .sseCustomerKeyMD5(request.sseCustomerKeyMD5())
                        .build());

        for (int partNumber : sizeByPart.keySet()) {
            super.removeBlob(mpu.containerName(), mpu.id() + "-" +
                    partNumber);
        }
        return response;
    }

    @Override
    public AbortMultipartUploadResponse abortMultipartUpload(
            MultipartUpload mpu, AbortMultipartUploadRequest request) {
        for (Part part : super.listMultipartUpload(mpu)) {
            super.removeBlob(mpu.containerName(), mpu.id() + "-" +
                    part.partNumber());
        }

        return super.abortMultipartUpload(mpu, request);
    }

    @Override
    public UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
            UploadPartRequest request, InputStream is) {
        long length;
        try (is) {
            length = is.transferTo(OutputStream.nullOutputStream());
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }

        byte[] array = Longs.toByteArray(length);

        Lock partLock = partLock(mpu.id());
        partLock.lock();
        try {
            // create a single-part object which contains the logical length
            // which list and complete will read later
            super.putBlob(PutObjectRequest.builder()
                            .bucket(mpu.containerName())
                            .key(mpu.id() + "-" + request.partNumber())
                            .contentLength((long) array.length)
                            .build(),
                    new ByteArrayInputStream(array));

            return super.uploadMultipartPart(mpu,
                    FlexChecksum.clearOn(request.toBuilder()
                            .contentLength((long) array.length)
                            .contentMD5(null))
                            .build(),
                    new ByteArrayInputStream(array));
        } finally {
            partLock.unlock();
        }
    }

    // The hold is this store's own rather than the one of the store beneath,
    // where the part a completion adds would wait for it for ever: the
    // frontend completes an upload on another thread than holds its parts.
    @Override
    public Closeable holdMultipartParts(String uploadId) {
        Lock partLock = partLock(uploadId);
        partLock.lock();
        return partLock::unlock;
    }

    private Lock partLock(String uploadId) {
        return partLocks.computeIfAbsent(uploadId, id -> new ReentrantLock());
    }

    // Zeros are not what the client sent, so no checksum it names for a
    // part can be held to them.
    @Override
    public boolean keepsMultipartPartContent() {
        return false;
    }

    // nor can the store beneath judge a checksum of content it never got
    @Override
    public boolean judgesCompletionChecksum() {
        return false;
    }

    @Override
    public List<Part> listMultipartUpload(MultipartUpload mpu) {
        var builder = ImmutableList.<Part>builder();
        for (Part part : super.listMultipartUpload(mpu)) {
            // get real blob size from stub blob
            try (var blob = getBlob(mpu.containerName(),
                    mpu.id() + "-" + part.partNumber())) {
                builder.add(part.toBuilder()
                        .size(blob.response().contentLength()).build());
            } catch (NoSuchKeyException nske) {
                // not the client's: the part a refused completion left
            } catch (IOException ioe) {
                throw new UncheckedIOException(ioe);
            }
        }
        return builder.build();
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getMultipartPart(
            MultipartUpload mpu, int partNumber) {
        // the virtual content of the part, from the length stub
        // uploadMultipartPart left for it
        return getBlob(mpu.containerName(), mpu.id() + "-" + partNumber);
    }

    private static final class NullByteSource extends ByteSource {
        @Override
        public InputStream openStream() throws IOException {
            return new NullInputStream();
        }
    }

    private static final class NullInputStream extends InputStream {
        private boolean closed;

        @Override
        public int read() throws IOException {
            if (closed) {
                throw new IOException("Stream already closed");
            }
            return 0;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (closed) {
                throw new IOException("Stream already closed");
            }
            Arrays.fill(b, off, off + len, (byte) 0);
            return len;
        }

        @Override
        public void close() throws IOException {
            super.close();
            closed = true;
        }
    }
    // Disable versioning: versioned reads would return the stored stub
    // rather than fake content.
    @Override
    public boolean supportsVersioning() {
        return false;
    }

    /** Only content is faked, so the batch is the delegate's. */
    @Override
    public DeleteObjectsResponse removeBlobs(DeleteObjectsRequest request) {
        return delegate().removeBlobs(request);
    }
}
