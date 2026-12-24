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
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;

import com.google.common.collect.ImmutableList;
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
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

final class NullBlobStore extends ForwardingBlobStore {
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
        try (var blob = getBlob(request.bucket(), request.key())) {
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
        long length = fullLength;
        if (range != null) {
            if (range.first() == null) {
                // bytes=-N: last N bytes
                length = Math.min(requireNonNull(range.last()),
                        fullLength);
            } else if (range.last() == null) {
                // bytes=A-: from offset to end
                length = Math.max(0, fullLength - range.first());
            } else {
                // bytes=A-B
                length = Math.max(0,
                        Math.min(range.last() + 1, fullLength) -
                                range.first());
            }
        }

        try {
            // the zeros are not what any stored checksum describes: the
            // store's is of the length stub, the persisted one of what the
            // client sent
            return SdkResponses.getResponse(
                    FlexChecksum.withoutChecksums(blob.response())
                            .contentLength(length)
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

        // The object is published by a single-part upload of its own,
        // holding the logical length, under the conditions the client set.
        // Its upload stays as it is until then, for a refused completion
        // leaves it to be retried or aborted.
        MultipartUpload mpu2 = super.initiateMultipartUpload(mpu.request());
        CompleteMultipartUploadResponse response;
        try {
            var part = super.uploadMultipartPart(mpu2,
                    UploadPartRequest.builder()
                            .bucket(mpu2.containerName())
                            .key(mpu2.blobName())
                            .uploadId(mpu2.id())
                            .partNumber(1)
                            .contentLength((long) array.length)
                            .build(),
                    new ByteArrayInputStream(array));
            response = super.completeMultipartUpload(mpu2,
                    SdkRequests.completeRequest(mpu2, List.of(
                            CompletedPart.builder()
                                    .partNumber(1)
                                    .eTag(part.eTag())
                                    .build()))
                            .toBuilder()
                            .ifMatch(request.ifMatch())
                            .ifNoneMatch(request.ifNoneMatch())
                            .build());
        } catch (RuntimeException re) {
            try {
                var unused = super.abortMultipartUpload(mpu2,
                        SdkRequests.abortRequest(mpu2));
            } catch (RuntimeException re2) {
                re.addSuppressed(re2);
            }
            throw re;
        }

        // takes the lengths kept beside the parts with it
        var unused = abortMultipartUpload(mpu, SdkRequests.abortRequest(mpu));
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

        // create a single-part object which contains the logical length which
        // list and complete will read later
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
            var blob = requireNonNull(getBlob(mpu.containerName(),
                    mpu.id() + "-" + part.partNumber()));
            long length = requireNonNull(blob.response().contentLength());
            builder.add(part.toBuilder().size(length).build());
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
