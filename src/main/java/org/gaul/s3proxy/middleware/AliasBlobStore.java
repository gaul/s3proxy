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

import java.io.InputStream;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import com.google.common.collect.BiMap;
import com.google.common.collect.ImmutableBiMap;
import com.google.common.collect.ImmutableList;

import org.gaul.s3proxy.S3ProxyConstants;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.Bucket;
import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CopyObjectResponse;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.CreateBucketResponse;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketEncryptionResponse;
import software.amazon.awssdk.services.s3.model.DeleteBucketOwnershipControlsRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketOwnershipControlsResponse;
import software.amazon.awssdk.services.s3.model.DeleteBucketRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketResponse;
import software.amazon.awssdk.services.s3.model.DeleteBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketTaggingResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectsRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsResponse;
import software.amazon.awssdk.services.s3.model.DeletePublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.DeletePublicAccessBlockResponse;
import software.amazon.awssdk.services.s3.model.GetBucketAclRequest;
import software.amazon.awssdk.services.s3.model.GetBucketAclResponse;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionResponse;
import software.amazon.awssdk.services.s3.model.GetBucketOwnershipControlsRequest;
import software.amazon.awssdk.services.s3.model.GetBucketOwnershipControlsResponse;
import software.amazon.awssdk.services.s3.model.GetBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetBucketTaggingResponse;
import software.amazon.awssdk.services.s3.model.GetObjectAclRequest;
import software.amazon.awssdk.services.s3.model.GetObjectAclResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.GetPublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.GetPublicAccessBlockResponse;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.HeadBucketResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListBucketsResponse;
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsRequest;
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.PutBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.PutBucketEncryptionResponse;
import software.amazon.awssdk.services.s3.model.PutBucketOwnershipControlsRequest;
import software.amazon.awssdk.services.s3.model.PutBucketOwnershipControlsResponse;
import software.amazon.awssdk.services.s3.model.PutBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutBucketTaggingResponse;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.PutPublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.PutPublicAccessBlockResponse;
import software.amazon.awssdk.services.s3.model.UploadPartCopyRequest;
import software.amazon.awssdk.services.s3.model.UploadPartCopyResponse;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

/**
 * This class implements a middleware to alias buckets to a different name.
 * The aliases are configured as:
 *   s3proxy.alias-blobstore.&lt;alias name&gt; = &lt;backend bucket&gt;
 *
 * The aliases appear in bucket listings if the configured
 * backend buckets are present. Requests for all other buckets are unaffected.
 */
public final class AliasBlobStore extends ForwardingBlobStore {
    private final BiMap<String, String> aliases;

    private AliasBlobStore(BlobStore delegate,
                           BiMap<String, String> aliases) {
        super(delegate);
        this.aliases = requireNonNull(aliases);
    }

    static BlobStore newAliasBlobStore(BlobStore delegate,
                                       BiMap<String, String> aliases) {
        return new AliasBlobStore(delegate, aliases);
    }

    private MultipartUpload getDelegateMpu(MultipartUpload mpu) {
        return new MultipartUpload(mpu.id(), mpu.request().toBuilder()
                .bucket(getContainer(mpu.containerName()))
                .build());
    }

    public static ImmutableBiMap<String, String> parseAliases(
            Properties properties) {
        Map<String, String> backendBuckets = new HashMap<>();
        for (String key : properties.stringPropertyNames()) {
            if (key.startsWith(S3ProxyConstants.PROPERTY_ALIAS_BLOBSTORE)) {
                String virtualBucket = key.substring(
                        S3ProxyConstants.PROPERTY_ALIAS_BLOBSTORE.length() + 1);
                String backendBucket = requireNonNull(
                        properties.getProperty(key));
                checkArgument(
                        !backendBuckets.containsKey(backendBucket),
                        "Backend bucket %s is aliased twice",
                        backendBucket);
                backendBuckets.put(backendBucket, virtualBucket);
            }
        }
        return ImmutableBiMap.copyOf(backendBuckets).inverse();
    }

    private String getContainer(String container) {
        return this.aliases.getOrDefault(container, container);
    }

    @Override
    public CreateBucketResponse createContainer(CreateBucketRequest request) {
        return delegate().createContainer(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public HeadBucketResponse headBucket(HeadBucketRequest request) {
        return delegate().headBucket(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public BucketCannedACL getContainerAccess(String container) {
        return delegate().getContainerAccess(getContainer(container));
    }

    @Override
    public void setContainerAccess(String container,
                                   BucketCannedACL containerAccess) {
        delegate().setContainerAccess(getContainer(container), containerAccess);
    }

    @Override
    public GetBucketAclResponse getContainerAcl(GetBucketAclRequest request) {
        return delegate().getContainerAcl(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public GetBucketOwnershipControlsResponse getBucketOwnershipControls(
            GetBucketOwnershipControlsRequest request) {
        return delegate().getBucketOwnershipControls(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public PutBucketOwnershipControlsResponse putBucketOwnershipControls(
            PutBucketOwnershipControlsRequest request) {
        return delegate().putBucketOwnershipControls(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public DeleteBucketOwnershipControlsResponse deleteBucketOwnershipControls(
            DeleteBucketOwnershipControlsRequest request) {
        return delegate().deleteBucketOwnershipControls(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public GetPublicAccessBlockResponse getPublicAccessBlock(
            GetPublicAccessBlockRequest request) {
        return delegate().getPublicAccessBlock(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public PutPublicAccessBlockResponse putPublicAccessBlock(
            PutPublicAccessBlockRequest request) {
        return delegate().putPublicAccessBlock(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public DeletePublicAccessBlockResponse deletePublicAccessBlock(
            DeletePublicAccessBlockRequest request) {
        return delegate().deletePublicAccessBlock(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public GetBucketEncryptionResponse getBucketEncryption(
            GetBucketEncryptionRequest request) {
        return delegate().getBucketEncryption(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public GetBucketTaggingResponse getBucketTagging(
            GetBucketTaggingRequest request) {
        return delegate().getBucketTagging(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public PutBucketTaggingResponse putBucketTagging(
            PutBucketTaggingRequest request) {
        return delegate().putBucketTagging(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public DeleteBucketTaggingResponse deleteBucketTagging(
            DeleteBucketTaggingRequest request) {
        return delegate().deleteBucketTagging(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public PutBucketEncryptionResponse putBucketEncryption(
            PutBucketEncryptionRequest request) {
        return delegate().putBucketEncryption(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public DeleteBucketEncryptionResponse deleteBucketEncryption(
            DeleteBucketEncryptionRequest request) {
        return delegate().deleteBucketEncryption(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public ListBucketsResponse list() {
        ListBucketsResponse upstream = this.delegate().list();
        var results = new ImmutableList.Builder<Bucket>();
        for (Bucket bucket : upstream.buckets()) {
            if (aliases.containsValue(bucket.name())) {
                results.add(bucket.toBuilder()
                        .name(requireNonNull(
                                aliases.inverse().get(bucket.name())))
                        .build());
            } else {
                results.add(bucket);
            }
        }
        return upstream.toBuilder().buckets(results.build()).build();
    }

    @Override
    public ListObjectsV2Response list(ListObjectsV2Request request) {
        return delegate().list(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public void clearContainer(ListObjectsV2Request request) {
        delegate().clearContainer(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public void deleteContainer(String container) {
        delegate().deleteContainer(getContainer(container));
    }

    @Override
    public DeleteBucketResponse deleteBucket(
            DeleteBucketRequest request) {
        String container = request.bucket();
        return delegate().deleteBucket(request.toBuilder()
                .bucket(getContainer(container))
                .build());
    }

    @Override
    public boolean blobExists(String container, String name) {
        return delegate().blobExists(getContainer(container), name);
    }

    @Override
    public HeadObjectResponse blobMetadata(HeadObjectRequest request) {
        return delegate().blobMetadata(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public ObjectCannedACL getBlobAccess(String container, String name) {
        return delegate().getBlobAccess(getContainer(container), name);
    }

    @Override
    public GetObjectAclResponse getBlobAcl(GetObjectAclRequest request) {
        return delegate().getBlobAcl(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public GetObjectTaggingResponse getObjectTagging(
            GetObjectTaggingRequest request) {
        return delegate().getObjectTagging(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public PutObjectTaggingResponse putObjectTagging(
            PutObjectTaggingRequest request) {
        return delegate().putObjectTagging(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public DeleteObjectTaggingResponse deleteObjectTagging(
            DeleteObjectTaggingRequest request) {
        return delegate().deleteObjectTagging(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public void setBlobAccess(String container, String name,
                              ObjectCannedACL access) {
        delegate().setBlobAccess(getContainer(container), name, access);
    }

    @Override
    public boolean recordChecksumMetadata(String container, String name,
            String eTag, String metadataKey, String value) {
        return delegate().recordChecksumMetadata(getContainer(container),
                name, eTag, metadataKey, value);
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getBlob(
            GetObjectRequest request) {
        return delegate().getBlob(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    @Override
    public PutObjectResponse putBlob(PutObjectRequest request,
            InputStream payload) {
        return delegate().putBlob(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build(), payload);
    }

    @Override
    public DeleteObjectResponse removeBlob(final DeleteObjectRequest request) {
        return delegate().removeBlob(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }

    /** One batch for the backend bucket, rather than one delete a key. */
    @Override
    public DeleteObjectsResponse removeBlobs(DeleteObjectsRequest request) {
        String container = getContainer(request.bucket());
        return RenamedBatchDelete.removeBlobs(delegate(), request,
                key -> container, key -> key,
                () -> super.removeBlobs(request));
    }

    @Override
    public CopyObjectResponse copyBlob(CopyObjectRequest request) {
        return delegate().copyBlob(request.toBuilder()
                .sourceBucket(getContainer(request.sourceBucket()))
                .destinationBucket(getContainer(request.destinationBucket()))
                .build());
    }

    @Override
    public MultipartUpload initiateMultipartUpload(
            CreateMultipartUploadRequest request) {
        MultipartUpload mpu = delegate().initiateMultipartUpload(
                request.toBuilder()
                        .bucket(getContainer(request.bucket()))
                        .build());
        return new MultipartUpload(mpu.id(), request, mpu.response());
    }

    @Override
    public AbortMultipartUploadResponse abortMultipartUpload(
            MultipartUpload mpu, AbortMultipartUploadRequest request) {
        return delegate().abortMultipartUpload(getDelegateMpu(mpu), request);
    }

    @Override
    public CompleteMultipartUploadResponse completeMultipartUpload(
            final MultipartUpload mpu,
            final CompleteMultipartUploadRequest request) {
        return delegate().completeMultipartUpload(getDelegateMpu(mpu),
                request.toBuilder()
                        .bucket(getContainer(request.bucket()))
                        .build());
    }

    @Override
    public UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
            UploadPartRequest request, InputStream is) {
        return delegate().uploadMultipartPart(getDelegateMpu(mpu), request,
                is);
    }

    /**
     * The alias renames buckets and nothing else, so a part the backend can
     * copy on its own it can still copy once both names are the backend's.
     * Keeping the interface's refusal instead would send every part down to
     * S3Proxy and back up again, which for the multi-gigabyte objects a
     * multipart copy is used on is the whole object over the network twice.
     */
    @Override
    public boolean supportsCopyMultipartPart() {
        return delegate().supportsCopyMultipartPart();
    }

    @Override
    public UploadPartCopyResponse copyMultipartPart(MultipartUpload mpu,
            UploadPartCopyRequest request) {
        return delegate().copyMultipartPart(getDelegateMpu(mpu),
                request.toBuilder()
                        .sourceBucket(getContainer(request.sourceBucket()))
                        .destinationBucket(getContainer(
                                request.destinationBucket()))
                        .build());
    }

    @Override
    public List<Part> listMultipartUpload(MultipartUpload mpu) {
        return delegate().listMultipartUpload(getDelegateMpu(mpu));
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getMultipartPart(
            MultipartUpload mpu, int partNumber) {
        return delegate().getMultipartPart(getDelegateMpu(mpu), partNumber);
    }

    @Override
    public @Nullable FlexChecksum multipartChecksumAlgorithm(
            MultipartUpload mpu) {
        return delegate().multipartChecksumAlgorithm(getDelegateMpu(mpu));
    }

    @Override
    public @Nullable ChecksumType multipartChecksumType(MultipartUpload mpu) {
        return delegate().multipartChecksumType(getDelegateMpu(mpu));
    }

    @Override
    public List<software.amazon.awssdk.services.s3.model.MultipartUpload>
            listMultipartUploads(String container) {
        // The listing names only keys and upload ids; the container alias
        // applies to the request, not the entries.
        return delegate().listMultipartUploads(getContainer(container));
    }

    /**
     * The listing names only keys and upload IDs; the container alias
     * applies to the request, not the entries.
     */
    @Override
    public ListMultipartUploadsResponse listMultipartUploads(
            ListMultipartUploadsRequest request) {
        return delegate().listMultipartUploads(request.toBuilder()
                .bucket(getContainer(request.bucket()))
                .build());
    }
    // Disable versioning: the alias mapping does not extend to the
    // versioned operations.
    @Override
    public boolean supportsVersioning() {
        return false;
    }
}
