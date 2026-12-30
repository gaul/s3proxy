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

import java.io.InputStream;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.BucketCannedACL;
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
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsRequest;
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.PutBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.PutBucketEncryptionResponse;
import software.amazon.awssdk.services.s3.model.PutBucketOwnershipControlsRequest;
import software.amazon.awssdk.services.s3.model.PutBucketOwnershipControlsResponse;
import software.amazon.awssdk.services.s3.model.PutBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutBucketTaggingResponse;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningResponse;
import software.amazon.awssdk.services.s3.model.PutObjectLegalHoldRequest;
import software.amazon.awssdk.services.s3.model.PutObjectLegalHoldResponse;
import software.amazon.awssdk.services.s3.model.PutObjectLockConfigurationRequest;
import software.amazon.awssdk.services.s3.model.PutObjectLockConfigurationResponse;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.PutObjectRetentionRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRetentionResponse;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.PutPublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.PutPublicAccessBlockResponse;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

/** This class is a BlobStore wrapper which prevents mutating operations. */
final class ReadOnlyBlobStore extends ForwardingBlobStore {
    private ReadOnlyBlobStore(BlobStore blobStore) {
        super(blobStore);
    }

    static BlobStore newReadOnlyBlobStore(BlobStore blobStore) {
        return new ReadOnlyBlobStore(blobStore);
    }

    @Override
    public CreateBucketResponse createContainer(CreateBucketRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public void setContainerAccess(String container,
            BucketCannedACL containerAccess) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public void clearContainer(ListObjectsV2Request request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public void deleteContainer(String container) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public DeleteBucketResponse deleteBucket(
            DeleteBucketRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutObjectResponse putBlob(PutObjectRequest request,
            InputStream payload) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public DeleteObjectResponse removeBlob(final DeleteObjectRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public DeleteObjectsResponse removeBlobs(DeleteObjectsRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutBucketVersioningResponse putBucketVersioning(
            PutBucketVersioningRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutObjectLockConfigurationResponse putObjectLockConfiguration(
            PutObjectLockConfigurationRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutObjectRetentionResponse putObjectRetention(
            PutObjectRetentionRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutObjectLegalHoldResponse putObjectLegalHold(
            PutObjectLegalHoldRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutObjectTaggingResponse putObjectTagging(
            PutObjectTaggingRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public DeleteObjectTaggingResponse deleteObjectTagging(
            DeleteObjectTaggingRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutBucketTaggingResponse putBucketTagging(
            PutBucketTaggingRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public DeleteBucketTaggingResponse deleteBucketTagging(
            DeleteBucketTaggingRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutBucketOwnershipControlsResponse putBucketOwnershipControls(
            PutBucketOwnershipControlsRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public DeleteBucketOwnershipControlsResponse deleteBucketOwnershipControls(
            DeleteBucketOwnershipControlsRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutPublicAccessBlockResponse putPublicAccessBlock(
            PutPublicAccessBlockRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public DeletePublicAccessBlockResponse deletePublicAccessBlock(
            DeletePublicAccessBlockRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public PutBucketEncryptionResponse putBucketEncryption(
            PutBucketEncryptionRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public DeleteBucketEncryptionResponse deleteBucketEncryption(
            DeleteBucketEncryptionRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public void setBlobAccess(String container, String name,
            ObjectCannedACL access) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public void setBlobAccess(String container, String name,
            ObjectCannedACL access, @Nullable String versionId) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public boolean recordChecksumMetadata(String container, String name,
            String eTag, String metadataKey, String value) {
        return false;
    }

    @Override
    public CopyObjectResponse copyBlob(CopyObjectRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public MultipartUpload initiateMultipartUpload(
            CreateMultipartUploadRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public AbortMultipartUploadResponse abortMultipartUpload(
            MultipartUpload mpu, AbortMultipartUploadRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public CompleteMultipartUploadResponse completeMultipartUpload(final MultipartUpload mpu,
            final CompleteMultipartUploadRequest request) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    @Override
    public UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
            UploadPartRequest request, InputStream is) {
        throw new UnsupportedOperationException("read-only BlobStore");
    }

    /** Names are left alone here, so the page is the delegate's. */
    @Override
    public ListMultipartUploadsResponse listMultipartUploads(
            ListMultipartUploadsRequest request) {
        return delegate().listMultipartUploads(request);
    }
}
