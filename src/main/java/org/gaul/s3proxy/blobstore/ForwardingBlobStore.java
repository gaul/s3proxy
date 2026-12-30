/*
 * Copyright 2009-2025 The Apache Software Foundation
 * Copyright 2026 Andrew Gaul <andrew@gaul.org>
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

package org.gaul.s3proxy.blobstore;

import java.io.Closeable;
import java.io.InputStream;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

import com.google.common.collect.ForwardingObject;

import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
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
import software.amazon.awssdk.services.s3.model.GetBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.GetBucketVersioningResponse;
import software.amazon.awssdk.services.s3.model.GetObjectAclRequest;
import software.amazon.awssdk.services.s3.model.GetObjectAclResponse;
import software.amazon.awssdk.services.s3.model.GetObjectLegalHoldRequest;
import software.amazon.awssdk.services.s3.model.GetObjectLegalHoldResponse;
import software.amazon.awssdk.services.s3.model.GetObjectLockConfigurationRequest;
import software.amazon.awssdk.services.s3.model.GetObjectLockConfigurationResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRetentionRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRetentionResponse;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.GetPublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.GetPublicAccessBlockResponse;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.HeadBucketResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListBucketsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsResponse;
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

public abstract class ForwardingBlobStore extends ForwardingObject
        implements BlobStore {
    private final BlobStore blobStore;

    public ForwardingBlobStore(BlobStore blobStore) {
        this.blobStore = Objects.requireNonNull(blobStore);
    }

    @Override
    public BlobStore delegate() {
        return blobStore;
    }

    @Override
    public void close() {
        delegate().close();
    }

    @Override
    public Comparator<String> keyOrder() {
        return delegate().keyOrder();
    }

    @Override
    public ListBucketsResponse list() {
        return delegate().list();
    }

    @Override
    public ListObjectsV2Response list(ListObjectsV2Request request) {
        return delegate().list(request);
    }

    @Override
    public HeadBucketResponse headBucket(HeadBucketRequest request) {
        return delegate().headBucket(request);
    }

    @Override
    public CreateBucketResponse createContainer(CreateBucketRequest request) {
        return delegate().createContainer(request);
    }

    @Override
    public BucketCannedACL getContainerAccess(String container) {
        return delegate().getContainerAccess(container);
    }

    @Override
    public GetBucketAclResponse getContainerAcl(GetBucketAclRequest request) {
        return delegate().getContainerAcl(request);
    }

    @Override
    public void setContainerAccess(String container, BucketCannedACL
            containerAccess) {
        delegate().setContainerAccess(container, containerAccess);
    }

    @Override
    public void clearContainer(ListObjectsV2Request request) {
        delegate().clearContainer(request);
    }

    @Override
    public void deleteContainer(String container) {
        delegate().deleteContainer(container);
    }

    @Override
    public DeleteBucketResponse deleteBucket(
            DeleteBucketRequest request) {
        return delegate().deleteBucket(request);
    }

    @Override
    public boolean blobExists(String container, String name) {
        return delegate().blobExists(container, name);
    }

    @Override
    public PutObjectResponse putBlob(PutObjectRequest request,
            InputStream payload) {
        return delegate().putBlob(request, payload);
    }

    @Override
    public CopyObjectResponse copyBlob(CopyObjectRequest request) {
        return delegate().copyBlob(request);
    }

    @Override
    public HeadObjectResponse blobMetadata(HeadObjectRequest request) {
        return delegate().blobMetadata(request);
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getBlob(
            GetObjectRequest request) {
        return delegate().getBlob(request);
    }

    @Override
    public DeleteObjectResponse removeBlob(DeleteObjectRequest request) {
        return delegate().removeBlob(request);
    }

    // removeBlobs is not forwarded here, unlike removeBlob: the interface's
    // default deletes through this wrapper's removeBlob one key at a time,
    // so a wrapper that renames keys or must see each delete itself stays
    // correct without saying so.  The price is a round trip a key where the
    // delegate has a bulk delete, so each wrapper that can hand the batch
    // down whole overrides removeBlobs to do so, the way it opts in to
    // copyMultipartPart.

    @Override
    public boolean supportsVersioning() {
        return delegate().supportsVersioning();
    }

    // Not what supportsVersioning answers: a wrapper that overrides that to
    // turn versioning off still stands over the versions its delegate keeps.
    @Override
    public boolean keepsVersions() {
        return supportsVersioning() || delegate().keepsVersions();
    }

    @Override
    public boolean supportsServerSideEncryption() {
        return delegate().supportsServerSideEncryption();
    }

    /**
     * Refuse a call that only a store with versioning can answer where this
     * one reports none.  The frontend asks {@link #supportsVersioning} first
     * and never makes one, but a wrapper that renames buckets or keys turns
     * versioning off rather than translate these, so one an embedder made
     * anyway would read or change another bucket or another key.
     */
    private void requireVersioning() {
        if (!supportsVersioning()) {
            throw new UnsupportedOperationException(
                    "versioning not supported");
        }
    }

    @Override
    public GetBucketVersioningResponse getBucketVersioning(
            GetBucketVersioningRequest request) {
        requireVersioning();
        return delegate().getBucketVersioning(request);
    }

    @Override
    public PutBucketVersioningResponse putBucketVersioning(
            PutBucketVersioningRequest request) {
        requireVersioning();
        return delegate().putBucketVersioning(request);
    }

    @Override
    public ListObjectVersionsResponse listVersions(
            ListObjectVersionsRequest request) {
        requireVersioning();
        return delegate().listVersions(request);
    }

    @Override
    public boolean supportsBucketAccessControls() {
        return delegate().supportsBucketAccessControls();
    }

    @Override
    public boolean supportsBlobAccessControls() {
        return delegate().supportsBlobAccessControls();
    }

    @Override
    public GetBucketOwnershipControlsResponse getBucketOwnershipControls(
            GetBucketOwnershipControlsRequest request) {
        return delegate().getBucketOwnershipControls(request);
    }

    @Override
    public PutBucketOwnershipControlsResponse putBucketOwnershipControls(
            PutBucketOwnershipControlsRequest request) {
        return delegate().putBucketOwnershipControls(request);
    }

    @Override
    public DeleteBucketOwnershipControlsResponse deleteBucketOwnershipControls(
            DeleteBucketOwnershipControlsRequest request) {
        return delegate().deleteBucketOwnershipControls(request);
    }

    @Override
    public GetPublicAccessBlockResponse getPublicAccessBlock(
            GetPublicAccessBlockRequest request) {
        return delegate().getPublicAccessBlock(request);
    }

    @Override
    public PutPublicAccessBlockResponse putPublicAccessBlock(
            PutPublicAccessBlockRequest request) {
        return delegate().putPublicAccessBlock(request);
    }

    @Override
    public DeletePublicAccessBlockResponse deletePublicAccessBlock(
            DeletePublicAccessBlockRequest request) {
        return delegate().deletePublicAccessBlock(request);
    }

    /**
     * A lock protects versions, so a wrapper that turns versioning off --
     * each that renames or rewrites what it forwards does -- turns the
     * lock off with it, without having to say so.
     */
    @Override
    public boolean supportsObjectLock() {
        return supportsVersioning() && delegate().supportsObjectLock();
    }

    /**
     * Refuse an object-lock call where this store reports no object lock.
     * The frontend asks {@link #supportsObjectLock} first and never makes
     * one, but a wrapper that renames buckets or keys forwards these
     * untranslated, so one an embedder made anyway would act on another
     * bucket's or another key's lock.
     */
    private void requireObjectLock() {
        if (!supportsObjectLock()) {
            throw new UnsupportedOperationException(
                    "object lock not supported");
        }
    }

    @Override
    public GetObjectLockConfigurationResponse getObjectLockConfiguration(
            GetObjectLockConfigurationRequest request) {
        requireObjectLock();
        return delegate().getObjectLockConfiguration(request);
    }

    @Override
    public PutObjectLockConfigurationResponse putObjectLockConfiguration(
            PutObjectLockConfigurationRequest request) {
        requireObjectLock();
        return delegate().putObjectLockConfiguration(request);
    }

    @Override
    public GetObjectRetentionResponse getObjectRetention(
            GetObjectRetentionRequest request) {
        requireObjectLock();
        return delegate().getObjectRetention(request);
    }

    @Override
    public PutObjectRetentionResponse putObjectRetention(
            PutObjectRetentionRequest request) {
        requireObjectLock();
        return delegate().putObjectRetention(request);
    }

    @Override
    public GetObjectLegalHoldResponse getObjectLegalHold(
            GetObjectLegalHoldRequest request) {
        requireObjectLock();
        return delegate().getObjectLegalHold(request);
    }

    @Override
    public PutObjectLegalHoldResponse putObjectLegalHold(
            PutObjectLegalHoldRequest request) {
        requireObjectLock();
        return delegate().putObjectLegalHold(request);
    }

    @Override
    public boolean supportsBucketEncryption() {
        return delegate().supportsBucketEncryption();
    }

    @Override
    public GetBucketEncryptionResponse getBucketEncryption(
            GetBucketEncryptionRequest request) {
        return delegate().getBucketEncryption(request);
    }

    @Override
    public GetBucketTaggingResponse getBucketTagging(
            GetBucketTaggingRequest request) {
        return delegate().getBucketTagging(request);
    }

    @Override
    public boolean supportsTagging() {
        return delegate().supportsTagging();
    }

    @Override
    public PutBucketTaggingResponse putBucketTagging(
            PutBucketTaggingRequest request) {
        return delegate().putBucketTagging(request);
    }

    @Override
    public DeleteBucketTaggingResponse deleteBucketTagging(
            DeleteBucketTaggingRequest request) {
        return delegate().deleteBucketTagging(request);
    }

    @Override
    public PutBucketEncryptionResponse putBucketEncryption(
            PutBucketEncryptionRequest request) {
        return delegate().putBucketEncryption(request);
    }

    @Override
    public DeleteBucketEncryptionResponse deleteBucketEncryption(
            DeleteBucketEncryptionRequest request) {
        return delegate().deleteBucketEncryption(request);
    }

    @Override
    public ObjectCannedACL getBlobAccess(String container, String name) {
        return delegate().getBlobAccess(container, name);
    }

    /**
     * Naming no version asks after the current one, which goes through this
     * wrapper's own getBlobAccess and so whatever it does to the names.
     */
    @Override
    public ObjectCannedACL getBlobAccess(String container, String name,
            @Nullable String versionId) {
        if (versionId == null) {
            return getBlobAccess(container, name);
        }
        requireVersioning();
        return delegate().getBlobAccess(container, name, versionId);
    }

    @Override
    public GetObjectAclResponse getBlobAcl(GetObjectAclRequest request) {
        return delegate().getBlobAcl(request);
    }

    @Override
    public GetObjectTaggingResponse getObjectTagging(
            GetObjectTaggingRequest request) {
        return delegate().getObjectTagging(request);
    }

    @Override
    public PutObjectTaggingResponse putObjectTagging(
            PutObjectTaggingRequest request) {
        return delegate().putObjectTagging(request);
    }

    @Override
    public DeleteObjectTaggingResponse deleteObjectTagging(
            DeleteObjectTaggingRequest request) {
        return delegate().deleteObjectTagging(request);
    }

    @Override
    public void setBlobAccess(String container, String name,
            ObjectCannedACL access) {
        delegate().setBlobAccess(container, name, access);
    }

    /** As the getBlobAccess that takes a version. */
    @Override
    public void setBlobAccess(String container, String name,
            ObjectCannedACL access, @Nullable String versionId) {
        if (versionId == null) {
            setBlobAccess(container, name, access);
            return;
        }
        requireVersioning();
        delegate().setBlobAccess(container, name, access, versionId);
    }

    @Override
    public boolean recordChecksumMetadata(String container, String name,
            String eTag, String metadataKey, String value) {
        return delegate().recordChecksumMetadata(container, name, eTag,
                metadataKey, value);
    }

    @Override
    public MultipartUpload initiateMultipartUpload(
            CreateMultipartUploadRequest request) {
        return delegate().initiateMultipartUpload(request);
    }

    @Override
    public AbortMultipartUploadResponse abortMultipartUpload(
            MultipartUpload mpu, AbortMultipartUploadRequest request) {
        return delegate().abortMultipartUpload(mpu, request);
    }

    @Override
    public CompleteMultipartUploadResponse completeMultipartUpload(
            MultipartUpload mpu, CompleteMultipartUploadRequest request) {
        return delegate().completeMultipartUpload(mpu, request);
    }

    @Override
    public @Nullable FlexChecksum multipartChecksumAlgorithm(
            MultipartUpload mpu) {
        return delegate().multipartChecksumAlgorithm(mpu);
    }

    @Override
    public @Nullable ChecksumType multipartChecksumType(MultipartUpload mpu) {
        return delegate().multipartChecksumType(mpu);
    }

    @Override
    public void checkWriteConditions(ConditionalWrite write,
            @Nullable String ifMatch, @Nullable String ifNoneMatch) {
        delegate().checkWriteConditions(write, ifMatch, ifNoneMatch);
    }

    @Override
    public void checkDeleteConditions(@Nullable String ifMatch,
            @Nullable Long ifMatchSize, @Nullable Instant ifMatchTime) {
        delegate().checkDeleteConditions(ifMatch, ifMatchSize, ifMatchTime);
    }

    @Override
    public UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
            UploadPartRequest request, InputStream is) {
        return delegate().uploadMultipartPart(mpu, request, is);
    }

    @Override
    public boolean keepsMultipartPartContent() {
        return delegate().keepsMultipartPartContent();
    }

    @Override
    public boolean readsMultipartParts() {
        return delegate().readsMultipartParts();
    }

    @Override
    public boolean judgesCompletionChecksum() {
        return delegate().judgesCompletionChecksum();
    }

    /**
     * Not forwarded: the store beneath would judge the parts by what it
     * holds, and a wrapper that encrypts, pads or stands in for their
     * content holds parts whose ETags and sizes are not the ones its client
     * names.  A wrapper that leaves the parts as they are may say so.
     */
    @Override
    public boolean judgesCompletionParts() {
        return false;
    }

    /**
     * Not forwarded: a wrapper that rebuilds a read can drop the mark that
     * asks the store beneath to judge it, and the frontend, told the store
     * judges, would then ask nothing before serving a private object.
     */
    @Override
    public boolean judgesPublicRead() {
        return false;
    }

    @Override
    public Closeable holdMultipartParts(String uploadId) {
        return delegate().holdMultipartParts(uploadId);
    }

    // listMultipartUploadForCompletion and completeListedMultipartUpload are
    // not forwarded either: a listing taken through this wrapper is in its
    // terms, and the store beneath would complete from it as from its own.
    // Nor is listParts, whose page would be the store beneath's parts under
    // its names.  Their defaults list and complete through the methods here.

    @Override
    public List<Part> listMultipartUpload(MultipartUpload mpu) {
        return delegate().listMultipartUpload(mpu);
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getMultipartPart(
            MultipartUpload mpu, int partNumber) {
        return delegate().getMultipartPart(mpu, partNumber);
    }

    @Override
    public List<software.amazon.awssdk.services.s3.model.MultipartUpload>
            listMultipartUploads(String container) {
        return delegate().listMultipartUploads(container);
    }

    @Override
    public long getMinimumMultipartPartSize() {
        return delegate().getMinimumMultipartPartSize();
    }
}
