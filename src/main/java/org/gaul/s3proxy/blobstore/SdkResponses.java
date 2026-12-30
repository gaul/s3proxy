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

package org.gaul.s3proxy.blobstore;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.gaul.s3proxy.blobstore.domain.BlobMetadata;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.http.AbortableInputStream;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.Bucket;
import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.CommonPrefix;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CopyObjectResponse;
import software.amazon.awssdk.services.s3.model.CopyObjectResult;
import software.amazon.awssdk.services.s3.model.CopyPartResult;
import software.amazon.awssdk.services.s3.model.DeleteBucketResponse;
import software.amazon.awssdk.services.s3.model.GetBucketAclResponse;
import software.amazon.awssdk.services.s3.model.GetObjectAclResponse;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.Grant;
import software.amazon.awssdk.services.s3.model.Grantee;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.MultipartUpload;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectStorageClass;
import software.amazon.awssdk.services.s3.model.Owner;
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.Permission;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.StorageClass;
import software.amazon.awssdk.services.s3.model.Type;
import software.amazon.awssdk.services.s3.model.UploadPartCopyResponse;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

/**
 * Factories for the SDK responses backends fabricate when their service
 * reports less than S3 does.  The aws-s3-sdk backend returns its service's
 * responses verbatim instead.
 */
public final class SdkResponses {
    private SdkResponses() {
    }

    /**
     * The response view of a request-shaped metadata carrier, for backends
     * that assemble one internally before answering a read.
     */
    @SuppressWarnings("deprecation")
    public static GetObjectResponse toGetResponse(BlobMetadata metadata,
            @Nullable String contentRange) {
        var contentMetadata = metadata.contentMetadata();
        var encryption = metadata.encryption();
        return GetObjectResponse.builder()
                .serverSideEncryption(encryption == null ? null :
                        encryption.algorithm())
                .ssekmsKeyId(encryption == null ? null : encryption.kmsKeyId())
                .bucketKeyEnabled(encryption == null ? null :
                        encryption.bucketKeyEnabled())
                .sseCustomerAlgorithm(encryption == null ? null :
                        encryption.customerAlgorithm())
                .sseCustomerKeyMD5(encryption == null ? null :
                        encryption.customerKeyMD5())
                .metadata(metadata.userMetadata())
                .cacheControl(contentMetadata.cacheControl())
                .contentDisposition(contentMetadata.contentDisposition())
                .contentEncoding(contentMetadata.contentEncoding())
                .contentLanguage(contentMetadata.contentLanguage())
                .contentLength(contentMetadata.contentLength())
                .contentType(contentMetadata.contentType())
                .expires(contentMetadata.expires())
                .eTag(metadata.eTag())
                .lastModified(metadata.lastModified())
                .storageClass(metadata.storageClass().toString())
                .versionId(metadata.versionId())
                .contentRange(contentRange)
                .build();
    }

    /**
     * A GET result: the response riding on its payload stream.  The stream
     * is built without the SDK's timeout, which by default aborts one that
     * nobody read within 60 seconds: the SDK's scheduler holds the stream
     * and its response until then, and while a read cancels that, close
     * does not.  A read that is refused and closed unread would stay on the
     * heap for the minute, and there is no SDK connection here for the
     * timeout to guard.
     */
    public static ResponseInputStream<GetObjectResponse> getResponse(
            GetObjectResponse response, java.io.InputStream stream) {
        return new ResponseInputStream<>(response,
                AbortableInputStream.create(stream), Duration.ZERO);
    }

    /**
     * The HEAD view of a GET response, for backends and frontend paths that
     * derive one from the other; the accessors match field for field.
     */
    @SuppressWarnings("deprecation")
    public static HeadObjectResponse toHead(GetObjectResponse response) {
        return HeadObjectResponse.builder()
                .bucketKeyEnabled(response.bucketKeyEnabled())
                .cacheControl(response.cacheControl())
                // The flexible checksums a store keeps natively, which a
                // read carrying x-amz-checksum-mode: ENABLED asked for.
                .checksumCRC32(response.checksumCRC32())
                .checksumCRC32C(response.checksumCRC32C())
                .checksumCRC64NVME(response.checksumCRC64NVME())
                .checksumSHA1(response.checksumSHA1())
                .checksumSHA256(response.checksumSHA256())
                .checksumSHA512(response.checksumSHA512())
                .checksumMD5(response.checksumMD5())
                .checksumType(response.checksumTypeAsString())
                .contentDisposition(response.contentDisposition())
                .contentEncoding(response.contentEncoding())
                .contentLanguage(response.contentLanguage())
                .contentLength(response.contentLength())
                .contentType(response.contentType())
                .eTag(response.eTag())
                .expires(response.expires())
                .objectLockLegalHoldStatus(
                        response.objectLockLegalHoldStatusAsString())
                .objectLockMode(response.objectLockModeAsString())
                .objectLockRetainUntilDate(
                        response.objectLockRetainUntilDate())
                .lastModified(response.lastModified())
                .metadata(response.metadata())
                .serverSideEncryption(response.serverSideEncryptionAsString())
                .ssekmsKeyId(response.ssekmsKeyId())
                .sseCustomerAlgorithm(response.sseCustomerAlgorithm())
                .sseCustomerKeyMD5(response.sseCustomerKeyMD5())
                .storageClass(response.storageClassAsString())
                .versionId(response.versionId())
                .build();
    }

    /** A listed part. */
    public static Part part(int partNumber, @Nullable Long size,
            @Nullable String eTag, @Nullable Instant lastModified) {
        return Part.builder()
                .partNumber(partNumber)
                .size(size)
                .eTag(eTag)
                .lastModified(lastModified)
                .build();
    }

    /** A response carrying only the uploaded part's ETag. */
    public static UploadPartResponse uploadedPart(@Nullable String eTag) {
        return UploadPartResponse.builder()
                .eTag(eTag)
                .build();
    }

    /** A server-side part copy's result. */
    public static UploadPartCopyResponse copiedPart(@Nullable String eTag,
            @Nullable Instant lastModified,
            @Nullable String copySourceVersionId) {
        return UploadPartCopyResponse.builder()
                .copyPartResult(CopyPartResult.builder()
                        .eTag(eTag)
                        .lastModified(lastModified)
                        .build())
                .copySourceVersionId(copySourceVersionId)
                .build();
    }

    /** A listed in-progress multipart upload. */
    public static MultipartUpload upload(String key, String uploadId,
            @Nullable Instant initiated) {
        return MultipartUpload.builder()
                .key(key)
                .uploadId(uploadId)
                .initiated(initiated)
                .build();
    }

    /** A listed bucket. */
    public static Bucket bucket(String name, @Nullable Instant creationDate) {
        return Bucket.builder()
                .name(name)
                .creationDate(creationDate)
                .build();
    }

    /** A listed object, converting the legacy StorageClass form. */
    public static S3Object objectEntry(String key, @Nullable String eTag,
            @Nullable Instant lastModified, @Nullable Long size,
            @Nullable StorageClass storageClass) {
        return S3Object.builder()
                .key(key)
                .eTag(eTag)
                .lastModified(lastModified)
                .size(size)
                .storageClass(storageClass == null ? null :
                        ObjectStorageClass.fromValue(storageClass.toString()))
                .build();
    }

    public static CommonPrefix commonPrefix(String prefix) {
        return CommonPrefix.builder().prefix(prefix).build();
    }

    /**
     * One page of an object listing.  The next-marker convention rides in
     * nextContinuationToken: null when the listing is complete, otherwise
     * the value the next request's marker names.
     */
    public static ListObjectsV2Response objectsPage(
            Collection<S3Object> contents,
            Collection<CommonPrefix> commonPrefixes,
            @Nullable String nextContinuationToken) {
        return ListObjectsV2Response.builder()
                .contents(contents)
                .commonPrefixes(commonPrefixes)
                .nextContinuationToken(nextContinuationToken)
                .isTruncated(nextContinuationToken != null)
                .build();
    }

    /** A response carrying only the stored object's ETag. */
    public static PutObjectResponse putResponse(@Nullable String eTag) {
        return putResponse(eTag, /*versionId=*/ null);
    }

    /** A stored object's ETag and the version a versioned store wrote. */
    public static PutObjectResponse putResponse(@Nullable String eTag,
            @Nullable String versionId) {
        return PutObjectResponse.builder()
                .eTag(eTag)
                .versionId(versionId)
                .build();
    }

    /** The answer to a bucket delete, which says nothing beyond its status. */
    public static DeleteBucketResponse deletedBucket() {
        return DeleteBucketResponse.builder().build();
    }

    /** The answer to an abort, which says nothing beyond its status. */
    public static AbortMultipartUploadResponse aborted() {
        return AbortMultipartUploadResponse.builder().build();
    }

    /** A response carrying only the completed object's ETag. */
    public static CompleteMultipartUploadResponse completeResponse(
            @Nullable String eTag) {
        return completeResponse(eTag, /*versionId=*/ null);
    }

    /** A completed object's ETag and the version a versioned store wrote. */
    public static CompleteMultipartUploadResponse completeResponse(
            @Nullable String eTag, @Nullable String versionId) {
        return CompleteMultipartUploadResponse.builder()
                .eTag(eTag)
                .versionId(versionId)
                .build();
    }

    /**
     * A response carrying only the copied object's ETag, for a store whose
     * copy names no time -- leaving the frontend to read one back.
     */
    public static CopyObjectResponse copyResponse(@Nullable String eTag) {
        return copyResponse(eTag, /*lastModified=*/ null);
    }

    /** As above, for a copy that reported when it landed. */
    public static CopyObjectResponse copyResponse(@Nullable String eTag,
            @Nullable Instant lastModified) {
        return copyResponse(eTag, lastModified, /*versionId=*/ null,
                /*copySourceVersionId=*/ null);
    }

    /**
     * A copy's result: the new object's ETag, when it landed, the version a
     * versioned store wrote it as, and the source version it read.
     */
    public static CopyObjectResponse copyResponse(@Nullable String eTag,
            @Nullable Instant lastModified, @Nullable String versionId,
            @Nullable String copySourceVersionId) {
        return CopyObjectResponse.builder()
                .copyObjectResult(CopyObjectResult.builder()
                        .eTag(eTag)
                        .lastModified(lastModified)
                        .build())
                .versionId(versionId)
                .copySourceVersionId(copySourceVersionId)
                .build();
    }

    /**
     * The access control policy a store answers with when a canned access is
     * all it keeps: the owner holds it, and a public name adds the grant to
     * everyone that the name stands for.  A store that records real grants
     * answers with those instead.
     */
    public static GetObjectAclResponse objectAcl(ObjectCannedACL access) {
        return GetObjectAclResponse.builder()
                .owner(owner())
                .grants(cannedGrants(access == ObjectCannedACL.PUBLIC_READ,
                        /*publicWrite=*/ false))
                .build();
    }

    /** As {@link #objectAcl}, for the policy on a bucket. */
    public static GetBucketAclResponse bucketAcl(BucketCannedACL access) {
        return GetBucketAclResponse.builder()
                .owner(owner())
                .grants(cannedGrants(
                        access == BucketCannedACL.PUBLIC_READ ||
                        access == BucketCannedACL.PUBLIC_READ_WRITE,
                        access == BucketCannedACL.PUBLIC_READ_WRITE))
                .build();
    }

    private static Owner owner() {
        return Owner.builder()
                .id(Constants.OWNER_ID)
                .displayName(Constants.OWNER_DISPLAY_NAME)
                .build();
    }

    /**
     * The owner's grant comes first and the group's after it, the order S3
     * answers a canned public-read in.
     */
    private static List<Grant> cannedGrants(boolean publicRead,
            boolean publicWrite) {
        var grants = new ArrayList<Grant>();
        grants.add(Grant.builder()
                .grantee(Grantee.builder()
                        .type(Type.CANONICAL_USER)
                        .id(Constants.OWNER_ID)
                        .displayName(Constants.OWNER_DISPLAY_NAME)
                        .build())
                .permission(Permission.FULL_CONTROL)
                .build());
        if (publicRead) {
            grants.add(allUsersGrant(Permission.READ));
        }
        if (publicWrite) {
            grants.add(allUsersGrant(Permission.WRITE));
        }
        return grants;
    }

    private static Grant allUsersGrant(Permission permission) {
        return Grant.builder()
                .grantee(Grantee.builder()
                        .type(Type.GROUP)
                        .uri(Constants.ALL_USERS_URI)
                        .build())
                .permission(permission)
                .build();
    }
}
