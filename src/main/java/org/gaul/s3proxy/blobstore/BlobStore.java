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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.google.common.collect.ImmutableList;

import org.gaul.s3proxy.blobstore.domain.MultipartListing;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;
import org.slf4j.LoggerFactory;

import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.Bucket;
import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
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
import software.amazon.awssdk.services.s3.model.DeleteMarkerEntry;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectsRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsResponse;
import software.amazon.awssdk.services.s3.model.DeletePublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.DeletePublicAccessBlockResponse;
import software.amazon.awssdk.services.s3.model.DeletedObject;
import software.amazon.awssdk.services.s3.model.GetBucketAclRequest;
import software.amazon.awssdk.services.s3.model.GetBucketAclResponse;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionResponse;
import software.amazon.awssdk.services.s3.model.GetBucketLocationRequest;
import software.amazon.awssdk.services.s3.model.GetBucketLocationResponse;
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
import software.amazon.awssdk.services.s3.model.ListBucketsRequest;
import software.amazon.awssdk.services.s3.model.ListBucketsResponse;
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsRequest;
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.ListPartsRequest;
import software.amazon.awssdk.services.s3.model.ListPartsResponse;
import software.amazon.awssdk.services.s3.model.NoSuchBucketException;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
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
import software.amazon.awssdk.services.s3.model.S3Error;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.ServerSideEncryptionConfiguration;
import software.amazon.awssdk.services.s3.model.UploadPartCopyRequest;
import software.amazon.awssdk.services.s3.model.UploadPartCopyResponse;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;
import software.amazon.awssdk.services.s3.model.VersioningConfiguration;

/** Synchronous access to a BlobStore such as Amazon S3. */
public interface BlobStore extends AutoCloseable {
    /**
     * How many names {@link #removeBlobs} deletes at a time.  Ten matches the
     * sharded store's fan-out.  The point is to overlap the round trips, not
     * to saturate the backend: a wider pool would mostly add threads, and
     * every concurrent request brings a pool of its own.
     */
    int REMOVE_BLOBS_THREADS = 10;

    /** Releases backend resources such as SDK clients.  No-op by default. */
    @Override
    default void close() {
    }

    /** Lists every bucket in one response: the floor the request form
     * pages over. */
    ListBucketsResponse list();

    /**
     * Lists one page of buckets: the request's prefix filters names, its
     * continuationToken names the last bucket of the previous page, and
     * maxBuckets caps the page, null capping nothing -- with the next
     * token on the response only while more buckets remain.  The default
     * emulates over {@link #list()}, sorting by name since the stores
     * promise no order of their own and paginating an unstable one would
     * drop or repeat buckets between pages.  Wrappers inherit it, so
     * their renaming and filtering keep applying; a store whose service
     * pages natively overrides it.  The frontend validates the wire's
     * max-buckets range, so this trusts its request.
     */
    default ListBucketsResponse list(ListBucketsRequest request) {
        ListBucketsResponse all = list();
        var buckets = new ArrayList<>(all.buckets());
        buckets.sort(Comparator.comparing(Bucket::name));

        String prefix = request.prefix();
        String continuationToken = request.continuationToken();
        int maxBuckets = request.maxBuckets() == null ?
                Integer.MAX_VALUE : request.maxBuckets();

        var page = new ArrayList<Bucket>();
        String nextContinuationToken = null;
        for (Bucket bucket : buckets) {
            String name = bucket.name();
            if (prefix != null && !name.startsWith(prefix)) {
                continue;
            }
            if (continuationToken != null &&
                    name.compareTo(continuationToken) <= 0) {
                continue;
            }
            if (page.size() >= maxBuckets) {
                if (!page.isEmpty()) {
                    nextContinuationToken =
                            page.get(page.size() - 1).name();
                }
                break;
            }
            page.add(bucket);
        }
        return ListBucketsResponse.builder()
                .buckets(page)
                .owner(all.owner())
                .continuationToken(nextContinuationToken)
                .prefix(prefix)
                .build();
    }

    /**
     * Lists one page of a bucket.  The page's nextContinuationToken names
     * where the next page resumes, or is null when the listing is
     * complete; isTruncated says the same thing.  A store that emulates
     * listings issues last-key tokens and treats continuationToken and
     * startAfter alike; a native store passes both through.
     */
    ListObjectsV2Response list(ListObjectsV2Request request);

    /** Lists one full page of a bucket. */
    default ListObjectsV2Response list(String container) {
        return list(ListObjectsV2Request.builder()
                .bucket(container)
                .build());
    }

    /**
     * The order this store lists keys in: S3's, by their UTF-8 bytes,
     * unless its backend has one of its own.
     */
    default Comparator<String> keyOrder() {
        return KeyOrder.UTF_8;
    }

    /**
     * Lists one page with V1 marker semantics: the marker and NextMarker
     * are keys, not tokens.  The default bridges over the V2 listing --
     * marker rides as startAfter, which every store reads as a key --
     * and derives NextMarker as the page's last name.
     */
    default ListObjectsResponse listV1(ListObjectsRequest request) {
        var page = list(ListObjectsV2Request.builder()
                .bucket(request.bucket())
                .prefix(request.prefix())
                .delimiter(request.delimiter())
                .maxKeys(request.maxKeys())
                .startAfter(request.marker())
                .build());
        String nextMarker = null;
        if (Boolean.TRUE.equals(page.isTruncated())) {
            String lastKey = page.contents().isEmpty() ? null :
                    page.contents().get(page.contents().size() - 1).key();
            String lastPrefix = page.commonPrefixes().isEmpty() ? null :
                    page.commonPrefixes()
                            .get(page.commonPrefixes().size() - 1).prefix();
            // The later of the two in the order the store lists in, which
            // is not every store's.  A token that is one of them names it.
            String token = page.nextContinuationToken();
            if (lastKey == null || lastPrefix == null) {
                nextMarker = lastKey == null ? lastPrefix : lastKey;
            } else if (lastKey.equals(token) || lastPrefix.equals(token)) {
                nextMarker = token;
            } else {
                nextMarker = keyOrder().compare(lastKey, lastPrefix) < 0 ?
                        lastPrefix : lastKey;
            }
        }
        return ListObjectsResponse.builder()
                .contents(page.contents())
                .commonPrefixes(page.commonPrefixes())
                .isTruncated(page.isTruncated())
                .nextMarker(nextMarker)
                .build();
    }

    /**
     * HeadBucket: reads the bucket's summary, throwing NoSuchBucket when
     * there is no such bucket -- the answer S3 gives, which the frontend
     * renders as it stands.  A bucket that exists but is refused --
     * another account's -- throws that refusal instead.  The response's
     * bucketRegion rides to the wire as x-amz-bucket-region; only a
     * backend whose service has regions reports one.
     */
    HeadBucketResponse headBucket(HeadBucketRequest request);

    /**
     * Whether the bucket exists: the probe over HeadBucket, for a caller
     * deciding something rather than answering the wire.  Only the
     * bucket's absence answers false; every other refusal is thrown.
     */
    default boolean containerExists(String container) {
        try {
            var unused = headBucket(HeadBucketRequest.builder()
                    .bucket(container)
                    .build());
            return true;
        } catch (NoSuchBucketException nsbe) {
            return false;
        }
    }

    /**
     * CreateBucket: creates the bucket, throwing the wire's
     * BucketAlreadyOwnedByYou when the caller already has it -- a store
     * with one namespace answers for all of it, since every bucket it
     * sees is the caller's own -- and BucketAlreadyExists when the name is
     * taken by another account of a backend that shares names among them.
     */
    CreateBucketResponse createContainer(CreateBucketRequest request);

    /** Creates a bucket without further options. */
    default CreateBucketResponse createContainer(String container) {
        return createContainer(CreateBucketRequest.builder()
                .bucket(container)
                .build());
    }

    BucketCannedACL getContainerAccess(String container);

    /**
     * The bucket's access control policy, as the store holds it.  Most stores
     * keep no more than the canned access, and the default answers with the
     * policy that name stands for; a store that records real grants -- and
     * the account they belong to -- answers with those, so that S3Proxy
     * reports what is there rather than a policy of its own making.
     */
    default GetBucketAclResponse getContainerAcl(GetBucketAclRequest request) {
        return SdkResponses.bucketAcl(getContainerAccess(request.bucket()));
    }

    void setContainerAccess(String container, BucketCannedACL access);

    /**
     * Removes the current objects a listing reports, page by page.  Not an
     * S3 operation -- S3 has no way to empty a bucket, and the frontend
     * never calls this -- but an embedder and test convenience with
     * DeleteObjects semantics per key: on a versioning-enabled container
     * every delete lays a marker over its key rather than removing data,
     * and whatever the listing hides -- noncurrent versions, multipart
     * bookkeeping -- stays.
     */
    default void clearContainer(ListObjectsV2Request request) {
        var request0 = request;
        while (true) {
            ListObjectsV2Response page = list(request0);
            for (S3Object object : page.contents()) {
                removeBlob(request.bucket(), object.key());
            }
            String token = page.nextContinuationToken();
            if (token == null) {
                return;
            }
            request0 = request.toBuilder().continuationToken(token).build();
        }
    }

    /**
     * Deletes the container and everything it holds: in-progress multipart
     * uploads aborted, every object removed -- by version id, on a
     * container that has ever versioned, since the versionless delete
     * would lay markers instead -- and the emptied container deleted.  Not
     * an S3 operation -- S3 refuses to delete a non-empty bucket, and the
     * frontend never calls this -- but an embedder and test convenience.
     * Deleting a container already gone succeeds quietly; a container the
     * store still refuses -- a concurrent writer, or bookkeeping its
     * listings hide -- throws BucketNotEmpty rather than leaving it
     * behind in silence.  Stores override this where the backend can do
     * better natively: one call that takes the contents with it, a
     * recursive remove, a purge by generation.
     */
    default void deleteContainer(String container) {
        try {
            for (var upload : listMultipartUploads(container)) {
                var mpu = new MultipartUpload(upload.uploadId(),
                        CreateMultipartUploadRequest.builder()
                                .bucket(container)
                                .key(upload.key())
                                .build());
                var unused = abortMultipartUpload(mpu,
                        SdkRequests.abortRequest(mpu));
            }
            if (supportsVersioning() &&
                    getBucketVersioning(container) != null) {
                removeAllVersions(container);
            } else {
                clearContainer(ListObjectsV2Request.builder()
                        .bucket(container)
                        .build());
            }
        } catch (S3Exception se) {
            if ("NoSuchBucket".equals(S3Exceptions.errorCode(se))) {
                // The container is already gone; deleteContainer is
                // idempotent.
                return;
            }
            throw se;
        }
        var unused = deleteBucket(SdkRequests.deleteBucketRequest(container));
    }

    /**
     * Removes every version and delete marker by its id -- the delete
     * that removes data outright, where the versionless form would stack
     * one more marker per key forever.
     */
    private void removeAllVersions(String container) {
        var request = ListObjectVersionsRequest.builder()
                .bucket(container)
                .build();
        while (true) {
            ListObjectVersionsResponse page = listVersions(request);
            for (ObjectVersion version : page.versions()) {
                removeBlob(container, version.key(), version.versionId());
            }
            for (DeleteMarkerEntry marker : page.deleteMarkers()) {
                removeBlob(container, marker.key(), marker.versionId());
            }
            if (!Boolean.TRUE.equals(page.isTruncated())) {
                return;
            }
            request = request.toBuilder()
                    .keyMarker(page.nextKeyMarker())
                    .versionIdMarker(page.nextVersionIdMarker())
                    .build();
        }
    }

    /**
     * DeleteBucket: removes the bucket only when nothing remains in it --
     * no object, and on a versioning store no version, marker or upload
     * -- throwing BucketNotEmpty otherwise.  Deleting a bucket already
     * absent succeeds quietly; the frontend asks containerExists
     * separately to tell NoSuchBucket apart.
     */
    DeleteBucketResponse deleteBucket(DeleteBucketRequest request);

    /**
     * Whether the object exists.  A key whose current version is a delete
     * marker does not: the object is gone however the store spells its
     * absence.  This is the floor, one metadata round trip; a store with a
     * lighter probe of its own overrides it: a fields-limited read, the
     * SDK's exists call, a bare HEAD.
     */
    default boolean blobExists(String container, String name) {
        return blobMetadataIfPresent(container, name) != null;
    }

    /**
     * Stores one object from {@code payload}, consuming and closing the
     * stream.  The request's contentLength is required; contentMD5 rides
     * base64-encoded as on the wire; ifMatch/ifNoneMatch carry any
     * conditional write.
     */
    PutObjectResponse putBlob(PutObjectRequest request, InputStream payload);

    /**
     * Copies one object onto another server-side.  Replacement metadata --
     * user metadata and the Content-* headers -- applies only when the
     * request's metadataDirective is REPLACE; otherwise the source's
     * metadata carries over.  A non-null sourceVersionId is only meaningful
     * on a store that {@link #supportsVersioning}.
     */
    CopyObjectResponse copyBlob(CopyObjectRequest request);

    /**
     * Reads the metadata of the version the request names, or of the
     * current version when its versionId is null.  An object that is not
     * there throws the 404 that says which way it is missing: {@link
     * S3Exceptions#noSuchKey} for a key the store does not have, {@link
     * S3Exceptions#noSuchKeyDeleteMarker} carrying the marker's version
     * when the current "version" is a delete marker, and {@link
     * S3Exceptions#noSuchVersion} when the named version does not exist.
     * A non-null versionId is only meaningful on a store that {@link
     * #supportsVersioning}; the others throw
     * UnsupportedOperationException.
     */
    HeadObjectResponse blobMetadata(HeadObjectRequest request);

    /** Reads the current object's metadata. */
    default HeadObjectResponse blobMetadata(String container, String name) {
        return blobMetadata(HeadObjectRequest.builder()
                .bucket(container)
                .key(name)
                .build());
    }

    /**
     * The metadata of an object that may not be there: the read a caller
     * makes to decide something rather than to answer with -- the ETag a
     * conditional write compares against, the stub behind a completion,
     * the suffixed name an encrypting wrapper looks for.  Absence is an
     * answer here, so a missing object comes back as null, a delete marker
     * over the key included; every other refusal is thrown.  Not an S3
     * operation: a read serving the wire asks {@link #blobMetadata}, whose
     * refusal is the response.
     */
    @Nullable
    default HeadObjectResponse blobMetadataIfPresent(
            HeadObjectRequest request) {
        try {
            return blobMetadata(request);
        } catch (NoSuchKeyException nske) {
            return null;
        }
    }

    /** The current object's metadata, or null when it is not there. */
    @Nullable
    default HeadObjectResponse blobMetadataIfPresent(String container,
            String name) {
        return blobMetadataIfPresent(HeadObjectRequest.builder()
                .bucket(container)
                .key(name)
                .build());
    }

    /**
     * Reads one object: the response riding on its payload stream.  The
     * caller consumes and closes the stream.  An object that is not there
     * throws by {@link #blobMetadata}'s rules.  The request's range rides
     * verbatim as the Range header form, e.g. bytes=0-9; a non-null
     * versionId is only meaningful on a store that {@link
     * #supportsVersioning}.  A request carrying {@link
     * SdkRequests#ONLY_IF_PUBLIC_READ}, here or to {@link #blobMetadata}, is
     * refused with a 403 by a store able to tell that the object it reads
     * is not public-read.
     */
    ResponseInputStream<GetObjectResponse> getBlob(GetObjectRequest request);

    /** Reads the current object in full. */
    default ResponseInputStream<GetObjectResponse> getBlob(String container,
            String name) {
        return getBlob(GetObjectRequest.builder()
                .bucket(container)
                .key(name)
                .build());
    }

    /**
     * Deletes one object the way DeleteObject does.  A versionId names the
     * one version to remove outright -- only meaningful on a store that
     * {@link #supportsVersioning} -- while a versionless delete removes
     * the current object, or lays a delete marker over the key on a
     * versioning-enabled container.  The request's conditions -- ifMatch
     * and the size and last-modified-time forms -- are judged as the
     * object is deleted, every one that {@link #checkDeleteConditions}
     * lets through.
     */
    DeleteObjectResponse removeBlob(DeleteObjectRequest request);

    /** Deletes the current object, or lays a marker over a versioned key. */
    default void removeBlob(String container, String name) {
        removeBlob(DeleteObjectRequest.builder()
                .bucket(container)
                .key(name)
                .build());
    }

    /**
     * Deletes the version named, or acts as an ordinary delete when
     * {@code versionId} is null.
     */
    default DeleteObjectResponse removeBlob(String container, String name,
            @Nullable String versionId) {
        return removeBlob(DeleteObjectRequest.builder()
                .bucket(container)
                .key(name)
                .versionId(versionId)
                .build());
    }

    /**
     * Refuses, as NotImplemented, a conditional write of the kind named
     * whose conditions this store cannot judge as it writes; null names no
     * condition.  If-Match: * asks only whether the key exists, which the
     * frontend answers before the write, so a store that accepts it here is
     * handed the write without it.  Every other condition it accepts it is
     * handed on the write's request -- the PutObjectRequest, the
     * CopyObjectRequest, the CompleteMultipartUploadRequest -- and holds
     * the write to: a named If-Match to the key's ETag, with 404 NoSuchKey
     * where the key has none; If-None-Match: * to no object being there; a
     * named If-None-Match to the key having another ETag.  A condition
     * judged by reading the key and then writing it holds only while
     * nothing else writes the key, which is what the caller is guarding
     * against, so a store judges only what it can hold to.  The frontend
     * asks before it reads a body or writes anything.
     */
    default void checkWriteConditions(ConditionalWrite write,
            @Nullable String ifMatch, @Nullable String ifNoneMatch) {
        if (ifMatch != null || ifNoneMatch != null) {
            throw S3Exceptions.notImplemented(write.refusal());
        }
    }

    /**
     * Refuses, as NotImplemented, a conditional delete whose conditions
     * this store cannot judge as it deletes; null names no condition.  A
     * condition judged by reading the object and then deleting it holds
     * only while nothing else writes the key, which is what the caller is
     * guarding against, so a store judges only what it can hold to.  The
     * frontend asks before it deletes anything, so a DeleteObjects naming
     * a condition one of its keys cannot meet is refused whole.
     */
    default void checkDeleteConditions(@Nullable String ifMatch,
            @Nullable Long ifMatchSize, @Nullable Instant ifMatchTime) {
        if (DeleteConditions.any(ifMatch, ifMatchSize, ifMatchTime)) {
            throw S3Exceptions.notImplemented(
                    "Conditional deletes are not supported by this backend.");
        }
    }

    /**
     * GetBucketLocation: the region the bucket is in, in the vocabulary S3
     * answers this with -- which is to say, absent for a bucket in
     * us-east-1.  That is not a gap in the answer but the answer itself:
     * S3 has spelled its first region the empty LocationConstraint since
     * before it had a name, and every client reads the absence that way.
     *
     * <p>The default reads what HeadBucket already relays, so a store whose
     * service has regions reports one without implementing anything, and a
     * store whose service has none reports nothing -- which is honest, and
     * renders as the same empty element.  A backend that answers this
     * natively overrides it and relays what its service says, legacy
     * spellings and all: S3 still answers "EU" for a bucket created under
     * that constraint.  Absence of the bucket is NoSuchBucket, as HeadBucket
     * gives it.  See issue #289.
     */
    default GetBucketLocationResponse getBucketLocation(
            GetBucketLocationRequest request) {
        var head = headBucket(HeadBucketRequest.builder()
                .bucket(request.bucket())
                .build());
        String region = head.bucketRegion();
        return GetBucketLocationResponse.builder()
                .locationConstraint("us-east-1".equals(region) ? null : region)
                .build();
    }

    /**
     * GetBucketTagging.  The default is S3's answer for a bucket that has
     * never been tagged, NoSuchTagSet, for a store that keeps no tags;
     * absence of the bucket is NoSuchBucket, as HeadBucket gives it.
     */
    default GetBucketTaggingResponse getBucketTagging(
            GetBucketTaggingRequest request) {
        var unused = headBucket(HeadBucketRequest.builder()
                .bucket(request.bucket())
                .build());
        throw S3Exceptions.noSuchTagSet(request.bucket());
    }

    /**
     * Whether this store keeps tags.  Only a store that reports true is
     * handed a tag set to write, in the operations below or in the tagging
     * of a put, a copy or a multipart upload; the frontend refuses the rest
     * with 501, rather than drop tags the caller asked for.
     */
    default boolean supportsTagging() {
        return false;
    }

    /** PutBucketTagging; only on a store that {@link #supportsTagging}. */
    default PutBucketTaggingResponse putBucketTagging(
            PutBucketTaggingRequest request) {
        throw new UnsupportedOperationException("tagging not supported");
    }

    /** DeleteBucketTagging; only on a store that {@link #supportsTagging}. */
    default DeleteBucketTaggingResponse deleteBucketTagging(
            DeleteBucketTaggingRequest request) {
        throw new UnsupportedOperationException("tagging not supported");
    }

    /**
     * Whether this store supports object versioning.  Only a store that
     * reports true honors the read and copy requests' versionIds, the
     * versioned removeBlob overload, and the operations below; the default
     * implementations throw UnsupportedOperationException.
     */
    default boolean supportsVersioning() {
        return false;
    }

    /**
     * Whether a bucket of this store may hold a version of an object other
     * than its current one.  A store that {@link #supportsVersioning} does,
     * and so does a wrapper that reports no versioning, for want of a way
     * to carry the versioned operations, over a store that goes on keeping
     * versions.  Only where this is false is the version ID "null" sure to
     * name the current object.
     */
    default boolean keepsVersions() {
        return supportsVersioning();
    }

    /**
     * GetBucketVersioning: the bucket's versioning configuration.  A bucket
     * that has never been versioned answers a response with no status,
     * which is what S3's empty VersioningConfiguration says; mfaDelete
     * rides along for a backend whose service has it.
     */
    default GetBucketVersioningResponse getBucketVersioning(
            GetBucketVersioningRequest request) {
        throw new UnsupportedOperationException("versioning not supported");
    }

    /**
     * The bucket's versioning state, or null where it has never been
     * versioned -- the one element of the configuration a caller weighing
     * what to do next reads.
     */
    @Nullable
    default BucketVersioningStatus getBucketVersioning(String container) {
        return getBucketVersioning(GetBucketVersioningRequest.builder()
                .bucket(container)
                .build()).status();
    }

    /**
     * PutBucketVersioning: sets the configuration the request carries.  The
     * request's mfa is the x-amz-mfa header, which a service that has MFA
     * delete asks for; the frontend refuses to turn MFA delete on rather
     * than promise what no backend keeps.
     */
    default PutBucketVersioningResponse putBucketVersioning(
            PutBucketVersioningRequest request) {
        throw new UnsupportedOperationException("versioning not supported");
    }

    /** Sets the bucket's versioning state, asking nothing of MFA delete. */
    default void putBucketVersioning(String container,
            BucketVersioningStatus status) {
        var unused = putBucketVersioning(PutBucketVersioningRequest.builder()
                .bucket(container)
                .versioningConfiguration(VersioningConfiguration.builder()
                        .status(status)
                        .build())
                .build());
    }

    /** Lists a container's object versions and delete markers. */
    default ListObjectVersionsResponse listVersions(
            ListObjectVersionsRequest request) {
        throw new UnsupportedOperationException("versioning not supported");
    }

    /**
     * Whether this store keeps the two bucket settings S3 gates ACLs
     * behind: the object ownership controls, which say whether a bucket
     * takes ACLs at all, and the public access block, which says whether
     * it takes public ones.  Only a store that reports true is handed the
     * x-amz-object-ownership a CreateBucket carries and the six operations
     * below; the default implementations throw
     * UnsupportedOperationException, which the frontend answers
     * NotImplemented before consulting them.
     */
    default boolean supportsBucketAccessControls() {
        return false;
    }

    /**
     * Whether this store keeps an ACL for each object, which {@link
     * #getBlobAccess} reads and {@link #setBlobAccess} writes.  A store
     * that grants access only to a whole container -- Azure's public access
     * level, Swift's container read ACL -- reports false, and an anonymous
     * caller may then read an object exactly when {@link
     * #getContainerAccess} says its container is public-read.
     */
    default boolean supportsBlobAccessControls() {
        return true;
    }

    /** GetBucketOwnershipControls: the bucket's setting, or the 404 S3 has for a bucket without one. */
    default GetBucketOwnershipControlsResponse getBucketOwnershipControls(
            GetBucketOwnershipControlsRequest request) {
        throw new UnsupportedOperationException(
                "bucket access controls not supported");
    }

    /** PutBucketOwnershipControls: the frontend vets the body first. */
    default PutBucketOwnershipControlsResponse putBucketOwnershipControls(
            PutBucketOwnershipControlsRequest request) {
        throw new UnsupportedOperationException(
                "bucket access controls not supported");
    }

    /** DeleteBucketOwnershipControls: removes the setting, leaving the service's default. */
    default DeleteBucketOwnershipControlsResponse deleteBucketOwnershipControls(
            DeleteBucketOwnershipControlsRequest request) {
        throw new UnsupportedOperationException(
                "bucket access controls not supported");
    }

    /** GetPublicAccessBlock: the bucket's setting, or the 404 S3 has for a bucket without one. */
    default GetPublicAccessBlockResponse getPublicAccessBlock(
            GetPublicAccessBlockRequest request) {
        throw new UnsupportedOperationException(
                "bucket access controls not supported");
    }

    /** PutPublicAccessBlock: the frontend vets the body first. */
    default PutPublicAccessBlockResponse putPublicAccessBlock(
            PutPublicAccessBlockRequest request) {
        throw new UnsupportedOperationException(
                "bucket access controls not supported");
    }

    /** DeletePublicAccessBlock: removes the setting, leaving the service's default. */
    default DeletePublicAccessBlockResponse deletePublicAccessBlock(
            DeletePublicAccessBlockRequest request) {
        throw new UnsupportedOperationException(
                "bucket access controls not supported");
    }

    /**
     * Whether this store keeps S3 Object Lock: retention and legal holds
     * on object versions, and the bucket configuration that defaults them.
     * Only a store that reports true is handed the x-amz-object-lock-*
     * fields of a write, the bypass a delete may carry, and the six
     * operations below; the default implementations throw
     * UnsupportedOperationException, which the frontend answers
     * NotImplemented before consulting them.  A lock protects versions, so
     * a store that reports true also {@link #supportsVersioning}.
     */
    default boolean supportsObjectLock() {
        return false;
    }

    /** GetObjectLockConfiguration: the bucket's ?object-lock subresource. */
    default GetObjectLockConfigurationResponse getObjectLockConfiguration(
            GetObjectLockConfigurationRequest request) {
        throw new UnsupportedOperationException("object lock not supported");
    }

    /** PutObjectLockConfiguration: the frontend vets the body first. */
    default PutObjectLockConfigurationResponse putObjectLockConfiguration(
            PutObjectLockConfigurationRequest request) {
        throw new UnsupportedOperationException("object lock not supported");
    }

    /** GetObjectRetention: the ?retention of the version the request names. */
    default GetObjectRetentionResponse getObjectRetention(
            GetObjectRetentionRequest request) {
        throw new UnsupportedOperationException("object lock not supported");
    }

    /**
     * PutObjectRetention.  The request's bypassGovernanceRetention is the
     * x-amz-bypass-governance-retention header, which lets a caller the
     * store permits shorten or remove a GOVERNANCE retention.
     */
    default PutObjectRetentionResponse putObjectRetention(
            PutObjectRetentionRequest request) {
        throw new UnsupportedOperationException("object lock not supported");
    }

    /** GetObjectLegalHold: the ?legal-hold of the version named. */
    default GetObjectLegalHoldResponse getObjectLegalHold(
            GetObjectLegalHoldRequest request) {
        throw new UnsupportedOperationException("object lock not supported");
    }

    /** PutObjectLegalHold. */
    default PutObjectLegalHoldResponse putObjectLegalHold(
            PutObjectLegalHoldRequest request) {
        throw new UnsupportedOperationException("object lock not supported");
    }

    /**
     * Whether this store answers the bucket default-encryption
     * configuration, the ?encryption subresource.  Only a store that
     * reports true honors the operations below; the default
     * implementations throw UnsupportedOperationException, which the
     * frontend answers NotImplemented before consulting them.
     */
    default boolean supportsBucketEncryption() {
        return false;
    }

    /**
     * GetBucketEncryption: the bucket's default encryption configuration.
     * A bucket that was never given one answers the way S3 spells it -- a
     * 404 whose code is ServerSideEncryptionConfigurationNotFoundError --
     * rather than an empty configuration.
     */
    default GetBucketEncryptionResponse getBucketEncryption(
            GetBucketEncryptionRequest request) {
        throw new UnsupportedOperationException(
                "bucket encryption not supported");
    }

    /** The bucket's default encryption configuration. */
    default ServerSideEncryptionConfiguration getBucketEncryption(
            String container) {
        return getBucketEncryption(GetBucketEncryptionRequest.builder()
                .bucket(container)
                .build()).serverSideEncryptionConfiguration();
    }

    /** PutBucketEncryption: the frontend vets the configuration first. */
    default PutBucketEncryptionResponse putBucketEncryption(
            PutBucketEncryptionRequest request) {
        throw new UnsupportedOperationException(
                "bucket encryption not supported");
    }

    /** Sets the bucket's default encryption configuration. */
    default void putBucketEncryption(String container,
            ServerSideEncryptionConfiguration configuration) {
        var unused = putBucketEncryption(PutBucketEncryptionRequest.builder()
                .bucket(container)
                .serverSideEncryptionConfiguration(configuration)
                .build());
    }

    /**
     * DeleteBucketEncryption: removes the configuration, and removing one
     * that a bucket does not have already succeeds.
     */
    default DeleteBucketEncryptionResponse deleteBucketEncryption(
            DeleteBucketEncryptionRequest request) {
        throw new UnsupportedOperationException(
                "bucket encryption not supported");
    }

    /** Removes the bucket's default encryption configuration. */
    default void deleteBucketEncryption(String container) {
        var unused = deleteBucketEncryption(
                DeleteBucketEncryptionRequest.builder()
                        .bucket(container)
                        .build());
    }

    /**
     * Whether this store forwards the requests' server-side encryption
     * fields -- the x-amz-server-side-encryption header family on put,
     * copy and initiate-multipart -- to a backend that performs the
     * encryption and reports the outcome on its responses.  The frontend
     * refuses such requests to any other store up front, rather than
     * storing plaintext that asked to be encrypted.
     */
    default boolean supportsServerSideEncryption() {
        return false;
    }

    /**
     * Removes the objects named, reporting each one's outcome the way
     * DeleteObjects does: a Deleted entry naming any marker the delete wrote,
     * or an Error entry carrying the code the store refused it with.  A
     * MultiObjectDelete carries up to a thousand objects, so the round trip
     * -- the whole cost against a remote store -- would otherwise be paid a
     * thousand times over.
     *
     * <p>This is the floor for a store whose API deletes one object at a
     * time: it deletes {@value #REMOVE_BLOBS_THREADS} at a time and reports
     * each outcome.  A store with a bulk delete of its own should override
     * this with the one request, which is the whole point of the shape --
     * the results a caller needs are the results such an API already
     * returns.
     *
     * <p>Every object is attempted even after one fails, since this answers
     * for each of them separately, whatever an object's failure is.  A
     * failure that is the request's rather than an object's --
     * NotImplemented or an UnsupportedOperationException, which every other
     * object would meet the same way -- is thrown instead of being reported
     * a thousand times.
     */
    default DeleteObjectsResponse removeBlobs(DeleteObjectsRequest request) {
        String container = request.bucket();
        var objects = request.delete() == null ? List.<ObjectIdentifier>of() :
                request.delete().objects();
        if (objects.isEmpty()) {
            return DeleteObjectsResponse.builder().build();
        }

        var executor = Executors.newFixedThreadPool(
                Math.min(objects.size(), REMOVE_BLOBS_THREADS));
        var futuresBuilder = new ImmutableList.Builder<Future<DeletedObject>>();
        for (ObjectIdentifier object : objects) {
            futuresBuilder.add(executor.submit(
                    () -> removeOneBlob(container, object)));
        }
        // Nothing else is submitted, so the pool ends with these tasks.
        executor.shutdown();

        var deleted = new ImmutableList.Builder<DeletedObject>();
        var errors = new ImmutableList.Builder<S3Error>();
        // Collected only once every delete has finished: answering while some
        // are still in flight would describe a container the store is still
        // changing.
        RuntimeException requestFailure = null;
        var futures = futuresBuilder.build();
        for (int i = 0; i < futures.size(); ++i) {
            ObjectIdentifier object = objects.get(i);
            try {
                deleted.add(futures.get(i).get());
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new RuntimeException(ie);
            } catch (ExecutionException ee) {
                Throwable cause = ee.getCause();
                if (cause == null) {
                    cause = ee;
                }
                if (cause instanceof Error error) {
                    throw error;
                }
                // A missing bucket is the request's failure too, which S3
                // answers 404 rather than once for each object.
                if ((cause instanceof AwsServiceException ase &&
                        "NotImplemented".equals(S3Exceptions.errorCode(ase))) ||
                        cause instanceof NoSuchBucketException ||
                        cause instanceof UnsupportedOperationException) {
                    if (requestFailure == null) {
                        requestFailure = (RuntimeException) cause;
                    }
                    continue;
                }
                errors.add(toError(object, cause, container));
            }
        }
        if (requestFailure != null) {
            throw requestFailure;
        }

        return DeleteObjectsResponse.builder()
                .deleted(deleted.build())
                .errors(errors.build())
                .build();
    }

    /** Deletes one object, reporting the marker a versioned delete wrote. */
    private DeletedObject removeOneBlob(String container,
            ObjectIdentifier object) {
        DeleteObjectResponse result = removeBlob(DeleteObjectRequest.builder()
                .bucket(container)
                .key(object.key())
                .versionId(object.versionId())
                .build());
        var builder = DeletedObject.builder()
                .key(object.key())
                .versionId(object.versionId());
        if (Boolean.TRUE.equals(result.deleteMarker())) {
            builder.deleteMarker(true)
                    .deleteMarkerVersionId(result.versionId());
        }
        return builder.build();
    }

    /**
     * Describes one object's refusal.  The code comes from the store, since
     * which one a service uses is not something to assume: LocalStack
     * refuses a version it does not have with InvalidArgument where S3 says
     * NoSuchVersion.
     */
    private static S3Error toError(ObjectIdentifier object, Throwable cause,
            String container) {
        AwsServiceException exception;
        if (cause instanceof AwsServiceException ase) {
            exception = ase;
        } else {
            // A failure that is not S3's, an I/O error on one file, say, is
            // that object's InternalError.  Thrown instead, it failed the
            // whole request with a 500 while the other objects had been
            // deleted, and a client told that nothing was.
            LoggerFactory.getLogger(BlobStore.class).warn(
                    "DeleteObjects failed to delete {} from {}",
                    object.key(), container, cause);
            exception = S3Exceptions.internalError(cause);
        }
        String code = S3Exceptions.errorCodeOrStatus(exception);
        var details = exception.awsErrorDetails();
        return S3Error.builder()
                .key(object.key())
                .versionId(object.versionId())
                .code(code)
                .message(details == null ? null : details.errorMessage())
                .build();
    }

    ObjectCannedACL getBlobAccess(String container, String name);

    /**
     * Reads the access of the version named, or of the current version when
     * {@code versionId} is null.  Only meaningful on a store that {@link
     * #supportsVersioning}; the default implementation throws
     * UnsupportedOperationException, since answering for the current version
     * instead would report the wrong version's access.
     */
    default ObjectCannedACL getBlobAccess(String container, String name,
            @Nullable String versionId) {
        throw new UnsupportedOperationException("versioning not supported");
    }

    /**
     * The object's access control policy, as {@link #getContainerAcl} for a
     * bucket.  A request naming a version asks after that version's policy,
     * so only a store that {@link #supportsVersioning} may be given one.
     */
    default GetObjectAclResponse getBlobAcl(GetObjectAclRequest request) {
        return SdkResponses.objectAcl(request.versionId() == null ?
                getBlobAccess(request.bucket(), request.key()) :
                getBlobAccess(request.bucket(), request.key(),
                        request.versionId()));
    }

    /**
     * GetObjectTagging: the tag set of the version named, or of the current
     * version when the versionId is null.  The default is the empty set S3
     * answers for an object that has never been tagged, for a store that
     * keeps no tags, and the object's absence is the 404 {@link
     * #blobMetadata} throws for it.  The AWS CLI reads the tags of every
     * object it copies in parts, to carry them to the copy.  See issue
     * #1279.
     */
    default GetObjectTaggingResponse getObjectTagging(
            GetObjectTaggingRequest request) {
        var head = blobMetadata(HeadObjectRequest.builder()
                .bucket(request.bucket())
                .key(request.key())
                .versionId(request.versionId())
                .build());
        return GetObjectTaggingResponse.builder()
                .versionId(head.versionId())
                .tagSet(List.of())
                .build();
    }

    /**
     * PutObjectTagging: replaces the tag set of the version named, or of
     * the current version when the versionId is null.  Only on a store that
     * {@link #supportsTagging}.
     */
    default PutObjectTaggingResponse putObjectTagging(
            PutObjectTaggingRequest request) {
        throw new UnsupportedOperationException("tagging not supported");
    }

    /** DeleteObjectTagging; only on a store that {@link #supportsTagging}. */
    default DeleteObjectTaggingResponse deleteObjectTagging(
            DeleteObjectTaggingRequest request) {
        throw new UnsupportedOperationException("tagging not supported");
    }

    void setBlobAccess(String container, String name, ObjectCannedACL access);

    /**
     * Sets the access of the version named, or of the current version when
     * {@code versionId} is null.  Only meaningful on a store that {@link
     * #supportsVersioning}; the default implementation throws
     * UnsupportedOperationException, since changing the current version
     * instead would re-permission the wrong version.
     */
    default void setBlobAccess(String container, String name,
            ObjectCannedACL access, @Nullable String versionId) {
        throw new UnsupportedOperationException("versioning not supported");
    }

    /**
     * Records a checksum the object was written without: one sent as an
     * aws-chunked trailer is read only after the body it describes has gone
     * by, too late for {@link #putBlob} to carry it, so the read side has
     * nothing to answer a later checksum-mode GET or HEAD with.
     *
     * <p>Answers whether the store recorded it.  Only a store that can amend
     * an object's metadata in place implements this: everywhere else the
     * alternative is rewriting the object to relabel it, and paying a copy
     * of every uploaded object for a checksum the client already holds is
     * the worse of the two answers.  {@code eTag} is the one {@link #putBlob}
     * reported, and the checksum is dropped rather than attached to whatever
     * a concurrent write left under the key instead.
     *
     * @param metadataKey the user-metadata key to write, already in the
     *     store's own spelling
     */
    default boolean recordChecksumMetadata(String container, String name,
            String eTag, String metadataKey, String value) {
        return false;
    }

    MultipartUpload initiateMultipartUpload(
            CreateMultipartUploadRequest request);

    /**
     * Aborts a multipart upload, removing the parts uploaded so far.
     * {@code mpu} names the upload, and wrappers that rename do so through
     * it, so the request's own bucket, key and upload ID are not consulted;
     * the request carries what else the client asked, for a store whose
     * backend takes it.  An upload that is not open throws NoSuchUpload.
     */
    AbortMultipartUploadResponse abortMultipartUpload(MultipartUpload mpu,
            AbortMultipartUploadRequest request);

    /**
     * Publishes a multipart upload's assembled object.  The request names
     * the upload, asserts its parts, and carries any completion
     * conditions; {@code mpu} carries the create-time request whose
     * metadata a store that assembles the object itself writes onto it.
     */
    CompleteMultipartUploadResponse completeMultipartUpload(
            MultipartUpload mpu, CompleteMultipartUploadRequest request);

    /**
     * The checksum algorithm an upload was created with, where the store
     * keeps a record of it and can hold a completion to it: S3 gives the
     * finished object a checksum of this algorithm though the completion
     * request names none.  Null where the store keeps none, or the upload
     * named none.  As {@link #multipartChecksumType} otherwise.
     */
    default @Nullable FlexChecksum multipartChecksumAlgorithm(
            MultipartUpload mpu) {
        return null;
    }

    /**
     * The checksum type an upload was created with, where the store keeps a
     * record of it: S3 holds a completion to it, and the completion request
     * need not restate it.  Null where the store keeps none, or the upload
     * named no type.  {@code mpu} names the upload, so a wrapper that
     * renames it does so here too.  A store keeps the rest of what the
     * upload was created with for {@link #completeMultipartUpload} itself.
     */
    default @Nullable ChecksumType multipartChecksumType(MultipartUpload mpu) {
        return null;
    }

    /**
     * Uploads a part of a multipart upload, consuming and closing
     * {@code is}.  The request carries the part number, the content
     * length and MD5, and the customer key when the upload was created
     * under one -- S3 requires every part to present the create-time key
     * again.  {@code mpu} carries the upload itself, and its names say
     * where the part lands; wrappers that rename do so through it, so the
     * request's own bucket and key are not consulted.
     */
    UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
            UploadPartRequest request, InputStream is);

    /**
     * Whether a part stored by {@link #uploadMultipartPart} reads back as
     * the bytes the client sent, so that a checksum the client names for
     * the part can be held to them.  A wrapper that discards its payloads
     * and reads back stand-in content must report false.
     */
    default boolean keepsMultipartPartContent() {
        return true;
    }

    /**
     * Whether {@link #getMultipartPart} reads back the parts of an upload in
     * progress, because the store keeps each as an object of its own until
     * completion.  The frontend then holds a completion's checksums to what
     * the parts hold rather than to the values the request asserts, and
     * hands the store the composite it made of them to record on the object.
     */
    default boolean readsMultipartParts() {
        return false;
    }

    /**
     * Whether {@link #completeMultipartUpload} holds the finished object to
     * the checksum the request carries, from part checksums it recorded
     * itself.  S3Proxy cannot vouch for that checksum on a store that keeps
     * none and cannot show it its parts, so a completion stating one is
     * refused there rather than accepted unverified.  A store that records
     * them for only some uploads refuses the rest itself, and answers the
     * checksum it made in its response, which the frontend prefers to the
     * one it made from the part checksums the request names.
     */
    default boolean judgesCompletionChecksum() {
        return false;
    }

    /**
     * Whether {@link #completeMultipartUpload} judges the parts a completion
     * names as S3 does -- each one there with that ETag, each but the last
     * large enough, x-amz-mp-object-size their total, the part checksums
     * the ones recorded -- and answers the finished object's checksum, an
     * upload it does not know and the retry of one it already completed.
     * The frontend then hands the completion on as the client wrote it,
     * rather than first listing the parts to judge it by.  A wrapper that
     * changes what a part's ETag, size or checksum is must report false.
     */
    default boolean judgesCompletionParts() {
        return false;
    }

    /**
     * Whether {@link #getBlob} and {@link #blobMetadata}, given a request
     * marked {@link SdkRequests#ONLY_IF_PUBLIC_READ}, refuse with a 403
     * every object whose own ACL is not public-read -- the one they open,
     * not merely the one the key held a moment before -- and fail on a
     * missing key, bucket or version as they otherwise would.  The frontend
     * then asks for no ACL of its own before an anonymous read.  A store
     * that ignores the mark, or a wrapper that might not hand it on, must
     * report false, or an anonymous caller is served private objects.
     */
    default boolean judgesPublicRead() {
        return false;
    }

    /**
     * Keeps the parts of an upload as they are until the returned hold is
     * closed, by the thread that took it: an {@link #uploadMultipartPart}
     * that would replace one waits.  A completion judges the parts before
     * {@link #completeMultipartUpload} assembles them -- their ETags and,
     * where it asserts a checksum, their content -- and a part replaced in
     * between is published under a verdict reached on another.  The upload
     * is named by its ID alone, which no wrapper rewrites.  A store that
     * cannot hold its parts returns a hold that does nothing.
     */
    default Closeable holdMultipartParts(String uploadId) {
        return () -> { };
    }

    /**
     * Whether {@link #copyMultipartPart} copies server-side on the backend.
     * Wrappers that transform payloads, e.g. encryption, must not report
     * true since a backend copy would bypass the transformation.
     */
    default boolean supportsCopyMultipartPart() {
        return false;
    }

    /**
     * Copies a source object range into a part of a multipart upload
     * server-side, without streaming the payload through the caller.
     * Throwing UnsupportedOperationException tells the caller to fall back
     * to streamed emulation, for a request the backend cannot copy
     * server-side although it copies others, e.g. a byte range on GCS.  The
     * request's copySourceRange rides verbatim (bytes=first-last, or null
     * to copy the entire object) and the backend enforces its own
     * validation and the copy-source conditions; a non-null
     * sourceVersionId is only meaningful on a store that {@link
     * #supportsVersioning}.
     */
    default UploadPartCopyResponse copyMultipartPart(MultipartUpload mpu,
            UploadPartCopyRequest request) {
        throw new UnsupportedOperationException(
                "backend does not support server-side part copies");
    }

    /**
     * The parts uploaded so far, in ascending part-number order.  That is
     * the order S3 answers ListParts in and the order a caller joining the
     * parts reads them in, and it is not the order a store that keeps its
     * parts as named objects lists them: part 10 sorts before part 2 by
     * name, so such a store sorts before answering.
     */
    List<Part> listMultipartUpload(MultipartUpload mpu);

    /**
     * One page of an upload's parts, as S3's ListParts answers it: those
     * numbered after the request's part-number marker, at most its
     * max-parts of them, with the marker to resume from and whether more
     * follow.  {@code mpu} names the upload, as for {@link
     * #listMultipartUpload}, and the request's own bucket, key and upload ID
     * are not consulted.  The default cuts the page from {@link
     * #listMultipartUpload}; a store whose backend pages its parts asks it
     * for the page.
     *
     * <p>Not forwarded by {@link ForwardingBlobStore}: a wrapper that
     * renames the upload or changes what its parts are lists them through
     * its own {@link #listMultipartUpload}, which a page asked of the store
     * beneath would bypass.
     */
    default ListPartsResponse listParts(MultipartUpload mpu,
            ListPartsRequest request) {
        return UploadListings.partsPage(listMultipartUpload(mpu), request);
    }

    /**
     * Lists the parts of an upload about to be completed, as {@link
     * #listMultipartUpload} does.  A store whose completion reads more of the
     * upload than its parts may read that here as well, in the requests that
     * list the parts, and answer it in a listing of its own for {@link
     * #completeListedMultipartUpload} to complete from.
     *
     * <p>Not forwarded by {@link ForwardingBlobStore}: a wrapper's listing is
     * in its own terms -- the names it gave the upload, the part sizes its
     * client sees -- and the store beneath would complete from it as from one
     * of its own.  A wrapper lists through its own {@link
     * #listMultipartUpload}.
     */
    default MultipartListing listMultipartUploadForCompletion(
            MultipartUpload mpu) {
        return MultipartListing.of(listMultipartUpload(mpu));
    }

    /**
     * Completes an upload as {@link #completeMultipartUpload} does, given
     * the listing {@link #listMultipartUploadForCompletion} answered for it
     * a moment before.  A store that recognizes the listing as one of its own
     * for this upload may complete from what it holds rather than read the
     * upload again; a part uploaded again in between is then judged by what
     * the listing saw, as it already was by the caller, who listed it to
     * judge the completion.  Not forwarded by {@link ForwardingBlobStore},
     * for the reason the listing is not.
     */
    default CompleteMultipartUploadResponse completeListedMultipartUpload(
            MultipartUpload mpu, CompleteMultipartUploadRequest request,
            MultipartListing listing) {
        return completeMultipartUpload(mpu, request);
    }

    /**
     * Reads back one uploaded part of an upload still in progress, as the
     * client sent it.  Only a store that keeps each part as an object of
     * its own until completion can answer.  The upload names the part the
     * way it does for {@link #uploadMultipartPart}, so a wrapper that
     * renames the upload's bucket or key, or transforms what is stored,
     * reverses for the part exactly what it applied to it -- which a read
     * of the part's stored name through {@link #getBlob} cannot promise.  A
     * part that is not there throws by {@link #getBlob}'s rules.
     */
    default ResponseInputStream<GetObjectResponse> getMultipartPart(
            MultipartUpload mpu, int partNumber) {
        throw new UnsupportedOperationException(
                "backend does not keep the parts of an upload readable");
    }

    /**
     * Every upload in progress in the container, in no particular order:
     * what {@link #listMultipartUploads(ListMultipartUploadsRequest)} pages
     * through by default, and what deleting a container aborts.
     */
    List<software.amazon.awssdk.services.s3.model.MultipartUpload>
            listMultipartUploads(String container);

    /**
     * One page of ListMultipartUploads: the uploads the request's prefix,
     * markers and delimiter select, a key the delimiter folds reported
     * once as a common prefix, no more than max-uploads entries in all.
     * The default cuts the page from {@link #listMultipartUploads(String)},
     * which a store that can only enumerate its uploads has to read whole
     * for every page; a store whose backend pages them itself answers
     * natively.
     *
     * <p>{@link ForwardingBlobStore} does not forward this, so that a
     * wrapper that renames keys or buckets -- and translates them in
     * {@link #listMultipartUploads(String)} -- cannot hand back the
     * backend's names by inheriting a forward it never translated.  A
     * wrapper that leaves names alone forwards it itself.
     */
    default ListMultipartUploadsResponse listMultipartUploads(
            ListMultipartUploadsRequest request) {
        return UploadListings.page(listMultipartUploads(request.bucket()),
                request);
    }

    long getMinimumMultipartPartSize();
}
