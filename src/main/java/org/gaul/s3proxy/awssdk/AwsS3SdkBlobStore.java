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

package org.gaul.s3proxy.awssdk;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;

import com.google.common.base.Strings;
import com.google.common.base.Supplier;
import com.google.common.base.Suppliers;
import com.google.common.collect.ImmutableList;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ConditionalWrite;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.jspecify.annotations.Nullable;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.core.checksums.RequestChecksumCalculation;
import software.amazon.awssdk.core.checksums.ResponseChecksumValidation;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.http.AbortableInputStream;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.retries.DefaultRetryStrategy;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3ClientBuilder;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CompletedMultipartUpload;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CopyObjectResponse;
import software.amazon.awssdk.services.s3.model.CreateBucketConfiguration;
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
import software.amazon.awssdk.services.s3.model.Grant;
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
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.Permission;
import software.amazon.awssdk.services.s3.model.PutBucketAclRequest;
import software.amazon.awssdk.services.s3.model.PutBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.PutBucketEncryptionResponse;
import software.amazon.awssdk.services.s3.model.PutBucketOwnershipControlsRequest;
import software.amazon.awssdk.services.s3.model.PutBucketOwnershipControlsResponse;
import software.amazon.awssdk.services.s3.model.PutBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutBucketTaggingResponse;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningResponse;
import software.amazon.awssdk.services.s3.model.PutObjectAclRequest;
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
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.Type;
import software.amazon.awssdk.services.s3.model.UploadPartCopyRequest;
import software.amazon.awssdk.services.s3.model.UploadPartCopyResponse;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

public final class AwsS3SdkBlobStore implements BlobStore {
    /**
     * How often a read that may only answer with a public-read object
     * starts over when the object changed while it was being judged.
     */
    private static final int PUBLIC_READ_ATTEMPTS = 3;

    private static final String DELETE_MARKER_HEADER = "x-amz-delete-marker";
    private static final String VERSION_ID_HEADER = "x-amz-version-id";

    private final S3Client s3Client;
    /**
     * Serves getBlob alone, from a connection pool of its own.  The stream a
     * read answers with keeps its connection until the caller closes it, and
     * a caller that writes that stream back to this store -- the frontend
     * copying a part through a middleware that cannot leave the copy to the
     * backend -- asks for a second connection while it holds the first.  Out
     * of one pool, as many such callers as it has connections hold all of
     * them and wait on one another until the SDK gives up, and every other
     * request to the store waits with them.  No call through s3Client
     * outlives itself, so a caller that holds a read always gets its turn
     * there.
     */
    private final S3Client s3ReadClient;
    private final @Nullable String endpoint;
    private final boolean useNativeConditionalWrites;
    private final boolean stripETagQuotes;
    private final Region awsRegion;

    public AwsS3SdkBlobStore(
            Supplier<Credentials> creds,
            @Nullable String endpointUrl,
            String region,
            String conditionalWrites,
            String chunkedEncodingEnabled,
            String stripETagQuotes) {
        this.endpoint = endpointUrl;
        this.awsRegion = Region.of(region);
        this.useNativeConditionalWrites = !"emulated".equalsIgnoreCase(
                conditionalWrites);
        this.stripETagQuotes = Boolean.parseBoolean(stripETagQuotes);

        S3ClientBuilder builder = S3Client.builder();

        builder.serviceConfiguration(S3Configuration.builder()
                .chunkedEncodingEnabled(Boolean.valueOf(chunkedEncodingEnabled))
                .build());

        // Disable checksum calculation to avoid reading the stream twice.
        // This allows streaming non-resettable InputStreams to S3-compatible
        // backends that don't support aws-chunked encoding.
        builder.requestChecksumCalculation(RequestChecksumCalculation.WHEN_REQUIRED);
        builder.responseChecksumValidation(ResponseChecksumValidation.WHEN_REQUIRED);

        // Disable SDK retries so a non-resettable payload stream that errors
        // mid-upload (e.g. a ChecksumValidatingInputStream rejecting a body)
        // is not re-read -- a retry would fail to reset the consumed stream
        // and mask the original error.  The S3 client retries the whole
        // operation instead.  Mirrors the no-retry AzureBlobStore client.
        builder.overrideConfiguration(o -> o.retryStrategy(
                DefaultRetryStrategy.doNotRetry()));

        builder.credentialsProvider(credentialsProvider(creds));

        if (endpoint != null && !endpoint.isEmpty()) {
            URI endpointUri = URI.create(endpoint);
            builder.endpointOverride(endpointUri);

            // Use path-style for non-AWS endpoints (Hetzner, MinIO, etc.)
            String host = endpointUri.getHost();
            if (host != null && !host.endsWith(".amazonaws.com")) {
                builder.forcePathStyle(true);
            }
        }

        builder.region(this.awsRegion);

        this.s3Client = builder.build();
        // Each build gives the client an HTTP client, and so a connection
        // pool, of its own.
        this.s3ReadClient = builder.build();
    }

    /**
     * Resolves credentials from {@code creds} every time the SDK signs a
     * request rather than capturing one sample, so a supplier handing out an
     * STS session -- which expires within hours -- keeps the store working
     * after the first set lapses.
     *
     * <p>Naming neither an identity nor a credential defers instead to the
     * chain the AWS tools themselves read: environment, profile, container,
     * and instance role, each of which renews what it finds.  That chain is
     * built once and remembered, since rebuilding it per request would re-read
     * the profile file and re-ask the instance metadata service every time.
     */
    private static AwsCredentialsProvider credentialsProvider(
            Supplier<Credentials> creds) {
        Supplier<DefaultCredentialsProvider> defaultProvider =
                Suppliers.memoize(
                        () -> DefaultCredentialsProvider.builder().build());
        return () -> {
            var cred = creds.get();
            String identity = cred.identity();
            String credential = cred.credential();
            if (Strings.isNullOrEmpty(identity) ||
                    Strings.isNullOrEmpty(credential)) {
                return defaultProvider.get().resolveCredentials();
            }
            String sessionToken = cred.sessionToken();
            return Strings.isNullOrEmpty(sessionToken) ?
                    AwsBasicCredentials.create(identity, credential) :
                    AwsSessionCredentials.create(identity, credential,
                            sessionToken);
        };
    }

    // Releases the SDK clients' connection pools and background threads when
    // the BlobStore is closed.
    @Override
    public void close() {
        try {
            s3ReadClient.close();
        } finally {
            s3Client.close();
        }
    }

    @Override
    public ListBucketsResponse list() {
        try {
            return s3Client.listBuckets();
        } catch (S3Exception e) {
            throw propagate(e, null, null);
        }
    }

    @Override
    public ListBucketsResponse list(ListBucketsRequest request) {
        try {
            return s3Client.listBuckets(request);
        } catch (S3Exception e) {
            throw propagate(e, null, null);
        }
    }

    @Override
    public ListObjectsV2Response list(ListObjectsV2Request request) {
        if (request.maxKeys() != null && request.maxKeys() == 0) {
            return SdkResponses.objectsPage(List.of(), List.of(), null);
        }
        try {
            return s3Client.listObjectsV2(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), null);
        }
    }

    @Override
    public ListObjectsResponse listV1(ListObjectsRequest request) {
        if (request.maxKeys() != null && request.maxKeys() == 0) {
            return ListObjectsResponse.builder().isTruncated(false).build();
        }
        try {
            return s3Client.listObjects(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), null);
        }
    }

    @Override
    public HeadBucketResponse headBucket(HeadBucketRequest request) {
        try {
            return s3Client.headBucket(request);
        } catch (S3Exception e) {
            // A HEAD response carries no error body, so some services'
            // 404s reach the SDK untyped; propagate names those
            // NoSuchBucket and sends every other refusal on verbatim.
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    /**
     * Relayed rather than derived from HeadBucket: the service answers this
     * one itself, in one call and in its own spelling -- a bucket created
     * under the legacy "EU" constraint still answers "EU", which the
     * bucket's region alone would not say.
     */
    @Override
    public GetBucketLocationResponse getBucketLocation(
            GetBucketLocationRequest request) {
        try {
            return s3Client.getBucketLocation(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public GetBucketTaggingResponse getBucketTagging(
            GetBucketTaggingRequest request) {
        try {
            return s3Client.getBucketTagging(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public boolean supportsTagging() {
        return true;
    }

    @Override
    public PutBucketTaggingResponse putBucketTagging(
            PutBucketTaggingRequest request) {
        try {
            return s3Client.putBucketTagging(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public DeleteBucketTaggingResponse deleteBucketTagging(
            DeleteBucketTaggingRequest request) {
        try {
            return s3Client.deleteBucketTagging(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public CreateBucketResponse createContainer(CreateBucketRequest request) {
        try {
            if (!Region.US_EAST_1.equals(awsRegion) &&
                    request.createBucketConfiguration() == null) {
                request = request.toBuilder()
                        .createBucketConfiguration(
                                CreateBucketConfiguration.builder()
                                        .locationConstraint(awsRegion.id())
                                        .build())
                        .build();
            }
            return s3Client.createBucket(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), null);
        }
    }

    @Override
    public DeleteBucketResponse deleteBucket(
            DeleteBucketRequest request) {
        String container = request.bucket();
        try {
            return s3Client.deleteBucket(request);
        } catch (S3Exception e) {
            if (e instanceof NoSuchBucketException) {
                // Already gone; the frontend asks containerExists
                // separately.
                return SdkResponses.deletedBucket();
            }
            // A 409 relays the service's own BucketNotEmpty verbatim.
            throw propagate(e, container, null);
        }
    }

    @Override
    public boolean blobExists(String container, String key) {
        try {
            s3Client.headObject(HeadObjectRequest.builder()
                    .bucket(container)
                    .key(key)
                    .build());
            return true;
        } catch (NoSuchKeyException e) {
            return false;
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                return false;
            }
            throw e;
        }
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getBlob(
            GetObjectRequest request) {
        if (SdkRequests.onlyIfPublicRead(request)) {
            return getPublicRead(request);
        }
        if (request.ifMatch() != null || request.ifNoneMatch() != null) {
            request = request.toBuilder()
                    .ifMatch(maybeStripETagQuotes(request.ifMatch()))
                    .ifNoneMatch(maybeStripETagQuotes(request.ifNoneMatch()))
                    .build();
        }
        try {
            return abandonable(s3ReadClient.getObject(request));
        } catch (S3Exception e) {
            // 304, 405 on a delete marker read, NoSuchVersion and the rest
            // pass through verbatim; the response headers, e.g. ETag and
            // x-amz-delete-marker, ride on the exception.
            throw propagate(e, request.bucket(), request.key());
        }
    }

    /**
     * The service judges every condition as it writes, or where it does not
     * implement them this store does, by reading the key first.
     */
    @Override
    public void checkWriteConditions(ConditionalWrite write,
            @Nullable String ifMatch, @Nullable String ifNoneMatch) {
    }

    @Override
    public PutObjectResponse putBlob(PutObjectRequest request,
            InputStream payload) {
        String container = request.bucket();
        String key = request.key();
        String ifMatch = request.ifMatch();
        String ifNoneMatch = request.ifNoneMatch();

        boolean hasConditionalHeaders = ifMatch != null || ifNoneMatch != null;
        if (hasConditionalHeaders && !useNativeConditionalWrites) {
            validateConditionalPut(container, key, ifMatch, ifNoneMatch);
            request = request.toBuilder()
                    .ifMatch(null)
                    .ifNoneMatch(null)
                    .build();
        } else if (hasConditionalHeaders) {
            request = request.toBuilder()
                    .ifMatch(maybeStripETagQuotes(ifMatch))
                    .ifNoneMatch(maybeStripETagQuotes(ifNoneMatch))
                    .build();
        }

        try (InputStream is = payload) {
            Long contentLength = request.contentLength();
            if (contentLength == null) {
                // Mimic S3 behavior: Reject unknown length instead of crashing memory
                throw new IllegalArgumentException("Content-Length is required for S3 putBlob");
            }
            return s3Client.putObject(request,
                    RequestBody.fromInputStream(is, contentLength));
        } catch (IOException e) {
            throw new RuntimeException("Failed to read blob payload", e);
        } catch (S3Exception e) {
            throw propagate(e, container, key);
        }
    }

    @Override
    public CopyObjectResponse copyBlob(CopyObjectRequest request) {
        if (!useNativeConditionalWrites && (request.ifMatch() != null ||
                request.ifNoneMatch() != null)) {
            validateConditionalPut(request.destinationBucket(),
                    request.destinationKey(), request.ifMatch(),
                    request.ifNoneMatch());
            request = request.toBuilder()
                    .ifMatch(null)
                    .ifNoneMatch(null)
                    .build();
        }
        // Every ETag condition is spelled the backend's way, not only the
        // ones on a read and a write: the copy-source conditions, a
        // conditional delete and a conditional completion compared a
        // quoted ETag against the unquoted one such a backend holds, and
        // failed when they should have held.
        if (stripETagQuotes) {
            request = request.toBuilder()
                    .copySourceIfMatch(maybeStripETagQuotes(
                            request.copySourceIfMatch()))
                    .copySourceIfNoneMatch(maybeStripETagQuotes(
                            request.copySourceIfNoneMatch()))
                    .ifMatch(maybeStripETagQuotes(request.ifMatch()))
                    .ifNoneMatch(maybeStripETagQuotes(request.ifNoneMatch()))
                    .build();
        }
        try {
            return s3Client.copyObject(request);
        } catch (S3Exception e) {
            throw propagate(e, request.sourceBucket(), request.sourceKey());
        }
    }

    /**
     * S3 takes all three and answers for the ones it honors, which differ
     * between bucket kinds: general purpose buckets take If-Match alone,
     * directory buckets all three.
     */
    @Override
    public void checkDeleteConditions(@Nullable String ifMatch,
            @Nullable Long ifMatchSize, @Nullable Instant ifMatchTime) {
    }

    @Override
    public DeleteObjectResponse removeBlob(DeleteObjectRequest request) {
        if (stripETagQuotes && request.ifMatch() != null) {
            request = request.toBuilder()
                    .ifMatch(maybeStripETagQuotes(request.ifMatch()))
                    .build();
        }
        if (request.ifMatch() != null || request.ifMatchSize() != null ||
                request.ifMatchLastModifiedTime() != null) {
            // The service judges the conditions, so its answer -- including
            // a 404 for an absent key, unlike the idempotent unconditional
            // delete below -- relays verbatim.
            try {
                return s3Client.deleteObject(request);
            } catch (S3Exception e) {
                throw propagate(e, request.bucket(), request.key());
            }
        }
        try {
            return s3Client.deleteObject(request);
        } catch (NoSuchKeyException e) {
            // Delete is idempotent; an absent key is not an error.
            return DeleteObjectResponse.builder().build();
        } catch (NoSuchBucketException e) {
            throw e;
        } catch (S3Exception e) {
            if (e.statusCode() == 404 && request.versionId() == null) {
                return DeleteObjectResponse.builder().build();
            }
            throw propagate(e, request.bucket(), request.key());
        }
    }

    /**
     * Passes the batch through as the DeleteObjects it already is: S3 answers
     * a thousand keys in one round trip, and its answer carries the per-key
     * Deleted and Error entries the frontend reports, delete markers and all.
     * The interface default would spend a round trip per key against a
     * service that is not local.
     */
    @Override
    public DeleteObjectsResponse removeBlobs(DeleteObjectsRequest request) {
        return s3Client.deleteObjects(request);
    }

    @Override
    public HeadObjectResponse blobMetadata(HeadObjectRequest request) {
        if (SdkRequests.onlyIfPublicRead(request)) {
            return headPublicRead(request);
        }
        return headObject(request);
    }

    /**
     * A read marked {@link SdkRequests#ONLY_IF_PUBLIC_READ}.  The service
     * keeps an object's ACL and its bytes behind two requests, and a write
     * landing between them would have one object's bytes served on another
     * object's ACL.  So the object is found first, its own ACL is judged,
     * and the bytes are read pinned to it: by version id where the bucket
     * keeps one that no write can reuse, otherwise by ETag, starting over
     * when the key holds another object by then.
     */
    private ResponseInputStream<GetObjectResponse> getPublicRead(
            GetObjectRequest request) {
        for (int attempt = 1; ; ++attempt) {
            HeadObjectResponse head = headObject(HeadObjectRequest.builder()
                    .bucket(request.bucket())
                    .key(request.key())
                    .versionId(request.versionId())
                    .sseCustomerAlgorithm(request.sseCustomerAlgorithm())
                    .sseCustomerKey(request.sseCustomerKey())
                    .sseCustomerKeyMD5(request.sseCustomerKeyMD5())
                    .build());
            String versionId = stableVersionId(request.versionId(),
                    head.versionId());
            // "null" pins nothing but still names a version, whose ACL need
            // not be the current one's.
            requirePublicRead(request.bucket(), request.key(),
                    versionId != null ? versionId : request.versionId());
            var pinned = request.toBuilder()
                    .ifMatch(maybeStripETagQuotes(request.ifMatch()))
                    .ifNoneMatch(maybeStripETagQuotes(request.ifNoneMatch()));
            if (versionId != null) {
                pinned.versionId(versionId);
            } else {
                String eTag = maybeStripETagQuotes(head.eTag());
                String ifMatch = maybeStripETagQuotes(request.ifMatch());
                if (ifMatch != null && !ifMatch.equals(eTag)) {
                    // the object judged is not the one the client asks for
                    throw S3Exceptions.preconditionFailed(/*cause=*/ null);
                }
                pinned.ifMatch(eTag);
            }
            try {
                return abandonable(s3ReadClient.getObject(pinned.build()));
            } catch (S3Exception e) {
                if (versionId == null && e.statusCode() == 412) {
                    if (attempt < PUBLIC_READ_ATTEMPTS) {
                        continue;
                    }
                    // the client's own condition may be what failed
                    if (request.ifMatch() != null ||
                            request.ifUnmodifiedSince() != null) {
                        throw propagate(e, request.bucket(), request.key());
                    }
                    throw S3Exceptions.fromStatusCode(403);
                }
                throw propagate(e, request.bucket(), request.key());
            }
        }
    }

    /**
     * The SDK's stream of an object, closable early.  Closing it as it comes
     * reads the rest of the object to keep its connection; a reader that
     * gives up must not cost the whole transfer.
     */
    private static ResponseInputStream<GetObjectResponse> abandonable(
            ResponseInputStream<GetObjectResponse> blob) {
        return new ResponseInputStream<>(blob.response(),
                AbortableInputStream.create(
                        new AbandonableInputStream(blob), blob));
    }

    /** As {@link #getPublicRead}, for the metadata alone. */
    private HeadObjectResponse headPublicRead(HeadObjectRequest request) {
        for (int attempt = 1; ; ++attempt) {
            HeadObjectResponse head = headObject(request);
            String versionId = stableVersionId(request.versionId(),
                    head.versionId());
            // "null" pins nothing but still names a version, whose ACL need
            // not be the current one's.
            requirePublicRead(request.bucket(), request.key(),
                    versionId != null ? versionId : request.versionId());
            if (versionId != null) {
                return head;
            }
            try {
                return s3Client.headObject(request.toBuilder()
                        .ifMatch(maybeStripETagQuotes(head.eTag()))
                        .build());
            } catch (S3Exception e) {
                if (e.statusCode() != 412) {
                    throw e;
                }
                if (attempt == PUBLIC_READ_ATTEMPTS) {
                    throw S3Exceptions.fromStatusCode(403);
                }
            }
        }
    }

    /**
     * The version id that names one object for good: the one asked for or
     * found, but not "null", which a later write while versioning is
     * suspended replaces in place.
     */
    @Nullable
    private static String stableVersionId(@Nullable String requested,
            @Nullable String found) {
        String versionId = requested != null ? requested : found;
        return versionId == null || versionId.equals("null") ? null :
                versionId;
    }

    private void requirePublicRead(String container, String key,
            @Nullable String versionId) {
        if (getBlobAccess(container, key, versionId) !=
                ObjectCannedACL.PUBLIC_READ) {
            throw S3Exceptions.fromStatusCode(403);
        }
    }

    private HeadObjectResponse headObject(HeadObjectRequest request) {
        try {
            return s3Client.headObject(request);
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                throw noSuchKeyOrDeleteMarker(request.bucket(), request.key(),
                        e);
            }
            // 405 on a delete marker read passes through verbatim with
            // x-amz-delete-marker riding on the exception's headers.
            throw e;
        }
    }

    @Override
    public BucketCannedACL getContainerAccess(String container) {
        try {
            var response = s3Client.getBucketAcl(GetBucketAclRequest.builder()
                    .bucket(container)
                    .build());
            // S3 grants READ, which is to list the bucket, apart from WRITE,
            // which is to put into it.  No canned ACL says write-without-read
            // and public-read-write lets anyone list, so a bucket that grants
            // AllUsers WRITE alone is private, as the nio2 stores report it.
            if (!hasAllUsersGrant(response.grants(), Permission.READ)) {
                return BucketCannedACL.PRIVATE;
            }
            return hasAllUsersGrant(response.grants(), Permission.WRITE) ?
                    BucketCannedACL.PUBLIC_READ_WRITE :
                    BucketCannedACL.PUBLIC_READ;
        } catch (NoSuchBucketException e) {
            throw e;
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                throw propagate(e, container, null);
            }
            return BucketCannedACL.PRIVATE;
        }
    }

    @Override
    public GetBucketAclResponse getContainerAcl(GetBucketAclRequest request) {
        try {
            return s3Client.getBucketAcl(request);
        } catch (NoSuchBucketException e) {
            throw e;
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                throw propagate(e, request.bucket(), null);
            }
            // As getContainerAccess: a policy this caller may not read is
            // reported as the private one rather than as a failure.
            return SdkResponses.bucketAcl(BucketCannedACL.PRIVATE);
        }
    }

    @Override
    public void setContainerAccess(String container, BucketCannedACL access) {
        try {
            s3Client.putBucketAcl(PutBucketAclRequest.builder()
                    .bucket(container)
                    .acl(access)
                    .build());
        } catch (S3Exception e) {
            throw propagate(e, container, null);
        }
    }

    @Override
    public boolean supportsVersioning() {
        return true;
    }

    @Override
    public boolean supportsServerSideEncryption() {
        return true;
    }

    @Override
    public boolean supportsBucketEncryption() {
        return true;
    }

    /** The service keeps both settings and enforces them. */
    @Override
    public boolean supportsBucketAccessControls() {
        return true;
    }

    @Override
    public GetBucketOwnershipControlsResponse getBucketOwnershipControls(
            GetBucketOwnershipControlsRequest request) {
        try {
            return s3Client.getBucketOwnershipControls(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public PutBucketOwnershipControlsResponse putBucketOwnershipControls(
            PutBucketOwnershipControlsRequest request) {
        try {
            return s3Client.putBucketOwnershipControls(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public DeleteBucketOwnershipControlsResponse deleteBucketOwnershipControls(
            DeleteBucketOwnershipControlsRequest request) {
        try {
            return s3Client.deleteBucketOwnershipControls(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public GetPublicAccessBlockResponse getPublicAccessBlock(
            GetPublicAccessBlockRequest request) {
        try {
            return s3Client.getPublicAccessBlock(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public PutPublicAccessBlockResponse putPublicAccessBlock(
            PutPublicAccessBlockRequest request) {
        try {
            return s3Client.putPublicAccessBlock(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public DeletePublicAccessBlockResponse deletePublicAccessBlock(
            DeletePublicAccessBlockRequest request) {
        try {
            return s3Client.deletePublicAccessBlock(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    /**
     * The service keeps the locks and enforces them: every lock field and
     * operation is handed over as it came, and its refusals relay.
     */
    @Override
    public boolean supportsObjectLock() {
        return true;
    }

    @Override
    public GetObjectLockConfigurationResponse getObjectLockConfiguration(
            GetObjectLockConfigurationRequest request) {
        try {
            return s3Client.getObjectLockConfiguration(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public PutObjectLockConfigurationResponse putObjectLockConfiguration(
            PutObjectLockConfigurationRequest request) {
        try {
            return s3Client.putObjectLockConfiguration(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public GetObjectRetentionResponse getObjectRetention(
            GetObjectRetentionRequest request) {
        try {
            return s3Client.getObjectRetention(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), request.key());
        }
    }

    @Override
    public PutObjectRetentionResponse putObjectRetention(
            PutObjectRetentionRequest request) {
        try {
            return s3Client.putObjectRetention(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), request.key());
        }
    }

    @Override
    public GetObjectLegalHoldResponse getObjectLegalHold(
            GetObjectLegalHoldRequest request) {
        try {
            return s3Client.getObjectLegalHold(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), request.key());
        }
    }

    @Override
    public PutObjectLegalHoldResponse putObjectLegalHold(
            PutObjectLegalHoldRequest request) {
        try {
            return s3Client.putObjectLegalHold(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), request.key());
        }
    }

    @Override
    public GetBucketVersioningResponse getBucketVersioning(
            GetBucketVersioningRequest request) {
        try {
            return s3Client.getBucketVersioning(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public PutBucketVersioningResponse putBucketVersioning(
            PutBucketVersioningRequest request) {
        try {
            return s3Client.putBucketVersioning(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public ListObjectVersionsResponse listVersions(
            ListObjectVersionsRequest request) {
        try {
            return s3Client.listObjectVersions(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), null);
        }
    }

    @Override
    public GetBucketEncryptionResponse getBucketEncryption(
            GetBucketEncryptionRequest request) {
        try {
            return s3Client.getBucketEncryption(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public PutBucketEncryptionResponse putBucketEncryption(
            PutBucketEncryptionRequest request) {
        try {
            return s3Client.putBucketEncryption(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public DeleteBucketEncryptionResponse deleteBucketEncryption(
            DeleteBucketEncryptionRequest request) {
        try {
            return s3Client.deleteBucketEncryption(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), /*key=*/ null);
        }
    }

    @Override
    public ObjectCannedACL getBlobAccess(String container, String key) {
        return getBlobAccess(container, key, /*versionId=*/ null);
    }

    @Override
    public ObjectCannedACL getBlobAccess(String container, String key,
            @Nullable String versionId) {
        try {
            var response = s3Client.getObjectAcl(GetObjectAclRequest.builder()
                    .bucket(container)
                    .key(key)
                    .versionId(versionId)
                    .build());
            return hasAllUsersGrant(response.grants(), Permission.READ) ?
                    ObjectCannedACL.PUBLIC_READ : ObjectCannedACL.PRIVATE;
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                throw translateAclNotFound(container, key, e);
            }
            throw e;
        }
    }

    /**
     * The object's policy as the service holds it, grants and owner alike,
     * rather than the canned name {@link #getBlobAccess} boils it down to.
     */
    @Override
    public GetObjectAclResponse getBlobAcl(GetObjectAclRequest request) {
        try {
            return s3Client.getObjectAcl(request);
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                throw translateAclNotFound(request.bucket(), request.key(), e);
            }
            throw e;
        }
    }

    /**
     * The object's tags as S3 holds them.  The default's empty set would
     * have the AWS CLI drop them from every object it copies in parts.
     */
    @Override
    public GetObjectTaggingResponse getObjectTagging(
            GetObjectTaggingRequest request) {
        try {
            return s3Client.getObjectTagging(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), request.key());
        }
    }

    @Override
    public PutObjectTaggingResponse putObjectTagging(
            PutObjectTaggingRequest request) {
        try {
            return s3Client.putObjectTagging(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), request.key());
        }
    }

    @Override
    public DeleteObjectTaggingResponse deleteObjectTagging(
            DeleteObjectTaggingRequest request) {
        try {
            return s3Client.deleteObjectTagging(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), request.key());
        }
    }

    private static boolean hasAllUsersGrant(List<Grant> grants,
            Permission permission) {
        for (Grant grant : grants) {
            if (grant.permission() == permission ||
                    grant.permission() == Permission.FULL_CONTROL) {
                if (grant.grantee().type() == Type.GROUP &&
                        "http://acs.amazonaws.com/groups/global/AllUsers".equals(grant.grantee().uri())) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * The refusal an ACL read's 404 becomes.  A service that named a code
     * said which thing is missing -- the bucket, the key, or the version
     * the request asked for -- and keeps saying it; only a 404 that named
     * nothing gets one worked out from the request.
     */
    private RuntimeException translateAclNotFound(String container,
            @Nullable String key,
            S3Exception e) {
        if (S3Exceptions.errorCode(e) != null) {
            return e;
        }
        return key == null ?
                S3Exceptions.noSuchBucket(container, e.getMessage()) :
                S3Exceptions.noSuchKey(container, key, e.getMessage());
    }

    @Override
    public void setBlobAccess(String container, String key,
            ObjectCannedACL access) {
        setBlobAccess(container, key, access, /*versionId=*/ null);
    }

    @Override
    public void setBlobAccess(String container, String key,
            ObjectCannedACL access, @Nullable String versionId) {
        try {
            s3Client.putObjectAcl(PutObjectAclRequest.builder()
                    .bucket(container)
                    .key(key)
                    .acl(access)
                    .versionId(versionId)
                    .build());
        } catch (S3Exception e) {
            throw propagate(e, container, key);
        }
    }

    @Override
    public MultipartUpload initiateMultipartUpload(
            CreateMultipartUploadRequest request) {
        try {
            var response = s3Client.createMultipartUpload(request);
            return new MultipartUpload(response.uploadId(), request, response);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), request.key());
        }
    }

    @Override
    public AbortMultipartUploadResponse abortMultipartUpload(
            MultipartUpload mpu, AbortMultipartUploadRequest request) {
        try {
            return s3Client.abortMultipartUpload(request.toBuilder()
                    .bucket(mpu.containerName())
                    .key(mpu.blobName())
                    .uploadId(mpu.id())
                    .build());
        } catch (S3Exception e) {
            // an unknown upload id surfaces as NoSuchUploadException, which
            // the frontend remaps to NoSuchUpload
            throw propagate(e, mpu.containerName(), mpu.blobName());
        }
    }

    // S3 holds the completion to its x-amz-checksum-* header itself.
    @Override
    public boolean judgesCompletionChecksum() {
        return true;
    }

    // S3 lists the upload's parts itself to complete it.
    @Override
    public boolean judgesCompletionParts() {
        return true;
    }

    // getPublicRead and headPublicRead judge the object they pin.
    @Override
    public boolean judgesPublicRead() {
        return true;
    }

    @Override
    public CompleteMultipartUploadResponse completeMultipartUpload(
            MultipartUpload mpu, CompleteMultipartUploadRequest request) {
        var completedParts = sortAndValidateParts(
                request.multipartUpload() == null ? List.of() :
                        request.multipartUpload().parts());
        if (!useNativeConditionalWrites && (request.ifMatch() != null ||
                request.ifNoneMatch() != null)) {
            validateConditionalPut(request.bucket(), request.key(),
                    request.ifMatch(), request.ifNoneMatch());
            request = request.toBuilder()
                    .ifMatch(null)
                    .ifNoneMatch(null)
                    .build();
        }

        try {
            return s3Client.completeMultipartUpload(request.toBuilder()
                    .ifMatch(maybeStripETagQuotes(request.ifMatch()))
                    .ifNoneMatch(maybeStripETagQuotes(request.ifNoneMatch()))
                    .multipartUpload(CompletedMultipartUpload.builder()
                            .parts(completedParts)
                            .build())
                    .build());
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), request.key());
        }
    }

    @Override
    public UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
            UploadPartRequest request, InputStream is) {
        try (is) {
            return s3Client.uploadPart(request.toBuilder()
                    .bucket(mpu.containerName())
                    .key(mpu.blobName())
                    .uploadId(mpu.id())
                    .build(),
                    RequestBody.fromInputStream(is,
                            request.contentLength()));
        } catch (IOException e) {
            throw new RuntimeException("Failed to upload part", e);
        } catch (S3Exception e) {
            throw propagate(e, mpu.containerName(), mpu.blobName());
        }
    }

    @Override
    public boolean supportsCopyMultipartPart() {
        return true;
    }

    @Override
    public UploadPartCopyResponse copyMultipartPart(MultipartUpload mpu,
            UploadPartCopyRequest request) {
        if (stripETagQuotes) {
            request = request.toBuilder()
                    .copySourceIfMatch(maybeStripETagQuotes(
                            request.copySourceIfMatch()))
                    .copySourceIfNoneMatch(maybeStripETagQuotes(
                            request.copySourceIfNoneMatch()))
                    .build();
        }
        try {
            return s3Client.uploadPartCopy(request);
        } catch (S3Exception e) {
            throw propagate(e, request.sourceBucket(), request.sourceKey());
        }
    }

    @Override
    public List<Part> listMultipartUpload(MultipartUpload mpu) {
        try {
            var parts = ImmutableList.<Part>builder();
            Integer partNumberMarker = null;

            do {
                var response = s3Client.listParts(ListPartsRequest.builder()
                        .bucket(mpu.containerName())
                        .key(mpu.blobName())
                        .uploadId(mpu.id())
                        .partNumberMarker(partNumberMarker)
                        .build());

                parts.addAll(response.parts());

                partNumberMarker = response.isTruncated() ?
                        response.nextPartNumberMarker() : null;
            } while (partNumberMarker != null);

            return parts.build();
        } catch (S3Exception e) {
            if (e.statusCode() == 404) {
                return List.of();
            }
            throw propagate(e, mpu.containerName(), mpu.blobName());
        }
    }

    /** S3 cuts the page itself, in one request. */
    @Override
    public ListPartsResponse listParts(MultipartUpload mpu,
            ListPartsRequest request) {
        try {
            return s3Client.listParts(request.toBuilder()
                    .bucket(mpu.containerName())
                    .key(mpu.blobName())
                    .uploadId(mpu.id())
                    .build());
        } catch (S3Exception e) {
            throw propagate(e, mpu.containerName(), mpu.blobName());
        }
    }

    @Override
    public List<software.amazon.awssdk.services.s3.model.MultipartUpload>
            listMultipartUploads(String container) {
        try {
            var builder = ImmutableList.<software.amazon.awssdk.services.s3
                    .model.MultipartUpload>builder();
            String keyMarker = null;
            String uploadIdMarker = null;

            do {
                var response = s3Client.listMultipartUploads(
                        ListMultipartUploadsRequest.builder()
                                .bucket(container)
                                .keyMarker(keyMarker)
                                .uploadIdMarker(uploadIdMarker)
                                .build());

                builder.addAll(response.uploads());

                if (response.isTruncated()) {
                    keyMarker = response.nextKeyMarker();
                    uploadIdMarker = response.nextUploadIdMarker();
                } else {
                    keyMarker = null;
                }
            } while (keyMarker != null);

            return builder.build();
        } catch (S3Exception e) {
            throw propagate(e, container, null);
        }
    }

    /**
     * S3 pages its uploads by prefix, delimiter and markers itself, so a
     * page is one request rather than the whole bucket's uploads read
     * again for each.
     */
    @Override
    public ListMultipartUploadsResponse listMultipartUploads(
            ListMultipartUploadsRequest request) {
        try {
            return s3Client.listMultipartUploads(request);
        } catch (S3Exception e) {
            throw propagate(e, request.bucket(), null);
        }
    }

    @Override
    public long getMinimumMultipartPartSize() {
        // S3 minimum part size is 5MB (except for last part)
        return 5L * 1024 * 1024;
    }

    private static List<CompletedPart> sortAndValidateParts(
            @Nullable List<CompletedPart> parts) {
        if (parts == null || parts.isEmpty()) {
            throw new IllegalArgumentException(
                    "At least one multipart part is required");
        }
        var sortedParts = parts.stream()
                .sorted(Comparator.comparingInt(CompletedPart::partNumber))
                .toList();
        int previousPartNumber = 0;
        for (CompletedPart part : sortedParts) {
            int partNumber = part.partNumber();
            if (partNumber <= 0) {
                throw new IllegalArgumentException(
                        "Part numbers must be positive integers");
            }
            if (partNumber < previousPartNumber) {
                throw new IllegalArgumentException(
                        "Parts must be provided in ascending PartNumber order");
            }
            previousPartNumber = partNumber;
        }
        return sortedParts;
    }

    /**
     * The refusal a read's 404 becomes: whatever the service named, or a
     * synthesized NoSuchKey when it named nothing at all.
     */
    private static RuntimeException noSuchKeyOrDeleteMarker(String container,
            String key, S3Exception e) {
        if (S3Exceptions.errorCode(e) != null) {
            // verbatim; NoSuchKey, NoSuchVersion and the marker headers all
            // ride on the exception as the service sent them
            return e;
        }
        // A bodyless HEAD 404 names no error code; synthesize NoSuchKey,
        // keeping the marker headers when the response carried them.
        var details = e.awsErrorDetails();
        var http = details == null ? null : details.sdkHttpResponse();
        if (http != null && http.firstMatchingHeader(DELETE_MARKER_HEADER)
                .map(Boolean::parseBoolean).orElse(false)) {
            return S3Exceptions.noSuchKeyDeleteMarker(container, key,
                    http.firstMatchingHeader(VERSION_ID_HEADER).orElse("null"),
                    e.getMessage());
        }
        return S3Exceptions.noSuchKey(container, key, e.getMessage());
    }

    /**
     * Rethrows e verbatim when it names an S3 error code, so the upstream
     * code, message and headers reach the client as sent.  A bodyless 404,
     * e.g. from a HEAD, gets a synthesized NoSuchKey or NoSuchBucket so
     * the frontend still renders an error document.
     */
    private static RuntimeException propagate(S3Exception e,
            @Nullable String container, @Nullable String key) {
        if (container != null && e.statusCode() == 404 &&
                S3Exceptions.errorCode(e) == null) {
            return key != null ?
                    S3Exceptions.noSuchKey(container, key, e.getMessage()) :
                    S3Exceptions.noSuchBucket(container, e.getMessage());
        }
        return e;
    }

    /**
     * Ensures the ETag is surrounded by quotes if not already.
     */
    private static String maybeQuoteETag(String eTag) {
        if (!eTag.startsWith("\"") && !eTag.endsWith("\"")) {
            eTag = "\"" + eTag + "\"";
        }
        return eTag;
    }

    /**
     * Strips surrounding quotes from ETag if stripETagQuotes is enabled.
     * Required for backends with Ceph Reef bug.
     * See: https://tracker.ceph.com/issues/68712
     * TODO: Can be removed after 2027-01-01 - by then every provider should
     * have migrated to a newer Ceph version (including Hetzner).
     */
    private @Nullable String maybeStripETagQuotes(@Nullable String eTag) {
        if (!stripETagQuotes || eTag == null) {
            return eTag;
        }
        if (eTag.length() >= 2 && eTag.startsWith("\"") && eTag.endsWith("\"")) {
            return eTag.substring(1, eTag.length() - 1);
        }
        return eTag;
    }

    /**
     * Compares two ETags, ignoring surrounding quotes.
     */
    private static boolean equalsIgnoringSurroundingQuotes(
            String s1, String s2) {
        if (s1.length() >= 2 && s1.startsWith("\"") && s1.endsWith("\"")) {
            s1 = s1.substring(1, s1.length() - 1);
        }
        if (s2.length() >= 2 && s2.startsWith("\"") && s2.endsWith("\"")) {
            s2 = s2.substring(1, s2.length() - 1);
        }
        return s1.equals(s2);
    }

    private S3Exception preconditionFailed() {
        return S3Exceptions.fromStatusCode(412);
    }

    private NoSuchKeyException keyNotFound(String container, String key) {
        return S3Exceptions.noSuchKey(container, key,
                "Object does not exist for If-Match condition");
    }

    /**
     * For S3-compatible backends that don't support If-Match/If-None-Match
     * headers natively, before any write that may carry them: a put, a copy
     * or a multipart completion.
     */
    private void validateConditionalPut(String container, String blobName,
            @Nullable String ifMatch, @Nullable String ifNoneMatch) {
        // Absence is an answer here and not a failure: If-None-Match: * is
        // satisfied by exactly the key that is not there.  blobMetadata
        // throws for one, so every branch below that judges a missing key
        // was unreachable and create-if-absent answered NoSuchKey.
        HeadObjectResponse metadata = blobMetadataIfPresent(container,
                blobName);

        if (ifMatch != null) {
            validateIfMatch(container, blobName, ifMatch, metadata);
        }

        if (ifNoneMatch != null) {
            validateIfNoneMatch(ifNoneMatch, metadata);
        }
    }

    private void validateIfMatch(String container, String blobName,
            String ifMatch, @Nullable HeadObjectResponse metadata) {
        if ("*".equals(ifMatch)) {
            if (metadata == null) {
                throw preconditionFailed();
            }
            return;
        }

        if (metadata == null) {
            throw keyNotFound(container, blobName);
        }

        String currentETag = metadata.eTag();
        if (currentETag == null ||
                !equalsIgnoringSurroundingQuotes(ifMatch,
                    maybeQuoteETag(currentETag))) {
            throw preconditionFailed();
        }
    }

    private void validateIfNoneMatch(String ifNoneMatch,
            @Nullable HeadObjectResponse metadata) {
        if ("*".equals(ifNoneMatch)) {
            if (metadata != null) {
                throw preconditionFailed();
            }
            return;
        }

        if (metadata == null) {
            return;
        }

        String currentETag = metadata.eTag();
        if (currentETag != null &&
                equalsIgnoringSurroundingQuotes(ifNoneMatch,
                    maybeQuoteETag(currentETag))) {
            throw preconditionFailed();
        }
    }
}
