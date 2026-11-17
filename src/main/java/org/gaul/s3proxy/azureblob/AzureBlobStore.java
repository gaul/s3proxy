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

package org.gaul.s3proxy.azureblob;

import static java.util.Objects.requireNonNull;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.AzureNamedKeyCredential;
import com.azure.core.credential.AzureSasCredential;
import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import com.azure.core.http.HttpClient;
import com.azure.core.http.HttpHeaderName;
import com.azure.core.http.HttpHeaders;
import com.azure.core.http.HttpPipelineCallContext;
import com.azure.core.http.HttpPipelinePosition;
import com.azure.core.http.policy.AddHeadersFromContextPolicy;
import com.azure.core.http.policy.HttpPipelineSyncPolicy;
import com.azure.core.http.rest.PagedIterable;
import com.azure.core.http.rest.PagedResponse;
import com.azure.core.http.rest.Response;
import com.azure.core.util.Context;
import com.azure.identity.DefaultAzureCredentialBuilder;
import com.azure.storage.blob.BlobClient;
import com.azure.storage.blob.BlobServiceAsyncClient;
import com.azure.storage.blob.BlobServiceClient;
import com.azure.storage.blob.BlobServiceClientBuilder;
import com.azure.storage.blob.BlobServiceVersion;
import com.azure.storage.blob.batch.BlobBatchClient;
import com.azure.storage.blob.batch.BlobBatchClientBuilder;
import com.azure.storage.blob.models.AccessTier;
import com.azure.storage.blob.models.BlobBeginCopySourceRequestConditions;
import com.azure.storage.blob.models.BlobDownloadAsyncResponse;
import com.azure.storage.blob.models.BlobErrorCode;
import com.azure.storage.blob.models.BlobHttpHeaders;
import com.azure.storage.blob.models.BlobItem;
import com.azure.storage.blob.models.BlobListDetails;
import com.azure.storage.blob.models.BlobProperties;
import com.azure.storage.blob.models.BlobRange;
import com.azure.storage.blob.models.BlobRequestConditions;
import com.azure.storage.blob.models.BlobStorageException;
import com.azure.storage.blob.models.Block;
import com.azure.storage.blob.models.BlockListType;
import com.azure.storage.blob.models.DownloadRetryOptions;
import com.azure.storage.blob.models.ListBlobContainersOptions;
import com.azure.storage.blob.models.ListBlobsOptions;
import com.azure.storage.blob.models.PublicAccessType;
import com.azure.storage.blob.options.BlobBeginCopyOptions;
import com.azure.storage.blob.options.BlobContainerCreateOptions;
import com.azure.storage.blob.options.BlobUploadFromUrlOptions;
import com.azure.storage.blob.options.BlockBlobCommitBlockListOptions;
import com.azure.storage.blob.options.BlockBlobOutputStreamOptions;
import com.azure.storage.blob.options.BlockBlobSimpleUploadOptions;
import com.azure.storage.blob.options.BlockBlobStageBlockFromUrlOptions;
import com.azure.storage.blob.sas.BlobSasPermission;
import com.azure.storage.blob.sas.BlobServiceSasSignatureValues;
import com.azure.storage.blob.specialized.BlobClientBase;
import com.azure.storage.blob.specialized.BlockBlobAsyncClient;
import com.azure.storage.common.policy.RequestRetryOptions;
import com.azure.storage.common.policy.RetryPolicyType;
import com.google.common.base.Strings;
import com.google.common.base.Supplier;
import com.google.common.collect.AbstractIterator;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.Iterators;
import com.google.common.collect.Lists;
import com.google.common.collect.PeekingIterator;
import com.google.common.collect.Streams;

import org.eclipse.jetty.util.VirtualThreads;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ConditionalWrite;
import org.gaul.s3proxy.blobstore.ContentMetadata;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.blobstore.CustomerKeys;
import org.gaul.s3proxy.blobstore.MD5;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.gaul.s3proxy.blobstore.TrailingChecksum;
import org.gaul.s3proxy.blobstore.UploadListings;
import org.gaul.s3proxy.blobstore.UploadNames;
import org.gaul.s3proxy.blobstore.domain.MultipartListing;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.gaul.s3proxy.checksum.MpuChecksums;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.Bucket;
import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.CommonPrefix;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CopyObjectResponse;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.CreateBucketResponse;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.Delete;
import software.amazon.awssdk.services.s3.model.DeleteBucketRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketResponse;
import software.amazon.awssdk.services.s3.model.DeleteMarkerEntry;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectsRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsResponse;
import software.amazon.awssdk.services.s3.model.DeletedObject;
import software.amazon.awssdk.services.s3.model.GetBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.GetBucketVersioningResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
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
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.ListPartsRequest;
import software.amazon.awssdk.services.s3.model.ListPartsResponse;
import software.amazon.awssdk.services.s3.model.MetadataDirective;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningResponse;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Error;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.ServerSideEncryption;
import software.amazon.awssdk.services.s3.model.StorageClass;
import software.amazon.awssdk.services.s3.model.UploadPartCopyRequest;
import software.amazon.awssdk.services.s3.model.UploadPartCopyResponse;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

public final class AzureBlobStore implements BlobStore {
    private static final Logger logger = LoggerFactory.getLogger(
            AzureBlobStore.class);
    /**
     * Where the store keeps its multipart stubs, reserved from client keys
     * and hidden from listings.  An upload's parts are uncommitted blocks
     * of the key's own blob, named by the upload ID; its stub is named by
     * its key and upload ID under {@link #UPLOADS_PREFIX}, so that Azure
     * lists the uploads in S3's order and ListMultipartUploads reads one
     * page of them -- see {@link UploadNames}.  A stub whose key is too
     * long for that name is kept under {@link #LONG_UPLOADS_PREFIX} by its
     * upload ID alone.  Stubs of uploads begun before this layout lie
     * directly under the prefix and are no longer found; they stay hidden
     * and are removed with the container.
     */
    private static final String STUB_BLOB_PREFIX = ".s3proxy/stubs/";
    /** The header Get Blob reports the blob's access tier in. */
    private static final HttpHeaderName ACCESS_TIER_HEADER =
            HttpHeaderName.fromString("x-ms-access-tier");
    private static final String UPLOADS_PREFIX = STUB_BLOB_PREFIX + "u/";
    private static final String LONG_UPLOADS_PREFIX = STUB_BLOB_PREFIX + "l/";
    /** Azure's longest blob name, in characters. */
    private static final int MAX_NAME_LENGTH = 1024;
    /** The most '/'-separated segments Azure allows a blob name. */
    private static final int MAX_NAME_SEGMENTS = 254;
    private static final long MAXIMUM_MULTIPART_PART_SIZE =
            4000L * 1024 * 1024;
    /**
     * Metadata entry on a stub blob naming the blob the upload completes to.
     * Previously a blob index tag, whose value admits only alphanumerics and
     * " +-.:=_/" within 256 characters -- so a key holding any other
     * character, or any non-ASCII one, could not be recorded and
     * CreateMultipartUpload failed for a key Azure accepts as a blob name.
     */
    private static final String TARGET_BLOB_NAME_METADATA =
            "s3proxy_target_blob_name";
    /**
     * Metadata entry on a stub blob recording the checksum the upload was
     * created with, as its algorithm and type -- "CRC64NVME FULL_OBJECT" --
     * which S3 holds the completion to and the request completing it need
     * not restate.
     */
    private static final String UPLOAD_CHECKSUM_METADATA =
            "s3proxy_upload_checksum";
    /**
     * The suffix S3 gives the ETag of an object assembled from parts, and with
     * it the standing signal that the value is not a hash of the content: a
     * client seeing a dash skips its integrity check instead of decoding the
     * ETag as hex.  Azure mints tokens like {@code 0x8DD3F4A5F0B2C1E}, which
     * are neither a hash nor even valid hex, so every object leaves under this
     * suffix and arrives at a condition wearing it.
     */
    private static final String OPAQUE_ETAG_SUFFIX = "-1";
    private static final int STATUS_NOT_FOUND = 404;
    /** S3's name for the version of an object written while unversioned. */
    private static final String NULL_VERSION_ID = "null";
    /**
     * Metadata marking a blob as an S3 delete marker.  Azure keeps none, so
     * a delete on a versioned store writes an empty blob carrying this,
     * which Azure versions like any other write; the google-cloud-storage
     * store marks its markers the same way.
     */
    private static final String DELETE_MARKER_KEY = "s3proxy_delete_marker";
    /**
     * Metadata marking a blob as S3's "null" version: one written while its
     * container's versioning was Suspended.  Azure versions every write on a
     * versioned account and gives each its own id, so the null version is
     * the newest version carrying this, reported and addressed as "null",
     * alongside the base blob written before the account was versioned,
     * which carries no id at all.
     */
    private static final String NULL_VERSION_KEY = "s3proxy_null_version";
    /**
     * Sorts after every Azure version id: the base blob written while the
     * account was unversioned has none, and is newer than every version
     * Azure lists before it.
     */
    private static final String NEWEST_ORDER = "\uffff";
    /**
     * Container metadata recording the S3 versioning status of a container,
     * Enabled or Suspended.  Azure versions per account, never per
     * container, so the state S3 keeps per bucket lives here, absent meaning
     * the bucket was never configured and behaves unversioned; every
     * instance of the proxy reading the container sees the same answer.
     */
    private static final String VERSIONING_STATUS_KEY = "s3proxy_versioning";
    /**
     * Azure refuses to delete the current ("root") version of a blob by its
     * version id; the base blob has to be deleted instead.  No SDK constant
     * names this code, so it is interned here.
     */
    private static final BlobErrorCode OPERATION_NOT_ALLOWED_ON_ROOT_BLOB =
            BlobErrorCode.fromString("OperationNotAllowedOnRootBlob");
    /**
     * What Azure answers a delete by version id from a credential lacking
     * deleteBlobVersion -- Storage Blob Data Contributor, or a shared access
     * signature without x.  The code names the version Azure minted rather
     * than the missing permission, and no SDK constant names it.
     */
    private static final BlobErrorCode
            OPERATION_NOT_ALLOWED_ON_AUTOMATIC_SNAPSHOT = BlobErrorCode
                    .fromString("OperationNotAllowedOnAutomaticSnapshot");
    /**
     * How long after logging that a container's versions cannot be cleaned
     * up the store says so again, rather than on every request.
     */
    private static final Duration CLEANUP_REFUSAL_LOG_INTERVAL =
            Duration.ofMinutes(5);
    /** How many deletes Azure accepts in one batch request. */
    private static final int MAX_BATCH_DELETES = 256;
    // Azure refuses maxresults past 5000 where S3's max-buckets reaches
    // 10000; a shorter page with a continuation token still answers.
    private static final int MAX_CONTAINER_RESULTS = 5_000;
    /**
     * The rows a versioned listing asks Azure for at a time after its first
     * page: as many as the first page of the longest listing S3 makes.
     */
    private static final int LATER_ROWS_PAGE_SIZE = 1001;
    // Disable retries since client should retry on errors.
    private static final RequestRetryOptions NO_RETRY_OPTIONS = new RequestRetryOptions(
            RetryPolicyType.FIXED, /*maxTries=*/ 1,
            /*tryTimeoutInSeconds=*/ (Integer) null,
            /*retryDelayInMs=*/ null, /*maxRetryDelayInMs=*/ null,
            /*secondaryHost=*/ null);
    /**
     * Where the body of an upload is read from its client.  A read blocks
     * for as long as the client takes to send, so each upload in flight
     * needs a thread of its own.  Schedulers.boundedElastic() is one pool for
     * the whole process, capped at ten threads per CPU, and past that cap it
     * queues a new upload behind a thread that may be blocked in another
     * client's read: that many slow uploads stalled every other one,
     * whatever the bucket, until the write timeout failed it.  Each read
     * runs on a virtual thread of its own where the runtime has them, as
     * the request waiting for it does; elsewhere a pool that grows with the
     * uploads, which the frontend's request threads bound since each waits
     * for its own.
     */
    private static final Scheduler UPLOAD_SCHEDULER =
            VirtualThreads.areSupported() ?
                    Schedulers.fromExecutor(
                            VirtualThreads.getNamedVirtualThreadsExecutor(
                                    "s3proxy-azure-upload-")) :
                    Schedulers.newBoundedElastic(
                            /*threadCap=*/ Integer.MAX_VALUE,
                            /*queuedTaskCap=*/ Integer.MAX_VALUE,
                            "s3proxy-azure-upload", /*ttlSeconds=*/ 60,
                            /*daemon=*/ true);

    /** What Azure allows a storage account to be named. */
    private static final Pattern ACCOUNT_NAME =
            Pattern.compile("[a-z0-9]{3,24}");

    private final BlobServiceClient blobServiceClient;
    private final BlobBatchClient blobBatchClient;
    private final BlobServiceAsyncClient blobServiceAsyncClient;
    private final String endpoint;
    private final Auth auth;
    /** The signature the client presents, under {@link Auth#SAS} only. */
    private final @Nullable AzureSasCredential sasCredential;
    /** Keeps the client's key the supplier's, under {@link Auth#KEY}. */
    private final @Nullable SharedKeyRefreshPolicy sharedKeyRefresh;
    /**
     * Report the ETag Azure mints under {@link #OPAQUE_ETAG_SUFFIX} rather
     * than bare.  S3 SDKs decode a dashless ETag as hex and abort the request
     * when they cannot, which Azure's is not.
     */
    private final boolean opaqueETags;
    /**
     * Whether to honor S3 versioning against this account.  Azure Blob
     * versioning is enabled per storage account on the management plane
     * (ARM); the data-plane SDK can neither turn it on nor read whether it is
     * on.  So the operator asserts it here -- "versioning is enabled on this
     * account" -- and only then does the store report {@link
     * #supportsVersioning} and map the version-aware operations onto the
     * native blob-version APIs.  Left false, every versioning request is
     * answered NotImplemented exactly as before.
     */
    private final boolean versioning;
    /**
     * Whether versioning is chosen per bucket, as on S3: a container nobody
     * has configured is unversioned, as a new S3 bucket is, rather than
     * Enabled.  Azure versions it regardless, so an unversioned container
     * has to delete the versions Azure keeps of its overwrites and deletes;
     * an operator who versions the account for data protection would lose
     * them.  So it is opt-in through {@code
     * s3proxy.azureblob.versioning.per-bucket=true}, and left off a
     * container nobody has configured reports Enabled and keeps every
     * version.
     */
    private final boolean perBucket;
    /**
     * When each container last logged that its credential cannot remove
     * versions the store cleans up; see {@link #reportCleanupRefusal}.
     */
    private final Map<String, Instant> cleanupRefusalsLogged =
            new ConcurrentHashMap<>();

    public AzureBlobStore(
            Supplier<Credentials> creds,
            String endpointUrl) {
        this(creds, endpointUrl, /*eTagMode=*/ "opaque");
    }

    public AzureBlobStore(
            Supplier<Credentials> creds,
            String endpointUrl,
            String eTagMode) {
        this(creds, endpointUrl, eTagMode, /*auth=*/ null);
    }

    /**
     * {@code auth} names how the store authenticates: {@code sas} with the
     * shared access signature in the session token, {@code key} with the
     * account name and key in the identity and credential, {@code default}
     * through {@code DefaultAzureCredential}, or {@code bearer} with a
     * Microsoft Entra access token in the session token that the
     * application obtained itself, for example from a sidecar or a token
     * broker that {@code DefaultAzureCredential} cannot read.  Left null,
     * the store uses {@code sas} if there is a session token, {@code key}
     * if there are an identity and a credential, and {@code default}
     * otherwise.
     *
     * <p>S3Proxy 3.x reached Microsoft Entra through jclouds.  Its {@code
     * jclouds.azureblob.auth=azureAd} took a client id and secret in the
     * identity and credential and fetched and renewed tokens itself; that
     * setup moves to {@code default}, where {@code DefaultAzureCredential}
     * does the same from {@code AZURE_TENANT_ID}, {@code AZURE_CLIENT_ID}
     * and {@code AZURE_CLIENT_SECRET}.  {@code bearer} replaces only the
     * setup in which {@code jclouds.oauth.credential-type} was overridden
     * so that the application supplied the access token itself.
     *
     * <p>Nothing in a {@code Credentials} says how long a bearer token
     * lasts, so the supplier is asked again for every request, as it is for
     * a shared access signature.  The store does not renew tokens itself:
     * it is the caller's responsibility that {@code creds} always returns
     * one that is still valid.  The endpoint must be https, since the Azure
     * client refuses to send a bearer token over http.  Server-side copies
     * sign their source URL with a user delegation key, so the token's
     * principal needs a role that includes {@code
     * generateUserDelegationKey}, such as Storage Blob Delegator; without
     * it reads and writes succeed but copies fail.
     */
    public AzureBlobStore(
            Supplier<Credentials> creds,
            String endpointUrl,
            String eTagMode,
            @Nullable String auth) {
        this(creds, endpointUrl, eTagMode, auth, /*versioning=*/ false);
    }

    /**
     * {@code versioning} asserts that the storage account has Blob
     * versioning on, so the store honors S3 versioning rather than answering
     * NotImplemented.
     */
    public AzureBlobStore(
            Supplier<Credentials> creds,
            String endpointUrl,
            String eTagMode,
            @Nullable String auth,
            boolean versioning) {
        this(creds, endpointUrl, eTagMode, auth, versioning,
                /*perBucket=*/ false);
    }

    /**
     * {@code perBucket} makes a container nobody has configured
     * unversioned rather than Enabled; see {@link #perBucket}.
     */
    public AzureBlobStore(
            Supplier<Credentials> creds,
            String endpointUrl,
            String eTagMode,
            @Nullable String auth,
            boolean versioning,
            boolean perBucket) {
        this(creds, endpointUrl, eTagMode, auth, versioning,
                perBucket, /*httpClient=*/ null);
    }

    /** {@code httpClient}, when given, carries the requests: for tests. */
    AzureBlobStore(
            Supplier<Credentials> creds,
            String endpointUrl,
            String eTagMode,
            @Nullable String auth,
            boolean versioning,
            boolean perBucket,
            @Nullable HttpClient httpClient) {
        this.versioning = versioning;
        this.perBucket = perBucket;
        this.opaqueETags = switch (eTagMode) {
        case "opaque" -> true;
        case "native" -> false;
        default -> throw new IllegalArgumentException(
                "Invalid ETag mode: " + eTagMode + ".  Supported modes:" +
                " opaque, native");
        };
        var cred = creds.get();
        this.endpoint = resolveEndpoint(endpointUrl, cred);
        var blobServiceClientBuilder = new BlobServiceClientBuilder()
                // The oldest version that carries startFrom on List Blobs,
                // which list depends on.  Pinned rather than left at the
                // SDK's latest so that upgrading the SDK cannot ask a
                // service for a version it has never heard of.
                .serviceVersion(BlobServiceVersion.V2026_02_06)
                .endpoint(endpoint)
                .retryOptions(NO_RETRY_OPTIONS);
        if (httpClient != null) {
            blobServiceClientBuilder.httpClient(httpClient);
        }
        this.auth = auth == null ? Auth.infer(cred) : Auth.parse(auth, cred);
        AzureSasCredential sasCredential = null;
        SharedKeyRefreshPolicy sharedKeyRefresh = null;
        if (this.auth == Auth.BEARER) {
            // The client sends the token as a bearer token, over TLS only,
            // and reads it from the supplier through SuppliedTokenCredential.
            blobServiceClientBuilder.credential(
                    new SuppliedTokenCredential(creds));
        } else if (this.auth == Auth.SAS) {
            // A shared access signature is the one Azure credential that
            // carries an expiry, so the client holds a mutable one that
            // SasRefreshPolicy re-reads from the supplier per request.
            sasCredential = new AzureSasCredential(
                    sasToken(requireNonNull(cred.sessionToken())));
            blobServiceClientBuilder
                    .credential(sasCredential)
                    .addPolicy(new SasRefreshPolicy(creds, sasCredential));
        } else if (this.auth == Auth.KEY) {
            // The client signs with the key the credential holds at the
            // moment it signs, so SharedKeyRefreshPolicy keeps that key the
            // one the supplier names: a rotated key takes effect without the
            // client being rebuilt.
            var keyCredential = new AzureNamedKeyCredential(cred.identity(),
                    cred.credential());
            sharedKeyRefresh = new SharedKeyRefreshPolicy(creds,
                    keyCredential);
            blobServiceClientBuilder
                    .credential(keyCredential)
                    .addPolicy(sharedKeyRefresh);
        } else {
            // DefaultAzureCredential checks the environment, the workload
            // identity token file, managed identity and the developer tools.
            blobServiceClientBuilder.credential(
                new DefaultAzureCredentialBuilder().build());
        }
        this.sasCredential = sasCredential;
        this.sharedKeyRefresh = sharedKeyRefresh;
        // Build the sync and async clients once from a single builder so they
        // share one credential instance.  Rebuilding the credential per request
        // would defeat token caching and, for DefaultAzureCredential, trigger a
        // fresh IMDS token acquisition on every multipart part upload.
        blobServiceClient = blobServiceClientBuilder.buildClient();
        blobServiceAsyncClient = blobServiceClientBuilder.buildAsyncClient();
        blobBatchClient = new BlobBatchClientBuilder(blobServiceClient)
                .buildClient();
    }

    /**
     * The endpoint to reach: the one configured, or, with none, the public
     * cloud's for the storage account that the identity names.  An identity
     * that could not be an account name -- absent, as when a token or
     * DefaultAzureCredential authenticates, or naming something else --
     * leaves nothing to derive one from, which is said here rather than
     * left to the Azure client, whose complaint that the URL is malformed
     * names neither the setting nor a remedy.  Issue #469.
     */
    static String resolveEndpoint(@Nullable String endpointUrl,
            Credentials cred) {
        if (!Strings.isNullOrEmpty(endpointUrl)) {
            return endpointUrl;
        }
        String account = cred.identity();
        if (!ACCOUNT_NAME.matcher(account).matches()) {
            throw new IllegalArgumentException("azureblob needs an" +
                    " endpoint, such as jclouds.endpoint=" +
                    "https://ACCOUNT.blob.core.windows.net: none is" +
                    " configured and the identity does not name a storage" +
                    " account to derive one from");
        }
        return "https://" + account + ".blob.core.windows.net";
    }

    /**
     * A shared access signature as the query string it has to become.  Azure
     * hands one out with a leading question mark, which appended as it came
     * would open a second query string.
     */
    private static String sasToken(String sessionToken) {
        return sessionToken.startsWith("?") ? sessionToken.substring(1) :
                sessionToken;
    }

    /**
     * The source URL a copy hands Azure, signed for read so that the service
     * can fetch it itself.  A store authenticating with a shared access
     * signature has no key to sign a fresh one with and so lends the source
     * the signature it presents everywhere else, the last one the supplier
     * named rather than whatever it holds this instant; one holding an account
     * key mints a signature per copy; one presenting a bearer token, or
     * holding nothing at all, borrows the account's own delegation key.
     */
    // TODO: is this the best way to generate a SAS URL?
    private String signedSourceUrl(BlobClient fromClient) {
        var expiryTime = OffsetDateTime.now().plusDays(1);
        var permission = new BlobSasPermission().setReadPermission(true);
        var values = new BlobServiceSasSignatureValues(expiryTime, permission)
                .setStartTime(OffsetDateTime.now());
        String token = switch (auth) {
        case SAS -> requireNonNull(sasCredential).getSignature();
        case KEY -> {
            // Signed with the client's key, so with the supplier's latest
            // rather than the one the last request happened to carry.
            requireNonNull(sharedKeyRefresh).refresh();
            yield fromClient.generateSas(values);
        }
        case BEARER, DEFAULT -> {
            var userDelegationKey = blobServiceClient.getUserDelegationKey(
                    OffsetDateTime.now().minusMinutes(5), expiryTime);
            yield fromClient.generateUserDelegationSas(values,
                    userDelegationKey);
        }
        };
        return sasSourceUrl(fromClient.getBlobUrl(), token);
    }

    /**
     * The ETag to report for a blob.  The token Azure mints means nothing to
     * an S3 client and stops some outright, so it travels dressed as the ETag
     * of an object assembled from parts: unverifiable by construction, which
     * is the truth about it.
     */
    String reportETag(String azureETag) {
        if (!opaqueETags) {
            return azureETag;
        }
        return unquote(azureETag) + OPAQUE_ETAG_SUFFIX;
    }

    /**
     * The ETag to hand Azure for a precondition the caller expressed.  A
     * caller echoes back whatever it was given, so the suffix comes off and
     * the service adjudicates against its own token.  Nothing needs reading
     * first, and no window opens between deciding and writing: the condition
     * Azure evaluates is the one the caller asked for.
     */
    @Nullable String backendCondition(@Nullable String eTag) {
        if (!opaqueETags || eTag == null) {
            return eTag;
        }
        String bare = unquote(eTag);
        if (!bare.endsWith(OPAQUE_ETAG_SUFFIX)) {
            return eTag;
        }
        return bare.substring(0,
                bare.length() - OPAQUE_ETAG_SUFFIX.length());
    }

    private static String unquote(String eTag) {
        if (eTag.length() >= 2 && eTag.startsWith("\"") &&
                eTag.endsWith("\"")) {
            return eTag.substring(1, eTag.length() - 1);
        }
        return eTag;
    }

    @Override
    public ListBucketsResponse list() {
        var buckets = ImmutableList.<Bucket>builder();
        for (var container : blobServiceClient.listBlobContainers()) {
            // Azure containers have no creation time.
            buckets.add(SdkResponses.bucket(container.getName(),
                    /*creationDate=*/ null));
        }
        return ListBucketsResponse.builder()
                .buckets(buckets.build())
                .build();
    }

    @Override
    public ListBucketsResponse list(ListBucketsRequest request) {
        var azureOptions = new ListBlobContainersOptions();
        azureOptions.setPrefix(request.prefix());
        if (request.maxBuckets() != null) {
            azureOptions.setMaxResultsPerPage(
                    Math.min(request.maxBuckets(), MAX_CONTAINER_RESULTS));
        }
        // The token is the opaque marker Azure returned, round-tripped by
        // the frontend; a page can come back empty with a marker onward,
        // which firstPageWithEntries follows.
        var pages = blobServiceClient.listBlobContainers(azureOptions,
                /*timeout=*/ null);
        var page = firstPageWithEntries(
                m -> pages.iterableByPage(m).iterator().next(),
                request.continuationToken());
        var buckets = ImmutableList.<Bucket>builder();
        for (var container : page.values()) {
            // Azure containers have no creation time.
            buckets.add(SdkResponses.bucket(container.getName(),
                    /*creationDate=*/ null));
        }
        return ListBucketsResponse.builder()
                .buckets(buckets.build())
                .continuationToken(
                        Strings.emptyToNull(page.continuationToken()))
                .prefix(request.prefix())
                .build();
    }

    @Override
    public ListObjectsV2Response list(ListObjectsV2Request request) {
        if (versioning) {
            return listLatest(request);
        }
        String container = request.bucket();
        String startAfter = request.startAfter();
        var client = blobServiceClient.getBlobContainerClient(container);
        if (Integer.valueOf(0).equals(request.maxKeys())) {
            // Azure refuses a page of no results as a bad request; S3
            // answers an empty listing it reports as complete, as the
            // versioned listing does, once the bucket is known to exist.
            try {
                if (!client.exists()) {
                    throw S3Exceptions.noSuchBucket(container, "");
                }
            } catch (BlobStorageException bse) {
                throw translate(bse, container, /*key=*/ null);
            }
            return SdkResponses.objectsPage(ImmutableList.of(),
                    ImmutableList.of(), /*nextContinuationToken=*/ null);
        }
        var azureOptions = new ListBlobsOptions();
        azureOptions.setPrefix(request.prefix());
        azureOptions.setMaxResultsPerPage(request.maxKeys());
        // start-after names any blob, which is what startFrom takes; the
        // marker takes only a token Azure minted, and handing it a name is
        // the error this parameter exists to avoid.  Pass the continuation
        // token through verbatim: decoding it corrupts one containing '+'
        // (turned into a space) or '%'.
        azureOptions.setStartFrom(startAfter);
        var marker = request.continuationToken();

        var contents = ImmutableList.<S3Object>builder();
        var prefixes = ImmutableList.<CommonPrefix>builder();
        Page<BlobItem> page;
        try {
            var pages = client.listBlobsByHierarchy(
                    request.delimiter(), azureOptions, /*timeout=*/ null);
            // A page is empty when nothing on it is shown, so it is judged
            // by what the loop below hides: the stubs, and the group a
            // delimiter folds them into, which can be all a page holds.
            page = firstPageWithEntries(
                    m -> pages.iterableByPage(m).iterator().next(), marker,
                    blobs -> afterStartAfter(blobs, startAfter).stream()
                            .filter(blob -> !isMultipartInternal(
                                    blob.getName(),
                                    Boolean.TRUE.equals(blob.isPrefix())))
                            .toList());
        } catch (BlobStorageException bse) {
            throw translate(bse, container, /*key=*/ null);
        }
        for (var blob : page.values()) {
            if (isMultipartInternal(blob.getName(),
                    Boolean.TRUE.equals(blob.isPrefix()))) {
                continue;
            }
            var properties = blob.getProperties();
            if (blob.isPrefix()) {
                prefixes.add(SdkResponses.commonPrefix(blob.getName()));
            } else {
                contents.add(SdkResponses.objectEntry(blob.getName(),
                        reportETag(properties.getETag()),
                        properties.getLastModified().toInstant(),
                        properties.getContentLength(),
                        fromAccessTier(properties.getAccessTier())));
            }
        }

        return SdkResponses.objectsPage(contents.build(), prefixes.build(),
                page.continuationToken());
    }

    /**
     * ListObjectsV2 on a versioned store.  Azure's ordinary listing names only
     * blobs with a current version, but S3 lists every key whose latest
     * version is an object: a key whose current version was deleted by id
     * still holds the newest remaining one -- which reads of the key serve
     * -- and a key whose current version is a delete marker holds none.  So
     * the listing retrieves every version and reports each key by its
     * latest.
     *
     * <p>A key's versions can straddle Azure's pages, so paging resumes by
     * name, as listVersions does, rather than by Azure's continuation token:
     * the token handed out is the last name reported, which the next page
     * starts after.
     */
    private ListObjectsV2Response listLatest(ListObjectsV2Request request) {
        String container = request.bucket();
        String token = request.continuationToken();
        String after = token != null ? decodeListToken(token) :
                request.startAfter();
        int maxKeys = request.maxKeys() == null ? 1000 : request.maxKeys();
        var options = new ListBlobsOptions()
                .setPrefix(request.prefix())
                .setStartFrom(after)
                .setMaxResultsPerPage(
                        Math.max(1, Math.min(maxKeys + 1, 5000)))
                .setDetails(new BlobListDetails()
                        .setRetrieveVersions(true)
                        .setRetrieveMetadata(true));
        var client = blobServiceClient.getBlobContainerClient(container);
        try {
            return latestPage(Iterators.filter(rows(client.listBlobsByHierarchy(
                    request.delimiter(), options, /*timeout=*/ null)),
                    blob -> !isMultipartStub(blob)),
                    after, maxKeys);
        } catch (BlobStorageException bse) {
            throw translate(bse, container, /*key=*/ null);
        }
    }

    /**
     * Maps Azure's version rows, in the order Azure lists them, onto one page
     * of a ListObjectsV2 response: each key once, by its latest version
     * ({@link #latestVersion}), unless that is a delete marker; each prefix
     * once; at most {@code maxKeys} of them, after {@code after}, which S3
     * excludes and Azure's startFrom includes.
     */
    ListObjectsV2Response latestPage(Iterator<BlobItem> rows,
            @Nullable String after, int maxKeys) {
        var contents = ImmutableList.<S3Object>builder();
        var prefixes = ImmutableList.<CommonPrefix>builder();
        PeekingIterator<BlobItem> it = Iterators.peekingIterator(rows);
        String last = null;
        boolean truncated = false;
        int count = 0;
        while (it.hasNext()) {
            BlobItem first = it.next();
            String name = first.getName();
            boolean prefix = Boolean.TRUE.equals(first.isPrefix());
            // A key has as many versions as it was written times, and is
            // listed by one: none of the others is held.
            BlobItem latest = prefix ? first : null;
            for (BlobItem version = first; !prefix && version != null;
                    version = nextVersion(it, name)) {
                if (!isDeletedStubVersion(name, version)) {
                    latest = latestVersion(latest, version);
                }
            }
            if (after != null && name.compareTo(after) <= 0) {
                continue;
            }
            if (isMultipartInternal(name, prefix)) {
                continue;
            }
            if (latest == null) {
                continue;
            }
            if (!prefix && isDeleteMarker(latest.getMetadata())) {
                continue;
            }
            if (count == maxKeys) {
                truncated = true;
                break;
            }
            if (prefix) {
                prefixes.add(SdkResponses.commonPrefix(name));
            } else {
                var properties = latest.getProperties();
                contents.add(SdkResponses.objectEntry(name,
                        reportETag(properties.getETag()),
                        properties.getLastModified().toInstant(),
                        properties.getContentLength(),
                        fromAccessTier(properties.getAccessTier())));
            }
            ++count;
            last = name;
        }
        // S3 reports a listing that asks for no keys as complete.
        return SdkResponses.objectsPage(contents.build(), prefixes.build(),
                truncated && maxKeys > 0 ?
                        encodeListToken(requireNonNull(last)) : null);
    }

    /**
     * Whether a listed name is this store's record of a multipart upload:
     * a stub, or the common prefix a delimiter folds the stubs into.  It
     * is a blob to Azure and no object of the bucket's, and a listing
     * showed it: an upload in progress appeared as a key under
     * ".s3proxy/", which a client emptying the bucket would delete.  A
     * client's own keys under ".s3proxy/" share that group and are hidden
     * with it from a listing by delimiter; they are listed under its
     * prefix, and in a listing without one.  Only a common prefix is that
     * group: a client's object named ".s3proxy", or ".", holds no stub and
     * is listed like any other.
     */
    private static boolean isMultipartInternal(String name, boolean prefix) {
        return name.startsWith(STUB_BLOB_PREFIX) || (prefix &&
                !name.isEmpty() && STUB_BLOB_PREFIX.startsWith(name));
    }

    /**
     * The rows of a versioned listing, fetched a page at a time as they are
     * read.  The first page is as long as the listing was set up with, which
     * is what the answer needs when every row is part of it.  The rows a
     * listing passes over -- all but one version of a key, delete markers --
     * take their places in it all the same, and nothing tells how many more
     * of them follow, so the pages after it are {@link
     * #LATER_ROWS_PAGE_SIZE} rows: at the length the client's max-keys asks
     * for, max-keys=1 cost a request to Azure for every two versions of a
     * key.
     */
    static Iterator<BlobItem> rows(PagedIterable<BlobItem> listing) {
        return new AbstractIterator<BlobItem>() {
            private boolean first = true;
            private @Nullable String marker;
            private Iterator<BlobItem> page = Collections.emptyIterator();

            @Override
            protected @Nullable BlobItem computeNext() {
                while (!page.hasNext()) {
                    // Let the finished page go before the next is fetched:
                    // a key's versions can fill any number of pages, and a
                    // request waiting on Azure need hold none of them.
                    page = Collections.emptyIterator();
                    PagedResponse<BlobItem> response;
                    if (first) {
                        first = false;
                        response = listing.iterableByPage().iterator()
                                .next();
                    } else if (marker != null) {
                        response = listing.iterableByPage(marker,
                                LATER_ROWS_PAGE_SIZE).iterator().next();
                    } else {
                        return endOfData();
                    }
                    page = response.getValue().iterator();
                    marker = Strings.emptyToNull(
                            response.getContinuationToken());
                }
                return page.next();
            }
        };
    }

    /** The continuation token naming where a listing resumes: after name. */
    static String encodeListToken(String name) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
                name.getBytes(StandardCharsets.UTF_8));
    }

    static String decodeListToken(String token) {
        try {
            return new String(Base64.getUrlDecoder().decode(token),
                    StandardCharsets.UTF_8);
        } catch (IllegalArgumentException iae) {
            throw S3Exceptions.invalidArgument(
                    "The continuation token provided is incorrect");
        }
    }

    private static boolean isDeleteMarker(
            @Nullable Map<String, String> metadata) {
        return metadata != null &&
                "true".equals(metadata.get(DELETE_MARKER_KEY));
    }

    /**
     * Whether a version is one written while its container was Suspended.
     * Only the newest of these is the null version; see {@link #nullVersion}.
     */
    static boolean isNullVersionTagged(
            @Nullable Map<String, String> metadata) {
        return metadata != null &&
                "true".equals(metadata.get(NULL_VERSION_KEY));
    }

    /**
     * The version id S3 knows a version of a versioned store by: "null" for
     * the base blob written before the account was versioned, which carries
     * no id, and for a version written while Suspended, whose Azure id the
     * caller never sees; otherwise Azure's own id.
     */
    static String reportedVersionId(@Nullable String versionId,
            @Nullable Map<String, String> metadata) {
        return versionId == null || isNullVersionTagged(metadata) ?
                NULL_VERSION_ID : versionId;
    }

    /**
     * Whether a caller named a version written while Suspended by its Azure
     * id.  S3 knows such a version only as "null", and one a later
     * suspended write replaced but could not remove (see {@link
     * #replaceNullVersion}) is no S3 version at all, so neither answers to
     * its Azure id: what a suspended overwrite replaced stays out of reach
     * even when Azure keeps it.
     */
    static boolean namesNullVersionById(@Nullable String versionId,
            @Nullable Map<String, String> metadata) {
        return versionId != null && !versionId.equals(NULL_VERSION_ID) &&
                isNullVersionTagged(metadata);
    }

    /**
     * A caller's user metadata less the entries the store keeps for itself.
     * An object written with {@code x-amz-meta-s3proxy_delete_marker: true}
     * would otherwise read as a delete marker -- 404 to GET, hidden from
     * listings -- one claiming {@code s3proxy_null_version} would stand in
     * for the null version, and one naming a multipart target would redirect
     * an upload.  Metadata names are case insensitive, so any spelling of
     * these is dropped, as S3 has no such names to keep.  Reads drop them
     * too, so that the store's own entries never reach a caller, nor ride
     * along on a copy.
     */
    static Map<String, String> withoutReservedMetadata(
            Map<String, String> metadata) {
        if (metadata.keySet().stream().noneMatch(
                AzureBlobStore::isReservedMetadataKey)) {
            return metadata;
        }
        var kept = new LinkedHashMap<String, String>(metadata);
        kept.keySet().removeIf(AzureBlobStore::isReservedMetadataKey);
        return kept;
    }

    /**
     * The metadata a version of a versioned store reports: what the caller
     * wrote, without the entries {@link #withoutReservedMetadata} keeps out.
     * An unversioned store reports what Azure holds, as it always has.
     */
    private @Nullable Map<String, String> reportedMetadata(
            @Nullable Map<String, String> metadata) {
        if (!versioning || metadata == null) {
            return metadata;
        }
        return withoutReservedMetadata(metadata);
    }

    /**
     * The metadata a write lands with: the caller's, tagged as the null
     * version when it is written while its container is Suspended.
     */
    static Map<String, String> withNullVersionTag(
            Map<String, String> metadata, boolean suspended) {
        if (!suspended) {
            return metadata;
        }
        var tagged = new LinkedHashMap<String, String>(metadata);
        tagged.put(NULL_VERSION_KEY, "true");
        return tagged;
    }

    /**
     * The version id a write reports.  One landing as the null version
     * reports none, as the transient store does: there is no version to
     * point the caller at, only the one the next suspended write replaces.
     * It stays addressable as "null".
     */
    private static @Nullable String writtenVersionId(
            @Nullable String versionId, @Nullable NullVersionWrite pending) {
        return pending != null ? null : versionId;
    }

    private static boolean isReservedMetadataKey(String key) {
        return key.equalsIgnoreCase(DELETE_MARKER_KEY) ||
                key.equalsIgnoreCase(NULL_VERSION_KEY) ||
                key.equalsIgnoreCase(TARGET_BLOB_NAME_METADATA) ||
                key.equalsIgnoreCase(UPLOAD_CHECKSUM_METADATA);
    }

    /** The entries of a listing page and the marker onward from it. */
    record Page<T>(List<T> values, @Nullable String continuationToken) { }

    /**
     * The entries of a page with the names start-after excludes dropped from
     * its front.  Azure's startFrom includes the name it is given where S3's
     * start-after excludes it, and a delimiter squashes blobs into a prefix
     * after startFrom has selected them, so a start-after naming a blob
     * inside one brings its prefix back too: listing after {@code boo/}
     * returns {@code boo/} again, the very prefix S3 hands out as the marker
     * to page past that group with.  S3 compares start-after against the name
     * it reports rather than the blob behind it, so both cases are the one
     * rule -- drop what is not greater -- and the entries being sorted, only
     * the front of a page can hold any.
     */
    static List<BlobItem> afterStartAfter(List<BlobItem> blobs,
            @Nullable String startAfter) {
        if (startAfter == null) {
            return blobs;
        }
        int i = 0;
        while (i < blobs.size() &&
                blobs.get(i).getName().compareTo(startAfter) <= 0) {
            ++i;
        }
        return blobs.subList(i, blobs.size());
    }

    static <T> Page<T> firstPageWithEntries(
            Function<@Nullable String, PagedResponse<T>> fetch,
            @Nullable String marker) {
        return firstPageWithEntries(fetch, marker, UnaryOperator.identity());
    }

    /**
     * The first page Azure returns holding anything to report, or the last one
     * when the container is exhausted.  Azure can answer a listing with no
     * blobs at all and a continuation token, which it expects the caller to
     * follow; passing such a page on leaves an S3 client a truncated result
     * with neither Contents nor CommonPrefixes to take its next marker from,
     * so a client that derives one from the last key it saw -- s3cmd does --
     * stops there and reports the prefix as empty.
     * OpenStackSwiftBlobStore.list keeps fetching for the same reason.  A page
     * left empty by {@code keep} is no different: what start-after excludes is
     * nothing the client can resume from either.
     */
    static <T> Page<T> firstPageWithEntries(
            Function<@Nullable String, PagedResponse<T>> fetch,
            @Nullable String marker, UnaryOperator<List<T>> keep) {
        while (true) {
            PagedResponse<T> page = fetch.apply(marker);
            marker = page.getContinuationToken();
            List<T> values = keep.apply(page.getValue());
            if (!values.isEmpty() || marker == null) {
                return new Page<>(values, marker);
            }
        }
    }

    @Override
    public HeadBucketResponse headBucket(HeadBucketRequest request) {
        var client = blobServiceClient.getBlobContainerClient(
                request.bucket());
        try {
            if (!client.exists()) {
                throw S3Exceptions.noSuchBucket(request.bucket(), "");
            }
        } catch (BlobStorageException bse) {
            throw translate(bse, request.bucket(), /*key=*/ null);
        }
        return HeadBucketResponse.builder().build();
    }

    @Override
    public CreateBucketResponse createContainer(CreateBucketRequest request) {
        if (request.acl() == BucketCannedACL.PUBLIC_READ_WRITE) {
            throw new UnsupportedOperationException(
                    "anonymous write access unsupported in Azure");
        }
        String container = request.bucket();
        var azureOptions = new BlobContainerCreateOptions();
        if (request.acl() == BucketCannedACL.PUBLIC_READ) {
            azureOptions.setPublicAccessType(PublicAccessType.CONTAINER);
        }
        try {
            var response = blobServiceClient
                    .createBlobContainerIfNotExistsWithResponse(
                            container, azureOptions, /*context=*/ null);
            if (response.getStatusCode() != 201) {
                throw S3Exceptions.bucketAlreadyOwnedByYou(container);
            }
            return CreateBucketResponse.builder().build();
        } catch (BlobStorageException bse) {
            throw translate(bse, container, /*key=*/ null);
        }
    }

    @Override
    public void deleteContainer(String container) {
        try {
            blobServiceClient.deleteBlobContainer(container);
        } catch (BlobStorageException bse) {
            // the code is null for an error Azure does not name
            if (!BlobErrorCode.CONTAINER_NOT_FOUND.equals(
                    bse.getErrorCode())) {
                throw translate(bse, container, /*key=*/ null);
            }
        }
    }

    @Override
    public DeleteBucketResponse deleteBucket(
            DeleteBucketRequest request) {
        String container = request.bucket();
        var client = blobServiceClient.getBlobContainerClient(container);
        try {
            // Every page is followed: an empty one can carry a continuation
            // token onto blobs that do exist, and deleting the container on
            // the strength of it would take them with it.  What an upload
            // in progress keeps here is no object -- a listing does not
            // show it -- and does not hold the bucket: S3 deletes a bucket
            // whose only contents are unfinished uploads, and deleting the
            // container takes them with it.
            //
            // On a versioned store every version is asked for.  The plain
            // listing names only blobs with a current version, so a bucket
            // holding nothing but non-current versions and delete markers
            // read as empty and was deleted with its history, where S3
            // answers BucketNotEmpty until the versions are removed.
            var options = new ListBlobsOptions();
            if (versioning) {
                options.setDetails(new BlobListDetails()
                        .setRetrieveVersions(true));
            }
            for (BlobItem blob : client.listBlobs(options,
                    /*timeout=*/ null)) {
                // A blob, not a group, so only a stub is bookkeeping: a
                // client's key ".s3proxy/" is an object like any other.
                if (!isMultipartStub(blob)) {
                    throw S3Exceptions.bucketNotEmpty(container);
                }
            }
            blobServiceClient.deleteBlobContainer(container);
        } catch (BlobStorageException bse) {
            // the code is null for an error Azure does not name
            if (!BlobErrorCode.CONTAINER_NOT_FOUND.equals(
                    bse.getErrorCode())) {
                throw translate(bse, container, /*key=*/ null);
            }
        }
        return SdkResponses.deletedBucket();
    }

    @Override
    public boolean blobExists(String container, String key) {
        if (key.startsWith(STUB_BLOB_PREFIX)) {
            // As a read answers: see checkNotStub.
            return false;
        }
        var client = blobServiceClient.getBlobContainerClient(container)
                .getBlobClient(key);
        if (!versioning) {
            return client.exists();
        }
        // As a read answers: a key whose current version is a delete marker
        // holds no object, and one whose current version was deleted by id
        // holds its newest remaining version, unless that is a marker.
        try {
            return !isDeleteMarker(client.getProperties().getMetadata());
        } catch (BlobStorageException bse) {
            if (!isAbsent(bse)) {
                throw translate(bse, container, key);
            }
            if (BlobErrorCode.CONTAINER_NOT_FOUND.equals(bse.getErrorCode())) {
                return false;
            }
        }
        BlobItem newest;
        try {
            newest = newestVersion(client);
        } catch (BlobStorageException bse) {
            throw translate(bse, container, key);
        }
        return newest != null && !isDeleteMarker(newest.getMetadata());
    }

    /**
     * Reads the version a request names, or the current one.  On a versioned
     * store a key whose current version was deleted by id has none until
     * another write, where S3 makes the newest remaining version current;
     * that version is read instead, as the google-cloud-storage store does,
     * and a delete marker there answers as one.
     */
    @Override
    public ResponseInputStream<GetObjectResponse> getBlob(
            GetObjectRequest request) {
        checkNotStub(request.bucket(), request.key());
        try {
            return readBlob(request, /*promoted=*/ false);
        } catch (NoSuchKeyException nske) {
            String newest = promotedVersion(nske, request.bucket(),
                    request.key(), request.versionId());
            return readBlob(request.toBuilder().versionId(newest).build(),
                    /*promoted=*/ true);
        }
    }

    /**
     * {@code promoted} says the version id is the store's own, the newest
     * remaining version that a read of the key falls to, rather than one a
     * caller named; that may be a null version, which a caller cannot name
     * by its Azure id.
     */
    private ResponseInputStream<GetObjectResponse> readBlob(
            GetObjectRequest request, boolean promoted) {
        String container = request.bucket();
        String key = request.key();
        var client = blobServiceClient.getBlobContainerClient(container)
                .getBlobClient(key);
        if (request.versionId() != null) {
            // Read the named version rather than the current one; every
            // getProperties/openInputStream below then addresses that version.
            client = versionClient(client, container, key,
                    request.versionId());
            // openInputStream defers its first service call, so a malformed or
            // unknown versionId would otherwise fail mid-stream in the frontend
            // as a 500.  Probe the version's properties up front to surface it
            // as the 400/404 S3 answers instead.
            BlobProperties named;
            try {
                named = client.getProperties();
            } catch (BlobStorageException bse) {
                // An absent blob or version answers 404 through translate,
                // matching how the openInputStream read below reports one --
                // getBlob no longer returns null for an absent object.
                throw translate(bse, container, key, request.versionId());
            }
            if (!promoted && namesNullVersionById(request.versionId(),
                    named.getMetadata())) {
                throw S3Exceptions.noSuchVersion(container, key,
                        request.versionId(), "a null version by its Azure id");
            }
            if (versioning && isDeleteMarker(named.getMetadata())) {
                throw deleteMarkerNamed(request.versionId());
            }
        }
        // Azure rejects the literal If-None-Match: * with 400
        // UnsatisfiableCondition rather than treating it as "matches any
        // existing blob", so emulate the S3 semantics here: an existing blob
        // fails the precondition (412, which the frontend maps to 304 for
        // GET/HEAD) and a missing blob falls through to 404.
        if ("*".equals(request.ifNoneMatch())) {
            BlobProperties current;
            try {
                current = client.getProperties();
            } catch (BlobStorageException bse) {
                throw translate(bse, container, key, request.versionId());
            }
            if (versioning && isDeleteMarker(current.getMetadata())) {
                throw S3Exceptions.noSuchKeyDeleteMarker(container, key,
                        reportedVersionId(current.getVersionId(),
                                current.getMetadata()),
                        "current version is a delete marker");
            }
            throw S3Exceptions.fromStatusCode(412);
        }
        BlobRange azureRange = null;
        var range = SdkRequests.parseRange(request.range());
        if (range != null) {
            if (range.first() == null) {
                // suffix range (bytes=-N): the last N bytes.  Azure has no
                // native suffix range, so resolve it against the blob size.
                // N greater than the size returns the whole blob, matching S3.
                long tail = requireNonNull(range.last());
                long blobSize;
                try {
                    blobSize = client.getProperties().getBlobSize();
                } catch (BlobStorageException bse) {
                    throw translate(bse, container, key, request.versionId());
                }
                long count = Math.min(tail, blobSize);
                // The whole of an empty blob is read with no range.
                if (!range.wholeOfEmpty(blobSize)) {
                    if (count == 0) {
                        // The last no bytes of a blob: S3 answers that no
                        // such range can be satisfied, and there is no
                        // range of nothing to ask Azure for.
                        throw S3Exceptions.fromStatusCode(416);
                    }
                    azureRange = new BlobRange(blobSize - count, count);
                }
            } else if (range.last() == null) {
                // handle to read from an offset till the end
                azureRange = new BlobRange(range.first());
            } else {
                // handle to read from an offset
                long offset = range.first();
                long length = range.last() - offset + 1;
                azureRange = new BlobRange(offset, length);
            }
        }
        var conditions = new BlobRequestConditions()
                .setIfMatch(backendCondition(request.ifMatch()))
                .setIfModifiedSince(toOffsetDateTime(
                        request.ifModifiedSince()))
                .setIfNoneMatch(backendCondition(request.ifNoneMatch()))
                .setIfUnmodifiedSince(toOffsetDateTime(
                        request.ifUnmodifiedSince()));
        // One Get Blob, its body streamed as it arrives.  openInputStream
        // read the blob in 4 MiB blocks, each a request of its own made only
        // when the reader had used up the one before and held whole on the
        // heap, the first of them read before a header could go out; a GET
        // cost a round trip for every 4 MiB, and a blob overwritten midway
        // failed the blocks after.  Should the body break off, the client
        // resumes it from where it stopped, of the same ETag.
        var asyncClient = blobServiceAsyncClient
                .getBlobContainerAsyncClient(container)
                .getBlobAsyncClient(key);
        if (client.getVersionId() != null) {
            asyncClient = asyncClient.getVersionClient(client.getVersionId());
        }
        BlobDownloadAsyncResponse download;
        try {
            download = requireNonNull(asyncClient.downloadStreamWithResponse(
                    azureRange, new DownloadRetryOptions(), conditions,
                    /*getRangeContentMd5=*/ false).block());
        } catch (BlobStorageException bse) {
            if (bse.getStatusCode() ==
                    416) {
                throw S3Exceptions.fromStatusCode(416);
            }
            throw translate(bse, container, key, request.versionId());
        }
        var headers = download.getDeserializedHeaders();
        var blobStream = new ByteBufferFluxInputStream(download.getValue());
        if (versioning && isDeleteMarker(headers.getMetadata())) {
            blobStream.close();
            if (request.versionId() != null) {
                throw deleteMarkerNamed(request.versionId());
            }
            throw S3Exceptions.noSuchKeyDeleteMarker(container, key,
                    reportedVersionId(headers.getVersionId(),
                            headers.getMetadata()),
                    "current version is a delete marker");
        }
        // What Azure sends is what the range covers; the blob's own size
        // follows the slash of a Content-Range, which a read of the whole
        // blob does not have.
        long contentLength = requireNonNull(headers.getContentLength());
        long blobSize = contentLength;
        String azureContentRange = headers.getContentRange();
        if (azureContentRange != null &&
                azureContentRange.lastIndexOf('/') >= 0) {
            blobSize = Long.parseLong(azureContentRange.substring(
                    azureContentRange.lastIndexOf('/') + 1));
        }
        // Get Blob answers with the access tier, as Azure and Azurite both
        // send it, but the SDK's model of its headers leaves it out, so it
        // is read from the headers as sent.  Only from a server that leaves
        // it out too is the tier asked for, so that GET reports
        // x-amz-storage-class as HEAD does.
        AccessTier accessTier = null;
        String tierHeader = download.getHeaders().getValue(ACCESS_TIER_HEADER);
        if (tierHeader != null) {
            accessTier = AccessTier.fromString(tierHeader);
        } else {
            try {
                accessTier = client.getProperties().getAccessTier();
            } catch (BlobStorageException bse) {
                blobStream.close();
                throw translate(bse, container, key, request.versionId());
            }
        }
        @SuppressWarnings("deprecation")
        var builder = GetObjectResponse.builder()
                .metadata(reportedMetadata(headers.getMetadata()))
                .serverSideEncryption(
                        reportedSse(headers.isServerEncrypted()))
                .versionId(versioning ? reportedVersionId(
                        headers.getVersionId(), headers.getMetadata()) :
                        headers.getVersionId())
                .cacheControl(headers.getCacheControl())
                .contentDisposition(headers.getContentDisposition())
                .contentEncoding(headers.getContentEncoding())
                .contentLanguage(headers.getContentLanguage())
                .contentLength(contentLength)
                .contentType(headers.getContentType())
                .eTag(reportETag(headers.getETag()))
                .lastModified(headers.getLastModified() == null ? null :
                        headers.getLastModified().toInstant())
                .storageClass(fromAccessTier(accessTier).toString());
        if (azureRange != null) {
            builder.contentRange(
                    "bytes " + azureRange.getOffset() +
                    "-" + (azureRange.getOffset() + contentLength - 1) +
                    "/" + blobSize);
        }
        return SdkResponses.getResponse(builder.build(), blobStream);
    }

    @Override
    public boolean supportsServerSideEncryption() {
        // Azure Blob encrypts at rest with service-managed keys and reports
        // the fact on every response, which reportedSse relays as SSE-S3
        // (AES256). SSE-C and SSE-KMS are refused (see refuseUnsupportedSse)
        // rather than silently accepted.
        return true;
    }

    @Override
    public boolean supportsVersioning() {
        return versioning;
    }

    /**
     * Reports the container's versioning as a caller last configured it:
     * Enabled or Suspended, or no status for a container nobody has
     * configured, as S3 reports a bucket that was never versioned.  The
     * account keeps versions regardless; a container without a status
     * writes null versions that replace each other and deletes for good, so
     * it behaves as an unversioned bucket.
     */
    @Override
    public GetBucketVersioningResponse getBucketVersioning(
            GetBucketVersioningRequest request) {
        return GetBucketVersioningResponse.builder()
                .status(effectiveStatus(containerMetadata(request.bucket())))
                .build();
    }

    /**
     * Enables or suspends versioning on one container.  Azure versions every
     * write on the account whatever is asked, so neither changes what Azure
     * keeps; Suspended is recorded on the container ({@link
     * #VERSIONING_STATUS_KEY}) and changes what the store makes of the
     * versions it writes there: each write replaces the null version rather
     * than adding one (see {@link #replaceNullVersion}).
     *
     * <p>Azure replaces a container's metadata whole and conditions the
     * replacement on no ETag, so the entry is merged into what the container
     * already holds, and a write of the container's metadata by something
     * else between the read and the write here is lost.  S3Proxy writes no
     * other container metadata.
     */
    @Override
    public PutBucketVersioningResponse putBucketVersioning(
            PutBucketVersioningRequest request) {
        String container = request.bucket();
        var configuration = request.versioningConfiguration();
        var metadata = containerMetadata(container);
        if (configuration == null || configuration.status() == null) {
            return PutBucketVersioningResponse.builder().build();
        }
        var updated = withVersioningStatus(metadata, configuration.status());
        if (updated != null) {
            try {
                blobServiceClient.getBlobContainerClient(container)
                        .setMetadata(updated);
            } catch (BlobStorageException bse) {
                throw translate(bse, container, /*key=*/ null);
            }
        }
        return PutBucketVersioningResponse.builder().build();
    }

    /**
     * A container's metadata, which also refuses a versioning request for a
     * container that does not exist: a store that reports {@link
     * #supportsVersioning} is trusted by the frontend to answer NoSuchBucket
     * itself.
     */
    private Map<String, String> containerMetadata(String container) {
        try {
            var metadata = blobServiceClient.getBlobContainerClient(container)
                    .getProperties().getMetadata();
            return metadata == null ? Map.of() : metadata;
        } catch (BlobStorageException bse) {
            throw translate(bse, container, /*key=*/ null);
        }
    }

    /**
     * The S3 versioning state a container's metadata records, null for a
     * container never configured.
     */
    static @Nullable BucketVersioningStatus versioningStatus(
            Map<String, String> containerMetadata) {
        for (var entry : containerMetadata.entrySet()) {
            if (!entry.getKey().equalsIgnoreCase(VERSIONING_STATUS_KEY)) {
                continue;
            }
            for (var status : List.of(BucketVersioningStatus.ENABLED,
                    BucketVersioningStatus.SUSPENDED)) {
                if (status.toString().equalsIgnoreCase(entry.getValue())) {
                    return status;
                }
            }
        }
        return null;
    }

    /**
     * A container's metadata recording {@code status}, keeping every other
     * entry, or null when it already records it.  A container never
     * configured carries no entry, and S3 offers no way back to that state.
     */
    static @Nullable Map<String, String> withVersioningStatus(
            Map<String, String> containerMetadata,
            BucketVersioningStatus status) {
        var updated = new LinkedHashMap<String, String>(containerMetadata);
        updated.keySet().removeIf(
                key -> key.equalsIgnoreCase(VERSIONING_STATUS_KEY));
        updated.put(VERSIONING_STATUS_KEY, status.toString());
        return updated.equals(containerMetadata) ? null : updated;
    }

    /**
     * The container's versioning status, null when never configured.  Asked
     * of the container on every write rather than cached, so that every
     * proxy instance in front of it agrees the moment one changes it; that
     * costs one request per write on a versioned store.
     *
     * <p>A credential refused the container's properties -- a container
     * service SAS, or an account SAS without resource type c -- is refused
     * the write too, as AccessDenied naming what it lacks.  It cannot tell
     * whether someone else, with a broader credential, has configured the
     * container, and guessing wrong would either leave a version S3 would
     * have replaced or replace one S3 would have kept, silently.
     */
    private @Nullable BucketVersioningStatus containerVersioning(
            String container) {
        Map<String, String> metadata;
        try {
            metadata = blobServiceClient.getBlobContainerClient(container)
                    .getProperties().getMetadata();
        } catch (BlobStorageException bse) {
            if (bse.getStatusCode() == 403 || bse.getStatusCode() == 401) {
                throw S3Exceptions.accessDenied(("s3proxy.azureblob." +
                        "versioning is on, so a write reads the properties" +
                        " of container %s to learn its versioning status," +
                        " and Azure refused them (%s).  Grant" +
                        " Microsoft.Storage/storageAccounts/blobServices/" +
                        "containers/read, or use an account SAS with" +
                        " resource type c; a container service SAS cannot" +
                        " read container properties.").formatted(container,
                        bse.getErrorCode()), bse);
            }
            throw translate(bse, container, /*key=*/ null);
        }
        return effectiveStatus(metadata == null ? Map.of() : metadata);
    }

    /**
     * The status a container answers as: what its metadata records, and
     * for one nobody has configured, Enabled unless {@link #perBucket}.
     */
    private @Nullable BucketVersioningStatus effectiveStatus(
            Map<String, String> containerMetadata) {
        return effectiveStatus(containerMetadata, perBucket);
    }

    static @Nullable BucketVersioningStatus effectiveStatus(
            Map<String, String> containerMetadata,
            boolean perBucket) {
        var status = versioningStatus(containerMetadata);
        return status == null && !perBucket ?
                BucketVersioningStatus.ENABLED : status;
    }

    /**
     * Lists a container's object versions.  Azure returns a row per version
     * when asked to retrieve them, each carrying its own version id and its
     * metadata, which map onto S3's Version entries -- or DeleteMarker
     * entries, for the empty blobs a versioned delete writes in their place.
     *
     * <p>Paging uses S3's own (key, version-id) markers rather than Azure's
     * continuation token: the listing restarts from the key marker, which
     * Azure's startFrom includes, and drops what the client has already
     * seen.  Azure lists a key's versions oldest first where S3 lists them
     * newest first, so a key is read to its end before any of it is
     * reported, and a page that ends inside a key -- even one whose versions
     * straddle Azure pages -- resumes inside it.
     */
    @Override
    public ListObjectVersionsResponse listVersions(
            ListObjectVersionsRequest request) {
        String container = request.bucket();
        var client = blobServiceClient.getBlobContainerClient(container);
        int maxKeys = request.maxKeys() == null ? 1000 : request.maxKeys();
        var options = new ListBlobsOptions()
                .setPrefix(request.prefix())
                .setStartFrom(request.keyMarker())
                .setMaxResultsPerPage(
                        Math.max(1, Math.min(maxKeys + 1, 5000)))
                .setDetails(new BlobListDetails()
                        .setRetrieveVersions(true)
                        .setRetrieveMetadata(true));
        try {
            return versionsPage(Iterators.filter(rows(client.listBlobsByHierarchy(
                    request.delimiter(), options, /*timeout=*/ null)),
                    blob -> !isMultipartStub(blob)),
                    request.keyMarker(), request.versionIdMarker(), maxKeys);
        } catch (BlobStorageException bse) {
            throw translate(bse, container, /*key=*/ null);
        }
    }

    /**
     * Maps Azure's version rows, in the order Azure lists them, onto one page
     * of a ListObjectVersions response: each key's versions newest first, at
     * most {@code maxKeys} entries, after the (key, version-id) marker.  The
     * marker's key is listed again by startFrom; its versions up to and
     * including the marker's are dropped, or all of them when the marker
     * names no version, as S3 does.  The latest version is the one
     * {@link #latestVersion} picks.  Rows tagged as delete markers are
     * reported as DeleteMarker entries.
     */
    ListObjectVersionsResponse versionsPage(Iterator<BlobItem> rows,
            @Nullable String keyMarker, @Nullable String versionIdMarker,
            int maxKeys) {
        var entries = new ArrayList<ObjectVersion>();
        var markers = new ArrayList<DeleteMarkerEntry>();
        var prefixes = ImmutableList.<CommonPrefix>builder();
        PeekingIterator<BlobItem> it = Iterators.peekingIterator(rows);
        String lastKey = null;
        String lastVersionId = null;
        boolean truncated = false;
        int count = 0;
        rows:
        while (it.hasNext()) {
            BlobItem first = it.next();
            String name = first.getName();
            if (Boolean.TRUE.equals(first.isPrefix())) {
                if (isMultipartInternal(name, /*prefix=*/ true)) {
                    continue;
                }
                if (keyMarker != null && name.compareTo(keyMarker) <= 0) {
                    continue;
                }
                if (count == maxKeys) {
                    truncated = true;
                    break;
                }
                prefixes.add(SdkResponses.commonPrefix(name));
                ++count;
                lastKey = name;
                lastVersionId = null;
                continue;
            }
            // A key has as many versions as it was written times, whatever
            // maxKeys is.  The page reports the newest of those past the
            // marker, which Azure lists last, so it holds no more of them
            // than it has room for, one to tell that more follow, and one
            // for the null version a later one replaces.
            boolean beforeMarker = keyMarker != null &&
                    name.compareTo(keyMarker) < 0;
            // the store's own record of an upload is no object
            boolean internal = isMultipartInternal(name, /*prefix=*/ false);
            // A page resuming after the null version drops it and every
            // version newer, but which version is the null one is known
            // only once the key's rows have ended, so the rows before each
            // one that could be are set aside as it is met.
            boolean afterNull = name.equals(keyMarker) &&
                    NULL_VERSION_ID.equals(versionIdMarker);
            int room = maxKeys - count;
            var versions = new ArrayDeque<VersionRow>();
            ArrayDeque<VersionRow> beforeNull = null;
            BlobItem latest = null;
            BlobItem nullVersion = null;
            for (BlobItem version = first; version != null;
                    version = nextVersion(it, name)) {
                if (beforeMarker || internal ||
                        isDeletedStubVersion(name, version)) {
                    continue;
                }
                latest = latestVersion(latest, version);
                if (replacesNullVersion(nullVersion, version)) {
                    // A null version a later one replaced, which S3 no
                    // longer has; see replaceNullVersion.
                    versions.removeIf(row ->
                            row.versionId().equals(NULL_VERSION_ID));
                    nullVersion = version;
                    if (afterNull) {
                        beforeNull = new ArrayDeque<>(versions);
                    }
                } else if (isNullVersionTagged(version.getMetadata())) {
                    continue;
                }
                String vid = version == nullVersion ? NULL_VERSION_ID :
                        requireNonNull(version.getVersionId());
                if (name.equals(keyMarker) && !afterNull &&
                        (versionIdMarker == null ||
                        listingOrder(version).compareTo(versionIdMarker) >=
                                0)) {
                    continue;
                }
                versions.addFirst(versionRow(version, vid));
                if (versions.size() > room + 2) {
                    versions.removeLast();
                }
            }
            String latestId = latest == null ? null :
                    latest == nullVersion ? NULL_VERSION_ID :
                    versionId(latest);
            for (var version : beforeNull != null ? beforeNull : versions) {
                String vid = version.versionId();
                if (count == maxKeys) {
                    truncated = true;
                    break rows;
                }
                if (version.deleteMarker()) {
                    markers.add(DeleteMarkerEntry.builder()
                            .key(name)
                            .versionId(vid)
                            .isLatest(vid.equals(latestId))
                            .lastModified(version.lastModified())
                            .build());
                } else {
                    entries.add(objectVersion(name, version,
                            vid.equals(latestId)));
                }
                ++count;
                lastKey = name;
                lastVersionId = vid;
            }
        }

        var builder = ListObjectVersionsResponse.builder()
                .versions(entries)
                .deleteMarkers(markers)
                .commonPrefixes(prefixes.build())
                .isTruncated(truncated);
        if (truncated) {
            // A page with room for nothing resumes where it was asked to.
            builder.nextKeyMarker(lastKey != null ? lastKey : keyMarker)
                    .nextVersionIdMarker(lastKey != null ? lastVersionId :
                            versionIdMarker);
        }
        return builder.build();
    }

    /**
     * Whether {@code version}, the next of a key's rows in the order Azure
     * lists them, is S3's null version in place of {@code nullVersion}, the
     * one before it or null: as {@link #nullVersion} picks it, the base blob
     * with no version id, or else the newest tagged version.
     */
    private static boolean replacesNullVersion(@Nullable BlobItem nullVersion,
            BlobItem version) {
        if (version.getVersionId() == null) {
            return true;
        }
        return isNullVersionTagged(version.getMetadata()) &&
                (nullVersion == null || (nullVersion.getVersionId() != null &&
                version.getVersionId().compareTo(
                        nullVersion.getVersionId()) > 0));
    }

    /** The id S3 knows a version by: Azure's, or "null" where it has none. */
    private static String versionId(BlobItem version) {
        return version.getVersionId() != null ?
                version.getVersionId() : NULL_VERSION_ID;
    }

    /**
     * Where a version sits in S3's newest-first order of one key, for paging
     * by version-id marker: Azure version ids are UTC timestamps that sort
     * as strings.  The marker "null" no longer says where -- a null version
     * written while Suspended can be older than versions written after
     * versioning was enabled again -- so it is resolved to the version it
     * names before it is compared.
     */
    private static String listingOrder(BlobItem version) {
        return version.getVersionId() != null ? version.getVersionId() :
                NEWEST_ORDER;
    }

    /**
     * Which of a key's versions, in the order Azure lists them, is S3's null
     * version, or null when it has none: the base blob while it carries no
     * version id -- written before the account was versioned -- or else the
     * newest version written while its container was Suspended.  A suspended
     * write removes the null version it replaces only once it has landed, so
     * for a moment, or for good when that removal fails, a key can hold more
     * than one tagged version; only the newest stands for the null version.
     */
    static @Nullable BlobItem nullVersion(Iterable<BlobItem> versions) {
        BlobItem tagged = null;
        for (var version : versions) {
            if (version.getVersionId() == null) {
                return version;
            }
            if (isNullVersionTagged(version.getMetadata()) &&
                    (tagged == null || version.getVersionId().compareTo(
                            tagged.getVersionId()) > 0)) {
                tagged = version;
            }
        }
        return tagged;
    }

    /**
     * The next row of a listing when it is another version of the key
     * {@code name}, which it is then taken from, or null when the key's rows
     * have ended.  A key's versions can fill any number of Azure's pages, so
     * the listings take them one at a time rather than gather them.
     */
    private static @Nullable BlobItem nextVersion(
            PeekingIterator<BlobItem> rows, String name) {
        if (!rows.hasNext() || Boolean.TRUE.equals(rows.peek().isPrefix()) ||
                !rows.peek().getName().equals(name)) {
            return null;
        }
        return rows.next();
    }

    /**
     * The version of a key that S3 calls latest, from its rows in the order
     * Azure lists them (oldest first): the one Azure flags current or,
     * failing that, the one with no version id -- a blob written while the
     * account was unversioned, which Azure lists last and leaves unflagged
     * though a plain read serves it -- or, failing both, the newest: a key
     * whose current version was deleted by id has none flagged, and S3
     * promotes the newest remaining one, as reads of the key do here.
     *
     * <p>The rows are taken one at a time: {@code latest} is the answer for
     * those before {@code next}, or null when it is the key's first.
     */
    static BlobItem latestVersion(@Nullable BlobItem latest, BlobItem next) {
        if (latest == null) {
            return next;
        }
        if (Boolean.TRUE.equals(latest.isCurrentVersion())) {
            return latest;
        }
        if (Boolean.TRUE.equals(next.isCurrentVersion())) {
            return next;
        }
        return latest.getVersionId() == null ? latest : next;
    }

    /**
     * When a version was written.  Azure's version id is that moment to a
     * tenth of a microsecond, where the Last-Modified it lists is whole
     * seconds; a PUT and the delete marker after it commonly share a second,
     * and the frontend, which interleaves versions and markers by this time,
     * would then put the older version first.  A version never changes once
     * written, so its id's time is its last modification.  The version
     * written while unversioned has no id and keeps its Last-Modified.
     */
    static @Nullable Instant versionTime(BlobItem version) {
        if (version.getVersionId() != null) {
            try {
                return Instant.parse(version.getVersionId());
            } catch (java.time.format.DateTimeParseException dtpe) {
                // Not a timestamp, as Azurite's ids may not be: fall back.
            }
        }
        var modified = version.getProperties().getLastModified();
        return modified == null ? null : modified.toInstant();
    }

    /**
     * What a version listing reports of one version.  A row as Azure lists
     * it, with all its properties, is several times the size, and a page
     * holds as many of a key's versions as it has room to report, while it
     * reads the rest of them.
     */
    private record VersionRow(String versionId, boolean deleteMarker,
            @Nullable Instant lastModified, String eTag, @Nullable Long size,
            @Nullable AccessTier accessTier) {
    }

    private static VersionRow versionRow(BlobItem blob, String versionId) {
        var properties = blob.getProperties();
        return new VersionRow(versionId, isDeleteMarker(blob.getMetadata()),
                versionTime(blob), properties.getETag(),
                properties.getContentLength(), properties.getAccessTier());
    }

    private ObjectVersion objectVersion(String name, VersionRow version,
            boolean latest) {
        return ObjectVersion.builder()
                .key(name)
                .versionId(version.versionId())
                .isLatest(latest)
                .lastModified(version.lastModified())
                .eTag(reportETag(version.eTag()))
                .size(version.size())
                .storageClass(fromAccessTier(
                        version.accessTier()).toString())
                .build();
    }

    /**
     * Refuse the SSE modes Azure Blob cannot honor: customer-provided keys
     * (we do not encrypt with the caller's key) and KMS in any variant,
     * aws:kms:dsse included. Refusing beats silently storing data the
     * requested key never protected.
     */
    private static void refuseUnsupportedSse(@Nullable String algorithm,
            @Nullable String kmsKeyId, @Nullable String customerAlgorithm,
            @Nullable String customerKey, @Nullable String customerKeyMD5) {
        if (customerAlgorithm != null || customerKey != null ||
                customerKeyMD5 != null || kmsKeyId != null ||
                (algorithm != null && !"AES256".equals(algorithm))) {
            // NotImplemented by name: a bare 501 reached the client with
            // no body, which it reports as an unknown error.
            throw S3Exceptions.notImplemented("This backend supports only" +
                    " server-side encryption with Amazon S3 managed keys" +
                    " (AES256).");
        }
    }

    /**
     * Refuse the customer-key triple on an upload's later requests -- a
     * part, a part copy, the completion.  Uploads on this store never rest
     * under a customer key, their creation refuses one, so any key a later
     * request presents is not applicable, as S3 answers.
     */
    private static void refuseUploadCustomerKey(
            @Nullable String customerAlgorithm, @Nullable String customerKey,
            @Nullable String customerKeyMD5) {
        if (customerAlgorithm != null || customerKey != null ||
                customerKeyMD5 != null) {
            throw S3Exceptions.invalidRequest("The encryption parameters" +
                    " are not applicable to this upload.");
        }
    }

    /**
     * The encryption a response reports the blob resting under: only when
     * Azure answers that the service encrypted the data does the response
     * earn the SSE-S3 (AES256) report.  Blobs from accounts that predate
     * service encryption can answer false.
     */
    private static @Nullable ServerSideEncryption reportedSse(
            @Nullable Boolean serverEncrypted) {
        return Boolean.TRUE.equals(serverEncrypted) ?
                ServerSideEncryption.AES256 : null;
    }

    /**
     * Translate a failure from a write that carried an If-Match.  Azure
     * refuses the write whether the ETag differed or the blob was not there
     * to carry one, where S3 tells those apart: a condition that failed
     * against nothing to have matched, 412 against 404.  So look once more
     * to see which happened.  Only a refusal pays for the second look, and
     * the condition itself is still judged where the write happens.
     */
    private RuntimeException translateWrite(BlobStorageException bse,
            String container, String key, @Nullable String ifMatch) {
        if (ifMatch != null &&
                BlobErrorCode.CONDITION_NOT_MET.equals(bse.getErrorCode()) &&
                !blobExists(container, key)) {
            return S3Exceptions.noSuchKey(container, key, "", bse);
        }
        return translate(bse, container, key);
    }

    /**
     * The service judges every condition as it writes, as access conditions on the blob's ETag.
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
        checkNotReserved(key);
        refuseUnsupportedSse(request.serverSideEncryptionAsString(),
                request.ssekmsKeyId(), request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        var client = blobServiceClient.getBlobContainerClient(container)
                .getBlobClient(key)
                .getBlockBlobClient();
        try (var is = payload) {
            // TODO: Expires?
            var blobHttpHeaders = new BlobHttpHeaders();
            blobHttpHeaders.setCacheControl(request.cacheControl());
            blobHttpHeaders.setContentDisposition(
                    request.contentDisposition());
            blobHttpHeaders.setContentEncoding(request.contentEncoding());
            blobHttpHeaders.setContentLanguage(request.contentLanguage());
            var hash = request.contentMD5();
            blobHttpHeaders.setContentMd5(hash != null ?
                    Base64.getDecoder().decode(hash) : null);
            blobHttpHeaders.setContentType(request.contentType());

            NullVersionWrite pending = nullVersionWrite(container, client);
            var metadata = withNullVersionTag(
                    withoutReservedMetadata(request.metadata()),
                    pending != null);

            AccessTier tier = null;
            if (request.storageClass() != null &&
                    request.storageClass() != StorageClass.STANDARD) {
                tier = toAccessTier(request.storageClass());
            }

            BlobRequestConditions requestConditions = writeConditions(
                    client, request.ifMatch(), request.ifNoneMatch());

            Long contentLength = request.contentLength();
            if (contentLength != null && contentLength >= 0) {
                // Stream the payload to the service as a single Put Blob in
                // bounded-size chunks instead of buffering the entire object
                // in memory.  getBlobOutputStream routes through the SDK's
                // buffered upload path, which accumulates the whole payload
                // (up to the 256 MiB single-upload threshold) on the heap and
                // exhausts it under concurrent large uploads.
                var uploadOptions = new BlockBlobSimpleUploadOptions(
                        chunkedByteBufferFlux(is, contentLength), contentLength)
                        .setHeaders(blobHttpHeaders)
                        .setMetadata(metadata)
                        .setTier(tier)
                        .setRequestConditions(requestConditions);
                var uploaded = client.uploadWithResponse(uploadOptions,
                        /*timeout=*/ null, /*context=*/ null).getValue();
                if (pending != null) {
                    replaceNullVersion(client, uploaded.getVersionId(),
                            pending);
                }
                return SdkResponses.putResponse(reportETag(
                        uploaded.getETag()))
                        .toBuilder()
                        .serverSideEncryption(
                                reportedSse(uploaded.isServerEncrypted()))
                        .versionId(writtenVersionId(
                                uploaded.getVersionId(), pending))
                        .build();
            }

            // Content-Length is unknown, so fall back to the output stream,
            // which the SDK buffers before committing.
            var azureOptions = new BlockBlobOutputStreamOptions();
            azureOptions.setMetadata(metadata);
            azureOptions.setHeaders(blobHttpHeaders);
            if (tier != null) {
                azureOptions.setTier(tier);
            }
            if (requestConditions != null) {
                azureOptions.setRequestConditions(requestConditions);
            }
            try (var os = client.getBlobOutputStream(
                    azureOptions, /*context=*/ null)) {
                is.transferTo(os);
            }

            // TODO: racy
            var properties = blobServiceClient
                    .getBlobContainerClient(container)
                    .getBlobClient(key)
                    .getProperties();
            if (pending != null) {
                replaceNullVersion(client, properties.getVersionId(),
                        pending);
            }
            return SdkResponses.putResponse(reportETag(
                    properties.getETag()))
                    .toBuilder()
                    .serverSideEncryption(
                            reportedSse(properties.isServerEncrypted()))
                    .versionId(writtenVersionId(properties.getVersionId(),
                            pending))
                    .build();
        } catch (BlobStorageException bse) {
            throw translateWrite(bse, container, key, request.ifMatch());
        } catch (IOException ioe) {
            if (ioe.getCause() instanceof BlobStorageException bse) {
                throw translateWrite(bse, container, key, request.ifMatch());
            }
            throw new RuntimeException(ioe);
        }
    }

    /**
     * Read {@code contentLength} bytes from {@code is} as a Flux of
     * bounded-size {@link ByteBuffer}s so that the Azure SDK streams the
     * payload to the service instead of buffering it entirely in memory.
     * The stream is closed by the caller via try-with-resources.
     *
     * Chunks after the first are demanded from the SDK's netty event loop,
     * where Reactor forbids blocking.  Reading {@code is} is always
     * blocking, and when the source is another Azure blob (UploadPartCopy)
     * its read() even calls block() internally, so emit from a scheduler
     * that permits blocking; subscribeOn also forwards downstream requests
     * onto that scheduler.  It is {@link #UPLOAD_SCHEDULER} rather than a
     * shared one because the read waits on the client.
     *
     * The chunk size alone does not bound heap use: reactor-netty demands
     * reactor.netty.send.maxPrefetchSize chunks, 128 by default, before it
     * writes any of them, so one upload holds 128 at once whenever the
     * caller outruns the socket.  At 4 MiB that was 512 MiB per concurrent
     * upload, and exhausting the heap mid-request surfaced as a stalled
     * connection and a write timeout rather than as an OutOfMemoryError.
     * The whole Flux is a single Put Blob or Put Block request whatever the
     * chunk size, so this is streaming granularity only and shrinking it
     * costs no extra round trips.
     */
    private static Flux<ByteBuffer> chunkedByteBufferFlux(InputStream is,
            long contentLength) {
        final int maxChunkSize = 256 * 1024;
        return Flux.<ByteBuffer, Long>generate(
            () -> 0L,
            (position, sink) -> {
                try {
                    if (position >= contentLength) {
                        sink.complete();
                        return position;
                    }
                    int chunkSize = (int) Math.min(maxChunkSize,
                            contentLength - position);
                    ByteBuffer buffer = ByteBuffer.allocate(chunkSize);
                    byte[] array = buffer.array();
                    int totalRead = 0;
                    while (totalRead < chunkSize) {
                        int read = is.read(array, totalRead,
                                chunkSize - totalRead);
                        if (read == -1) {
                            if (position + totalRead < contentLength) {
                                sink.error(new IOException(
                                    "Stream ended at %d bytes, expected %d".formatted(
                                        position + totalRead, contentLength)));
                                return position + totalRead;
                            }
                            break;
                        }
                        totalRead += read;
                    }
                    if (totalRead == 0) {
                        sink.error(new IOException(
                            "Stream ended at %d bytes, expected %d".formatted(
                                    position, contentLength)));
                        return position;
                    }
                    buffer.position(totalRead);
                    buffer.flip();
                    sink.next(buffer.asReadOnlyBuffer());
                    long nextPosition = position + totalRead;
                    if (nextPosition >= contentLength) {
                        sink.complete();
                    }
                    return nextPosition;
                } catch (IOException e) {
                    sink.error(e);
                    return position;
                }
            },
            position -> {
                // Stream is closed by try-with-resources
            }
        ).subscribeOn(UPLOAD_SCHEDULER);
    }

    /**
     * Appends a SAS token to a source blob URL.  A version client's URL
     * already carries a {@code ?versionid=} query, so the token must join
     * with {@code &}; a bare {@code ?} would double it and Azure answers
     * CannotVerifyCopySource.
     */
    static String sasSourceUrl(String url, String token) {
        return url + (url.contains("?") ? "&" : "?") + token;
    }

    /**
     * Azure's refusal of a copy without its error document, which is the
     * exception's message.  A copy names its source by
     * {@link #signedSourceUrl} in a header, and the document for a header
     * Azure rejects quotes the header, signature and all: a source key of
     * some 230 characters outside ASCII is enough, percent-encoded past the
     * 2 KiB a copy source may have.  An error {@link #translate} leaves as
     * it came is logged with its message, so only the status and the error
     * code, which are all that translate reads, travel on, whether as the
     * error itself or as the cause of its translation.
     */
    private static BlobStorageException withoutErrorDocument(
            BlobStorageException bse) {
        var code = bse.getErrorCode();
        return new BlobStorageException("Status code " + bse.getStatusCode() +
                (code == null ? "" : ", " + code), bse.getResponse(),
                /*value=*/ null);
    }

    @Override
    public CopyObjectResponse copyBlob(CopyObjectRequest request) {
        checkNotReserved(request.destinationKey());
        refuseUnsupportedSse(request.serverSideEncryptionAsString(),
                request.ssekmsKeyId(), request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        // The source never rests under a customer key on this store, so a
        // copy-source triple is judged against none, as S3 does.
        CustomerKeys.enforce(/*storedKeyMD5=*/ null,
                request.copySourceSSECustomerAlgorithm(),
                request.copySourceSSECustomerKey(),
                request.copySourceSSECustomerKeyMD5());
        String fromContainer = request.sourceBucket();
        String fromName = request.sourceKey();
        boolean replace =
                request.metadataDirective() == MetadataDirective.REPLACE;
        if (request.acl() == ObjectCannedACL.PUBLIC_READ) {
            // Matches setBlobAccess: Azure grants read at the container, so a
            // public copy is refused rather than silently made private.
            throw new UnsupportedOperationException("unsupported in Azure");
        }
        var fromClient = blobServiceClient
                .getBlobContainerClient(fromContainer)
                .getBlobClient(fromName);
        if (request.sourceVersionId() != null) {
            // Copy from the named source version: the version client's URL
            // carries the versionId query the service copies that version by.
            fromClient = versionClient(fromClient, fromContainer, fromName,
                    request.sourceVersionId());
        }
        CopySource source = copySource(fromClient, fromContainer, fromName,
                request.sourceVersionId());
        fromClient = source.client();
        var sourceUrl = signedSourceUrl(fromClient);
        var azureOptions = new BlobUploadFromUrlOptions(sourceUrl);
        var client = blobServiceClient
                .getBlobContainerClient(request.destinationBucket())
                .getBlobClient(request.destinationKey())
                .getBlockBlobClient();

        var headers = new BlobHttpHeaders();
        if (replace) {
            var cacheControl = request.cacheControl();
            if (cacheControl != null) {
                headers.setCacheControl(cacheControl);
            }

            var contentDisposition = request.contentDisposition();
            if (contentDisposition != null) {
                headers.setContentDisposition(contentDisposition);
            }

            var contentEncoding = request.contentEncoding();
            if (contentEncoding != null) {
                headers.setContentEncoding(contentEncoding);
            }

            var contentLanguage = request.contentLanguage();
            if (contentLanguage != null) {
                headers.setContentLanguage(contentLanguage);
            }

            var contentType = request.contentType();
            if (contentType != null) {
                headers.setContentType(contentType);
            }
        }
        // A versioned copy sets its metadata in the same request rather than
        // after it: setting metadata is a write of its own, which Azure
        // versions, so following the copy with one would leave the copy an
        // extra version carrying the wrong metadata and report the id of
        // that one rather than the copy's.
        //
        // A REPLACE copy on an unversioned store does the same, for the
        // ETag's sake: setting metadata changes it, so the ETag the copy
        // reported was no longer the object's by the time the caller had
        // it, and a reader in between saw the copy under the source's
        // metadata.
        NullVersionWrite pending = nullVersionWrite(
                request.destinationBucket(), client);
        Map<String, String> copyMetadata = null;
        var context = Context.NONE;
        if (versioning || replace) {
            var sourceProperties = source.properties();
            if (sourceProperties == null) {
                try {
                    sourceProperties = fromClient.getProperties();
                } catch (BlobStorageException bse) {
                    throw translate(bse, fromContainer, fromName,
                            request.sourceVersionId());
                }
            }
            copyMetadata = copiedMetadata(sourceProperties.getMetadata(),
                    request.metadata(), replace, pending != null);
            headers = copiedHeaders(sourceProperties, headers);
            azureOptions.setCopySourceBlobProperties(false);
            context = new Context(
                    AddHeadersFromContextPolicy.AZURE_REQUEST_HTTP_HEADERS_KEY,
                    metadataHeaders(copyMetadata));
        }
        azureOptions.setHeaders(headers);

        // Enforce the x-amz-copy-source-if-* preconditions against the source
        // blob.  A failed source condition surfaces as SOURCE_CONDITION_NOT_MET
        // which translate() maps to PreconditionFailed.
        var sourceConditions = new BlobRequestConditions();
        boolean haveSourceConditions = false;
        // Undressed once here: the Put Blob From URL path below and the
        // Copy Blob fallback both hand these straight to the service.
        String ifMatch = backendCondition(request.copySourceIfMatch());
        if (ifMatch != null) {
            sourceConditions.setIfMatch(ifMatch);
            haveSourceConditions = true;
        }
        String ifNoneMatch = backendCondition(request.copySourceIfNoneMatch());
        if (ifNoneMatch != null) {
            sourceConditions.setIfNoneMatch(ifNoneMatch);
            haveSourceConditions = true;
        }
        Instant ifModifiedSince = request.copySourceIfModifiedSince();
        if (ifModifiedSince != null) {
            sourceConditions.setIfModifiedSince(
                    ifModifiedSince.atOffset(ZoneOffset.UTC));
            haveSourceConditions = true;
        }
        Instant ifUnmodifiedSince = request.copySourceIfUnmodifiedSince();
        if (ifUnmodifiedSince != null) {
            sourceConditions.setIfUnmodifiedSince(
                    ifUnmodifiedSince.atOffset(ZoneOffset.UTC));
            haveSourceConditions = true;
        }
        if (haveSourceConditions) {
            azureOptions.setSourceRequestConditions(sourceConditions);
        }
        // If-Match and If-None-Match guard the destination, judged by the
        // request that writes it, as on a put.
        BlobRequestConditions destinationConditions = writeConditions(
                client, request.ifMatch(), request.ifNoneMatch());
        if (destinationConditions != null) {
            azureOptions.setDestinationRequestConditions(
                    destinationConditions);
        }

        try {
            var response = client.uploadFromUrlWithResponse(
                    azureOptions, /*timeout=*/ null, context);

            var copied = response.getValue();
            if (pending != null) {
                replaceNullVersion(client, copied.getVersionId(), pending);
            }
            return SdkResponses.copyResponse(reportETag(copied.getETag()),
                    copied.getLastModified() == null ? null :
                            copied.getLastModified().toInstant())
                    .toBuilder()
                    .serverSideEncryption(
                            reportedSse(copied.isServerEncrypted()))
                    .versionId(writtenVersionId(copied.getVersionId(),
                            pending))
                    .copySourceVersionId(copiedVersionId(source))
                    .build();
        } catch (BlobStorageException bse) {
            var refused = withoutErrorDocument(bse);
            // The copy is a request to the destination, so a container it
            // reports missing is that one; translated like the rest, the
            // error named the source bucket, which was there.
            if (BlobErrorCode.CONTAINER_NOT_FOUND.equals(
                    refused.getErrorCode()) &&
                    !containerExists(request.destinationBucket())) {
                throw S3Exceptions.noSuchBucket(
                        request.destinationBucket(), "", refused);
            }
            if (isMissingDestination(refused, request)) {
                throw S3Exceptions.noSuchKey(request.destinationBucket(),
                        request.destinationKey(), "", refused);
            }
            if (isArchivedSource(refused, fromClient)) {
                throw S3Exceptions.invalidObjectState(refused);
            }
            if (refused.getStatusCode() != 501) {
                throw translate(refused, fromContainer, fromName,
                        request.sourceVersionId());
            }
            if (versioning) {
                // The fallback below cannot copy onto a versioned store:
                // REPLACE's content headers can only follow the copy as a
                // second write, which Azure versions, leaving a version the
                // caller never made.  Only Azurite before 3.38.0 answers 501
                // here, and the versioned Azurite lane builds one that
                // implements Put Blob From URL.
                throw new UnsupportedOperationException(
                        "copy without Put Blob From URL not supported on" +
                        " a versioned store");
            }
            // Azurite does not implement Put Blob From URL (501
            // APINotImplemented); fall back to the classic asynchronous
            // Copy Blob API, which it does implement.  Request metadata
            // replaces the source metadata as with S3's REPLACE directive,
            // but content headers can only be set after the copy.
            // TODO: remove this fallback after upgrading to Azurite 3.38.0,
            // which implements Put Blob From URL (Azure/Azurite#2749).
            try {
                var copyOptions = new BlobBeginCopyOptions(sourceUrl)
                        .setPollInterval(Duration.ofMillis(10));
                if (copyMetadata != null) {
                    // Copy Blob, like Put Blob From URL, copies the source's
                    // metadata when handed none.
                    copyOptions.setMetadata(copyMetadata);
                } else if (replace) {
                    copyOptions.setMetadata(
                            withoutReservedMetadata(request.metadata()));
                }
                if (haveSourceConditions) {
                    var copySourceConditions =
                            new BlobBeginCopySourceRequestConditions();
                    if (ifMatch != null) {
                        copySourceConditions.setIfMatch(ifMatch);
                    }
                    if (ifNoneMatch != null) {
                        copySourceConditions.setIfNoneMatch(ifNoneMatch);
                    }
                    if (ifModifiedSince != null) {
                        copySourceConditions.setIfModifiedSince(
                                ifModifiedSince.atOffset(ZoneOffset.UTC));
                    }
                    if (ifUnmodifiedSince != null) {
                        copySourceConditions.setIfUnmodifiedSince(
                                ifUnmodifiedSince.atOffset(ZoneOffset.UTC));
                    }
                    copyOptions.setSourceRequestConditions(
                            copySourceConditions);
                }
                if (destinationConditions != null) {
                    copyOptions.setDestinationRequestConditions(
                            destinationConditions);
                }
                client.beginCopy(copyOptions).waitForCompletion();
                if (replace) {
                    client.setHttpHeaders(headers);
                }
                var properties = client.getProperties();
                if (pending != null) {
                    replaceNullVersion(client, properties.getVersionId(),
                            pending);
                }
                return SdkResponses.copyResponse(
                        reportETag(properties.getETag()),
                        properties.getLastModified() == null ? null :
                                properties.getLastModified().toInstant())
                        .toBuilder()
                        .serverSideEncryption(
                                reportedSse(properties.isServerEncrypted()))
                        .versionId(writtenVersionId(properties.getVersionId(),
                                pending))
                        .build();
            } catch (BlobStorageException bse2) {
                var copyRefused = withoutErrorDocument(bse2);
                if (isMissingDestination(copyRefused, request)) {
                    throw S3Exceptions.noSuchKey(request.destinationBucket(),
                            request.destinationKey(), "", copyRefused);
                }
                throw translate(copyRefused, fromContainer, fromName,
                        request.sourceVersionId());
            }
        }
    }

    /**
     * Whether a copy failed because its source is in the Archive tier, which
     * S3 refuses as InvalidObjectState.  Put Blob From URL reports the
     * source's own 409 BlobArchived as CannotVerifyCopySource, the code it
     * gives any refusal of the source, so the source is asked.
     */
    private static boolean isArchivedSource(BlobStorageException bse,
            BlobClient fromClient) {
        if (bse.getStatusCode() != 409 ||
                !BlobErrorCode.CANNOT_VERIFY_COPY_SOURCE.equals(
                        bse.getErrorCode())) {
            return false;
        }
        try {
            var properties = fromClient.getProperties();
            return AccessTier.ARCHIVE.equals(properties.getAccessTier()) ||
                    properties.getArchiveStatus() != null;
        } catch (BlobStorageException e) {
            return false;
        }
    }

    /**
     * Whether a copy's If-Match failed for want of a destination.  Azure
     * refuses the write whether the ETag differed or nothing was there to
     * carry one, where S3 answers the second 404, as translateWrite tells
     * apart for a put.  A source condition fails under a code of its own.
     */
    private boolean isMissingDestination(BlobStorageException bse,
            CopyObjectRequest request) {
        if (request.ifMatch() == null) {
            return false;
        }
        var code = bse.getErrorCode();
        return (BlobErrorCode.CONDITION_NOT_MET.equals(code) ||
                BlobErrorCode.TARGET_CONDITION_NOT_MET.equals(code)) &&
                !blobExists(request.destinationBucket(),
                        request.destinationKey());
    }

    /**
     * Azure's Delete Blob takes an ETag condition; the size and exact-time
     * forms have no equivalent to translate onto.
     */
    @Override
    public void checkDeleteConditions(@Nullable String ifMatch,
            @Nullable Long ifMatchSize, @Nullable Instant ifMatchTime) {
        if (ifMatchSize != null || ifMatchTime != null) {
            throw S3Exceptions.notImplemented(
                    "This backend conditions a delete on the ETag alone.");
        }
    }

    @Override
    public DeleteObjectResponse removeBlob(DeleteObjectRequest request) {
        checkNotReserved(request.key());
        if (request.ifMatchSize() != null ||
                request.ifMatchLastModifiedTime() != null) {
            // Azure conditions a delete on the blob's ETag or on a time
            // range, neither of which expresses S3's size or its equality
            // on the exact time.
            throw new UnsupportedOperationException(
                    "conditional delete not supported");
        }
        // The literal "null" names the null version, which on an
        // unversioned namespace is the object itself; on a versioned one it
        // is a version like any other, and maybe not there.
        String versionId = request.versionId();
        boolean namesVersion = versionId != null &&
                (versioning || !versionId.equals(NULL_VERSION_ID));
        if (namesVersion && !versioning) {
            throw new UnsupportedOperationException(
                    "versioning not supported");
        }
        String ifMatch = backendCondition(request.ifMatch());
        if (namesVersion && ifMatch != null) {
            // S3 itself refuses If-Match on a delete naming a version, 501
            // NotImplemented whether or not the ETag matches, and honors it
            // only on a delete of the current object; refuse it the same
            // way rather than carry out a delete S3 would not.
            throw new UnsupportedOperationException(
                    "conditional delete of a version not supported");
        }
        var client = blobServiceClient.getBlobContainerClient(request.bucket())
                .getBlobClient(request.key());
        BucketVersioningStatus status = versioning && !namesVersion ?
                containerVersioning(request.bucket()) : null;
        try {
            if (namesVersion && versionId.equals(NULL_VERSION_ID)) {
                deleteNullVersion(client);
            } else if (namesVersion) {
                // A versioned delete removes the one version named -- unless
                // that is a null version named by its Azure id, which S3
                // knows only as "null" (see namesNullVersionById).  S3
                // deletes nothing for a version id the key does not have
                // and answers as though it had, so the same answer is given
                // here and the version stays.
                if (!namesNullVersionById(versionId, client
                        .getVersionClient(versionId).getProperties()
                        .getMetadata())) {
                    deleteVersion(client, versionId);
                }
            } else if (versioning && status == null) {
                // A container never configured is unversioned to S3: the
                // delete removes the object for good, with no marker.
                deleteUnversioned(client, ifMatch);
            } else if (versioning) {
                // S3 lays a delete marker over the key, even one that holds
                // nothing, and keeps every version under it.  Azure keeps no
                // markers, so one is written: an empty blob tagged as one,
                // which Azure versions over the current blob like any write.
                // While Suspended the marker is the null version, and
                // replaces the one the key had, as any suspended write does.
                NullVersionWrite pending = nullVersionWrite(status,
                        request.bucket(), client);
                var options = new BlockBlobSimpleUploadOptions(
                        new ByteArrayInputStream(new byte[0]), 0)
                        .setMetadata(withNullVersionTag(
                                Map.of(DELETE_MARKER_KEY, "true"),
                                pending != null));
                if (ifMatch != null) {
                    options.setRequestConditions(
                            new BlobRequestConditions().setIfMatch(ifMatch));
                }
                var marker = client.getBlockBlobClient().uploadWithResponse(
                        options, /*timeout=*/ null, Context.NONE).getValue();
                if (pending != null) {
                    replaceNullVersion(client, marker.getVersionId(), pending);
                }
                return DeleteObjectResponse.builder()
                        .deleteMarker(true)
                        .versionId(pending != null ? NULL_VERSION_ID :
                                marker.getVersionId())
                        .build();
            } else if (ifMatch == null) {
                client.delete();
            } else {
                // The service judges the condition as it removes the blob,
                // where the emulated form the other stores get compares
                // against a read that anyone could have overtaken.
                client.deleteWithResponse(
                        /*deleteBlobSnapshotOptions=*/ null,
                        new BlobRequestConditions().setIfMatch(ifMatch),
                        /*timeout=*/ null, Context.NONE);
            }
        } catch (BlobStorageException bse) {
            // An object already gone satisfies a delete; a bucket that is
            // not there does not, and S3 says so where answering success
            // told the caller a delete had happened in a bucket it had
            // perhaps only misspelled.  A version already gone is answered
            // as S3 answers one, echoing the id the delete named.
            if (BlobErrorCode.BLOB_NOT_FOUND.equals(bse.getErrorCode())) {
                return DeleteObjectResponse.builder()
                        .versionId(namesVersion ? versionId : null)
                        .build();
            }
            if (BlobErrorCode.CONDITION_NOT_MET.equals(bse.getErrorCode())) {
                if (!Boolean.TRUE.equals(client.exists())) {
                    // Azure judges an ETag against a blob that is not there
                    // and fails it, where a delete stays idempotent
                    // everywhere else in S3Proxy: an object already gone
                    // satisfies any condition, so a caller may retry one.
                    // Only this failing path pays for the second look.
                    return DeleteObjectResponse.builder().build();
                }
                // Named rather than left a bare 412: a batch delete reports
                // this one key at a time, where the frontend writes the
                // code the store gives it into that key's Error element.
                throw S3Exceptions.preconditionFailed(bse);
            }
            throw translate(bse, request.bucket(), request.key(), versionId);
        }
        var builder = DeleteObjectResponse.builder();
        if (namesVersion) {
            builder.versionId(versionId);
        }
        return builder.build();
    }

    /**
     * The version a read of a key's current version falls to when the key
     * has none: the newest remaining one, which S3 makes current once the
     * current version is deleted by id.  Rethrows {@code nske} when the read
     * named a version, the store is unversioned, the key's current version
     * is a delete marker, or nothing remains; a marker as the newest version
     * answers as the delete marker it is.
     */
    private String promotedVersion(NoSuchKeyException nske, String container,
            String key, @Nullable String versionId) {
        if (!versioning || versionId != null || nske.awsErrorDetails()
                .sdkHttpResponse().firstMatchingHeader("x-amz-delete-marker")
                .isPresent()) {
            throw nske;
        }
        BlobItem newest = newestVersion(blobServiceClient
                .getBlobContainerClient(container).getBlobClient(key));
        if (newest == null) {
            throw nske;
        }
        if (isDeleteMarker(newest.getMetadata())) {
            throw S3Exceptions.noSuchKeyDeleteMarker(container, key,
                    reportedVersionId(newest.getVersionId(),
                            newest.getMetadata()),
                    "current version is a delete marker");
        }
        return newest.getVersionId();
    }

    /**
     * The newest version of a blob, delete markers included, or null.
     *
     * <p>Finding it lists the container's versions, which a credential
     * allowed to read and write blobs may still be refused -- an account SAS
     * without resource type c, say.  That refusal answers 403 AccessDenied
     * naming the permission, as S3 answers a missing key to a caller that
     * may not list the bucket, rather than the 500 an untranslated Azure
     * error becomes, or a NoSuchKey that would deny a version which may be
     * there.
     */
    private static @Nullable BlobItem newestVersion(BlobClientBase base) {
        BlobItem newest = null;
        try {
            for (BlobItem blob : versions(base)) {
                if (blob.getVersionId() != null && (newest == null ||
                        blob.getVersionId().compareTo(
                                newest.getVersionId()) > 0)) {
                    newest = blob;
                }
            }
        } catch (BlobStorageException bse) {
            String container = base.getContainerName();
            if (bse.getStatusCode() == 403 || bse.getStatusCode() == 401) {
                throw S3Exceptions.accessDenied(("s3proxy.azureblob." +
                        "versioning is on, so a read, copy or If-None-Match" +
                        " write of key %s, which has no current version," +
                        " lists its versions in container %s to find the" +
                        " newest remaining one, and Azure refused the" +
                        " listing (%s).  Grant Microsoft.Storage/" +
                        "storageAccounts/blobServices/containers/blobs/read" +
                        " (Storage Blob Data Reader or above), or use a SAS" +
                        " with permission l and, for an account SAS," +
                        " resource type c.").formatted(base.getBlobName(),
                        container, bse.getErrorCode()), bse);
            }
            throw translate(bse, container, base.getBlobName());
        }
        return newest;
    }

    /**
     * S3's answer to a read naming a delete marker's version: 405, since a
     * marker stands for no object, saying which version is the marker.
     */
    private static S3Exception deleteMarkerNamed(String versionId) {
        return S3Exceptions.fromStatusCode(405, /*eTag=*/ null,
                Map.of("x-amz-delete-marker", "true",
                        "x-amz-version-id", versionId),
                /*cause=*/ null);
    }

    /**
     * The condition a write's If-None-Match: * stands for on a versioned
     * store.  A key whose current version is a delete marker holds no
     * object, so the write must succeed -- replacing that marker, under its
     * ETag -- and a key whose current version was deleted by id still holds
     * the newest remaining one, so the write must fail.
     *
     * <p>An If-Match is left to Azure to judge, unread.  On a key whose
     * current version is a delete marker Azure judges it against the empty
     * blob the marker is, whose ETag S3Proxy never reports, so it fails; the
     * refusal then looks to see whether the key holds an object, and answers
     * NoSuchKey, as S3 does, when it does not -- see translateWrite and
     * isMissingDestination.  Only a refusal pays for that look.
     */
    private @Nullable BlobRequestConditions writeConditions(
            BlobClientBase base,
            @Nullable String ifMatch, @Nullable String ifNoneMatch) {
        if (ifMatch == null && ifNoneMatch == null) {
            return null;
        }
        var conditions = new BlobRequestConditions()
                .setIfMatch(backendCondition(ifMatch))
                .setIfNoneMatch(backendCondition(ifNoneMatch));
        if (!versioning || ifMatch != null || !"*".equals(ifNoneMatch)) {
            return conditions;
        }
        try {
            var current = base.getProperties();
            if (isDeleteMarker(current.getMetadata())) {
                return new BlobRequestConditions().setIfMatch(
                        current.getETag());
            }
        } catch (BlobStorageException bse) {
            if (!BlobErrorCode.BLOB_NOT_FOUND.equals(bse.getErrorCode())) {
                throw bse;
            }
            BlobItem newest = newestVersion(base);
            if (newest != null && !isDeleteMarker(newest.getMetadata())) {
                throw S3Exceptions.fromStatusCode(412);
            }
        }
        return conditions;
    }

    /**
     * The blob a copy reads on a versioned store.  A source whose current
     * version is a delete marker holds no object, and one naming a marker
     * outright is refused as S3 refuses it; a source whose current version
     * was deleted by id is read from its newest remaining version.  An
     * unversioned store copies what it is given.  On either, a source
     * naming a multipart upload's stub holds no object: see {@link
     * #checkNotStub}.
     */
    private CopySource copySource(BlobClient source, String container,
            String key, @Nullable String versionId) {
        checkNotStub(container, key);
        if (!versioning) {
            return new CopySource(source, /*properties=*/ null);
        }
        BlobProperties properties;
        try {
            properties = source.getProperties();
        } catch (BlobStorageException bse) {
            if (versionId != null ||
                    !BlobErrorCode.BLOB_NOT_FOUND.equals(bse.getErrorCode())) {
                throw translate(bse, container, key, versionId);
            }
            String newest = promotedVersion(
                    S3Exceptions.noSuchKey(container, key, bse.getMessage()),
                    container, key, /*versionId=*/ null);
            BlobClient promoted = source.getVersionClient(newest);
            try {
                return new CopySource(promoted, promoted.getProperties());
            } catch (BlobStorageException bse2) {
                throw translate(bse2, container, key, newest);
            }
        }
        if (namesNullVersionById(versionId, properties.getMetadata())) {
            throw S3Exceptions.noSuchVersion(container, key, versionId,
                    "a null version by its Azure id");
        }
        if (isDeleteMarker(properties.getMetadata())) {
            if (versionId != null) {
                throw S3Exceptions.invalidRequest("The source of a copy " +
                        "request may not specifically refer to a delete " +
                        "marker by version id.");
            }
            throw S3Exceptions.noSuchKeyDeleteMarker(container, key,
                    reportedVersionId(properties.getVersionId(),
                            properties.getMetadata()),
                    "current version is a delete marker");
        }
        return new CopySource(source, properties);
    }

    /**
     * The blob a copy reads, and on a versioned store its properties, which
     * the copy lands with: see {@link #copiedHeaders}.
     */
    private record CopySource(BlobClient client,
            @Nullable BlobProperties properties) { }

    /**
     * The metadata a copy on a versioned store lands with: the request's
     * under REPLACE, else the source's, less the store's own entries either
     * way, so no copy carries a delete-marker tag or a multipart target
     * that a caller planted in its metadata -- nor does a copy of a null
     * version made while Enabled stay the null version -- and tagged as the
     * null version when the destination is Suspended.
     */
    static Map<String, String> copiedMetadata(
            @Nullable Map<String, String> source,
            Map<String, String> requested, boolean replace,
            boolean suspended) {
        Map<String, String> metadata = replace ? requested :
                source == null ? Map.of() : source;
        return withNullVersionTag(withoutReservedMetadata(metadata),
                suspended);
    }

    /**
     * The content headers a copy on a versioned store lands with: the
     * source's, each overridden by the one REPLACE names, as Put Blob From
     * URL merges them when it copies the source's properties itself.  A
     * versioned copy declines that, because it would copy the source's
     * metadata along with them -- the null version's tag among it -- and
     * the copy's own metadata must travel in the same request.
     */
    private static BlobHttpHeaders copiedHeaders(BlobProperties source,
            BlobHttpHeaders requested) {
        return new BlobHttpHeaders()
                .setCacheControl(requested.getCacheControl() != null ?
                        requested.getCacheControl() :
                        source.getCacheControl())
                .setContentDisposition(
                        requested.getContentDisposition() != null ?
                        requested.getContentDisposition() :
                        source.getContentDisposition())
                .setContentEncoding(requested.getContentEncoding() != null ?
                        requested.getContentEncoding() :
                        source.getContentEncoding())
                .setContentLanguage(requested.getContentLanguage() != null ?
                        requested.getContentLanguage() :
                        source.getContentLanguage())
                .setContentType(requested.getContentType() != null ?
                        requested.getContentType() : source.getContentType())
                .setContentMd5(source.getContentMd5());
    }

    /**
     * Metadata as the x-ms-meta-* request headers that carry it, for a call
     * whose options cannot: Put Blob From URL takes metadata, and the SDK's
     * options for it do not.  The client's pipeline adds headers handed to
     * it through the call's context ({@link AddHeadersFromContextPolicy})
     * before the request is signed.
     */
    static HttpHeaders metadataHeaders(Map<String, String> metadata) {
        var headers = new HttpHeaders();
        for (var entry : metadata.entrySet()) {
            headers.set(HttpHeaderName.fromString(
                    "x-ms-meta-" + entry.getKey()), entry.getValue());
        }
        return headers;
    }

    /**
     * The version a copy read, as S3 reports it in
     * x-amz-copy-source-version-id: the source's own version id, whether or
     * not the request named it, and none for the null version -- a blob
     * without a version id, or one tagged as written while Suspended -- as
     * the transient store reports none.  An unversioned store reads no
     * properties and reports none.
     */
    private static @Nullable String copiedVersionId(CopySource source) {
        BlobProperties properties = source.properties();
        return properties == null ? null : copiedVersionId(
                properties.getVersionId(), properties.getMetadata());
    }

    static @Nullable String copiedVersionId(@Nullable String versionId,
            @Nullable Map<String, String> metadata) {
        String reported = reportedVersionId(versionId, metadata);
        return reported.equals(NULL_VERSION_ID) ? null : reported;
    }

    /**
     * The client addressing one version of a blob.  "null" names S3's null
     * version: on an unversioned store the object itself, and on a versioned
     * one the version {@link #nullVersion} picks -- the base blob while it
     * carries no version id, a blob written while the account was
     * unversioned, or else the newest version written while the container
     * was Suspended, which is the current one when it was the last write and
     * is otherwise found by listing the key's versions.  A key without one
     * answers NoSuchVersion, as S3 does, rather than handing Azure a version
     * id it rejects as malformed.
     */
    private BlobClient versionClient(BlobClient base, String container,
            String key, String versionId) {
        if (!versionId.equals(NULL_VERSION_ID)) {
            return base.getVersionClient(versionId);
        }
        if (!versioning) {
            return base;
        }
        try {
            BlobProperties properties = base.getProperties();
            if (properties.getVersionId() == null) {
                return base;
            }
            if (isNullVersionTagged(properties.getMetadata())) {
                return base.getVersionClient(properties.getVersionId());
            }
        } catch (BlobStorageException bse) {
            if (!BlobErrorCode.BLOB_NOT_FOUND.equals(bse.getErrorCode())) {
                throw translate(bse, container, key);
            }
        }
        BlobItem nullVersion;
        try {
            nullVersion = nullVersion(versions(base));
        } catch (BlobStorageException bse) {
            throw translate(bse, container, key);
        }
        if (nullVersion == null || nullVersion.getVersionId() == null) {
            throw S3Exceptions.noSuchVersion(container, key, versionId,
                    "no null version");
        }
        return base.getVersionClient(nullVersion.getVersionId());
    }

    /**
     * Removes S3's null version: the base blob while it carries no version
     * id, or else every version written while the container was Suspended
     * -- the newest of which is the null version, and any older one a null
     * version a suspended write replaced but did not get to remove.  A key
     * with no null version is left as it is and the delete still succeeds,
     * as S3 answers it.  The base blob is deleted under the ETag it was
     * checked by, so a write landing after the check is not removed in its
     * place.
     *
     * <p>Deleting the base blob of a versioned account does not discard it:
     * Azure keeps its content as a non-current version under an id of its
     * own minting, where S3 removes the null version for good.  That version
     * is found by the ETag the null version had and removed as well.  A
     * tagged null version that is current is removed as {@link
     * #deleteVersion} removes any current version, which leaves the newest
     * remaining one to be promoted.
     */
    private static void deleteNullVersion(BlobClient base) {
        BlobProperties properties = null;
        try {
            properties = base.getProperties();
        } catch (BlobStorageException bse) {
            if (!isAbsent(bse)) {
                throw bse;
            }
            if (BlobErrorCode.CONTAINER_NOT_FOUND.equals(bse.getErrorCode())) {
                return;
            }
        }
        if (properties == null || properties.getVersionId() != null) {
            for (BlobItem version : versions(base)) {
                if (version.getVersionId() != null &&
                        isNullVersionTagged(version.getMetadata())) {
                    try {
                        deleteVersion(base, version.getVersionId());
                    } catch (BlobStorageException bse) {
                        if (!isAbsent(bse)) {
                            throw bse;
                        }
                    }
                }
            }
            return;
        }
        String eTag = properties.getETag();
        try {
            base.deleteWithResponse(
                    /*deleteBlobSnapshotOptions=*/ null,
                    new BlobRequestConditions().setIfMatch(eTag),
                    /*timeout=*/ null, Context.NONE);
        } catch (BlobStorageException raced) {
            if (!BlobErrorCode.CONDITION_NOT_MET.equals(
                    raced.getErrorCode()) && !isAbsent(raced)) {
                throw raced;
            }
            return;
        }
        deleteVersionsWithETag(base, eTag, /*except=*/ null);
    }

    /**
     * Deletes a key of a container that was never configured for
     * versioning, as S3 deletes from an unversioned bucket: the current blob,
     * under {@code ifMatch} when given, and then every version Azure kept
     * of the key, none of which S3 would have.  Only non-current versions
     * are removed after the delete, so a write that lands in between
     * survives it.
     */
    private static void deleteUnversioned(BlobClient base,
            @Nullable String ifMatch) {
        try {
            base.deleteWithResponse(/*deleteBlobSnapshotOptions=*/ null,
                    ifMatch == null ? null :
                            new BlobRequestConditions().setIfMatch(ifMatch),
                    /*timeout=*/ null, Context.NONE);
        } catch (BlobStorageException bse) {
            if (!isAbsent(bse) ||
                    BlobErrorCode.CONTAINER_NOT_FOUND.equals(
                            bse.getErrorCode())) {
                throw bse;
            }
        }
        for (BlobItem version : versions(base)) {
            if (version.getVersionId() != null &&
                    !Boolean.TRUE.equals(version.isCurrentVersion())) {
                try {
                    base.getVersionClient(version.getVersionId()).delete();
                } catch (BlobStorageException bse) {
                    if (!isAbsent(bse)) {
                        throw bse;
                    }
                }
            }
        }
    }

    /**
     * Removes the versions Azure minted for a base blob it versioned when
     * the base blob was deleted or overwritten -- found by the ETag the base
     * blob had, which Azure keeps on the version -- other than {@code
     * except}.
     */
    private static void deleteVersionsWithETag(BlobClientBase base,
            String eTag, @Nullable String except) {
        for (BlobItem blob : versions(base)) {
            if (blob.getVersionId() != null &&
                    !blob.getVersionId().equals(except) &&
                    eTag.equals(blob.getProperties().getETag())) {
                base.getVersionClient(blob.getVersionId()).delete();
            }
        }
    }

    /**
     * What a write about to land while its container is Suspended knows of
     * the null version it replaces, for {@link #replaceNullVersion}: the
     * ETag of the base blob when that is the null version.  Written before
     * the account was versioned, it has no id to be found by once the write
     * makes Azure version it.
     */
    record NullVersionWrite(@Nullable String legacyETag) { }

    /**
     * Null unless the write about to land on {@code base} lands as S3's null
     * version, its container being Suspended or never configured.  Costs
     * the container's properties on every write to a versioned store, and
     * the blob's on one writing null versions.
     */
    private @Nullable NullVersionWrite nullVersionWrite(String container,
            BlobClientBase base) {
        if (!versioning) {
            return null;
        }
        return nullVersionWrite(containerVersioning(container), container,
                base);
    }

    private @Nullable NullVersionWrite nullVersionWrite(
            @Nullable BucketVersioningStatus status, String container,
            BlobClientBase base) {
        if (status == BucketVersioningStatus.ENABLED) {
            return null;
        }
        try {
            BlobProperties properties = base.getProperties();
            return new NullVersionWrite(properties.getVersionId() == null ?
                    properties.getETag() : null);
        } catch (BlobStorageException bse) {
            if (!isAbsent(bse)) {
                throw translate(bse, container, base.getBlobName());
            }
            return new NullVersionWrite(/*legacyETag=*/ null);
        }
    }

    /**
     * Permanently removes the null version a suspended write replaced, once
     * the write has landed as version {@code written}: S3 keeps one null
     * version per key, where Azure has kept the one before as a version of
     * its own.
     *
     * <p>The write goes first so that a failure between the two leaves an
     * extra version rather than none: the write's own version is the newer,
     * so it is the one {@link #nullVersion} reports, and the older is hidden
     * from listings and removed by the next suspended write or by a delete
     * of the null version.  Only null versions older than {@code written}
     * are removed, so of two suspended writes racing, the later survives
     * whichever finishes first.
     *
     * <p>A failure to remove one is logged rather than failing a write that
     * has already happened: the client would retry it, adding a version of
     * its own.  A credential refused the removal -- one without
     * deleteBlobVersion, which Storage Blob Data Contributor lacks -- will be
     * refused it on every suspended overwrite, each leaving a hidden version
     * behind, so that is logged at ERROR naming the permission, at most once
     * per container per {@link #CLEANUP_REFUSAL_LOG_INTERVAL}; any other
     * failure is presumed passing and logged at WARN.
     */
    private void replaceNullVersion(BlobClientBase base,
            @Nullable String written, NullVersionWrite pending) {
        if (written == null) {
            // Azure minted no version, so the account is not versioned
            // after all, and the write replaced the base blob outright.
            return;
        }
        try {
            for (String versionId : replacedNullVersions(versions(base),
                    written, pending.legacyETag())) {
                try {
                    base.getVersionClient(versionId).delete();
                } catch (BlobStorageException bse) {
                    if (!isAbsent(bse)) {
                        throw bse;
                    }
                }
            }
        } catch (BlobStorageException bse) {
            String container = base.getContainerName();
            if (!isPermissionRefusal(bse)) {
                logger.warn("could not remove the null version that {}" +
                        " replaced in {}", base.getBlobName(), container,
                        bse);
            } else if (reportCleanupRefusal(container, Instant.now())) {
                logger.error("Azure refused ({}) to remove the null version" +
                        " that {} replaced in Suspended container {}, so" +
                        " hidden versions will accumulate there until it" +
                        " is granted Microsoft.Storage/storageAccounts/" +
                        "blobServices/containers/blobs/deleteBlobVersion/" +
                        "action (Storage Blob Data Owner or a custom role;" +
                        " SAS permission x).  Logged at most once per {}" +
                        " minutes per container.", bse.getErrorCode(),
                        base.getBlobName(), container,
                        CLEANUP_REFUSAL_LOG_INTERVAL.toMinutes(), bse);
            }
        }
    }

    /** Whether Azure refused the request for want of a permission. */
    static boolean isPermissionRefusal(BlobStorageException bse) {
        return bse.getStatusCode() == 403 || bse.getStatusCode() == 401 ||
                OPERATION_NOT_ALLOWED_ON_AUTOMATIC_SNAPSHOT.equals(
                        bse.getErrorCode());
    }

    /**
     * Whether to log, at {@code now}, that the credential cannot remove the
     * null versions suspended writes to {@code container} replace: true at
     * most once per {@link #CLEANUP_REFUSAL_LOG_INTERVAL} per container, so
     * a busy one does not log on every write.
     */
    boolean reportCleanupRefusal(String container, Instant now) {
        Instant last = cleanupRefusalsLogged.get(container);
        if (last == null) {
            return cleanupRefusalsLogged.putIfAbsent(container, now) == null;
        }
        return !now.isBefore(last.plus(CLEANUP_REFUSAL_LOG_INTERVAL)) &&
                cleanupRefusalsLogged.replace(container, last, now);
    }

    /**
     * The versions a suspended write that landed as {@code written} replaced,
     * from the key's versions as Azure lists them: those written while
     * Suspended before it, and the one Azure minted for the base blob that
     * was the null version, found by its ETag.
     */
    static List<String> replacedNullVersions(Iterable<BlobItem> versions,
            String written, @Nullable String legacyETag) {
        var replaced = new ArrayList<String>();
        for (BlobItem version : versions) {
            String versionId = version.getVersionId();
            if (versionId == null || versionId.equals(written)) {
                continue;
            }
            if ((isNullVersionTagged(version.getMetadata()) &&
                    versionId.compareTo(written) < 0) ||
                    (legacyETag != null && legacyETag.equals(
                            version.getProperties().getETag()))) {
                replaced.add(versionId);
            }
        }
        return replaced;
    }

    /**
     * Permanently removes one version.  Azure refuses to delete the current
     * ("root") version by id -- OperationNotAllowedOnRootBlob -- so when that
     * is the version named, delete the base blob first, which demotes it to a
     * non-current version, then remove it by id.  That leaves the key with
     * no current version; reads and listings then take the newest remaining
     * one as current, which is S3's promotion (see {@link #getBlob}).
     *
     * <p>The base blob is deleted only while it still is the version named:
     * a write landing between the refusal and that delete would otherwise
     * have its own fresh version demoted, leaving the key with no current
     * version.  The condition is the named version's ETag, which the base
     * blob carries for as long as that version is current; when the
     * condition fails, or the base blob is already gone, something else has
     * demoted the version and it can simply be removed.
     */
    private static void deleteVersion(BlobClient base, String versionId) {
        var version = base.getVersionClient(versionId);
        try {
            version.delete();
        } catch (BlobStorageException bse) {
            if (!OPERATION_NOT_ALLOWED_ON_ROOT_BLOB.equals(
                    bse.getErrorCode())) {
                throw bse;
            }
            String eTag = version.getProperties().getETag();
            try {
                base.deleteWithResponse(
                        /*deleteBlobSnapshotOptions=*/ null,
                        new BlobRequestConditions().setIfMatch(eTag),
                        /*timeout=*/ null, Context.NONE);
            } catch (BlobStorageException raced) {
                if (!BlobErrorCode.CONDITION_NOT_MET.equals(
                        raced.getErrorCode()) && !isAbsent(raced)) {
                    throw raced;
                }
            }
            version.delete();
        }
    }

    /**
     * Deletes the objects a batch at a time, which Azure answers in one
     * request each -- where the interface default would spend a request per
     * object.
     *
     * <p>A batch that any object refused is asked again one object at a
     * time: the batch reports a bare status per subrequest, while the single
     * delete raises the typed failure the frontend turns into that object's
     * error code.  Refusals are rare, so the second pass is too.
     */
    @Override
    public DeleteObjectsResponse removeBlobs(DeleteObjectsRequest request) {
        var objects = request.delete() == null ? List.<ObjectIdentifier>of() :
                request.delete().objects();
        if (objects.isEmpty()) {
            return DeleteObjectsResponse.builder().build();
        }
        // A batch names blobs by URL alone and cannot carry a per-object
        // versionId, nor write the delete marker a versioned delete leaves,
        // so a versioned store takes the per-object path, which routes each
        // through removeBlob and reports the markers it writes.
        if (versioning) {
            return BlobStore.super.removeBlobs(request);
        }
        // Nor can an unversioned store's batch honour an entry that names
        // a version: sent as a URL it deleted the current object, which is
        // not the version asked for.  The per-object path refuses it.
        for (ObjectIdentifier object : objects) {
            if (object.versionId() != null &&
                    !object.versionId().equals(NULL_VERSION_ID)) {
                return BlobStore.super.removeBlobs(request);
            }
            // The batch names its blobs to Azure itself and would delete a
            // stub.  removeBlob refuses it with the typed failure that
            // becomes that object's error, and deletes the others.
            if (object.key().startsWith(STUB_BLOB_PREFIX)) {
                return BlobStore.super.removeBlobs(request);
            }
        }
        var containerClient =
                blobServiceClient.getBlobContainerClient(request.bucket());
        var deleted = new ImmutableList.Builder<DeletedObject>();
        var errors = new ImmutableList.Builder<S3Error>();

        for (List<ObjectIdentifier> chunk :
                Lists.partition(objects, MAX_BATCH_DELETES)) {
            var batch = blobBatchClient.getBlobBatch();
            var responses = new ArrayList<Response<?>>(chunk.size());
            for (ObjectIdentifier object : chunk) {
                // Name the blob by its full URL rather than by container and
                // name: that overload builds the subrequest path as though
                // the account were in the hostname, which drops the account
                // segment of a path-style endpoint like Azurite's.
                responses.add(batch.deleteBlob(containerClient
                        .getBlobClient(object.key()).getBlobUrl()));
            }

            boolean refused = false;
            try {
                blobBatchClient.submitBatchWithResponse(batch,
                        /*throwOnAnyFailure=*/ false, /*timeout=*/ null,
                        Context.NONE);
                for (Response<?> response : responses) {
                    int status = response.getStatusCode();
                    // An object already gone satisfies an idempotent delete.
                    if (status / 100 != 2 && status != STATUS_NOT_FOUND) {
                        refused = true;
                        break;
                    }
                }
            } catch (BlobStorageException bse) {
                // The batch as a whole was refused, so no object was deleted.
                refused = true;
            }

            if (refused) {
                var oneByOne = BlobStore.super.removeBlobs(request.toBuilder()
                        .delete(Delete.builder().objects(chunk).build())
                        .build());
                deleted.addAll(oneByOne.deleted());
                errors.addAll(oneByOne.errors());
                continue;
            }
            for (ObjectIdentifier object : chunk) {
                deleted.add(DeletedObject.builder()
                        .key(object.key())
                        .build());
            }
        }

        return DeleteObjectsResponse.builder()
                .deleted(deleted.build())
                .errors(errors.build())
                .build();
    }

    /** Whether the failure only says the blob was not there to delete. */
    private static boolean isAbsent(BlobStorageException bse) {
        BlobErrorCode code = bse.getErrorCode();
        return BlobErrorCode.BLOB_NOT_FOUND.equals(code) ||
                BlobErrorCode.CONTAINER_NOT_FOUND.equals(code);
    }

    /** As {@link #getBlob}, for the version's properties alone. */
    @Override
    public HeadObjectResponse blobMetadata(HeadObjectRequest request) {
        checkNotStub(request.bucket(), request.key());
        try {
            return readMetadata(request, /*promoted=*/ false);
        } catch (NoSuchKeyException nske) {
            String newest = promotedVersion(nske, request.bucket(),
                    request.key(), request.versionId());
            return readMetadata(request.toBuilder().versionId(newest).build(),
                    /*promoted=*/ true);
        }
    }

    /** {@code promoted} as for {@link #readBlob}. */
    private HeadObjectResponse readMetadata(HeadObjectRequest request,
            boolean promoted) {
        String container = request.bucket();
        var client = blobServiceClient.getBlobContainerClient(container)
                .getBlobClient(request.key());
        if (request.versionId() != null) {
            client = versionClient(client, container, request.key(),
                    request.versionId());
        }
        BlobProperties properties;
        try {
            properties = client.getProperties();
        } catch (BlobStorageException bse) {
            throw translate(bse, container, request.key(),
                    request.versionId());
        }
        if (!promoted && namesNullVersionById(request.versionId(),
                properties.getMetadata())) {
            throw S3Exceptions.noSuchVersion(container, request.key(),
                    request.versionId(), "a null version by its Azure id");
        }
        if (versioning && isDeleteMarker(properties.getMetadata())) {
            if (request.versionId() != null) {
                throw deleteMarkerNamed(request.versionId());
            }
            throw S3Exceptions.noSuchKeyDeleteMarker(container, request.key(),
                    reportedVersionId(properties.getVersionId(),
                            properties.getMetadata()),
                    "current version is a delete marker");
        }
        @SuppressWarnings("deprecation")
        HeadObjectResponse head = HeadObjectResponse.builder()
                .metadata(reportedMetadata(properties.getMetadata()))
                .serverSideEncryption(
                        reportedSse(properties.isServerEncrypted()))
                .versionId(versioning ? reportedVersionId(
                        properties.getVersionId(), properties.getMetadata()) :
                        properties.getVersionId())
                .eTag(reportETag(properties.getETag()))
                .lastModified(properties.getLastModified() == null ? null :
                        properties.getLastModified().toInstant())
                .storageClass(fromAccessTier(
                        properties.getAccessTier()).toString())
                .cacheControl(properties.getCacheControl())
                .contentDisposition(properties.getContentDisposition())
                .contentEncoding(properties.getContentEncoding())
                .contentLanguage(properties.getContentLanguage())
                .contentLength(properties.getBlobSize())
                .contentType(properties.getContentType())
                .expires(properties.getExpiresOn() == null ? null :
                        properties.getExpiresOn().toInstant())
                .build();
        return head;
    }

    @Override
    public BucketCannedACL getContainerAccess(String container) {
        var client = blobServiceClient.getBlobContainerClient(container);
        try {
            var blobAccessType = client.getAccessPolicy().getBlobAccessType();
            return blobAccessType != null && blobAccessType.equals(
                    PublicAccessType.CONTAINER) ?
                    BucketCannedACL.PUBLIC_READ :
                    BucketCannedACL.PRIVATE;
        } catch (BlobStorageException bse) {
            throw translate(bse, container, /*key=*/ null);
        }
    }

    @Override
    public void setContainerAccess(String container, BucketCannedACL access) {
        if (access == BucketCannedACL.PUBLIC_READ_WRITE) {
            // Azure public access is read-only by definition; refuse rather
            // than silently granting less than the caller asked for.
            throw new UnsupportedOperationException(
                    "anonymous write access unsupported in Azure");
        }
        var client = blobServiceClient.getBlobContainerClient(container);
        var publicAccess = access == BucketCannedACL.PUBLIC_READ ?
                PublicAccessType.CONTAINER : null;
        client.setAccessPolicy(publicAccess, List.of());
    }

    /** Azure grants read to a container, not to a blob. */
    @Override
    public boolean supportsBlobAccessControls() {
        return false;
    }

    @Override
    public ObjectCannedACL getBlobAccess(String container, String key) {
        return ObjectCannedACL.PRIVATE;
    }

    /**
     * A version's access, which is the same for every blob: Azure grants
     * read at the container, so no version has an ACL of its own.  The
     * version is looked up first, so one that does not exist is
     * NoSuchVersion and a delete marker is 405, as S3 answers both.
     */
    @Override
    public ObjectCannedACL getBlobAccess(String container, String key,
            @Nullable String versionId) {
        if (!versioning) {
            return BlobStore.super.getBlobAccess(container, key, versionId);
        }
        if (versionId != null) {
            requireVersion(container, key, versionId);
        }
        return getBlobAccess(container, key);
    }

    @Override
    public void setBlobAccess(String container, String key, ObjectCannedACL access) {
        throw new UnsupportedOperationException("unsupported in Azure");
    }

    /**
     * Refused, as {@link #setBlobAccess(String, String, ObjectCannedACL)}
     * is, once the version is known to exist: a request naming a version
     * that is not there is NoSuchVersion before it is anything else.
     */
    @Override
    public void setBlobAccess(String container, String key,
            ObjectCannedACL access, @Nullable String versionId) {
        if (!versioning) {
            BlobStore.super.setBlobAccess(container, key, access, versionId);
            return;
        }
        if (versionId != null) {
            requireVersion(container, key, versionId);
        }
        setBlobAccess(container, key, access);
    }

    /**
     * Throws unless {@code versionId} names a version of the key that holds
     * an object: NoSuchVersion when the key has no such version, 405 when
     * it is a delete marker.
     */
    private void requireVersion(String container, String key,
            String versionId) {
        var base = blobServiceClient.getBlobContainerClient(container)
                .getBlobClient(key);
        BlobProperties properties;
        try {
            properties = versionClient(base, container, key, versionId)
                    .getProperties();
        } catch (BlobStorageException bse) {
            throw translate(bse, container, key, versionId);
        }
        if (namesNullVersionById(versionId, properties.getMetadata())) {
            throw S3Exceptions.noSuchVersion(container, key, versionId,
                    "a null version by its Azure id");
        }
        if (isDeleteMarker(properties.getMetadata())) {
            throw deleteMarkerNamed(versionId);
        }
    }

    @Override
    public MultipartUpload initiateMultipartUpload(
            CreateMultipartUploadRequest request) {
        // Completing this upload writes an object under the requested key,
        // which is the same write putBlob refuses.
        checkNotReserved(request.key());
        refuseUnsupportedSse(request.serverSideEncryptionAsString(),
                request.ssekmsKeyId(), request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        String container = request.bucket();
        // A missing container is reported by the stub's upload rather than
        // asked after first, which would cost a request of its own.
        var containerClient = blobServiceClient.getBlobContainerClient(container);

        var userMetadata = withoutReservedMetadata(request.metadata());
        for (var key : userMetadata.keySet()) {
            if (!isValidMetadataKey(key)) {
                // Azure names metadata as C# identifiers, which S3 does
                // not; the request names one this backend cannot store.
                throw S3Exceptions.invalidArgument(
                        "Invalid metadata key: " + key);
            }
        }

        String targetBlobName = request.key();
        String uploadId = UploadNames.newUploadId(targetBlobName);
        var stubBlobClient = containerClient.getBlobClient(
                stubName(targetBlobName, uploadId)).getBlockBlobClient();

        BlobHttpHeaders headers = new BlobHttpHeaders();
        headers.setContentType(request.contentType());
        headers.setContentDisposition(request.contentDisposition());
        headers.setContentEncoding(request.contentEncoding());
        headers.setContentLanguage(request.contentLanguage());
        headers.setCacheControl(request.cacheControl());

        var uploadOptions = new BlockBlobSimpleUploadOptions(
                new ByteArrayInputStream(new byte[0]), 0);
        uploadOptions.setHeaders(headers);
        // userMetadata holds no spelling of the store's own names, so the
        // target entry added here is the only one.
        var stubMetadata = new java.util.LinkedHashMap<String, String>();
        stubMetadata.putAll(userMetadata);
        stubMetadata.put(TARGET_BLOB_NAME_METADATA,
                encodeTargetBlobName(targetBlobName));
        FlexChecksum checksumAlgorithm = request.checksumAlgorithm() == null ?
                null : FlexChecksum.fromAlgorithmName(
                        request.checksumAlgorithmAsString());
        if (checksumAlgorithm != null && request.checksumType() != null) {
            stubMetadata.put(UPLOAD_CHECKSUM_METADATA,
                    checksumAlgorithm.name() + " " +
                    request.checksumTypeAsString());
        }
        uploadOptions.setMetadata(stubMetadata);
        if (request.storageClass() != null && request.storageClass() != StorageClass.STANDARD) {
            uploadOptions.setTier(toAccessTier(request.storageClass()));
        }

        // The destination rides along with the stub rather than following in a
        // setTags call, so a failure cannot leave a stub whose destination is
        // unknown -- one that listMultipartUploads skips and no abort reaches.
        try {
            stubBlobClient.uploadWithResponse(uploadOptions, null, null);
        } catch (BlobStorageException bse) {
            throw translate(bse, container, /*key=*/ null);
        }

        return new MultipartUpload(uploadId, request);
    }

    /** The name of an upload's stub, from its key and upload ID. */
    static String stubName(String key, String uploadId) {
        String name = UPLOADS_PREFIX + UploadNames.escapeKey(key) +
                UploadNames.SEPARATOR + uploadId;
        if (name.length() <= MAX_NAME_LENGTH && name.chars()
                .filter(c -> c == '/').count() < MAX_NAME_SEGMENTS) {
            return name;
        }
        return LONG_UPLOADS_PREFIX + uploadId;
    }

    private BlobClient stubClient(MultipartUpload mpu) {
        return blobServiceClient.getBlobContainerClient(mpu.containerName())
                .getBlobClient(stubName(mpu.blobName(), mpu.id()));
    }

    /**
     * The properties of the stub of the upload the request names, by its
     * key and upload ID both, or null.  An upload ID names the key it was
     * issued for, so one sent with another key is no upload at all, as on
     * S3; a long key's stub is named by its ID alone and keeps the key in
     * its metadata, which is compared too.
     */
    private @Nullable BlobProperties findStub(MultipartUpload mpu) {
        if (!UploadNames.namesKey(mpu.id(), mpu.blobName())) {
            return null;
        }
        try {
            var properties = stubClient(mpu).getProperties();
            if (!mpu.blobName().equals(decodeTargetBlobName(
                    properties.getMetadata()))) {
                return null;
            }
            return properties;
        } catch (BlobStorageException bse) {
            if (isAbsent(bse)) {
                return null;
            }
            throw translate(bse, mpu.containerName(), mpu.blobName());
        }
    }

    /**
     * Whether a listed entry is the stub of a multipart upload, or a common
     * prefix of nothing else.  The stubs are blobs of the container under
     * {@link #STUB_BLOB_PREFIX}, which S3 shows through ListMultipartUploads
     * and never as keys: a client that lists a bucket to mirror or to empty
     * it would otherwise copy or destroy them, and the listing of a
     * public-read bucket would hand anyone their names.
     * OpenStackSwiftBlobStore.list hides its multipart names alike.
     *
     * <p>Applied to the rows before a page is cut, so that a page holds as
     * many keys as it may; {@link #isMultipartInternal} then hides the
     * group a delimiter folds the stubs into.
     */
    private static boolean isMultipartStub(BlobItem blob) {
        return blob.getName().startsWith(STUB_BLOB_PREFIX);
    }

    /**
     * Answer a read of a client key naming a multipart upload's stub as the
     * read of a key that holds no object.  The stub carries the user
     * metadata, the headers and the target of an upload that has published
     * nothing yet.  S3 gives none of that to a reader of the bucket, but the
     * stub is a blob of the container, which is where Azure grants read:
     * without this anyone may read it from a public-read bucket, under a
     * name ListMultipartUploads hands out.  The store reads its stubs
     * through its own clients, never through the methods that call this.
     */
    private static void checkNotStub(String container, String key) {
        if (key.startsWith(STUB_BLOB_PREFIX)) {
            throw S3Exceptions.noSuchKey(container, key,
                    "reserved for multipart uploads");
        }
    }

    /**
     * Refuse a client's write or delete of a key naming a multipart
     * upload's stub, as the GCS and nio2 stores refuse their bookkeeping's
     * names.  Completion publishes what the stub says -- the target key,
     * the headers, the user metadata -- so a client that may write the
     * bucket, anyone in a public-read-write one, decided what another's
     * upload published, or ended it by deleting the stub.  Accepted, the
     * write would also be lost to its writer: reads and listings do not
     * show these names.  The store writes and removes its stubs through
     * its own clients, never through the methods that call this.
     */
    private static void checkNotReserved(String key) {
        if (key.startsWith(STUB_BLOB_PREFIX)) {
            throw S3Exceptions.invalidArgument("The key " + STUB_BLOB_PREFIX +
                    "... is reserved for multipart uploads.");
        }
    }

    /**
     * A metadata value is signed into an x-ms-meta-* request header, which
     * carries ASCII only: a raw UTF-8 key fails Azure's shared key
     * authentication outright.  base64url keeps any key storable.
     */
    private static String encodeTargetBlobName(String targetBlobName) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
                targetBlobName.getBytes(StandardCharsets.UTF_8));
    }

    /** Null when the blob is not one of our stubs. */
    @Nullable
    private static String decodeTargetBlobName(
            @Nullable Map<String, String> metadata) {
        if (metadata == null) {
            return null;
        }
        String encoded = metadata.get(TARGET_BLOB_NAME_METADATA);
        if (encoded == null) {
            return null;
        }
        return new String(Base64.getUrlDecoder().decode(encoded),
                StandardCharsets.UTF_8);
    }

    /**
     * The stub carries the caller's metadata alongside our own entries, and
     * completeMultipartUpload copies that map onto the finished blob.  Drop the
     * internal entries so they do not surface as caller metadata.
     */
    private static Map<String, String> withoutUploadState(
            @Nullable Map<String, String> metadata) {
        if (metadata == null) {
            return Map.of();
        }
        var result = new java.util.LinkedHashMap<String, String>();
        for (var entry : metadata.entrySet()) {
            if (!entry.getKey().equalsIgnoreCase(TARGET_BLOB_NAME_METADATA) &&
                    !entry.getKey().equalsIgnoreCase(
                            UPLOAD_CHECKSUM_METADATA)) {
                result.put(entry.getKey(), entry.getValue());
            }
        }
        return result;
    }

    /**
     * Validates metadata key according to Azure naming rules.
     * Keys must be valid C# identifiers (alphanumeric and underscores).
     */
    private static boolean isValidMetadataKey(@Nullable String key) {
        if (key == null || key.isEmpty()) {
            return false;
        }
        // Must start with letter or underscore
        if (!Character.isLetter(key.charAt(0)) && key.charAt(0) != '_') {
            return false;
        }
        // Rest must be alphanumeric or underscore
        for (int i = 1; i < key.length(); i++) {
            char c = key.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_') {
                return false;
            }
        }
        return true;
    }

    /**
     * Deletes a multipart upload's stub.  On a versioned account Azure keeps
     * a deleted blob as a non-current version, which a versioned listing
     * would promote back into view as an object, so every version of the
     * stub goes too: its name is the upload's own, and nothing else is ever
     * written there.  A refused version delete is logged rather than failing
     * an upload that has already completed or been aborted; listings hide
     * the stub versions it leaves (see {@link #isDeletedStubVersion}).
     *
     * <p>A stub is written once, so its one version is the version its
     * properties name: given those, that version is deleted without
     * listing the stub's versions to find it.
     */
    private void deleteStub(BlobClient stub,
            @Nullable BlobProperties properties) {
        stub.delete();
        if (!versioning) {
            return;
        }
        try {
            String read = properties == null ? null :
                    properties.getVersionId();
            Iterable<String> versionIds = read != null ? List.of(read) :
                    () -> Streams.stream(versions(stub))
                            .map(BlobItem::getVersionId)
                            .filter(Objects::nonNull)
                            .iterator();
            for (String versionId : versionIds) {
                try {
                    stub.getVersionClient(versionId).delete();
                } catch (BlobStorageException bse) {
                    if (!isAbsent(bse)) {
                        throw bse;
                    }
                }
            }
        } catch (BlobStorageException bse) {
            String container = stub.getContainerName();
            if (!isPermissionRefusal(bse)) {
                logger.warn("could not remove the versions of multipart" +
                        " stub {} in {}", stub.getBlobName(), container, bse);
            } else if (reportCleanupRefusal(container, Instant.now())) {
                logger.error("Azure refused ({}) to remove the versions of" +
                        " multipart stub {} in container {}, so hidden" +
                        " versions will accumulate there until it is" +
                        " granted Microsoft.Storage/storageAccounts/" +
                        "blobServices/containers/blobs/deleteBlobVersion/" +
                        "action (Storage Blob Data Owner or a custom role;" +
                        " SAS permission x).  Logged at most once per {}" +
                        " minutes per container.", bse.getErrorCode(),
                        stub.getBlobName(), container,
                        CLEANUP_REFUSAL_LOG_INTERVAL.toMinutes(), bse);
            }
        }
    }

    /**
     * Every version of one blob, delete markers included, with its metadata,
     * in the order Azure lists them: oldest first, then the base blob when
     * it carries no version id.  The listing takes the key as its prefix,
     * which names every key under it too, and Azure lists names in order,
     * the key's own first; so it stops at the first name past the key
     * rather than reading every page of the keys beneath it.  A key has as
     * many versions as it was written times, so they are handed on as
     * Azure's pages arrive rather than gathered.
     */
    private static Iterable<BlobItem> versions(BlobClientBase base) {
        String name = base.getBlobName();
        var options = new ListBlobsOptions()
                .setPrefix(name)
                .setDetails(new BlobListDetails()
                        .setRetrieveVersions(true)
                        .setRetrieveMetadata(true));
        return () -> base.getContainerClient()
                .listBlobs(options, /*timeout=*/ null).stream()
                .takeWhile(blob -> blob.getName().equals(name))
                .iterator();
    }

    /**
     * Whether a listing leaves out a version of a key.  It shows all of
     * them, except under the multipart stub prefix, where only a stub still
     * current is an upload in progress and anything else is a version Azure
     * kept of a stub {@link #deleteStub} could not remove.
     */
    static boolean isDeletedStubVersion(String name, BlobItem version) {
        return name.startsWith(STUB_BLOB_PREFIX) &&
                version.getVersionId() != null &&
                !Boolean.TRUE.equals(version.isCurrentVersion());
    }

    /**
     * The nonce an upload's blocks are named with, once the upload is known
     * to be open.  The upload ID arrives from the client and may be any
     * string: one too short to hold a nonce failed the request as a 500,
     * and one that named no stub staged a block no completion would ever
     * commit, where S3 answers NoSuchUpload to both.  It answers the same
     * to the ID of an upload begun for another key than the request's.
     */
    private String openUploadNonce(MultipartUpload mpu) {
        openUpload(mpu);
        return mpu.id();
    }

    /** The properties of the stub of an upload that is open. */
    private BlobProperties openUpload(MultipartUpload mpu) {
        BlobProperties stub = findStub(mpu);
        if (stub == null) {
            throw S3Exceptions.noSuchUpload(mpu.id());
        }
        return stub;
    }

    /**
     * An upload ID is the name of the stub blob created with the upload, and
     * it arrives from the client, who may send any string at all: the name
     * of an object, say.  Only a blob under the stub prefix that carries an
     * upload's target is a stub; deleting anything else on the strength of
     * an upload ID would remove an object the request never named -- and on
     * a versioned store every version of it, since {@link #deleteStub}
     * clears those too.  Nor is the stub of another key's upload the
     * request's to delete.
     *
     * <p>A stub's name spells the key and the upload ID it was written
     * for, and no client may write under the stub prefix, so a blob there
     * is this request's upload and is deleted without being read first: a
     * missing one answers 404.  Only a long key's stub, named by its upload
     * ID alone, is read to see whose it is.
     */
    @Override
    public AbortMultipartUploadResponse abortMultipartUpload(
            MultipartUpload mpu, AbortMultipartUploadRequest request) {
        // Delete the stub blob to remove the upload from listMultipartUploads
        // Note: Uncommitted blocks are automatically removed by Azure after 7 days
        String uploadId = mpu.id();
        BlobClient stub = stubClient(mpu);
        try {
            if (!UploadNames.namesKey(uploadId, mpu.blobName()) ||
                    (stub.getBlobName().startsWith(LONG_UPLOADS_PREFIX) &&
                            findStub(mpu) == null)) {
                throw S3Exceptions.noSuchKey(mpu.containerName(), uploadId,
                        "Multipart upload not found: " + uploadId);
            }
            deleteStub(stub, /*properties=*/ null);
        } catch (BlobStorageException bse) {
            if (bse.getStatusCode() == 404) {
                throw S3Exceptions.noSuchKey(mpu.containerName(), uploadId,
                        "Multipart upload not found: " + uploadId);
            }
            throw bse;
        }
        return SdkResponses.aborted();
    }

    @Override
    public CompleteMultipartUploadResponse completeMultipartUpload(MultipartUpload mpu,
            CompleteMultipartUploadRequest request) {
        refuseUploadCustomerKey(request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        return complete(mpu, request, readUpload(mpu));
    }

    /**
     * Completes from the stub and the blocks the frontend's listing read
     * for this upload, which are what completing reads: reading them again
     * cost two requests of the four.
     */
    @Override
    public CompleteMultipartUploadResponse completeListedMultipartUpload(
            MultipartUpload mpu, CompleteMultipartUploadRequest request,
            MultipartListing listing) {
        if (!(listing instanceof StagedUpload staged) || !staged.isOf(mpu)) {
            return completeMultipartUpload(mpu, request);
        }
        refuseUploadCustomerKey(request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        return complete(mpu, request, staged);
    }

    private CompleteMultipartUploadResponse complete(MultipartUpload mpu,
            CompleteMultipartUploadRequest request, StagedUpload staged) {
        List<CompletedPart> parts = request.multipartUpload() == null ?
                List.of() : request.multipartUpload().parts();
        String nonce = mpu.id();

        var containerClient = blobServiceClient.getBlobContainerClient(mpu.containerName());
        var stubBlobClient = stubClient(mpu);

        BlobProperties stubProperties = staged.stub();
        var stubMetadata = stubProperties.getMetadata();
        String targetBlobName = mpu.blobName();

        var userMetadata = withoutUploadState(stubMetadata);
        var contentMetadata = toContentMetadata(stubProperties);
        var tier = stubProperties.getAccessTier();

        if (parts == null || parts.isEmpty()) {
            throw new IllegalArgumentException("Parts list cannot be empty");
        }

        int previousPartNumber = 0;
        for (var part : parts) {
            int partNumber = part.partNumber();
            if (partNumber <= previousPartNumber) {
                throw new IllegalArgumentException(
                        "Parts must be in strictly ascending order");
            }
            previousPartNumber = partNumber;
        }

        if (parts.size() > 50_000) {
            throw new IllegalArgumentException(
                    "Too many parts: " + parts.size() + " (max 50,000)");
        }

        var client = containerClient
                .getBlobClient(targetBlobName)
                .getBlockBlobClient();

        UploadChecksum recorded = UploadChecksum.of(stubMetadata);
        var blockIds = ImmutableList.<String>builder();
        // the part checksums the object's is made from, while every part
        // has one recorded
        var partChecksums = recorded == null ? null :
                new ArrayList<MpuChecksums.PartChecksum>();

        for (var part : parts) {
            int partNumber = part.partNumber();
            PartBlocks.Block block = chooseBlock(partNumber, part,
                    staged.blocks().getOrDefault(partNumber, List.of()));
            if (!block.empty()) {
                blockIds.add(block.id());
            }
            // An empty part contributes no bytes, and so no block, but
            // the CRC of nothing.
            byte[] crc = recorded == null ? null :
                    block.crc(recorded.algorithm());
            if (crc == null) {
                partChecksums = null;
            } else if (partChecksums != null) {
                partChecksums.add(new MpuChecksums.PartChecksum(crc,
                        block.length()));
            }
        }

        // The object's checksum, from the CRCs the parts were uploaded with,
        // as S3 makes it.  A part whose CRC was not recorded -- one sent as
        // a trailer, a copied part, a part of an upload begun before the
        // CRCs were kept -- leaves the object without one, and a checksum
        // the completion states for it cannot be held to anything.
        String checksum = recorded == null || partChecksums == null ? null :
                MpuChecksums.fromRecordedParts(recorded.algorithm(),
                        recorded.fullObject(), partChecksums);
        for (FlexChecksum algorithm : FlexChecksum.values()) {
            String provided = algorithm.value(request);
            if (provided != null && (checksum == null ||
                    algorithm != requireNonNull(recorded).algorithm())) {
                throw S3Exceptions.notImplemented(
                        "This storage backend cannot verify " +
                        algorithm.header() + " on CompleteMultipartUpload" +
                        " unless every part sent its " +
                        algorithm.lower() + " as a header.");
            } else if (provided != null &&
                    !MpuChecksums.matches(provided, requireNonNull(checksum))) {
                throw S3Exceptions.withCode(400, "BadDigest",
                        "The " + algorithm.lower() + " you specified did" +
                        " not match the calculated checksum.",
                        /*cause=*/ null);
            }
        }
        if (checksum != null) {
            userMetadata = new java.util.LinkedHashMap<>(userMetadata);
            userMetadata.put(requireNonNull(recorded).algorithm()
                    .metadataKey(), checksum);
        }

        BlobHttpHeaders blobHttpHeaders = new BlobHttpHeaders();
        blobHttpHeaders.setContentType(contentMetadata.contentType());
        blobHttpHeaders.setContentDisposition(contentMetadata.contentDisposition());
        blobHttpHeaders.setContentEncoding(contentMetadata.contentEncoding());
        blobHttpHeaders.setContentLanguage(contentMetadata.contentLanguage());
        blobHttpHeaders.setCacheControl(contentMetadata.cacheControl());

        NullVersionWrite pending = nullVersionWrite(mpu.containerName(),
                client);
        userMetadata = withNullVersionTag(userMetadata, pending != null);

        var options = new BlockBlobCommitBlockListOptions(
                blockIds.build());
        options.setHeaders(blobHttpHeaders);
        if (!userMetadata.isEmpty()) {
            options.setMetadata(userMetadata);
        }
        if (tier != null) {
            options.setTier(tier);
        }

        // Support conditional writes (If-Match/If-None-Match)
        var conditions = writeConditions(client, request.ifMatch(),
                request.ifNoneMatch());
        if (conditions != null) {
            options.setRequestConditions(conditions);
        }

        try {
            var response = client.commitBlockListWithResponse(
                    options, /*timeout=*/ null, /*context=*/ null);

            deleteStub(stubBlobClient, stubProperties);

            var committed = response.getValue();
            if (pending != null) {
                replaceNullVersion(client, committed.getVersionId(), pending);
            }
            String finalETag = reportETag(committed.getETag());
            var completed = SdkResponses.completeResponse(finalETag)
                    .toBuilder()
                    .serverSideEncryption(
                            reportedSse(committed.isServerEncrypted()))
                    .versionId(writtenVersionId(committed.getVersionId(),
                            pending));
            if (checksum != null) {
                requireNonNull(recorded).algorithm().setOn(completed,
                        checksum);
                completed.checksumType(MpuChecksums.checksumType(checksum));
            }
            return completed.build();
        } catch (BlobStorageException bse) {
            if (isAbsent(bse)) {
                // The stub was there a moment ago, so the container has gone
                // since, and the upload with it.  S3 says NoSuchUpload, where
                // an IllegalArgumentException reached the client as a bare
                // 400 InvalidRequest.
                throw S3Exceptions.noSuchUpload(nonce);
            } else if (bse.getStatusCode() == 409 &&
                    options.getRequestConditions() != null) {
                // Azure reports an unmet If-None-Match: * as 409
                // BlobAlreadyExists rather than 412, but to the caller who
                // asked for the condition it is a failed precondition.
                throw translate(bse, mpu.containerName(), targetBlobName);
            } else if (bse.getStatusCode() == 409) {
                // Another operation on the blob is in the way, a snapshot
                // being taken, say.  (A lease is 412 LeaseIdMissing, which
                // translate answers the same way.)  S3's word for a write
                // that lost to another operation is OperationAborted, a 409
                // that says to try again, where a bare 400 said the request
                // was wrong.
                throw S3Exceptions.operationAborted(bse);
            } else if (bse.getStatusCode() == 412) {
                throw translateWrite(bse, mpu.containerName(), targetBlobName,
                        request.ifMatch());
            }
            throw bse;
        }
    }

    @Override
    public UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
            UploadPartRequest request, InputStream is) {
        refuseUploadCustomerKey(request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        int partNumber = request.partNumber();
        long contentLength = request.contentLength();
        var contentMD5 = SdkRequests.contentMD5(request);

        if (partNumber < 1 || partNumber > 10_000) {
            throw new IllegalArgumentException(
                    "Part number must be between 1 and 10,000, got: " + partNumber);
        }

        if (contentLength > MAXIMUM_MULTIPART_PART_SIZE) {
            // A block stops at 4000 MiB, short of the 5 GiB part S3 takes.
            // S3's word for a part too large is EntityTooLarge, where an
            // IllegalArgumentException was a 500.
            throw S3Exceptions.withCode(400, "EntityTooLarge",
                    "Your proposed upload exceeds the maximum allowed size." +
                    "  This backend takes parts of at most " +
                    MAXIMUM_MULTIPART_PART_SIZE + " bytes.", /*cause=*/ null);
        }

        String nonce = mpu.id();
        BlobProperties stub = openUpload(mpu);
        var asyncClient = createNonRetryingBlockBlobAsyncClient(
                mpu.containerName(), mpu.blobName());

        if (contentLength == 0) {
            return uploadEmptyPart(mpu, asyncClient, nonce, partNumber,
                    contentMD5 == null ? null : contentMD5.asBytes());
        }

        // A CRC sent as a header names the block, which completing the
        // upload reads it back from; the frontend holds the part to it as
        // it streams, and refuses one that does not match before its last
        // bytes leave, so no block is staged under a CRC it does not have.
        // Only the CRC of the upload's own algorithm is kept, as S3 keeps
        // it: an upload created with none keeps no part checksums, and a
        // part sent again replaces the block it had.
        UploadChecksum recorded = UploadChecksum.of(stub.getMetadata());
        FlexChecksum crcAlgorithm = null;
        byte[] crc = null;
        String headerValue = recorded == null ? null :
                recorded.algorithm().value(request);
        if (headerValue != null) {
            crcAlgorithm = requireNonNull(recorded).algorithm();
            crc = crcAlgorithm.decodeValue(headerValue);
        }
        String blockId = PartBlocks.contentId(nonce, partNumber,
                crcAlgorithm, crc);
        // A CRC sent as a trailer arrives once the block's ID has gone to
        // Azure, so the part is staged under an ID of this attempt's own,
        // and a marker naming that ID records the CRC once the part is in.
        TrailingChecksum trailing = crcAlgorithm == null &&
                is instanceof TrailingChecksum t && recorded != null &&
                t.trailingAlgorithm() == recorded.algorithm() ? t : null;
        String attempt = null;
        if (trailing != null) {
            attempt = PartBlocks.newAttempt();
            blockId = PartBlocks.pendingId(nonce, partNumber, attempt);
        }

        byte[] md5Hash;
        var digest = MD5.newDigest();
        try (var dis = new DigestInputStream(is, digest)) {
            Flux<ByteBuffer> body = chunkedByteBufferFlux(dis, contentLength);

            // Azure judges the Content-MD5 itself and stages nothing when
            // it does not match.  Comparing only after the block was staged
            // refused the part too late: a block ID is the part number and
            // its CRC, so the bad block had already replaced the good part
            // it retried.
            asyncClient.stageBlockWithResponse(blockId, body, contentLength,
                    contentMD5 == null ? null : contentMD5.asBytes(),
                    /*leaseId=*/ null).block();

            md5Hash = digest.digest();

            if (contentMD5 != null) {
                if (!MessageDigest.isEqual(md5Hash, contentMD5.asBytes())) {
                    // not reached unless the service skipped the check
                    throw S3Exceptions.badDigest(/*cause=*/ null);
                }
            }

            String trailingValue = trailing == null ? null :
                    trailing.trailingValue();
            byte[] trailingCrc = trailingValue == null ? null :
                    decodeBase64(trailingValue);
            if (trailing != null && trailingCrc != null) {
                asyncClient.stageBlock(PartBlocks.markerId(nonce, partNumber,
                        requireNonNull(attempt), trailing.trailingAlgorithm(),
                        trailingCrc),
                        Flux.just(ByteBuffer.wrap(new byte[1])), 1).block();
            }

        } catch (BlobStorageException bse) {
            throw translate(bse, mpu.containerName(), mpu.blobName());
        } catch (IOException ioe) {
            throw new RuntimeException(
                    "Failed to upload part %d for blob '%s' in container '%s': %s".formatted(
                    partNumber, mpu.blobName(), mpu.containerName(), ioe.getMessage()), ioe);
        }

        String eTag = HexFormat.of().formatHex(md5Hash);
        return SdkResponses.uploadedPart(eTag);
    }

    /**
     * Records a part of no bytes.  S3 takes one -- the only part of an
     * empty object, or the last of any -- and Azure stages no block of
     * length zero, so the part is kept as a one-byte placeholder under a
     * block ID of its own form, which ListParts reports as the empty part
     * it stands for and CompleteMultipartUpload leaves out of the blob.
     */
    private UploadPartResponse uploadEmptyPart(MultipartUpload mpu,
            BlockBlobAsyncClient asyncClient, String nonce, int partNumber,
            byte @Nullable [] contentMD5) {
        byte[] md5Hash = MD5.newDigest().digest();
        if (contentMD5 != null &&
                !MessageDigest.isEqual(md5Hash, contentMD5)) {
            throw S3Exceptions.badDigest(/*cause=*/ null);
        }
        try {
            asyncClient.stageBlock(PartBlocks.emptyId(nonce, partNumber),
                    Flux.just(ByteBuffer.wrap(new byte[1])), 1).block();
        } catch (BlobStorageException bse) {
            throw translate(bse, mpu.containerName(), mpu.blobName());
        }
        return SdkResponses.uploadedPart(HexFormat.of().formatHex(md5Hash));
    }

    @Override
    public boolean supportsCopyMultipartPart() {
        return true;
    }

    // Completing an upload makes the object's checksum from the CRCs its
    // parts' block IDs record, and holds a stated one to it; where they do
    // not record one, it refuses the stated checksum itself.
    @Override
    public boolean judgesCompletionChecksum() {
        return true;
    }

    @Override
    public UploadPartCopyResponse copyMultipartPart(MultipartUpload mpu,
            UploadPartCopyRequest request) {
        refuseUploadCustomerKey(request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        // The source never rests under a customer key on this store, so a
        // copy-source triple is judged against none, as S3 does.
        CustomerKeys.enforce(/*storedKeyMD5=*/ null,
                request.copySourceSSECustomerAlgorithm(),
                request.copySourceSSECustomerKey(),
                request.copySourceSSECustomerKeyMD5());
        String sourceVersionId = request.sourceVersionId();
        if (sourceVersionId != null && !versioning) {
            throw new UnsupportedOperationException(
                    "versioning not supported");
        }
        int partNumber = request.partNumber();
        if (partNumber < 1 || partNumber > 10_000) {
            throw new IllegalArgumentException(
                    "Part number must be between 1 and 10,000, got: " +
                    partNumber);
        }
        String ifMatch = request.copySourceIfMatch();
        String ifNoneMatch = request.copySourceIfNoneMatch();
        Instant ifModifiedSince = request.copySourceIfModifiedSince();
        Instant ifUnmodifiedSince = request.copySourceIfUnmodifiedSince();

        String nonce = openUploadNonce(mpu);
        // The copy's CRC is not known before Azure has made it.
        String blockId = PartBlocks.contentId(nonce, partNumber,
                /*algorithm=*/ null, /*crc=*/ null);

        // The service fetches the source itself, authorized by a read SAS
        // as in copyBlob.
        var fromClient = blobServiceClient
                .getBlobContainerClient(request.sourceBucket())
                .getBlobClient(request.sourceKey());
        if (sourceVersionId != null) {
            // As in copyBlob, the version client's URL carries the versionId
            // query the service copies that version by.
            fromClient = versionClient(fromClient, request.sourceBucket(),
                    request.sourceKey(), sourceVersionId);
        }
        fromClient = copySource(fromClient, request.sourceBucket(),
                request.sourceKey(), sourceVersionId).client();

        var options = new BlockBlobStageBlockFromUrlOptions(blockId,
                signedSourceUrl(fromClient))
                .setSourceRange(parseCopySourceRange(
                        request.copySourceRange()));
        if (ifMatch != null || ifNoneMatch != null ||
                ifModifiedSince != null || ifUnmodifiedSince != null) {
            var conditions = new BlobRequestConditions()
                    .setIfMatch(backendCondition(ifMatch))
                    .setIfNoneMatch(backendCondition(ifNoneMatch));
            if (ifModifiedSince != null) {
                conditions.setIfModifiedSince(OffsetDateTime.ofInstant(
                        ifModifiedSince, ZoneOffset.UTC));
            }
            if (ifUnmodifiedSince != null) {
                conditions.setIfUnmodifiedSince(OffsetDateTime.ofInstant(
                        ifUnmodifiedSince, ZoneOffset.UTC));
            }
            options.setSourceRequestConditions(conditions);
        }

        var client = blobServiceClient
                .getBlobContainerClient(mpu.containerName())
                .getBlobClient(mpu.blobName())
                .getBlockBlobClient();
        String eTag;
        try {
            var response = client.stageBlockFromUrlWithResponse(options,
                    /*timeout=*/ null, Context.NONE);
            // Put Block From URL echoes the MD5 of the copied range; match
            // uploadMultipartPart's hex part ETag when present and fall
            // back to the block id, which completeMultipartUpload does not
            // check against part ETags.
            String md5 = response.getHeaders().getValue(
                    HttpHeaderName.CONTENT_MD5);
            eTag = md5 == null ? blockId : HexFormat.of().formatHex(
                    Base64.getDecoder().decode(md5));
        } catch (BlobStorageException bse) {
            throw translate(withoutErrorDocument(bse),
                    request.sourceBucket(), request.sourceKey(),
                    sourceVersionId);
        }
        return SdkResponses.copiedPart(eTag, /*lastModified=*/ null,
                sourceVersionId);
    }

    /** Parses the strict bytes=first-last form S3 CopyPart requires. */
    @Nullable
    private static BlobRange parseCopySourceRange(@Nullable String range) {
        if (range == null) {
            return null;
        }
        if (range.startsWith("bytes=") && range.indexOf(',') == -1) {
            String[] parts = range.substring("bytes=".length()).split("-", 2);
            if (parts.length == 2 && !parts[0].isEmpty() &&
                    !parts[1].isEmpty()) {
                try {
                    long first = Long.parseLong(parts[0]);
                    long last = Long.parseLong(parts[1]);
                    if (last >= first) {
                        return new BlobRange(first, last - first + 1);
                    }
                } catch (NumberFormatException nfe) {
                    // fall through to the error below
                }
            }
        }
        throw new IllegalArgumentException(
                "The x-amz-copy-source-range value must be of the form " +
                "bytes=first-last");
    }

    /**
     * Returns a BlockBlobAsyncClient with retries disabled for streaming uploads.
     * This allows us to stream directly from non-markable InputStreams without
     * needing temp files or buffering. The S3 client can retry the entire part
     * upload if needed.
     *
     * Reuses the shared async service client so its credential and token cache
     * are shared across part uploads instead of being rebuilt per part.
     */
    private BlockBlobAsyncClient createNonRetryingBlockBlobAsyncClient(
            String container, String blobName) {
        return blobServiceAsyncClient
                .getBlobContainerAsyncClient(container)
                .getBlobAsyncClient(blobName)
                .getBlockBlobAsyncClient();
    }

    @Override
    public List<Part> listMultipartUpload(MultipartUpload mpu) {
        return readUpload(mpu).parts();
    }

    @Override
    public MultipartListing listMultipartUploadForCompletion(
            MultipartUpload mpu) {
        return readUpload(mpu);
    }

    /**
     * A page of the parts, with the algorithm and type the upload was
     * created with, which its stub records.
     */
    @Override
    public ListPartsResponse listParts(MultipartUpload mpu,
            ListPartsRequest request) {
        StagedUpload staged = readUpload(mpu);
        var page = UploadListings.partsPage(staged.parts(), request)
                .toBuilder();
        Map<String, String> metadata = staged.stub().getMetadata();
        String value = metadata == null ? null :
                metadata.get(UPLOAD_CHECKSUM_METADATA);
        int space = value == null ? -1 : value.indexOf(' ');
        if (value != null && space >= 0) {
            // an algorithm whose part checksums no block ID records too
            page.checksumAlgorithm(value.substring(0, space))
                    .checksumType(value.substring(space + 1));
        }
        return page.build();
    }

    /**
     * An upload as listing it reads it: its stub, whose properties the
     * finished blob takes, and the blocks staged for the key, by encoded ID
     * with their sizes, from which its parts are read.  Completing needs
     * both, and {@link #completeListedMultipartUpload} completes from them.
     */
    private record StagedUpload(String uploadId, String container,
            String key, BlobProperties stub,
            Map<Integer, List<PartBlocks.Block>> blocks,
            List<Part> parts) implements MultipartListing {
        boolean isOf(MultipartUpload mpu) {
            return uploadId.equals(mpu.id()) &&
                    container.equals(mpu.containerName()) &&
                    key.equals(mpu.blobName());
        }

        @Override
        public @Nullable ChecksumType checksumType() {
            UploadChecksum recorded = UploadChecksum.of(stub.getMetadata());
            return recorded == null ? null : recorded.fullObject() ?
                    ChecksumType.FULL_OBJECT : ChecksumType.COMPOSITE;
        }
    }

    /**
     * The checksum an upload was created with, as its stub records it, when
     * its algorithm is a CRC its parts' block IDs can record.
     */
    private record UploadChecksum(FlexChecksum algorithm,
            boolean fullObject) {
        static @Nullable UploadChecksum of(
                @Nullable Map<String, String> metadata) {
            String value = metadata == null ? null :
                    metadata.get(UPLOAD_CHECKSUM_METADATA);
            if (value == null) {
                return null;
            }
            int space = value.indexOf(' ');
            FlexChecksum algorithm = space < 0 ? null :
                    FlexChecksum.fromAlgorithmName(value.substring(0, space));
            if (algorithm == null || !PartBlocks.records(algorithm)) {
                return null;
            }
            return new UploadChecksum(algorithm, value.substring(space + 1)
                    .equals(ChecksumType.FULL_OBJECT.toString()));
        }
    }

    /**
     * The block a completion's part names.  A part sent again replaces its
     * block only when the new one has the same ID -- the same header CRC,
     * or none known either time; a part whose CRC came as a trailer has an
     * ID of each attempt's own.  Otherwise both stay staged, with nothing
     * to say which came last.  Blocks of the same bytes are one part, and
     * otherwise the part's checksum in the completion picks between them:
     * it names the one S3 would hold the part to.  Blocks of the form
     * uploads used before are older than any of this one, and so are
     * passed over when there are any.
     */
    private static PartBlocks.Block chooseBlock(int partNumber,
            CompletedPart part, List<PartBlocks.Block> staged) {
        List<PartBlocks.Block> candidates = staged.stream()
                .filter(block -> !block.legacy()).toList();
        if (candidates.isEmpty()) {
            candidates = staged;
        }
        if (candidates.isEmpty()) {
            // Either a part never uploaded, or one Azure has since
            // discarded: the uploads to one key stage their blocks on the
            // same blob, and committing any of them -- another upload
            // completing, or a plain PUT of the key -- removes every block
            // left uncommitted.  S3 has a name for a part that is not
            // there; an IllegalArgumentException reached the client as a
            // bare 400, or as InternalError.
            throw S3Exceptions.withCode(400, "InvalidPart",
                    "One or more of the specified parts could not be" +
                    " found.  Part " + partNumber + " is not among" +
                    " the upload's staged blocks; completing another" +
                    " upload to the same key, or overwriting the key," +
                    " discards them.", /*cause=*/ null);
        }
        FlexChecksum algorithm = null;
        byte[] asserted = null;
        for (FlexChecksum candidate : FlexChecksum.values()) {
            String value = candidate.value(part);
            if (value != null) {
                algorithm = candidate;
                asserted = decodeBase64(value);
            }
        }
        final FlexChecksum assertedAlgorithm = algorithm;
        final byte[] assertedCrc = asserted;
        List<PartBlocks.Block> matching = assertedAlgorithm == null ?
                List.of() : candidates.stream()
                        .filter(block -> Arrays.equals(assertedCrc,
                                block.crc(assertedAlgorithm)))
                        .toList();
        PartBlocks.Block chosen;
        if (candidates.size() == 1 || sameContent(candidates)) {
            chosen = candidates.get(0);
        } else if (!matching.isEmpty()) {
            // more than one only when they are the same bytes sent again
            chosen = matching.get(0);
        } else if (assertedAlgorithm != null && candidates.stream().allMatch(
                block -> block.crc(assertedAlgorithm) != null)) {
            throw S3Exceptions.invalidPart(partNumber);
        } else {
            // A staged block cannot be withdrawn, so a part sent again
            // with other content, or once empty and once not, leaves both
            // behind.
            throw S3Exceptions.invalidRequest("Part " + partNumber +
                    " was uploaded more than once with different content," +
                    " and this store cannot tell which came last; start" +
                    " the upload again.");
        }
        // S3 holds a part to the checksum the completion names for it, as
        // it does to the ETag.
        if (assertedAlgorithm != null) {
            byte[] crc = chosen.crc(assertedAlgorithm);
            if (crc != null && !Arrays.equals(crc, assertedCrc)) {
                throw S3Exceptions.invalidPart(partNumber);
            }
        }
        return chosen;
    }

    /**
     * Whether a part's blocks are the same bytes staged more than once, a
     * retry of a part whose CRC came as a trailer, say, which stages under
     * an ID of each attempt's own: every one of the same length and the
     * same known CRC.
     */
    private static boolean sameContent(List<PartBlocks.Block> blocks) {
        PartBlocks.Block first = blocks.get(0);
        FlexChecksum algorithm = first.algorithm();
        byte[] crc = first.recordedCrc();
        if (first.empty() || algorithm == null || crc == null) {
            return false;
        }
        return blocks.stream().allMatch(block -> !block.empty() &&
                block.length() == first.length() &&
                Arrays.equals(crc, block.crc(algorithm)));
    }

    private static byte @Nullable [] decodeBase64(String value) {
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException iae) {
            return null;
        }
    }

    private StagedUpload readUpload(MultipartUpload mpu) {
        String nonce = mpu.id();
        // An upload that is not there is NoSuchUpload, here as on every
        // other multipart request; NoSuchKey says the object is missing,
        // which a ListParts never asked about.  No stub at all, or an
        // upload begun for another key, which this request does not name.
        BlobProperties stub = findStub(mpu);
        if (stub == null) {
            throw S3Exceptions.noSuchUpload(nonce);
        }
        String targetBlobName = mpu.blobName();
        var client = blobServiceClient
                .getBlobContainerClient(mpu.containerName())
                .getBlobClient(targetBlobName)
                .getBlockBlobClient();

        // Only the uncommitted blocks are parts: the committed ones are the
        // object the key already holds, which may have many.
        List<Block> staged;
        try {
            staged = client.listBlocks(BlockListType.UNCOMMITTED)
                    .getUncommittedBlocks();
        } catch (BlobStorageException bse) {
            // No part has been staged and no object holds the key, so Azure
            // has no blob to list blocks of: there are no parts, and every
            // one a completion names is missing, which it reports as
            // InvalidPart.  Passed on, the 404 was a 500.
            if (!BlobErrorCode.BLOB_NOT_FOUND.equals(bse.getErrorCode())) {
                throw translate(bse, mpu.containerName(), targetBlobName);
            }
            staged = List.of();
        }

        // by part number, since a part may have been staged under more
        // than one block ID; see chooseBlock
        var sizes = new java.util.HashMap<String, Long>();
        for (var properties : staged) {
            sizes.put(properties.getName(), properties.getSizeLong());
        }
        var blocks = new java.util.TreeMap<Integer, List<PartBlocks.Block>>();
        for (var block : PartBlocks.parseAll(nonce, sizes)) {
            blocks.computeIfAbsent(block.partNumber(),
                    partNumber -> new ArrayList<>()).add(block);
        }

        // the block ids carry the part number zero-padded, but they are
        // listed under their base64 spelling, whose alphabet does not sort
        // in the order of the bytes it stands for
        // A part's checksum is listed under the upload's algorithm, as S3
        // lists it, and only there.
        UploadChecksum recorded = UploadChecksum.of(stub.getMetadata());
        var parts = ImmutableList.<Part>builder();
        for (var entry : blocks.entrySet()) {
            PartBlocks.Block listed = listedBlock(entry.getValue());
            // listBlocks returns neither an ETag nor a LastModified
            var part = SdkResponses.part(entry.getKey(), listed.length(),
                    /*eTag=*/ "", /*lastModified=*/ null).toBuilder();
            byte[] crc = recorded == null ? null :
                    listed.crc(recorded.algorithm());
            if (crc != null) {
                requireNonNull(recorded).algorithm().setOn(part,
                        recorded.algorithm().encodeRaw(crc));
            }
            parts.add(part.build());
        }
        var copies = new java.util.TreeMap<Integer, List<PartBlocks.Block>>();
        blocks.forEach((partNumber, list) ->
                copies.put(partNumber, List.copyOf(list)));
        return new StagedUpload(nonce, mpu.containerName(), targetBlobName,
                stub, Collections.unmodifiableSortedMap(copies),
                parts.build());
    }

    /**
     * Which of a part's blocks a listing reports: one of the current form
     * over one uploads used before, one whose CRC is recorded, so that a
     * completion naming the part's checksum is held to it, and one with
     * content over the placeholder of an empty part.
     */
    private static PartBlocks.Block listedBlock(
            List<PartBlocks.Block> blocks) {
        return blocks.stream()
                .min(Comparator.comparing(PartBlocks.Block::legacy)
                        .thenComparing(block -> block.recordedCrc() == null)
                        .thenComparing(PartBlocks.Block::empty))
                .orElseThrow();
    }

    @Override
    public List<software.amazon.awssdk.services.s3.model.MultipartUpload>
            listMultipartUploads(String container) {
        var uploads = new ArrayList<
                software.amazon.awssdk.services.s3.model.MultipartUpload>();
        var options = new ListBlobsOptions().setPrefix(UPLOADS_PREFIX);
        for (var blobItem : blobServiceClient.getBlobContainerClient(container)
                .listBlobs(options, null, null)) {
            var upload = keyedUpload(blobItem);
            if (upload != null) {
                uploads.add(upload);
            }
        }
        uploads.addAll(longUploads(container));
        return uploads;
    }

    /**
     * One page of uploads, read from Azure a page at a time.  The stubs
     * sort as S3 lists the uploads, so the listing starts where the
     * markers point and stops once it holds the page and the entry that
     * tells there is more; a slash delimiter is Azure's own, which folds a
     * group of keys into one entry however many uploads it holds.  The few
     * stubs of keys too long to be named by them are read whole and merged
     * in.
     */
    @Override
    public ListMultipartUploadsResponse listMultipartUploads(
            ListMultipartUploadsRequest request) {
        String container = request.bucket();
        String prefix = Strings.nullToEmpty(request.prefix());
        String delimiter = Strings.emptyToNull(request.delimiter());
        String keyMarker = Strings.emptyToNull(request.keyMarker());
        var options = new ListBlobsOptions()
                .setPrefix(UPLOADS_PREFIX + UploadNames.escapeKey(prefix))
                .setMaxResultsPerPage(Math.min(
                        UploadListings.maxUploads(request) + 2, 5000));
        String start = UploadNames.startName(prefix, delimiter, keyMarker,
                keyMarker == null ? null :
                        Strings.emptyToNull(request.uploadIdMarker()));
        if (start != null) {
            options.setStartFrom(UPLOADS_PREFIX + start);
        }
        var client = blobServiceClient.getBlobContainerClient(container);
        String azureDelimiter = "/".equals(delimiter) ? "/" : null;
        Iterable<software.amazon.awssdk.services.s3.model.MultipartUpload>
                ordered = () -> Streams.stream(inNameOrder(
                        client.listBlobsByHierarchy(azureDelimiter, options,
                                /*timeout=*/ null).iterableByPage()))
                .map(AzureBlobStore::listedUpload)
                .filter(java.util.Objects::nonNull)
                .iterator();
        try {
            return UploadListings.pageFromOrdered(ordered,
                    longUploads(container), request);
        } catch (BlobStorageException bse) {
            throw translate(bse, container, /*key=*/ null);
        }
    }

    /**
     * A listing's entries in the order of their names, a page at a time,
     * each page sorted as it arrives; the pages themselves follow in order.
     */
    private static Iterable<BlobItem> inNameOrder(
            Iterable<PagedResponse<BlobItem>> pages) {
        return () -> Streams.stream(pages)
                .flatMap(page -> page.getValue().stream()
                        .sorted(Comparator.comparing(BlobItem::getName)))
                .iterator();
    }

    /**
     * An entry of a listing of the uploads area: an upload, or a group of
     * keys Azure folded, which the page reports as the common prefix an
     * upload of that name folds into.
     */
    private static software.amazon.awssdk.services.s3.model.@Nullable
            MultipartUpload listedUpload(BlobItem blob) {
        if (Boolean.TRUE.equals(blob.isPrefix())) {
            return software.amazon.awssdk.services.s3.model.MultipartUpload
                    .builder()
                    .key(UploadNames.unescapeKey(blob.getName().substring(
                            UPLOADS_PREFIX.length())))
                    .uploadId("")
                    .build();
        }
        return keyedUpload(blob);
    }

    /** The upload a stub named by its key records, or null for another. */
    private static software.amazon.awssdk.services.s3.model.@Nullable
            MultipartUpload keyedUpload(BlobItem blob) {
        String name = blob.getName();
        if (Boolean.TRUE.equals(blob.isPrefix()) ||
                !name.startsWith(UPLOADS_PREFIX)) {
            return null;
        }
        return UploadNames.parseStubName(
                name.substring(UPLOADS_PREFIX.length()), initiated(blob));
    }

    /** The uploads of keys too long for a stub to be named by them. */
    private List<software.amazon.awssdk.services.s3.model.MultipartUpload>
            longUploads(String container) {
        var uploads = new ArrayList<
                software.amazon.awssdk.services.s3.model.MultipartUpload>();
        var options = new ListBlobsOptions()
                .setPrefix(LONG_UPLOADS_PREFIX)
                .setDetails(new BlobListDetails().setRetrieveMetadata(true));
        for (var blobItem : blobServiceClient.getBlobContainerClient(container)
                .listBlobs(options, null, null)) {
            String uploadId = blobItem.getName().substring(
                    LONG_UPLOADS_PREFIX.length());
            String key = decodeTargetBlobName(blobItem.getMetadata());
            if (key != null && UploadNames.isUploadId(uploadId)) {
                uploads.add(SdkResponses.upload(key, uploadId,
                        initiated(blobItem)));
            }
        }
        return uploads;
    }

    /**
     * When the upload a stub records began.  The stub is written when the
     * upload is created; the time it was created is preferred over the
     * time it was last written, which are the same until something
     * rewrites it.
     */
    private static @Nullable Instant initiated(BlobItem blob) {
        var properties = blob.getProperties();
        if (properties == null) {
            return null;
        }
        var initiated = properties.getCreationTime() != null ?
                properties.getCreationTime() : properties.getLastModified();
        return initiated == null ? null : initiated.toInstant();
    }

    @Override
    public long getMinimumMultipartPartSize() {
        return 1;
    }

    @Nullable
    private static OffsetDateTime toOffsetDateTime(
            @Nullable Instant instant) {
        if (instant == null) {
            return null;
        }
        return instant.atOffset(ZoneOffset.UTC);
    }

    private static AccessTier toAccessTier(StorageClass storageClass) {
        return switch (storageClass) {
        case GLACIER, DEEP_ARCHIVE -> AccessTier.ARCHIVE;
        case STANDARD_IA, ONEZONE_IA -> AccessTier.COOL;
        case GLACIER_IR -> AccessTier.COLD;
        default -> AccessTier.HOT;
        };
    }

    private static StorageClass fromAccessTier(@Nullable AccessTier tier) {
        if (tier == null) {
            return StorageClass.STANDARD;
        } else if (tier.equals(AccessTier.ARCHIVE)) {
            return StorageClass.DEEP_ARCHIVE;
        } else if (tier.equals(AccessTier.COLD)) {
            return StorageClass.GLACIER_IR;
        } else if (tier.equals(AccessTier.COOL)) {
            return StorageClass.STANDARD_IA;
        } else {
            return StorageClass.STANDARD;
        }
    }

    private static ContentMetadata toContentMetadata(
            BlobProperties properties) {
        var expires = properties.getExpiresOn();
        return ContentMetadata.builder()
                .cacheControl(properties.getCacheControl())
                .contentDisposition(properties.getContentDisposition())
                .contentEncoding(properties.getContentEncoding())
                .contentLanguage(properties.getContentLanguage())
                .contentLength(properties.getBlobSize())
                .contentType(properties.getContentType())
                .expires(expires != null ? expires.toInstant() : null)
                .build();
    }

    /**
     * Translate BlobStorageException to an S3-shaped SDK exception,
     * returning the original BlobStorageException unchanged if no
     * translation applies.
     */
    static RuntimeException translate(BlobStorageException bse,
            String container, @Nullable String key) {
        return translate(bse, container, key, /*versionId=*/ null);
    }

    /**
     * As {@link #translate(BlobStorageException, String, String)} for a
     * request naming a version.  Azure answers a version the blob does not
     * have 404 BlobNotFound, the same as for a blob that is not there, where
     * S3 says NoSuchVersion; a container that is not there is still
     * NoSuchBucket.
     */
    static RuntimeException translate(BlobStorageException bse,
            String container, @Nullable String key,
            @Nullable String versionId) {
        var code = bse.getErrorCode();
        if (bse.getStatusCode() == 404 &&
                BlobErrorCode.CANNOT_VERIFY_COPY_SOURCE.equals(code)) {
            // A copy from a URL reports the source's own 404 under this
            // code, where the classic Copy Blob said BlobNotFound.
            code = BlobErrorCode.BLOB_NOT_FOUND;
        }
        if (versionId != null && !versionId.equals(NULL_VERSION_ID) &&
                BlobErrorCode.BLOB_NOT_FOUND.equals(code)) {
            return S3Exceptions.noSuchVersion(container, key, versionId,
                    bse.getMessage());
        }
        if (bse.getStatusCode() == 304 ||
                (bse.getStatusCode() == 412 && BlobErrorCode
                        .CANNOT_VERIFY_COPY_SOURCE.equals(code))) {
            // A copy from a URL reports a failed source condition as the
            // source's own answer to it: a 304 with no error code and no
            // body for If-None-Match and If-Modified-Since, and a 412
            // CannotVerifyCopySource for If-Unmodified-Since.  S3 answers
            // 412 to all of them.  The code alone does not say so, since it
            // also covers a source that is missing or forbidden.
            return S3Exceptions.fromStatusCode(412, bse);
        }
        if (BlobErrorCode.SERVER_BUSY.equals(code)) {
            // Azure throttles with 503 ServerBusy, which passed on was a
            // 500 InternalError; S3's SlowDown tells the client to back off.
            return S3Exceptions.slowDown(bse);
        }
        if (code == null) {
            // Azure names no x-ms-error-code for a malformed query parameter
            // -- a versionId that is no version id, say -- on any method, not
            // only a HEAD; fall back to the HTTP status so a client error
            // stays a client error rather than becoming the 500 a raw
            // exception would.
            if (bse.getStatusCode() == 400 && versionId != null) {
                // S3 answers a versionId it cannot parse with InvalidArgument
                return S3Exceptions.invalidArgument(
                        "Invalid version id specified");
            }
            return fromStatus(bse);
        }
        if (code.equals(BlobErrorCode.BLOB_NOT_FOUND)) {
            return S3Exceptions.noSuchKey(container, key, "", bse);
        } else if (code.equals(BlobErrorCode.CONTAINER_NOT_FOUND)) {
            return S3Exceptions.noSuchBucket(container, "", bse);
        } else if (code.equals(BlobErrorCode.LEASE_ID_MISSING)) {
            // A lease taken out of band holds the blob or container, and
            // S3Proxy, which takes none, cannot name it.  S3 has no leases;
            // its word for a write that lost to another holder is
            // OperationAborted.  Passed on, the 412 was a 500.
            return S3Exceptions.operationAborted(bse);
        } else if (code.equals(BlobErrorCode.CONDITION_NOT_MET) ||
                code.equals(BlobErrorCode.SOURCE_CONDITION_NOT_MET) ||
                code.equals(BlobErrorCode.TARGET_CONDITION_NOT_MET)) {
            return S3Exceptions.fromStatusCode(412, bse);
        } else if (code.equals(BlobErrorCode.BLOB_ALREADY_EXISTS)) {
            return S3Exceptions.fromStatusCode(412, bse);
        } else if (code.equals(BlobErrorCode.INVALID_OPERATION)) {
            // Asked of a blob or container that cannot do it.  These used
            // to be a bare 400, which the frontend answered BadDigest: a
            // checksum failure, which a client may retry.
            return S3Exceptions.withCode(400, "InvalidRequest",
                    "The backend refused the operation.", bse);
        } else if (code.equals(BlobErrorCode.INVALID_QUERY_PARAMETER_VALUE)) {
            // A query parameter Azure rejects by name.  S3 answers such a
            // request 400 rather than the 500 an unmapped Azure error would
            // otherwise become.
            return S3Exceptions.withCode(400, "InvalidArgument",
                    "Invalid query parameter value.", bse);
        } else if (code.equals(BlobErrorCode.MD5MISMATCH)) {
            // The Content-MD5 the caller sent named a body other than the one
            // that arrived.  The caller's mistake and S3 answers 400; passing
            // the Azure exception on would report the caller's own bad
            // digest as a server error.
            return S3Exceptions.badDigest(bse);
        } else if (code.equals(BlobErrorCode.INVALID_MD5)) {
            // a Content-MD5 that is not an MD5 at all
            return S3Exceptions.withCode(400, "InvalidDigest",
                    "The Content-MD5 you specified is not valid.", bse);
        } else if (code.equals(BlobErrorCode.INVALID_RESOURCE_NAME)) {
            // Azure names containers more narrowly than S3 names buckets: no
            // dots, no two hyphens in a row.  S3 refuses a name it will not
            // take with InvalidBucketName, where an IllegalArgumentException
            // reached the client as a bare 400 InvalidRequest.
            return S3Exceptions.withCode(400, "InvalidBucketName",
                    "The specified bucket is not valid.", bse);
        } else if (code.equals(
                BlobErrorCode.BLOB_USES_CUSTOMER_SPECIFIED_ENCRYPTION)) {
            // A blob written out of band with an Azure customer-provided key
            // answers a keyless read 409; S3 answers 400 InvalidRequest,
            // which is what clients key their retry-with-key logic off.
            return S3Exceptions.invalidRequest("The object was stored using" +
                    " a form of Server Side Encryption.  The correct" +
                    " parameters must be provided to retrieve the object.");
        } else if (code.equals(BlobErrorCode.BLOB_ARCHIVED) ||
                code.equals(BlobErrorCode.BLOB_BEING_REHYDRATED)) {
            // GLACIER and DEEP_ARCHIVE are stored in the Archive tier, which
            // Azure will not read until the blob is rehydrated.  S3 refuses
            // a read of an object not yet restored with InvalidObjectState;
            // Azure's 409 was a 500, which a client retries in vain.
            return S3Exceptions.invalidObjectState(bse);
        }
        return fromStatus(bse);
    }

    /**
     * An Azure error no code above names, judged by its status: a 4xx is
     * the request's to correct, as Azure said, not the 500 InternalError it
     * would otherwise become.
     */
    private static RuntimeException fromStatus(BlobStorageException bse) {
        int statusCode = bse.getStatusCode();
        if (statusCode == 403 || statusCode == 401) {
            // a permission failure is AccessDenied
            return S3Exceptions.fromStatusCode(403, bse);
        }
        RuntimeException translated = S3Exceptions.fromBackendStatus(
                statusCode, bse);
        return translated != null ? translated : bse;
    }

    /** How the store authenticates to Azure. */
    private enum Auth {
        /** A shared access signature in the session token. */
        SAS,
        /** The account name and key in the identity and credential. */
        KEY,
        /** A Microsoft Entra access token in the session token. */
        BEARER,
        /** Whatever DefaultAzureCredential finds. */
        DEFAULT;

        /** The mode that the parts of {@code cred} present imply. */
        static Auth infer(Credentials cred) {
            if (!Strings.isNullOrEmpty(cred.sessionToken())) {
                return SAS;
            } else if (!cred.identity().isEmpty() &&
                    !cred.credential().isEmpty()) {
                return KEY;
            } else {
                return DEFAULT;
            }
        }

        /** The mode {@code auth} names, checked against {@code cred}. */
        static Auth parse(String auth, Credentials cred) {
            var mode = switch (auth) {
            case "sas" -> SAS;
            case "key" -> KEY;
            case "bearer" -> BEARER;
            case "default" -> DEFAULT;
            default -> throw new IllegalArgumentException("Invalid auth: " +
                    auth + ".  Supported values: sas, key, bearer, default");
            };
            boolean satisfied = switch (mode) {
            case SAS, BEARER -> !Strings.isNullOrEmpty(cred.sessionToken());
            case KEY -> !cred.identity().isEmpty() &&
                    !cred.credential().isEmpty();
            case DEFAULT -> true;
            };
            if (!satisfied) {
                throw new IllegalArgumentException("auth " + auth +
                        " needs " + (mode == KEY ?
                        "an identity and a credential" : "a session token"));
            }
            return mode;
        }
    }

    /**
     * Bearer tokens read from the credential supplier.  Nothing in a
     * Credentials names how long the token it carries lasts, so each one is
     * handed over already lapsed and the supplier is asked again for the
     * next request rather than a withdrawn token being presented twice.
     */
    private static final class SuppliedTokenCredential
            implements TokenCredential {
        /**
         * Well in the past rather than the present moment: Azure reuses a
         * token until the clock reads later than its expiry, and a clock as
         * coarse as Windows's reads the same for two requests in a row.
         */
        private static final OffsetDateTime LAPSED =
                Instant.EPOCH.atOffset(ZoneOffset.UTC);

        private final Supplier<Credentials> creds;

        SuppliedTokenCredential(Supplier<Credentials> creds) {
            this.creds = creds;
        }

        @Override
        public Mono<AccessToken> getToken(TokenRequestContext request) {
            return Mono.fromSupplier(() -> {
                String sessionToken = creds.get().sessionToken();
                if (Strings.isNullOrEmpty(sessionToken)) {
                    throw S3Exceptions.noSessionToken();
                }
                return new AccessToken(sessionToken, LAPSED);
            });
        }
    }

    /**
     * Re-reads the shared access signature from the credential supplier
     * before each request, so a signature that expires gives way to its
     * successor without the client being rebuilt.  It runs per call rather
     * than per retry because Azure signs between the two, and this client
     * retries nothing of its own in any case.
     */
    private static final class SasRefreshPolicy
            extends HttpPipelineSyncPolicy {
        private final Supplier<Credentials> creds;
        private final AzureSasCredential credential;

        SasRefreshPolicy(Supplier<Credentials> creds,
                AzureSasCredential credential) {
            this.creds = creds;
            this.credential = credential;
        }

        @Override
        public HttpPipelinePosition getPipelinePosition() {
            return HttpPipelinePosition.PER_CALL;
        }

        @Override
        protected void beforeSendingRequest(HttpPipelineCallContext context) {
            String sessionToken = creds.get().sessionToken();
            if (!Strings.isNullOrEmpty(sessionToken)) {
                credential.update(sasToken(sessionToken));
            }
        }
    }

    /**
     * Re-reads the account key from the credential supplier before each
     * request, so that a rotated key takes effect without the client being
     * rebuilt.  The client's shared key policy reads the key from the
     * credential each time it signs.  The account stays the one the store
     * was built for, since its endpoint names it; only the key follows the
     * supplier.
     */
    private static final class SharedKeyRefreshPolicy
            extends HttpPipelineSyncPolicy {
        private final Supplier<Credentials> creds;
        private final AzureNamedKeyCredential credential;

        SharedKeyRefreshPolicy(Supplier<Credentials> creds,
                AzureNamedKeyCredential credential) {
            this.creds = creds;
            this.credential = credential;
        }

        @Override
        public HttpPipelinePosition getPipelinePosition() {
            return HttpPipelinePosition.PER_CALL;
        }

        @Override
        protected void beforeSendingRequest(HttpPipelineCallContext context) {
            refresh();
        }

        /** Takes up the supplier's key, if it names one and it is new. */
        void refresh() {
            String key = creds.get().credential();
            var current = credential.getAzureNamedKey();
            if (!key.isEmpty() && !key.equals(current.getKey())) {
                credential.update(current.getName(), key);
            }
        }
    }
}
