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

package org.gaul.s3proxy;

import static java.util.Objects.requireNonNull;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.Writer;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLOutputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamWriter;

import com.ctc.wstx.api.WstxInputProperties;
import com.google.common.base.CharMatcher;
import com.google.common.base.Splitter;
import com.google.common.base.Strings;
import com.google.common.base.Throwables;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.escape.Escaper;
import com.google.common.hash.HashCode;
import com.google.common.io.ByteStreams;
import com.google.common.net.HostAndPort;
import com.google.common.net.HttpHeaders;
import com.google.common.net.PercentEscaper;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

import org.eclipse.jetty.ee10.servlet.ServletContextResponse;
import org.eclipse.jetty.http.HttpDateTime;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.MultiPartFormData;
import org.eclipse.jetty.io.ByteBufferPool;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.io.content.InputStreamContentSource;
import org.eclipse.jetty.util.Promise;
import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.auth.AwsSignature;
import org.gaul.s3proxy.auth.PostPolicy;
import org.gaul.s3proxy.auth.S3AuthorizationHeader;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ConditionalWrite;
import org.gaul.s3proxy.blobstore.Constants;
import org.gaul.s3proxy.blobstore.ContentMetadata;
import org.gaul.s3proxy.blobstore.CustomerKeys;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.MD5;
import org.gaul.s3proxy.blobstore.ReservedNames;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.gaul.s3proxy.blobstore.UploadListings;
import org.gaul.s3proxy.blobstore.domain.MultipartListing;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.BodyLimitInputStream;
import org.gaul.s3proxy.checksum.ChecksumValidatingInputStream;
import org.gaul.s3proxy.checksum.ChunkedInputStream;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.gaul.s3proxy.checksum.MpuChecksums;
import org.gaul.s3proxy.checksum.TrailingChecksumInputStream;
import org.gaul.s3proxy.sts.Session;
import org.gaul.s3proxy.sts.SessionPolicy;
import org.gaul.s3proxy.sts.SessionToken;
import org.gaul.s3proxy.sts.StsHandler;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.checksums.SdkChecksum;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.Bucket;
import software.amazon.awssdk.services.s3.model.BucketCannedACL;
import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.ChecksumAlgorithm;
import software.amazon.awssdk.services.s3.model.ChecksumMode;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.CommonPrefix;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CompletedMultipartUpload;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CopyObjectResponse;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.DefaultRetention;
import software.amazon.awssdk.services.s3.model.Delete;
import software.amazon.awssdk.services.s3.model.DeleteBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketOwnershipControlsRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.DeleteMarkerEntry;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsResponse;
import software.amazon.awssdk.services.s3.model.DeletePublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.DeletedObject;
import software.amazon.awssdk.services.s3.model.GetBucketAclRequest;
import software.amazon.awssdk.services.s3.model.GetBucketAclResponse;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.GetBucketLocationRequest;
import software.amazon.awssdk.services.s3.model.GetBucketOwnershipControlsRequest;
import software.amazon.awssdk.services.s3.model.GetBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.GetBucketVersioningResponse;
import software.amazon.awssdk.services.s3.model.GetObjectAclRequest;
import software.amazon.awssdk.services.s3.model.GetObjectAclResponse;
import software.amazon.awssdk.services.s3.model.GetObjectLegalHoldRequest;
import software.amazon.awssdk.services.s3.model.GetObjectLockConfigurationRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRetentionRequest;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetPublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.Grant;
import software.amazon.awssdk.services.s3.model.Grantee;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.HeadBucketResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListBucketsRequest;
import software.amazon.awssdk.services.s3.model.ListBucketsResponse;
import software.amazon.awssdk.services.s3.model.ListMultipartUploadsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.ListPartsRequest;
import software.amazon.awssdk.services.s3.model.ListPartsResponse;
import software.amazon.awssdk.services.s3.model.MFADelete;
import software.amazon.awssdk.services.s3.model.MetadataDirective;
import software.amazon.awssdk.services.s3.model.NoSuchBucketException;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.NoSuchUploadException;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.ObjectLockConfiguration;
import software.amazon.awssdk.services.s3.model.ObjectLockLegalHold;
import software.amazon.awssdk.services.s3.model.ObjectLockRetention;
import software.amazon.awssdk.services.s3.model.ObjectLockRule;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
import software.amazon.awssdk.services.s3.model.Owner;
import software.amazon.awssdk.services.s3.model.OwnershipControls;
import software.amazon.awssdk.services.s3.model.OwnershipControlsRule;
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.Permission;
import software.amazon.awssdk.services.s3.model.PublicAccessBlockConfiguration;
import software.amazon.awssdk.services.s3.model.PutBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.PutBucketOwnershipControlsRequest;
import software.amazon.awssdk.services.s3.model.PutBucketTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.PutObjectLegalHoldRequest;
import software.amazon.awssdk.services.s3.model.PutObjectLockConfigurationRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.PutObjectRetentionRequest;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutPublicAccessBlockRequest;
import software.amazon.awssdk.services.s3.model.S3Error;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.ServerSideEncryptionByDefault;
import software.amazon.awssdk.services.s3.model.ServerSideEncryptionConfiguration;
import software.amazon.awssdk.services.s3.model.ServerSideEncryptionRule;
import software.amazon.awssdk.services.s3.model.StorageClass;
import software.amazon.awssdk.services.s3.model.Tag;
import software.amazon.awssdk.services.s3.model.Tagging;
import software.amazon.awssdk.services.s3.model.Type;
import software.amazon.awssdk.services.s3.model.UploadPartCopyRequest;
import software.amazon.awssdk.services.s3.model.UploadPartCopyResponse;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;
import software.amazon.awssdk.services.s3.model.VersioningConfiguration;
import tools.jackson.core.exc.StreamReadException;
import tools.jackson.databind.DatabindException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.dataformat.xml.XmlFactory;
import tools.jackson.dataformat.xml.XmlMapper;
import tools.jackson.dataformat.xml.XmlReadFeature;

/** HTTP server-independent handler for S3 requests. */
public class S3ProxyHandler {
    /**
     * The request attribute holding the {@link RequestBodyInputStream} the
     * servlet hands the operation, so that what answers the request knows
     * whether the operation asked for the body and how much of it it read.
     */
    static final String REQUEST_BODY = S3ProxyHandler.class.getName() +
            ".requestBody";
    private static final Logger logger = LoggerFactory.getLogger(
            S3ProxyHandler.class);

    public static final class RequestContext {
        @Nullable private S3Operation operation;
        @Nullable private String bucket;

        @Nullable public S3Operation getOperation() {
            return operation;
        }

        public void setOperation(S3Operation operation) {
            this.operation = operation;
        }

        @Nullable public String getBucket() {
            return bucket;
        }

        public void setBucket(String bucket) {
            this.bucket = bucket;
        }
    }
    private static final String AWS_XMLNS =
            "http://s3.amazonaws.com/doc/2006-03-01/";
    // TODO: support configurable metadata prefix
    private static final String USER_METADATA_PREFIX = "x-amz-meta-";
    // The owner S3Proxy claims where a store keeps none of its own; a store
    // that does keep one answers with it, and the ACL a read returns says so.
    private static final String FAKE_OWNER_ID = Constants.OWNER_ID;
    private static final String FAKE_OWNER_DISPLAY_NAME =
            Constants.OWNER_DISPLAY_NAME;
    private static final String FAKE_INITIATOR_ID =
            "arn:aws:iam::111122223333:" +
            "user/some-user-11116a31-17b5-4fb7-9df5-b288870f11xx";
    private static final String FAKE_INITIATOR_DISPLAY_NAME =
            "umat-user-11116a31-17b5-4fb7-9df5-b288870f11xx";
    private static final CharMatcher VALID_BUCKET_FIRST_CHAR =
            CharMatcher.inRange('a', 'z')
                    .or(CharMatcher.inRange('A', 'Z'))
                    .or(CharMatcher.inRange('0', '9'));
    private static final CharMatcher VALID_BUCKET =
            VALID_BUCKET_FIRST_CHAR
                    .or(CharMatcher.is('.'))
                    .or(CharMatcher.is('_'))
                    .or(CharMatcher.is('-'));
    /** The largest part S3 takes, uploaded or copied: 5 GiB. */
    private static final long MAX_PART_SIZE = 5L * 1024L * 1024L * 1024L;
    /**
     * The largest body read into a single array, whatever
     * v4MaxNonChunkedRequestSize is configured to: the JVM will not allocate
     * an array of Integer.MAX_VALUE on every implementation, and a request
     * this side of that limit has other problems.
     */
    private static final long MAX_BUFFERED_PAYLOAD = Integer.MAX_VALUE - 8;
    /**
     * The largest STS request body read.  A GetFederationToken form is a
     * policy of at most 2048 UTF-8 bytes, each at most three characters once
     * percent-encoded, and a few short parameters.
     */
    private static final int MAX_STS_REQUEST_SIZE = 16 * 1024;
    /** Marks a request answered in the STS error format. */
    private static final String STS_REQUEST_ATTRIBUTE =
            S3ProxyHandler.class.getName() + ".sts";
    /** The session of a request made with temporary credentials. */
    private static final String SESSION_ATTRIBUTE =
            S3ProxyHandler.class.getName() + ".session";
    /**
     * The most S3 accepts in the fields of a form other than its file.  Some
     * of them are stored with the object -- its key, its user metadata, its
     * content type -- and what a PUT stores there has to fit the request's
     * headers.
     */
    private static final long MAX_FORM_FIELDS_LENGTH = 20 * 1024;
    /** The longest key S3 allows, in bytes of its UTF-8 encoding. */
    private static final int MAX_BLOB_NAME_LENGTH = 1024;
    /**
     * The longest multipart boundary RFC 2046 allows.  Jetty searches a form
     * for its boundary at a worst-case cost of the boundary's length for every
     * byte of the body, and the form is parsed before anything authorizes it.
     */
    private static final int MAX_FORM_BOUNDARY_LENGTH = 70;
    /** The most buckets ListBuckets returns, and its max-buckets ceiling. */
    private static final int MAX_BUCKETS = 10_000;
    /** A SHA-256 as x-amz-content-sha256 spells it. */
    private static final Pattern SHA256_HEX = Pattern.compile(
            "[0-9a-fA-F]{64}");
    /**
     * The most parts a form POST may have and the most bytes of headers each
     * may carry; what Jetty's own MultiPartConfig defaults to.
     */
    private static final int MAX_POST_PARTS = 100;
    private static final int MAX_POST_PART_HEADERS_LENGTH = 8 * 1024;
    /** An S3 composite ETag: the parts' MD5s hashed, then the part count. */
    private static final Pattern COMPOSITE_ETAG = Pattern.compile(
            "[0-9a-fA-F]{32}-([0-9]+)");
    /**
     * The subresources S3 names an operation with that S3Proxy does not
     * implement, refused by {@link #checkSupportedParameters}.  One missing
     * here is not refused but read as the plain operation on the object or
     * bucket beside it: a PutObjectAnnotation replaced the object with the
     * annotation and a DeleteObjectAnnotation deleted it.  So every name in
     * S3's API that S3Proxy does not dispatch on belongs here.
     */
    private static final Set<String> UNSUPPORTED_PARAMETERS = Set.of(
            "abac",
            "accelerate",
            "analytics",
            "annotation",
            "cors",
            "intelligent-tiering",
            "inventory",
            "lifecycle",
            "logging",
            "metadataAnnotationTable",
            "metadataConfiguration",
            "metadataInventoryTable",
            "metadataJournalTable",
            "metadataTable",
            "metrics",
            "notification",
            "policyStatus",
            "renameObject",
            "replication",
            "requestPayment",
            "restore",
            "select",
            "session",
            "torrent",
            "website"
    );
    /**
     * Subresources that are readable but not writable.  PUT and DELETE on a
     * bucket ignore the subresource and dispatch to CreateBucket and
     * DeleteBucket, so these must be rejected before that happens.
     */
    private static final Set<String> UNSUPPORTED_WRITE_PARAMETERS = Set.of(
            "policy"
    );
    /**
     * The query parameters each write dispatches on, by its method and by
     * whether it names a bucket or an object; see checkWriteParameters.
     */
    private static final Map<String, Set<String>> WRITE_PARAMETERS = Map.of(
            "PUT bucket", Set.of("acl", "encryption", "object-lock",
                    "ownershipControls", "publicAccessBlock", "tagging",
                    "versioning"),
            "PUT object", Set.of("acl", "legal-hold", "partNumber",
                    "retention", "tagging", "uploadId", "versionId"),
            // A bucket's uploads are refused there with 405, as S3 does.
            "POST bucket", Set.of("delete", "uploadId", "uploads"),
            "POST object", Set.of("uploadId", "uploads"),
            "DELETE bucket", Set.of("encryption", "ownershipControls",
                    "publicAccessBlock", "tagging"),
            "DELETE object", Set.of("tagging", "uploadId", "versionId"));
    /** The parameters that replace response headers on a read. */
    private static final Set<String> RESPONSE_HEADER_OVERRIDES = Set.of(
            "response-cache-control",
            "response-content-disposition",
            "response-content-encoding",
            "response-content-language",
            "response-content-type",
            "response-expires"
    );
    /** All supported x-amz- headers, except for x-amz-meta- user metadata. */
    private static final Set<String> SUPPORTED_X_AMZ_HEADERS = Set.of(
            AwsHttpHeaders.ACL,
            AwsHttpHeaders.API_VERSION,
            AwsHttpHeaders.BUCKET_OBJECT_LOCK_ENABLED,
            AwsHttpHeaders.BUCKET_OBJECT_LOCK_TOKEN,
            AwsHttpHeaders.BYPASS_GOVERNANCE_RETENTION,
            AwsHttpHeaders.CHECKSUM_ALGORITHM,
            AwsHttpHeaders.CHECKSUM_CRC32,
            AwsHttpHeaders.CHECKSUM_CRC32C,
            AwsHttpHeaders.CHECKSUM_CRC64NVME,
            AwsHttpHeaders.CHECKSUM_MD5,
            AwsHttpHeaders.CHECKSUM_MODE,
            AwsHttpHeaders.CHECKSUM_SHA1,
            AwsHttpHeaders.CHECKSUM_SHA256,
            AwsHttpHeaders.CHECKSUM_SHA512,
            AwsHttpHeaders.CHECKSUM_TYPE,
            AwsHttpHeaders.CONTENT_SHA256,
            AwsHttpHeaders.COPY_SOURCE,
            AwsHttpHeaders.COPY_SOURCE_IF_MATCH,
            AwsHttpHeaders.COPY_SOURCE_IF_MODIFIED_SINCE,
            AwsHttpHeaders.COPY_SOURCE_IF_NONE_MATCH,
            AwsHttpHeaders.COPY_SOURCE_IF_UNMODIFIED_SINCE,
            AwsHttpHeaders.COPY_SOURCE_RANGE,
            AwsHttpHeaders
                    .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM,
            AwsHttpHeaders.COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY,
            AwsHttpHeaders
                    .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5,
            AwsHttpHeaders.DATE,
            AwsHttpHeaders.DECODED_CONTENT_LENGTH,
            AwsHttpHeaders.IF_MATCH_LAST_MODIFIED_TIME,
            AwsHttpHeaders.IF_MATCH_SIZE,
            AwsHttpHeaders.METADATA_DIRECTIVE,
            AwsHttpHeaders.MFA,
            AwsHttpHeaders.MP_OBJECT_SIZE,
            AwsHttpHeaders.OBJECT_ANNOTATION_DIRECTIVE,
            AwsHttpHeaders.OBJECT_ATTRIBUTES,
            AwsHttpHeaders.OBJECT_LOCK_LEGAL_HOLD,
            AwsHttpHeaders.OBJECT_LOCK_MODE,
            AwsHttpHeaders.OBJECT_LOCK_RETAIN_UNTIL_DATE,
            AwsHttpHeaders.OBJECT_OWNERSHIP,
            AwsHttpHeaders.SDK_CHECKSUM_ALGORITHM,  // TODO: ignoring header
            AwsHttpHeaders.SERVER_SIDE_ENCRYPTION,
            AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_AWS_KMS_KEY_ID,
            AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_BUCKET_KEY_ENABLED,
            AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CONTEXT,
            AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM,
            AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY,
            AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5,
            AwsHttpHeaders.STORAGE_CLASS,
            AwsHttpHeaders.TAGGING,
            AwsHttpHeaders.TAGGING_DIRECTIVE,
            AwsHttpHeaders.TRAILER,
            AwsHttpHeaders.TRANSFER_ENCODING,  // TODO: ignoring header
            AwsHttpHeaders.USER_AGENT
    );
    /** The values S3 takes for x-amz-tagging-directive on a copy. */
    private static final Pattern COPY_SOURCE_RANGE = Pattern.compile(
            "bytes=[0-9]+-[0-9]+");
    private static final Set<String> METADATA_DIRECTIVES = Set.of(
            "COPY", "REPLACE");
    private static final Set<String> TAGGING_DIRECTIVES = Set.of(
            "COPY", "REPLACE");
    /** The values S3 takes for x-amz-object-annotation-directive. */
    private static final Set<String> ANNOTATION_DIRECTIVES = Set.of(
            "COPY", "EXCLUDE");
    /** The bucket subresources S3 gates ACLs behind. */
    private static final Set<String> BUCKET_ACCESS_CONTROL_PARAMETERS = Set.of(
            "ownershipControls",
            "publicAccessBlock"
    );
    /** The values S3 has for a bucket's object ownership. */
    private static final Set<String> OBJECT_OWNERSHIPS = Set.of(
            "BucketOwnerEnforced",
            "BucketOwnerPreferred",
            "ObjectWriter"
    );
    /** The object lock subresources: one of a bucket, two of an object. */
    private static final Set<String> OBJECT_LOCK_PARAMETERS = Set.of(
            "legal-hold",
            "object-lock",
            "retention"
    );
    /** The request headers that set, or get around, an object lock. */
    private static final List<String> OBJECT_LOCK_HEADERS = List.of(
            AwsHttpHeaders.BUCKET_OBJECT_LOCK_TOKEN,
            AwsHttpHeaders.BYPASS_GOVERNANCE_RETENTION,
            AwsHttpHeaders.OBJECT_LOCK_LEGAL_HOLD,
            AwsHttpHeaders.OBJECT_LOCK_MODE,
            AwsHttpHeaders.OBJECT_LOCK_RETAIN_UNTIL_DATE
    );
    /** The form S3 writes a retain-until date in: 2030-01-01T00:00:00Z. */
    private static final DateTimeFormatter RETAIN_UNTIL_FORMAT =
            DateTimeFormatter.ISO_INSTANT;
    /**
     * The x-amz-* query parameters that are a V4 presigned URL's signature,
     * as opposed to a header its signer moved into the query string.
     */
    private static final Set<String> PRESIGNED_SIGNING_PARAMETERS = Set.of(
            "x-amz-algorithm",
            "x-amz-content-sha256",
            "x-amz-credential",
            "x-amz-date",
            "x-amz-expires",
            "x-amz-security-token",
            "x-amz-signature",
            "x-amz-signedheaders"
    );
    /** The request family checkServerSideEncryption vets, whole. */
    private static final List<String> SERVER_SIDE_ENCRYPTION_HEADERS =
            List.of(
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION,
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_AWS_KMS_KEY_ID,
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_BUCKET_KEY_ENABLED,
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CONTEXT,
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM,
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY,
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5,
                    AwsHttpHeaders
                            .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM,
                    AwsHttpHeaders
                            .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY,
                    AwsHttpHeaders
                            .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5);
    private static final Set<String> CANNED_ACLS = Set.of(
            "private",
            "public-read",
            "public-read-write",
            "authenticated-read",
            "bucket-owner-read",
            "bucket-owner-full-control",
            "log-delivery-write"
    );
    private static final String XML_CONTENT_TYPE = "application/xml";
    private static final String UTF_8 = "UTF-8";
    /** The largest offset a range forwards, with room to add one to it. */
    private static final String MAX_RANGE_OFFSET = "999999999999999999";
    /** How long it waits for more of that body once none is arriving. */
    private static final long DRAIN_IDLE_NANOS =
            TimeUnit.SECONDS.toNanos(1);
    /** How long it waits in all, however the body trickles in. */
    private static final long DRAIN_TOTAL_NANOS =
            TimeUnit.SECONDS.toNanos(5);
    private static final String MULTIPART_STUB_PREFIX =
            Constants.MULTIPART_STUB_PREFIX;
    /** URLEncoder escapes / which we do not want. */
    private static final Escaper urlEscaper = new PercentEscaper(
            "*-./_", /*plusForSpace=*/ false);
    private static final ObjectMapper JSON_MAPPER = new ObjectMapper();
    private static final String GIT_HASH = loadGitHash();
    /**
     * Millisecond-precision ISO 8601, which CreationDate and Initiated
     * carry; LastModified carries whole seconds.
     */
    private static final DateTimeFormatter ISO8601_MILLIS_FORMAT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'",
                    Locale.US).withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter ISO8601_SECONDS_FORMAT =
            DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss'Z'",
                    Locale.US).withZone(ZoneOffset.UTC);
    /** The compact form SigV4 stamps X-Amz-Date with. */
    private static final DateTimeFormatter AMZ_DATE_FORMAT =
            DateTimeFormatter.ofPattern("uuuuMMdd'T'HHmmss'Z'", Locale.US);

    private final Instant launchTime = Instant.now();
    private final boolean anonymousIdentity;
    private final AuthenticationType authenticationType;
    private final Optional<String> virtualHost;
    private final long maxSinglePartObjectSize;
    private final long v4MaxNonChunkedRequestSize;
    private final int v4MaxChunkSize;
    private final boolean ignoreUnknownHeaders;
    private final CrossOriginResourceSharing corsRules;
    private final String servicePath;
    private final int maximumTimeSkew;
    private final XmlMapper mapper = createXmlMapper();
    private final XMLOutputFactory xmlOutputFactory =
            XMLOutputFactory.newInstance();
    private BlobStoreLocator blobStoreLocator;
    private PreAuthBodyBudget preAuthBodyBudget =
            PreAuthBodyBudget.unlimited();
    @Nullable private final StsHandler stsHandler;
    // TODO: hack to allow per-request anonymous access
    private final BlobStore defaultBlobStore;

    public S3ProxyHandler(final BlobStore blobStore,
            AuthenticationType authenticationType,
            @Nullable final String identity,
            @Nullable final String credential, @Nullable String virtualHost,
            long maxSinglePartObjectSize, long v4MaxNonChunkedRequestSize,
            int v4MaxChunkSize,
            boolean ignoreUnknownHeaders,
            @Nullable CrossOriginResourceSharing corsRules,
            @Nullable final String servicePath, int maximumTimeSkew,
            @Nullable StsHandler stsHandler) {
        if (stsHandler != null &&
                authenticationType != AuthenticationType.AWS_V4 &&
                authenticationType != AuthenticationType.AWS_V2_OR_V4) {
            // A temporary credential narrows the access of the identity that
            // minted it; with authorization off there is no identity to mint
            // one and no signature to bind it to a request, and both STS and
            // temporary credentials sign with V4 only.
            throw new IllegalArgumentException(
                    "STS requires aws-v4 or aws-v2-or-v4 authorization");
        }
        this.stsHandler = stsHandler;
        if (corsRules != null) {
            this.corsRules = corsRules;
        } else {
            // No configured policy means no cross-origin sharing.  Defaulting
            // to allow-all would let any web page read from a proxy that its
            // browser can reach but its author cannot, e.g. one bound to
            // localhost with anonymous authorization.
            this.corsRules = CrossOriginResourceSharing.disabled();
        }
        if (authenticationType != AuthenticationType.NONE) {
            anonymousIdentity = false;
            final String localIdentity = requireNonNull(identity);
            final String localCredential = requireNonNull(credential);
            blobStoreLocator = new BlobStoreLocator() {
                @Override
                public @Nullable AccessGrant locateBlobStore(
                        @Nullable String identityArg,
                        @Nullable String container, @Nullable String blob) {
                    if (!localIdentity.equals(identityArg)) {
                        return null;
                    }
                    return new AccessGrant(localCredential, blobStore);
                }

                @Override
                public boolean scopesBuckets() {
                    return false;
                }
            };
        } else {
            anonymousIdentity = true;
            final AccessGrant anonymousGrant =
                    AccessGrant.anonymous(blobStore);
            blobStoreLocator = new BlobStoreLocator() {
                @Override
                public AccessGrant locateBlobStore(
                        @Nullable String identityArg,
                        @Nullable String container, @Nullable String blob) {
                    return anonymousGrant;
                }

                @Override
                public boolean scopesBuckets() {
                    return false;
                }
            };
        }
        this.authenticationType = authenticationType;
        this.virtualHost = Optional.ofNullable(virtualHost);
        this.maxSinglePartObjectSize = maxSinglePartObjectSize;
        this.v4MaxNonChunkedRequestSize = v4MaxNonChunkedRequestSize;
        this.v4MaxChunkSize = v4MaxChunkSize;
        this.ignoreUnknownHeaders = ignoreUnknownHeaders;
        this.defaultBlobStore = blobStore;
        xmlOutputFactory.setProperty("javax.xml.stream.isRepairingNamespaces", false);
        this.servicePath = Strings.nullToEmpty(servicePath);
        this.maximumTimeSkew = maximumTimeSkew;
    }

    private static XmlMapper createXmlMapper() {
        XMLInputFactory inputFactory = XMLInputFactory.newFactory();
        inputFactory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        inputFactory.setProperty(
                XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        // Woodstox resolves the prefix of a name by walking every namespace
        // declaration in scope, so a body costs the product of its
        // declarations and its names: half a minute of CPU for 8 MB.  Bound
        // how many can be in scope.  Declarations count as attributes, and
        // both limits default to 1000, while the deepest S3 request, an
        // access control policy, nests five elements and puts two
        // attributes on one.
        for (String limit : List.of(
                WstxInputProperties.P_MAX_ATTRIBUTES_PER_ELEMENT,
                WstxInputProperties.P_MAX_ELEMENT_DEPTH)) {
            if (inputFactory.isPropertySupported(limit)) {
                inputFactory.setProperty(limit, 16);
            }
        }
        return XmlMapper.builder(new XmlFactory(inputFactory))
                .configure(
                        DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES,
                        false)
                .disable(XmlReadFeature.AUTO_DETECT_XSI_TYPE)
                .build();
    }

    /**
     * Parse a request body, answering MalformedXML for a body Jackson
     * refuses.  StreamReadException alone is not enough: it covers XML that
     * does not parse, while XML that parses but will not bind -- a PartNumber
     * that is not a number, a Quiet that is not a boolean -- fails with
     * DatabindException, a sibling rather than a subclass.  Those used to
     * reach the catch-all in S3ProxyHandlerJetty and answer 500, which tells
     * a client to retry a request that cannot ever succeed.
     *
     * <p>Between them the two cover every way Jackson reports bad content.
     * JacksonIOException, which wraps a failure to read the body rather than
     * a complaint about it, is deliberately left to propagate to the
     * IOException handling that knows what it means.
     */
    private <T> T readXmlBody(InputStream is, Class<T> type) {
        try {
            return mapper.readValue(is, type);
        } catch (StreamReadException | DatabindException e) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L, e);
        }
    }

    private <T> T readXmlBody(byte[] body, Class<T> type) {
        return readXmlBody(new ByteArrayInputStream(body), type);
    }

    // A few request headers carry secrets that must not reach the logs: the
    // SSE-C customer keys are the object's encryption key, Authorization
    // carries the request signature, and x-amz-security-token is half of a
    // temporary credential.  The keys' -md5 companions are not secret -- S3
    // echoes them back -- so only the keys, the signature and the token are
    // held out of the header trace.
    private static boolean isSensitiveHeader(String headerName) {
        return headerName.equalsIgnoreCase(HttpHeaders.AUTHORIZATION) ||
                headerName.equalsIgnoreCase(AwsHttpHeaders.SECURITY_TOKEN) ||
                headerName.equalsIgnoreCase(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY) ||
                headerName.equalsIgnoreCase(AwsHttpHeaders
                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY);
    }

    /**
     * Refuse a key naming the multipart stub that S3Proxy once wrote beside
     * an upload on the nio2 stores.  That object carried the Content-Type,
     * user metadata, checksum and ACL that CompleteMultipartUpload handed the
     * finished object, so a client able to write another upload's stub --
     * upload ids are not secret, being what ListMultipartUploads returns --
     * decided what that upload published.  The stores keep that record
     * themselves now, but stubs left behind are still hidden from list(),
     * and whatever a client wrote there could be neither seen nor removed by
     * the bucket's owner.  No legitimate request carries one of these names.
     *
     * <p>Nor one with a later segment of the name: the prefix middleware
     * puts its own in front of the stub's, so a prefixed bucket's stubs rest
     * at "&lt;prefix&gt;.s3proxy-mpu-stub-...", which a client of the
     * backend bucket reached through another configuration -- an alias, say
     * -- could otherwise write.  A store over a filesystem that ignores case
     * finds the stub under {@code .S3PROXY-MPU-STUB-} as well, so the key is
     * folded first.
     *
     * <p>Refuse as well a key longer than S3 allows.  Only the request line
     * bounds the key of a URI, and nothing short of the body's own limit
     * bounds one arriving in a body -- the key field of a form POST, a key
     * of a multi-object delete.  A store must not be left to find out what
     * megabytes of key cost it: the nio2 stores make a directory for every
     * slash, and the in-memory filesystem of the transient one, which has no
     * path limit of its own, takes time quadratic in their number to do so.
     */
    private static void checkReservedBlobName(@Nullable String blobName) {
        if (blobName == null) {
            return;
        }
        // Every char encodes to at least one byte, so a key of more chars
        // than this is refused without encoding all of it.
        if (blobName.length() > MAX_BLOB_NAME_LENGTH ||
                blobName.getBytes(StandardCharsets.UTF_8).length >
                        MAX_BLOB_NAME_LENGTH) {
            throw new S3ProxyException(S3ErrorCode.KEY_TOO_LONG_ERROR);
        }
        if (ReservedNames.fold(blobName).startsWith(MULTIPART_STUB_PREFIX) ||
                blobName.toLowerCase(Locale.ROOT)
                        .contains("/" + MULTIPART_STUB_PREFIX)) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "The key " + MULTIPART_STUB_PREFIX +
                    "... is reserved by S3Proxy.");
        }
    }

    private static boolean isValidContainer(
            @Nullable String containerName) {
        if (containerName == null ||
                containerName.length() < 3 || containerName.length() > 255 ||
                containerName.startsWith(".") || containerName.endsWith(".") ||
                validateIpAddress(containerName) ||
                !VALID_BUCKET_FIRST_CHAR.matches(containerName.charAt(0)) ||
                !VALID_BUCKET.matchesAllOf(containerName)) {
            return false;
        }
        return true;
    }

    /**
     * Refuse what the service root does not answer.  "/" names no bucket and
     * is exempt from {@link #isValidContainer} so that ListBuckets can be
     * asked of it, but every other operation reads its bucket from the path
     * and finds the empty name there.  No bucket locator scopes that name to
     * an identity, and a store that keeps its buckets as directories may take
     * it for the directory holding all of them, where another identity's
     * bucket/key is just a key: DeleteObjects and a form POST sent to "/"
     * removed and replaced objects in buckets the caller was never given.
     * GET is ListBuckets, and OPTIONS a preflight that both paths refuse
     * where they dispatch it.
     */
    private static void checkServiceRootMethod(String method) {
        if (!method.equals("GET") && !method.equals("OPTIONS")) {
            throw new S3ProxyException(S3ErrorCode.METHOD_NOT_ALLOWED);
        }
    }

    public final void doHandle(HttpServletRequest baseRequest,
            HttpServletRequest request, HttpServletResponse response,
            InputStream is, @Nullable RequestContext ctx)
            throws IOException {
        String method = request.getMethod();
        String uri = request.getRequestURI();
        String originalUri = request.getRequestURI();

        String healthzUri = servicePath.isEmpty() ? "/healthz" :
                servicePath + "/healthz";
        // Only a GET of the bare path asks after the proxy's health.  With
        // a query it is a request of the bucket by that name, and under a
        // bucket's subdomain one for the key: both were answered with the
        // status instead.
        if (healthzUri.equals(uri) && MetricsHandler.isOwnRequest(request,
                virtualHost.map(host -> "." + host).orElse(null))) {
            handleStatuszRequest(response);
            return;
        }

        if (!this.servicePath.isEmpty()) {
            if (uri.length() > this.servicePath.length()) {
                uri = uri.substring(this.servicePath.length());
            }
        }

        // The path alone: the query string of a presigned URL carries the
        // access key and the signature.
        logger.debug("request: {} {}", method, request.getRequestURI());
        String hostHeader = request.getHeader(HttpHeaders.HOST);
        if (hostHeader != null && virtualHost.isPresent()) {
            // host names compare without regard to case, and the virtual
            // host is kept in lower case
            hostHeader = HostAndPort.fromString(hostHeader).getHost()
                    .toLowerCase(Locale.ROOT);
            String virtualHostSuffix = "." + virtualHost.orElseThrow();
            if (!hostHeader.equals(virtualHost.orElseThrow())) {
                if (hostHeader.endsWith(virtualHostSuffix)) {
                    String bucket = hostHeader.substring(0,
                            hostHeader.length() - virtualHostSuffix.length());
                    uri = "/" + bucket + uri;
                } else {
                    uri = "/" + hostHeader + uri;
                }
            }
        }

        response.addHeader(AwsHttpHeaders.REQUEST_ID, generateRequestId());

        boolean hasDateHeader = false;
        boolean hasXAmzDateHeader = false;
        for (String headerName : Collections.list(request.getHeaderNames())) {
            boolean sensitive = isSensitiveHeader(headerName);
            for (String headerValue : Collections.list(request.getHeaders(
                    headerName))) {
                logger.trace("header: {}: {}", headerName,
                        sensitive ? "<redacted>" :
                                Strings.nullToEmpty(headerValue));
            }
            if (headerName.equalsIgnoreCase(HttpHeaders.DATE)) {
                hasDateHeader = true;
            } else if (headerName.equalsIgnoreCase(AwsHttpHeaders.DATE)) {
                if (!Strings.isNullOrEmpty(request.getHeader(
                        AwsHttpHeaders.DATE))) {
                    hasXAmzDateHeader = true;
                }
            }
        }
        boolean haveBothDateHeader = false;
        if (hasDateHeader && hasXAmzDateHeader) {
            haveBothDateHeader = true;
        }

        // The bucket and key the request names, decoded once here so that the
        // anonymous path below and the authenticated one further down agree
        // about what they are.  getRequestURI leaves them as they arrived, so
        // reading them raw looks for a key spelled with the escapes rather
        // than the key those escapes stand for.
        String[] path = uri.split("/", 3);
        for (int i = 0; i < path.length; i++) {
            path[i] = percentDecode(path[i]);
        }

        // when access information is not provided in request header,
        // treat it as anonymous, return all public accessible information
        // -- or store it, where a bucket grants AllUsers WRITE
        if (!anonymousIdentity &&
                (method.equals("GET") || method.equals("HEAD") ||
                method.equals("POST") || method.equals("OPTIONS") ||
                method.equals("PUT") || method.equals("DELETE")) &&
                request.getHeader(HttpHeaders.AUTHORIZATION) == null &&
                // v2 or /v4
                request.getParameter("X-Amz-Algorithm") == null && // v4 query
                request.getParameter("AWSAccessKeyId") == null) {  // v2 query
            // Which store holds a bucket is the locator's to say, for an
            // unsigned request as for a signed one: a bucket assigned to a
            // store is served through that store's middlewares -- a
            // read-only one, say -- whoever is asking.
            AccessGrant anonymousGrant =
                    blobStoreLocator.locateAnonymousBlobStore(
                            path.length > 1 ? path[1] : null,
                            path.length > 2 ? path[2] : null);
            doHandleAnonymous(request, response, is, uri, path,
                    anonymousGrant != null ? anonymousGrant.blobStore() :
                            defaultBlobStore, ctx);
            // The bucket becomes a metrics label only now, and only if the
            // request was not refused, be it by an exception or by a status
            // alone.  Until then it is a
            // name that a client without credentials chose and that need
            // not exist, and every distinct label is kept for the life of
            // the process.
            if (ctx != null && path.length > 1 && !path[1].isEmpty() &&
                    response.getStatus() <
                            HttpServletResponse.SC_BAD_REQUEST) {
                ctx.setBucket(path[1]);
            }
            return;
        }

        // should according the AWSAccessKeyId=  Signature  or auth header nil
        if (!anonymousIdentity && !hasDateHeader && !hasXAmzDateHeader &&
                request.getParameter("X-Amz-Date") == null &&
                request.getParameter("Expires") == null) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                    "AWS authentication requires a valid Date or" +
                    " x-amz-date header");
        }

        BlobStore blobStore;
        String requestIdentity = null;
        String headerAuthorization = request.getHeader(
                HttpHeaders.AUTHORIZATION);
        S3AuthorizationHeader authHeader = null;
        boolean presignedUrl = false;
        // A request signed with temporary credentials carries their session
        // token; one signed for the sts service asks for such credentials.
        String sessionToken = null;
        boolean stsRequest = false;
        byte[] stsBody = null;
        Session session = null;

        if (!anonymousIdentity) {
            // An Authorization header naming a scheme that is not ours belongs
            // to something else the caller is talking to -- S3 reads the
            // signature out of the query string in that case rather than
            // refusing the request, so a presigned URL keeps working when the
            // client also carries a bearer token of its own.  A header naming
            // our scheme but failing to parse is still an error: falling back
            // would answer a malformed signature with AccessDenied instead.
            if (!Strings.isNullOrEmpty(headerAuthorization) &&
                    S3AuthorizationHeader.hasAwsScheme(headerAuthorization)) {
                try {
                    authHeader = new S3AuthorizationHeader(headerAuthorization);
                    //whether v2 or v4 (normal header and query)
                } catch (IllegalArgumentException iae) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, iae);
                }
                // A request signed in its header that also says its query
                // string is signed was taken for both: authenticated by the
                // header, then read as a presigned URL, whose body goes
                // unhashed -- which left an STS request without the form it
                // had posted, and a NullPointerException for an answer.  S3
                // refuses the request.
                if (request.getParameter("X-Amz-Algorithm") != null ||
                        request.getParameter("Signature") != null) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                            "Only one auth mechanism allowed; only the" +
                            " X-Amz-Algorithm query parameter, Signature" +
                            " query string parameter or the Authorization" +
                            " header should be specified");
                }
            }
            if (authHeader == null) {
                String algorithm = request.getParameter("X-Amz-Algorithm");
                if (algorithm == null) { //v2 query
                    String identity = request.getParameter("AWSAccessKeyId");
                    String signature = request.getParameter("Signature");
                    if (identity == null || signature == null) {
                        throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                    }
                    headerAuthorization = "AWS " + identity + ":" + signature;
                    presignedUrl = true;
                } else if (algorithm.equals("AWS4-HMAC-SHA256")) { //v4 query
                    String credential = request.getParameter(
                            "X-Amz-Credential");
                    String signedHeaders = request.getParameter(
                            "X-Amz-SignedHeaders");
                    String signature = request.getParameter(
                            "X-Amz-Signature");
                    if (credential == null || signedHeaders == null ||
                            signature == null) {
                        throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                    }
                    headerAuthorization = "AWS4-HMAC-SHA256" +
                            " Credential=" + credential +
                            ", requestSignedHeaders=" + signedHeaders +
                            ", Signature=" + signature;
                    presignedUrl = true;
                } else {
                    // The client's to correct, and S3 says which one it
                    // signs with; an IllegalArgumentException answered a
                    // bare InvalidRequest.
                    throw new S3ProxyException(
                            S3ErrorCode.AUTHORIZATION_QUERY_PARAMETERS_ERROR,
                            "X-Amz-Algorithm only supports" +
                            " \"AWS4-HMAC-SHA256\"");
                }

                try {
                    authHeader = new S3AuthorizationHeader(headerAuthorization);
                    //whether v2 or v4 (normal header and query)
                } catch (IllegalArgumentException iae) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, iae);
                }
            }
            requestIdentity = authHeader.getIdentity();
            if (stsHandler != null) {
                sessionToken = sessionToken(request);
                stsRequest = StsHandler.SERVICE.equals(
                        authHeader.getService());
                if (stsRequest) {
                    request.setAttribute(STS_REQUEST_ATTRIBUTE, true);
                    checkStsRequest(request, uri, presignedUrl, sessionToken);
                }
            }
        }

        long dateSkew = 0; //date for timeskew check

        //v2 GET /s3proxy-1080747708/foo?AWSAccessKeyId=local-identity&Expires=
        //1510322602&Signature=UTyfHY1b1Wgr5BFEn9dpPlWdtFE%3D)
        //have no date

        // non-anonymous requests always parse an Authorization header above
        if (authHeader != null) {
            boolean haveDate = true;

            AuthenticationType finalAuthType = null;
            if (authHeader.getAuthenticationType() ==
                    AuthenticationType.AWS_V2 &&
                    (authenticationType == AuthenticationType.AWS_V2 ||
                    authenticationType == AuthenticationType.AWS_V2_OR_V4)) {
                finalAuthType = AuthenticationType.AWS_V2;
            } else if (
                authHeader.getAuthenticationType() ==
                        AuthenticationType.AWS_V4 &&
                        (authenticationType == AuthenticationType.AWS_V4 ||
                    authenticationType == AuthenticationType.AWS_V2_OR_V4)) {
                finalAuthType = AuthenticationType.AWS_V4;
            } else if (authenticationType != AuthenticationType.NONE) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }

            // An x-amz-date that is present but unparseable -- empty or
            // malformed -- carries no time to compare against.  Answer
            // AccessDenied the way S3 does, rather than deferring to the
            // signature comparison below, which fails for an unrelated reason
            // and reports a misleading SignatureDoesNotMatch.
            String xAmzDate = request.getHeader(AwsHttpHeaders.DATE);
            if (xAmzDate != null) { //format diff between v2 and v4
                if (xAmzDate.isBlank()) {
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                            "AWS authentication requires a valid Date or" +
                            " x-amz-date header");
                }
                try {
                    if (finalAuthType == AuthenticationType.AWS_V2) {
                        dateSkew = request.getDateHeader(AwsHttpHeaders.DATE);
                        dateSkew /= 1000;
                        //case sensitive?
                    } else if (finalAuthType == AuthenticationType.AWS_V4) {
                        dateSkew = parseIso8601(xAmzDate);
                    }
                } catch (IllegalArgumentException iae) {
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                            "AWS authentication requires a valid Date or" +
                            " x-amz-date header", iae);
                }
            } else if (hasDateHeader) {
                try {
                    dateSkew = request.getDateHeader(HttpHeaders.DATE);
                    dateSkew /= 1000;
                } catch (IllegalArgumentException iae) {
                    try {
                        dateSkew = parseIso8601(request.getHeader(
                                HttpHeaders.DATE));
                    } catch (IllegalArgumentException iae2) {
                        throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED, iae);
                    }
                }
            } else if (!presignedUrl) {
                // Only a query signature states its time in the query,
                // where its expiry bounds it.  A header signature whose
                // date came as a parameter passed the check above for
                // want of a header and was then compared against no
                // clock at all, so that it stayed good for as long as its
                // credential did.
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                        "AWS authentication requires a valid Date or" +
                        " x-amz-date header");
            } else {
                haveDate = false;
            }
            if (haveDate) {
                isTimeSkewed(dateSkew, presignedUrl);
            }
        }

        // A V4 signature covers the whole query string, and a presigner may
        // put there what would otherwise be an x-amz-* header: the AWS SDK
        // for JavaScript moves all but a few.  Everything below looks for
        // them among the headers, so a URL signed to copy an object, its
        // x-amz-copy-source in the query string, verified and then ran as the
        // PutObject it is without one, storing whatever body its bearer sent.
        // Read such parameters as the headers they stand for from here on,
        // whenever the query string says it is signed this way -- save on a
        // request a V2 Authorization header authenticates: that signature
        // covers only the subresources, so it has signed none of them.  The
        // signature itself is still checked against baseRequest, which keeps
        // the headers and the query string apart as the signer did.
        if (request.getParameter("X-Amz-Algorithm") != null &&
                (authHeader == null || authHeader.getAuthenticationType() ==
                        AuthenticationType.AWS_V4)) {
            request = new QueryHeadersRequest(request);
        }

        checkSupportedParameters(request);

        // Temporary credentials act for the identity that minted them, so the
        // blob store and the secret to verify against are that identity's.
        String locatorIdentity = requestIdentity;
        if (sessionToken != null) {
            try {
                locatorIdentity = SessionToken.parentAccessKeyId(sessionToken);
            } catch (IllegalArgumentException iae) {
                throw new S3ProxyException(S3ErrorCode.INVALID_TOKEN, iae);
            }
        }
        AccessGrant grant = blobStoreLocator.locateBlobStore(
                locatorIdentity, path.length > 1 ? path[1] : null,
                path.length > 2 ? path[2] : null);
        if (anonymousIdentity) {
            if (grant == null) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
            // A presigned URL states when it stops working, and it stops
            // working here too.  The proxy cannot check the signature over
            // that window without a credential to check it against, so this
            // says nothing about who sent the request -- anyone who can reach
            // a proxy running without authorization can read from it, expiry
            // or no expiry.  What it does is keep a URL from outliving what it
            // says: a caller who asks for fifteen seconds and gets an object
            // an hour later has been told something untrue.
            checkPresignedExpiry(request);
            blobStore = grant.blobStore();
            is = maybeDecodeChunked(request, is);
        } else if (requestIdentity == null) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        } else {
            if (grant == null) {
                // STS names an unknown access key differently from S3.
                throw new S3ProxyException(sessionToken != null ?
                        S3ErrorCode.INVALID_TOKEN : stsRequest ?
                        S3ErrorCode.INVALID_CLIENT_TOKEN_ID :
                        S3ErrorCode.INVALID_ACCESS_KEY_ID);
            }
            // non-anonymous requests always parse an Authorization header
            requireNonNull(authHeader);

            String credential = grant.credential().orElseThrow(
                    () -> new S3ProxyException(S3ErrorCode.INVALID_ACCESS_KEY_ID));
            blobStore = grant.blobStore();
            if (sessionToken != null) {
                session = openSession(sessionToken, credential, authHeader);
                request.setAttribute(SESSION_ATTRIBUTE, session);
                // The signature is made with the temporary secret, which the
                // parent's secret and the temporary access key id determine.
                credential = SessionToken.secretAccessKey(
                        session.token().parentAccessKeyId(),
                        session.token().accessKeyId(), credential);
                // From here on the request acts as the parent: the bucket
                // listing and copy-source checks ask the locator what that
                // identity may reach, before the policy narrows it further.
                requestIdentity = requireNonNull(locatorIdentity);
            }

            checkPresignedExpiry(request);
            // The aim ?
            switch (authHeader.getAuthenticationType()) {
            case AWS_V2 -> {
                switch (authenticationType) {
                case AWS_V2, AWS_V2_OR_V4, NONE -> { }
                default -> throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
            }
            case AWS_V4 -> {
                switch (authenticationType) {
                case AWS_V4, AWS_V2_OR_V4, NONE -> { }
                default -> throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
            }
            case NONE -> { }
            // A parsed header is V2 or V4 and nothing else, so reaching
            // here is S3Proxy's fault, a 500, not the client's, the 400 an
            // IllegalArgumentException answers.
            default -> throw new AssertionError("Unhandled type: " +
                    authHeader.getAuthenticationType());
            }

            String expectedSignature = null;
            AwsSignature.SignatureDetail signatureDetail = null;

            if (authHeader.getHmacAlgorithm() == null) { //v2
                // When presigned url is generated, it doesn't consider
                // service path
                String uriForSigning = presignedUrl ? uri : this.servicePath +
                        uri;
                // The canonicalized resource of a bucket-level request is
                // "/bucket/": the request URI relative to the bucket is "/",
                // which a virtual-host-style request line carries literally
                // while a path-style one carries only "/bucket".  Clients sign
                // the former in both cases, so accept it alongside the URI as
                // sent.
                List<String> urisForSigning = isBucketRootUri(uri) ?
                        List.of(uriForSigning, uriForSigning + "/") :
                        List.of(uriForSigning);
                // A request with both Date and x-amz-date signs an empty
                // date and x-amz-date among the headers, by the
                // specification.  Its DELETE example instead signs the
                // x-amz-date value as the date, which is all this accepted;
                // that form is kept for the clients written to the example.
                List<Boolean> dateForms = haveBothDateHeader ?
                        List.of(false, true) : List.of(false);
                // the first form is the one a mismatch is reported against
                AwsSignature.SignatureDetail matched = null;
                for (boolean exampleDateForm : dateForms) {
                    for (String candidate : urisForSigning) {
                        var detail = AwsSignature.createAuthorizationSignature(
                                request, candidate, credential, presignedUrl,
                                exampleDateForm);
                        if (signatureDetail == null) {
                            signatureDetail = detail;
                        }
                        if (matched == null && constantTimeEquals(
                                detail.signature(),
                                authHeader.getSignature())) {
                            matched = detail;
                        }
                    }
                }
                if (matched != null) {
                    signatureDetail = matched;
                }
                expectedSignature = requireNonNull(signatureDetail)
                        .signature();
            } else {
                // The signature names the service it was made for, and a
                // signature made for one service must not authorize a
                // request to the other.
                String service = stsRequest ? StsHandler.SERVICE : "s3";
                if (!method.equals("OPTIONS") &&
                        !service.equals(authHeader.getService())) {
                    throw new S3ProxyException(
                            S3ErrorCode.SIGNATURE_DOES_NOT_MATCH,
                            "Credential should be scoped to correct" +
                            " service: '" + service + "'.");
                }
                String contentSha256 = request.getHeader(
                        AwsHttpHeaders.CONTENT_SHA256);
                // The header value once the buffered payload has hashed to
                // it, letting the canonical request reuse the digest rather
                // than hash the body a second time.  Stays null on the paths
                // that never verify the body against the header.
                String verifiedContentSha256 = null;
                try {
                    byte[] payload;
                    if (request.getParameter("X-Amz-Algorithm") != null) {
                        payload = new byte[0];
                    } else if ("STREAMING-AWS4-HMAC-SHA256-PAYLOAD".equals(
                            contentSha256) ||
                            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER".equals(
                            contentSha256)) {
                        payload = new byte[0];
                        // ChunkedInputStream constructed below after deriving
                        // the signing key so per-chunk signatures can be
                        // verified.
                    } else if ("STREAMING-UNSIGNED-PAYLOAD-TRAILER".equals(contentSha256)) {
                        payload = new byte[0];
                        is = new ChunkedInputStream(is, v4MaxChunkSize, request.getHeader(AwsHttpHeaders.TRAILER));
                    } else if ("UNSIGNED-PAYLOAD".equals(contentSha256)) {
                        payload = new byte[0];
                    } else {
                        // The signature covers a digest of the body, so the
                        // body has to be in hand before the request can be
                        // authenticated: everything read here is read on
                        // behalf of a caller who has so far offered only an
                        // access key id, which is not a secret.  Refuse a
                        // length that says up front it will not fit, rather
                        // than reading the limit's worth to find out, and
                        // read a length that will fit into a buffer of
                        // exactly that size, since growing one of unknown
                        // size ends up holding twice the body it keeps.
                        long maxLength = stsRequest ? MAX_STS_REQUEST_SIZE :
                                v4MaxNonChunkedRequestSize;
                        long declaredLength = request.getContentLengthLong();
                        if (declaredLength > maxLength) {
                            throw new S3ProxyException(
                                    S3ErrorCode.MAX_MESSAGE_LENGTH_EXCEEDED);
                        }
                        // held before anything has said who sent it
                        is = preAuthBodyBudget.track(request, is);
                        if (declaredLength >= 0 &&
                                declaredLength <= MAX_BUFFERED_PAYLOAD) {
                            payload = is.readNBytes((int) declaredLength);
                            // On to the end, which Jetty has already found:
                            // a body read only to its length is not finished
                            // in its eyes, and the drain after the response
                            // then waited a second for more of it, delaying
                            // the next request on the connection.
                            if (payload.length == declaredLength) {
                                is.read();
                            }
                        } else {
                            // A body of unannounced length, e.g. one framed
                            // by Transfer-Encoding: chunked.
                            payload = ByteStreams.limit(is, maxLength + 1)
                                    .readAllBytes();
                            if (payload.length == maxLength + 1) {
                                throw new S3ProxyException(
                                        S3ErrorCode
                                        .MAX_MESSAGE_LENGTH_EXCEEDED);
                            }
                        }

                        // An STS client sends no x-amz-content-sha256: the
                        // payload hash goes into the canonical request
                        // instead, computed from the body itself.
                        if (!(stsRequest && contentSha256 == null)) {
                            // maybe we should check this when signing,
                            // a lot of dup code with aws sign code.
                            MessageDigest md = MessageDigest.getInstance(
                                requireNonNull(authHeader.getHashAlgorithm()));
                            byte[] hash = md.digest(payload);
                            if (!HexFormat.of().formatHex(hash)
                                    .equals(contentSha256)) {
                                throw new S3ProxyException(
                                        S3ErrorCode
                                        .X_AMZ_CONTENT_S_H_A_256_MISMATCH);
                            }
                            verifiedContentSha256 = contentSha256;
                        }
                        if (stsRequest) {
                            stsBody = payload;
                        }
                        is = new ByteArrayInputStream(payload);
                    }

                    // originalUri already includes the service path and, unlike
                    // uri, does not have the virtual host bucket prepended,
                    // matching what clients sign for v4.
                    String uriForSigning = originalUri;
                    String pinnedSha256 = AwsSignature.pinnedPayloadHash(
                            baseRequest);
                    signatureDetail = AwsSignature
                            .createAuthorizationSignatureV4(// v4 sign
                            baseRequest, authHeader, payload, uriForSigning,
                            credential, presignedUrl, pinnedSha256,
                            verifiedContentSha256);
                    expectedSignature = signatureDetail.signature();
                    // A URL that pins a payload hash may have signed it on the
                    // payload line or left UNSIGNED-PAYLOAD there: the AWS SDK
                    // presigner writes the token whatever headers it signs,
                    // while other signers write the hash.  Both spellings need
                    // the same secret, so accepting either costs nothing.
                    if (pinnedSha256 != null && !constantTimeEquals(
                            expectedSignature, authHeader.getSignature())) {
                        signatureDetail = AwsSignature
                                .createAuthorizationSignatureV4(
                                baseRequest, authHeader, payload, uriForSigning,
                                credential, presignedUrl, /*pinnedHash=*/ null,
                                verifiedContentSha256);
                        expectedSignature = signatureDetail.signature();
                    }
                    if ("STREAMING-AWS4-HMAC-SHA256-PAYLOAD".equals(
                            contentSha256) ||
                            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER".equals(
                            contentSha256)) {
                        byte[] signingKey = AwsSignature.deriveSigningKeyV4(
                                authHeader, credential);
                        String scope = authHeader.getDate() + "/" +
                                authHeader.getRegion() + "/" +
                                authHeader.getService() + "/aws4_request";
                        String timestamp = requireNonNull(
                                AwsSignature.requestTimestampV4(request));
                        // empty rather than null without the header: the
                        // payload type says trailing headers follow, and
                        // their signature is checked whatever they are
                        String trailer = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
                                .equals(contentSha256) ?
                                Strings.nullToEmpty(request.getHeader(
                                        AwsHttpHeaders.TRAILER)) :
                                null;
                        is = new ChunkedInputStream(is, v4MaxChunkSize,
                                expectedSignature, signingKey,
                                authHeader.getHmacAlgorithm(), timestamp,
                                scope, trailer);
                    }
                } catch (InvalidKeyException | NoSuchAlgorithmException e) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, e);
                }
            }

            // AWS does not check signatures with OPTIONS verb
            if (!method.equals("OPTIONS") && !constantTimeEquals(
                    expectedSignature, authHeader.getSignature())) {
                throw signatureDoesNotMatch(baseRequest, authHeader,
                        signatureDetail, presignedUrl);
            }

            // A V4 signature covers only the headers the request named as
            // signed, so an x-amz-* header outside that list rides along
            // uncovered: the signature verifies without it, yet the handlers
            // below still read it.  One that steers the request -- a bare
            // presigned PUT gaining x-amz-copy-source to copy an object the
            // URL never named, x-amz-acl to publish it -- would then do what
            // the URL was never signed to permit.  S3 refuses any request
            // carrying an unsigned x-amz-* header; so does the proxy, once
            // the signature over the headers it did sign has checked out.
            // V2 folds every x-amz-* header into its signature already, so
            // this covers only the V4 schemes, which name a subset.
            if (authHeader.getHmacAlgorithm() != null &&
                    !method.equals("OPTIONS")) {
                List<String> unsigned = AwsSignature.unsignedRequestHeaders(
                        baseRequest, presignedUrl);
                if (!unsigned.isEmpty()) {
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                            "There were headers present in the request which" +
                            " were not signed", /*cause=*/ null,
                            Map.of("HeadersNotSigned",
                                    String.join(";", unsigned)));
                }
            }

            // S3 takes a body in unsigned chunks only from a request whose
            // signature is in its headers, and refuses one sent to a
            // presigned URL.  Nothing here decodes one either, so its
            // framing would be stored as part of the object.
            if (presignedUrl && authHeader.getHmacAlgorithm() != null &&
                    (method.equals("PUT") || method.equals("POST")) &&
                    "STREAMING-UNSIGNED-PAYLOAD-TRAILER".equals(
                            baseRequest.getHeader(
                                    AwsHttpHeaders.CONTENT_SHA256))) {
                checkDecodedContentLength(baseRequest);
                throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                        "A presigned URL does not accept a body in unsigned" +
                        " chunks.");
            }

            // A presigned URL that signed x-amz-content-sha256 pins the body
            // it may upload, which is the point of signing it: the URL becomes
            // usable for one payload rather than any.  Enforce that as the
            // body streams by, since the hash arrived signed and needs no
            // buffering to check, unlike the header-authorized path above.
            String pinnedSha256 = AwsSignature.pinnedPayloadHash(baseRequest);
            if (pinnedSha256 != null) {
                is = new ChecksumValidatingInputStream(is,
                        FlexChecksum.SHA256.newChecksum(),
                        HexFormat.of().parseHex(pinnedSha256),
                        request.getContentLengthLong(),
                        S3ErrorCode.X_AMZ_CONTENT_S_H_A_256_MISMATCH);
            }

            if (stsRequest) {
                setOperation(ctx, S3Operation.GET_FEDERATION_TOKEN);
                requireNonNull(stsHandler).handle(requireNonNull(stsBody),
                        response, requestIdentity, credential,
                        Strings.nullToEmpty(response.getHeader(
                                AwsHttpHeaders.REQUEST_ID)),
                        Instant.now());
                return;
            }
        }

        // Emit NotImplemented for unknown x-amz- headers.  This comes after
        // authentication so that a header the request did not sign is
        // refused as that, 403, the way S3 refuses it, rather than as a
        // feature the proxy lacks.
        checkUnknownHeaders(request);

        // Validate container name
        if (uri.equals("/")) {
            checkServiceRootMethod(method);
        } else if (!isValidContainer(path[1])) {
            if (method.equals("PUT") &&
                    (path.length <= 2 || path[2].isEmpty()) &&
                    !"".equals(request.getParameter("acl")))  {
                throw new S3ProxyException(S3ErrorCode.INVALID_BUCKET_NAME);
            } else {
                throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET);
            }
        }

        checkVersionId(request, blobStore);
        checkServerSideEncryption(request, blobStore);
        checkObjectLock(request, blobStore, path, /*anonymous=*/ false);
        checkTagging(request, blobStore, /*anonymous=*/ false);
        checkBucketAccessControls(request, blobStore, path,
                /*anonymous=*/ false);
        checkWriteParameters(request, path);

        if (path.length > 2) {
            checkReservedBlobName(path[2]);
        }

        String uploadId = request.getParameter("uploadId");

        if (ctx != null && path.length > 1 && !path[1].isEmpty()) {
            ctx.setBucket(path[1]);
        }

        switch (method) {
        case "DELETE" -> {
            if (path.length <= 2 || path[2].isEmpty()) {
                if (request.getParameter("encryption") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.DELETE_BUCKET_ENCRYPTION);
                    handleDeleteBucketEncryption(request, response, blobStore,
                            path[1]);
                    return;
                }
                if (request.getParameter("ownershipControls") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.DELETE_BUCKET_OWNERSHIP_CONTROLS);
                    var unused = blobStore.deleteBucketOwnershipControls(
                            DeleteBucketOwnershipControlsRequest.builder()
                                    .bucket(path[1])
                                    .build());
                    addCorsResponseHeader(request, response);
                    response.setStatus(HttpServletResponse.SC_NO_CONTENT);
                    return;
                }
                if (request.getParameter("tagging") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.DELETE_BUCKET_TAGGING);
                    var unused = blobStore.deleteBucketTagging(
                            DeleteBucketTaggingRequest.builder()
                                    .bucket(path[1])
                                    .build());
                    addCorsResponseHeader(request, response);
                    response.setStatus(HttpServletResponse.SC_NO_CONTENT);
                    return;
                }
                if (request.getParameter("publicAccessBlock") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.DELETE_PUBLIC_ACCESS_BLOCK);
                    var unused = blobStore.deletePublicAccessBlock(
                            DeletePublicAccessBlockRequest.builder()
                                    .bucket(path[1])
                                    .build());
                    addCorsResponseHeader(request, response);
                    response.setStatus(HttpServletResponse.SC_NO_CONTENT);
                    return;
                }
                // Anything else in the query was refused by
                // checkWriteParameters, so this is DeleteBucket.
                authorize(ctx, session, request, path,
                        S3Operation.DELETE_BUCKET);
                handleContainerDelete(request, response, blobStore, path[1]);
                return;
            } else if (request.getParameter("tagging") != null) {
                authorize(ctx, session, request, path,
                        S3Operation.DELETE_OBJECT_TAGGING);
                handleDeleteObjectTagging(request, response, blobStore,
                        path[1], path[2]);
                return;
            } else if (uploadId != null) {
                authorize(ctx, session, request, path,
                        S3Operation.ABORT_MULTIPART_UPLOAD);
                handleAbortMultipartUpload(request, response, blobStore,
                        path[1], path[2], uploadId);
                return;
            } else {
                authorize(ctx, session, request, path,
                        S3Operation.DELETE_OBJECT);
                handleBlobRemove(request, response, blobStore, path[1],
                        path[2]);
                return;
            }
        }
        case "GET" -> {
            if (uri.equals("/")) {
                authorize(ctx, session, request, path,
                        S3Operation.LIST_BUCKETS);
                handleContainerList(request, response, blobStore,
                        requestIdentity);
                return;
            } else if (path.length <= 2 || path[2].isEmpty()) {
                if (request.getParameter("acl") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_BUCKET_ACL);
                    handleGetContainerAcl(request, response, blobStore,
                            path[1]);
                    return;
                } else if (request.getParameter("encryption") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_BUCKET_ENCRYPTION);
                    handleGetBucketEncryption(request, response, blobStore,
                            path[1]);
                    return;
                } else if (request.getParameter("location") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_BUCKET_LOCATION);
                    handleContainerLocation(request, response, blobStore,
                            path[1]);
                    return;
                } else if (request.getParameter("ownershipControls") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_BUCKET_OWNERSHIP_CONTROLS);
                    handleGetBucketOwnershipControls(request, response,
                            blobStore, path[1]);
                    return;
                } else if (request.getParameter("publicAccessBlock") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_PUBLIC_ACCESS_BLOCK);
                    handleGetPublicAccessBlock(request, response, blobStore,
                            path[1]);
                    return;
                } else if (request.getParameter("object-lock") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_OBJECT_LOCK_CONFIGURATION);
                    handleGetObjectLockConfiguration(request, response,
                            blobStore, path[1]);
                    return;
                } else if (request.getParameter("policy") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_BUCKET_POLICY);
                    handleBucketPolicy(blobStore, path[1]);
                    return;
                } else if (request.getParameter("tagging") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_BUCKET_TAGGING);
                    handleGetBucketTagging(request, response, blobStore,
                            path[1]);
                    return;
                } else if (request.getParameter("uploads") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.LIST_MULTIPART_UPLOADS);
                    handleListMultipartUploads(request, response, blobStore,
                            path[1]);
                    return;
                } else if (request.getParameter("versioning") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_BUCKET_VERSIONING);
                    handleGetBucketVersioning(request, response, blobStore,
                            path[1]);
                    return;
                } else if (request.getParameter("versions") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.LIST_OBJECT_VERSIONS);
                    handleListObjectVersions(request, response, blobStore,
                            path[1]);
                    return;
                }
                authorize(ctx, session, request, path,
                        S3Operation.LIST_OBJECTS_V2);
                handleBlobList(request, response, blobStore, path[1]);
                return;
            } else {
                if (request.getParameter("acl") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_OBJECT_ACL);
                    handleGetBlobAcl(request, response, blobStore, path[1],
                            path[2]);
                    return;
                } else if (request.getParameter("attributes") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_OBJECT_ATTRIBUTES);
                    handleGetObjectAttributes(request, response, blobStore,
                            path[1], path[2]);
                    return;
                } else if (request.getParameter("legal-hold") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_OBJECT_LEGAL_HOLD);
                    handleGetObjectLegalHold(request, response, blobStore,
                            path[1], path[2]);
                    return;
                } else if (request.getParameter("retention") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_OBJECT_RETENTION);
                    handleGetObjectRetention(request, response, blobStore,
                            path[1], path[2]);
                    return;
                } else if (request.getParameter("tagging") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.GET_OBJECT_TAGGING);
                    handleGetObjectTagging(request, response, blobStore,
                            path[1], path[2]);
                    return;
                } else if (uploadId != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.LIST_PARTS);
                    handleListParts(request, response, blobStore, path[1],
                            path[2], uploadId);
                    return;
                }
                authorize(ctx, session, request, path,
                        S3Operation.GET_OBJECT);
                handleGetBlob(request, response, blobStore, path[1],
                        path[2], /*onlyIfPublicRead=*/ false);
                return;
            }
        }
        case "HEAD" -> {
            if (path.length <= 2 || path[2].isEmpty()) {
                authorize(ctx, session, request, path,
                        S3Operation.HEAD_BUCKET);
                handleContainerExists(request, response, blobStore, path[1]);
                return;
            } else {
                authorize(ctx, session, request, path,
                        S3Operation.HEAD_OBJECT);
                handleBlobMetadata(request, response, blobStore, path[1],
                        path[2], /*onlyIfPublicRead=*/ false);
                return;
            }
        }
        case "POST" -> {
            if (request.getParameter("delete") != null) {
                authorize(ctx, session, request, path,
                        S3Operation.DELETE_OBJECTS);
                handleMultiBlobRemove(request, response, is, blobStore,
                        requestIdentity, path[1]);
                return;
            } else if ((path.length <= 2 || path[2].isEmpty()) &&
                    (request.getParameter("uploads") != null ||
                    uploadId != null)) {
                // Creating and completing an upload are an object's
                // operations, and a POST that names only the bucket has no
                // key to give them.
                throw new S3ProxyException(S3ErrorCode.METHOD_NOT_ALLOWED);
            } else if (request.getParameter("uploads") != null) {
                authorize(ctx, session, request, path,
                        S3Operation.CREATE_MULTIPART_UPLOAD);
                handleInitiateMultipartUpload(request, response, blobStore,
                        path[1], path[2]);
                return;
            } else if (uploadId != null &&
                    request.getParameter("partNumber") == null) {
                authorize(ctx, session, request, path,
                        S3Operation.COMPLETE_MULTIPART_UPLOAD);
                handleCompleteMultipartUpload(request, response, is, blobStore,
                        path[1], path[2], uploadId);
                return;
            }
        }
        case "PUT" -> {
            if (path.length <= 2 || path[2].isEmpty()) {
                if (request.getParameter("acl") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.PUT_BUCKET_ACL);
                    handleSetContainerAcl(request, response, is, blobStore,
                            path[1]);
                    return;
                }
                if (request.getParameter("encryption") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.PUT_BUCKET_ENCRYPTION);
                    handleSetBucketEncryption(request, response, is, blobStore,
                            path[1]);
                    return;
                }
                if (request.getParameter("tagging") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.PUT_BUCKET_TAGGING);
                    handlePutBucketTagging(request, response, is, blobStore,
                            path[1]);
                    return;
                }
                if (request.getParameter("ownershipControls") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.PUT_BUCKET_OWNERSHIP_CONTROLS);
                    handlePutBucketOwnershipControls(request, response, is,
                            blobStore, path[1]);
                    return;
                }
                if (request.getParameter("publicAccessBlock") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.PUT_PUBLIC_ACCESS_BLOCK);
                    handlePutPublicAccessBlock(request, response, is,
                            blobStore, path[1]);
                    return;
                }
                if (request.getParameter("object-lock") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.PUT_OBJECT_LOCK_CONFIGURATION);
                    handlePutObjectLockConfiguration(request, response, is,
                            blobStore, path[1]);
                    return;
                }
                if (request.getParameter("versioning") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.PUT_BUCKET_VERSIONING);
                    handleSetBucketVersioning(request, response, is, blobStore,
                            path[1]);
                    return;
                }
                authorize(ctx, session, request, path,
                        S3Operation.CREATE_BUCKET);
                handleContainerCreate(request, response, is, blobStore,
                        path[1]);
                return;
            } else if (request.getParameter("tagging") != null) {
                authorize(ctx, session, request, path,
                        S3Operation.PUT_OBJECT_TAGGING);
                handlePutObjectTagging(request, response, is, blobStore,
                        path[1], path[2]);
                return;
            } else if (request.getParameter("legal-hold") != null) {
                authorize(ctx, session, request, path,
                        S3Operation.PUT_OBJECT_LEGAL_HOLD);
                handlePutObjectLegalHold(request, response, is, blobStore,
                        path[1], path[2]);
                return;
            } else if (request.getParameter("retention") != null) {
                authorize(ctx, session, request, path,
                        S3Operation.PUT_OBJECT_RETENTION);
                handlePutObjectRetention(request, response, is, blobStore,
                        path[1], path[2]);
                return;
            } else if (request.getParameter("acl") != null &&
                    uploadId != null) {
                // nor is a part of an upload an ACL: this stored the part
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                        "Conflicting query string parameters: acl, " +
                        (request.getParameter("partNumber") != null ?
                                "partNumber, " : "") + "uploadId");
            } else if (request.getParameter("acl") != null &&
                    request.getHeader(AwsHttpHeaders.COPY_SOURCE) != null) {
                // A request for the ACL that also names a copy source was
                // dispatched as the copy, which replaced the object and
                // never looked at the ACL.  S3 refuses it.
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                        "You can only specify a copy source header for" +
                        " copy requests.");
            } else if (uploadId != null) {
                if (request.getHeader(AwsHttpHeaders.COPY_SOURCE) != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.UPLOAD_PART_COPY);
                    handleCopyPart(request, response, blobStore,
                            requestIdentity, path[1], path[2], uploadId);
                } else {
                    authorize(ctx, session, request, path,
                            S3Operation.UPLOAD_PART);
                    handleUploadPart(request, response, is, blobStore, path[1],
                            path[2], uploadId);
                }
                return;
            } else if (request.getHeader(AwsHttpHeaders.COPY_SOURCE) != null) {
                authorize(ctx, session, request, path,
                        S3Operation.COPY_OBJECT);
                handleCopyBlob(request, response, blobStore,
                        requestIdentity, path[1], path[2]);
                return;
            } else {
                if (request.getParameter("acl") != null) {
                    authorize(ctx, session, request, path,
                            S3Operation.PUT_OBJECT_ACL);
                    handleSetBlobAcl(request, response, is, blobStore, path[1],
                            path[2]);
                    return;
                }
                authorize(ctx, session, request, path,
                        S3Operation.PUT_OBJECT);
                handlePutBlob(request, response, is, blobStore, path[1],
                        path[2]);
                return;
            }
        }
        case "OPTIONS" -> {
            authorize(ctx, session, request, path,
                    S3Operation.OPTIONS_OBJECT);
            if (uri.equals("/")) {
                // A preflight is answered for a bucket and the service root
                // is none, which is how the anonymous path answers it too.
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
            handleOptionsBlob(request, response, blobStore, path[1]);
            return;
        }
        default -> { }
        }
        setOperation(ctx, S3Operation.UNKNOWN);
        logger.error("Unknown method {} with URI {}",
                method, request.getRequestURI());
        throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
    }

    /**
     * Whether x-amz-acl asks for an access other than the private that an
     * object is written with anyway.  An anonymous PUT reaches the store on
     * the bucket's WRITE grant alone, which says the caller may add an object,
     * not that it may choose who else reads it; without this the header let
     * anyone who could write to a public-write bucket publish what it wrote,
     * the very thing the neighbouring ?acl and x-amz-copy-source checks
     * refuse.  A header naming private asks for no change and is let through:
     * clients send it as a matter of course, and refusing it would break
     * uploads that requested nothing.
     */
    private static boolean requestsNonPrivateAcl(HttpServletRequest request) {
        String cannedAcl = request.getHeader(AwsHttpHeaders.ACL);
        return cannedAcl != null && !cannedAcl.equalsIgnoreCase("private");
    }

    private static void setOperation(@Nullable RequestContext ctx,
            S3Operation operation) {
        if (ctx != null) {
            ctx.setOperation(operation);
        }
    }

    /**
     * Record the operation a request performs and, for a request made with
     * temporary credentials, refuse it unless the session policy allows it.
     * Every operation an authenticated request can reach passes through here
     * before its handler runs.
     */
    private static void authorize(@Nullable RequestContext ctx,
            @Nullable Session session, HttpServletRequest request,
            String[] path, S3Operation operation) {
        setOperation(ctx, operation);
        if (session != null) {
            session.authorize(operation, request,
                    path.length > 1 ? path[1] : null,
                    path.length > 2 ? path[2] : null);
        }
    }

    /**
     * The session token a request carries, in the header a signed request
     * sends it in or the query parameter a presigned URL does.  Either way it
     * is signed: a V4 signature refuses an unsigned x-amz-* header, and the
     * query string is part of what it signs.  A request carrying more than
     * one is refused rather than read one way or the other.
     */
    private static @Nullable String sessionToken(HttpServletRequest request) {
        List<String> headers = Collections.list(request.getHeaders(
                AwsHttpHeaders.SECURITY_TOKEN));
        String[] params = request.getParameterValues("X-Amz-Security-Token");
        int count = headers.size() + (params == null ? 0 : params.length);
        if (count == 0) {
            return null;
        } else if (count > 1) {
            throw new S3ProxyException(S3ErrorCode.INVALID_TOKEN,
                    "The request carries more than one session token.");
        }
        return headers.isEmpty() ? requireNonNull(params)[0] : headers.get(0);
    }

    /**
     * Refuse an STS request this proxy cannot answer before reading it.  The
     * query protocol posts a form to the service root, and its body is
     * signed by hash, so a presigned URL or an unsigned or streamed payload
     * cannot carry one.  Temporary credentials may not mint more, which would
     * let a session renew itself past the expiry it was given.
     */
    private static void checkStsRequest(HttpServletRequest request,
            String uri, boolean presignedUrl, @Nullable String sessionToken) {
        if (!request.getMethod().equals("POST") || !uri.equals("/")) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ACTION,
                    "STS requests are POSTed to /.");
        }
        if (presignedUrl) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                    "STS requests must be signed in the Authorization" +
                    " header.");
        }
        if (sessionToken != null) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                    "Cannot call GetFederationToken with session" +
                    " credentials.");
        }
        String contentSha256 = request.getHeader(AwsHttpHeaders.CONTENT_SHA256);
        if (contentSha256 != null &&
                !SHA256_HEX.matcher(contentSha256).matches()) {
            throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                    "STS requests must sign their payload.");
        }
    }

    /**
     * Verify a session token against the secret of the identity it names
     * and open the session it describes.  The token is authenticated
     * encryption under a key only that secret yields, so a token that
     * decodes was minted by this proxy for that identity and has not been
     * altered since.
     */
    private static Session openSession(String sessionToken,
            String parentCredential, S3AuthorizationHeader authHeader) {
        if (authHeader.getAuthenticationType() != AuthenticationType.AWS_V4) {
            throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                    "Temporary credentials require AWS Signature Version 4.");
        }
        SessionToken token;
        try {
            token = SessionToken.decode(sessionToken, parentCredential);
        } catch (IllegalArgumentException iae) {
            throw new S3ProxyException(S3ErrorCode.INVALID_TOKEN, iae);
        }
        if (!token.accessKeyId().equals(authHeader.getIdentity())) {
            throw new S3ProxyException(S3ErrorCode.INVALID_TOKEN,
                    "The session token does not belong to this access key.");
        }
        if (!Instant.now().isBefore(token.expiration())) {
            throw new S3ProxyException(S3ErrorCode.EXPIRED_TOKEN);
        }
        try {
            return new Session(token, SessionPolicy.parse(token.policy()));
        } catch (IllegalArgumentException iae) {
            throw new S3ProxyException(S3ErrorCode.INVALID_TOKEN, iae);
        }
    }

    /**
     * Refuse the parameters that replace response headers on a read, which S3
     * honours only for a request it can attribute to a caller.  They let the
     * URL decide what the response says it contains -- text/html for an object
     * stored as JSON, say, or a Content-Disposition naming a filename the
     * object does not have.  On a request nobody signed that turns any object
     * a reader can fetch into markup served from the proxy's own origin, so
     * the caller has to prove it holds a credential before it may choose.
     *
     * <p>A presigned URL may still carry them: it reaches doHandle rather than
     * here, and they are part of the query string it signs.
     */
    private static void checkNoResponseHeaderOverrides(
            HttpServletRequest request) {
        for (String parameter : RESPONSE_HEADER_OVERRIDES) {
            if (request.getParameter(parameter) != null) {
                throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                        "Request specific response headers cannot be used for" +
                        " anonymous GET requests.");
            }
        }
    }

    /**
     * Refuse a response-* override that no header can carry, before any
     * header is written: the error that refuses it would otherwise go out
     * with the object's headers already on it.
     */
    private static void checkResponseHeaderOverrides(
            HttpServletRequest request) {
        for (String parameter : RESPONSE_HEADER_OVERRIDES) {
            String value = request.getParameter(parameter);
            if (value != null) {
                HeaderValues.override(value);
            }
        }
    }

    /**
     * Whether anyone may read the object an unsigned GET or HEAD names.
     * Access is kept per version, so the version asked after is the one the
     * read that follows serves: the one handleGetBlob and handleBlobMetadata
     * take from the versionId parameter, on the same condition.  Asking
     * after the current version instead answered a private version to
     * anyone who named it, once a later version of the key was public-read.
     */
    private static boolean checkPublicAccess(HttpServletRequest request,
            BlobStore blobStore, String containerName, String blobName) {
        String versionId = blobStore.supportsVersioning() ?
                request.getParameter("versionId") : null;
        try {
            if (!blobStore.supportsBlobAccessControls()) {
                BucketCannedACL access = blobStore.getContainerAccess(
                        containerName);
                return access == BucketCannedACL.PUBLIC_READ ||
                        access == BucketCannedACL.PUBLIC_READ_WRITE;
            }
            ObjectCannedACL access = versionId == null ?
                    blobStore.getBlobAccess(containerName, blobName) :
                    blobStore.getBlobAccess(containerName, blobName,
                            versionId);
            if (access == ObjectCannedACL.PUBLIC_READ) {
                return true;
            }
            // The key is there and is private.  A missing key is refused
            // below only once the store was asked for the bucket's ACL,
            // which is a round trip to a remote one, so ask for it here too
            // and make no use of the answer: returning without it refused a
            // private key that much sooner than a missing one, and the time
            // the same AccessDenied took told anyone which keys a private
            // bucket holds.
            var unused = checkPublicListAccess(blobStore, containerName);
            return false;
        } catch (S3Exception | UnsupportedOperationException e) {
            refuseAnonymousRead(e, blobStore, containerName, versionId);
            return false;
        }
    }

    /**
     * Whether the store is left to judge an unsigned GET or HEAD of an
     * object by itself, which it does as it reads, instead of being asked
     * for the object's ACL first -- the request the store makes again to
     * judge the object it then opens.  Not for a subresource, which an ACL
     * grant never reaches and is refused whatever the object's ACL.
     */
    private static boolean judgesPublicReadOf(HttpServletRequest request,
            BlobStore blobStore) {
        return blobStore.judgesPublicRead() &&
                request.getParameter("acl") == null &&
                request.getParameter("attributes") == null &&
                request.getParameter("tagging") == null &&
                request.getParameter("uploadId") == null;
    }

    /** An anonymous read, which may fail as a store fails one. */
    @FunctionalInterface
    private interface AnonymousRead {
        void run() throws IOException;
    }

    /**
     * Runs an anonymous read that the store judges, and answers its
     * failures as checkPublicAccess answers them.  A private object costs
     * the store a request to find it and one for its ACL, as a missing one
     * costs it the first and this the bucket's ACL, so the two refusals
     * take the same time.
     */
    private static void readAnonymously(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, AnonymousRead read) throws IOException {
        String versionId = blobStore.supportsVersioning() ?
                request.getParameter("versionId") : null;
        try {
            read.run();
        } catch (S3Exception | UnsupportedOperationException e) {
            if (response.isCommitted()) {
                // too late to answer otherwise: what was sent stands
                throw e;
            }
            refuseAnonymousRead(e, blobStore, containerName, versionId);
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED, e);
        }
    }

    /**
     * Rethrows a failure to read the object an anonymous GET or HEAD names
     * the way S3 answers such a caller, or returns where it says no more
     * than that the object is not public to read.
     */
    private static void refuseAnonymousRead(RuntimeException e,
            BlobStore blobStore, String containerName,
            @Nullable String versionId) {
        if (e instanceof NoSuchBucketException) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET, e);
        }
        if (e instanceof NoSuchKeyException) {
            // S3 answers a missing key NoSuchKey only to a caller who may
            // list the bucket, and AccessDenied to anyone else, so that
            // asking for a key does not tell such a caller what listing would
            // not.  An anonymous caller may list a bucket whose ACL grants
            // AllUsers READ; any other bucket answered 404 here, letting
            // anyone probe a private bucket for which keys it holds.
            if (checkPublicListAccess(blobStore, containerName)) {
                throw new S3ProxyException(S3ErrorCode.NO_SUCH_KEY, e);
            }
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED, e);
        }
        // The backend holds the store's own credentials to the same rule:
        // where they may not list the bucket, S3 refuses them the ACL of a
        // missing key and shows them that of a present one.  The refusal is
        // addressed to the store, naming its identity and its bucket, and
        // relaying it told the missing key from the private one.  An ACL the
        // store is not shown makes nothing public.
        if (e instanceof S3Exception se &&
                se.statusCode() == HttpServletResponse.SC_FORBIDDEN) {
            return;
        }
        // Likewise for a version that cannot be read: one the key does not
        // have (404), one that is a delete marker (405), or any at all in a
        // bucket that keeps none (unsupported).  The read would say which,
        // and does to a caller who may list the versions.
        boolean noSuchVersion = !(e instanceof S3Exception se) ||
                se.statusCode() == HttpServletResponse.SC_NOT_FOUND ||
                se.statusCode() == HttpServletResponse.SC_METHOD_NOT_ALLOWED;
        if (versionId == null || !noSuchVersion ||
                checkPublicListAccess(blobStore, containerName)) {
            throw e;
        }
        throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED, e);
    }

    /** Whether the bucket's ACL grants AllUsers READ, which is to list it. */
    private static boolean checkPublicListAccess(BlobStore blobStore,
            String containerName) {
        BucketCannedACL access;
        try {
            access = blobStore.getContainerAccess(containerName);
        } catch (NoSuchBucketException e) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET, e);
        } catch (S3Exception e) {
            // As in checkPublicAccess: asked about a missing key, relaying
            // the store's refusal would set it apart from a private one.
            if (e.statusCode() != HttpServletResponse.SC_FORBIDDEN) {
                throw e;
            }
            return false;
        } catch (UnsupportedOperationException e) {
            // A store that cannot say, the sharded middleware for a sharded
            // bucket, grants nothing; relayed, its 501 answered a missing key
            // differently from a private one, which is AccessDenied.
            return false;
        }
        return access == BucketCannedACL.PUBLIC_READ ||
                access == BucketCannedACL.PUBLIC_READ_WRITE;
    }

    /**
     * Refuse an anonymous write unless the bucket grants AllUsers WRITE --
     * the one grant S3 answers an unsigned write from.  The grants are asked
     * for rather than the canned access: a store that keeps real grants may
     * hold WRITE without READ, which no canned ACL names and which
     * getContainerAccess therefore reports as private.
     */
    private static void checkPublicWriteAccess(BlobStore blobStore,
            String containerName) {
        GetBucketAclResponse acl;
        try {
            acl = blobStore.getContainerAcl(GetBucketAclRequest.builder()
                    .bucket(containerName)
                    .build());
        } catch (NoSuchBucketException e) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET, e);
        }
        for (Grant grant : acl.grants()) {
            Grantee grantee = grant.grantee();
            if ((grant.permission() == Permission.WRITE ||
                    grant.permission() == Permission.FULL_CONTROL) &&
                    grantee != null && grantee.type() == Type.GROUP &&
                    Constants.ALL_USERS_URI.equals(grantee.uri())) {
                return;
            }
        }
        throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
    }

    /**
     * A modification time as a conditional date header can express it.  An
     * HTTP date carries whole seconds, and Last-Modified is sent as one, so
     * a store that keeps finer times -- the nio2 ones keep milliseconds --
     * must be compared at that grain: otherwise an object is newer than its
     * own Last-Modified, and a request echoing that date back in
     * If-Unmodified-Since is refused.
     */
    private static long httpDateMillis(Instant lastModified) {
        return lastModified.getEpochSecond() * 1000;
    }

    /**
     * Refuse a request naming a subresource S3Proxy does not implement.
     * Nothing dispatches on those names, so a request left to carry one is
     * handled as the plain operation on the bucket or object beside it:
     * DELETE of an object's tagging would delete the object.
     */
    private static void checkSupportedParameters(HttpServletRequest request)
            throws S3ProxyException {
        String method = request.getMethod();
        boolean writeMethod = method.equals("PUT") || method.equals("DELETE");
        for (String parameter : Collections.list(
                request.getParameterNames())) {
            if (UNSUPPORTED_PARAMETERS.contains(parameter) ||
                    (writeMethod &&
                            UNSUPPORTED_WRITE_PARAMETERS.contains(parameter))) {
                logger.error("Unknown parameters {} with URI {}",
                        parameter, request.getRequestURI());
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
            }
        }
    }

    /**
     * Whether a query parameter belongs to the request's signature and not
     * to what it asks for: the presigned forms of both signature versions,
     * and the operation name the AWS SDKs add beside them.
     */
    private static boolean isSigningParameter(String parameter) {
        String lower = parameter.toLowerCase(Locale.ROOT);
        return lower.startsWith("x-amz-") || lower.equals("awsaccesskeyid") ||
                lower.equals("expires") || lower.equals("signature") ||
                lower.equals("x-id");
    }

    /**
     * Whether a query parameter is a request header the AWS SDK for
     * JavaScript v2 copies into every presigned URL it makes: Content-Type,
     * which it leaves unsigned and sends nowhere else, and Content-MD5 and
     * Cache-Control, which it also signs as headers.  S3 reads none of them
     * there and takes the write, with the request's headers alone deciding
     * the object's type, cache control and digest.
     */
    private static boolean isIgnoredQueryHeader(String parameter) {
        String lower = parameter.toLowerCase(Locale.ROOT);
        return lower.equals("content-type") || lower.equals("content-md5") ||
                lower.equals("cache-control");
    }

    /**
     * Whether S3 leaves an x-amz-* query parameter of a presigned URL
     * unread: the checksum family.  S3 neither checks nor stores a checksum
     * given there -- a wrong or malformed value, or an algorithm or type
     * alone, is accepted on PutObject and UploadPart -- and holds a body to
     * one only when it is signed as a header; x-amz-checksum-mode there
     * returns no checksums on GET or HEAD.  The AWS SDK for JavaScript v3
     * puts the CRC32 of an empty body there in every presigned PutObject URL
     * it makes by default, which S3 accepts with any body.
     */
    private static boolean isIgnoredQueryChecksum(String name) {
        return name.startsWith("x-amz-checksum-") ||
                name.equals(AwsHttpHeaders.SDK_CHECKSUM_ALGORITHM);
    }

    /**
     * A V4 presigned request whose x-amz-* query parameters, other than those
     * that are its signature and the checksums S3 ignores there, read as
     * request headers too.  The signer meant each as the header of the same
     * name, placed where signing it does not oblige the URL's bearer to send
     * it.  A header sent alongside keeps its place and the parameter follows
     * it, the way a repeated header would.
     */
    private static final class QueryHeadersRequest
            extends HttpServletRequestWrapper {
        /** Lower-cased header name to the values the query gives it. */
        private final Map<String, List<String>> queryHeaders =
                new LinkedHashMap<>();

        QueryHeadersRequest(HttpServletRequest request) {
            super(request);
            for (var parameter : request.getParameterMap().entrySet()) {
                String name = parameter.getKey().toLowerCase(Locale.ROOT);
                if (!name.startsWith("x-amz-") ||
                        PRESIGNED_SIGNING_PARAMETERS.contains(name) ||
                        isIgnoredQueryChecksum(name)) {
                    continue;
                }
                queryHeaders.computeIfAbsent(name, key -> new ArrayList<>())
                        .addAll(Arrays.asList(parameter.getValue()));
            }
            // The handlers read one value of a header, so a parameter given
            // twice, in any case, would leave it to them which of the two
            // the signer meant.
            for (var entry : queryHeaders.entrySet()) {
                if (entry.getValue().size() != 1) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                            "The " + entry.getKey() + " parameter may be" +
                            " specified only once.");
                }
            }
        }

        private List<String> queryValues(String name) {
            return queryHeaders.getOrDefault(name.toLowerCase(Locale.ROOT),
                    List.of());
        }

        @Override
        @Nullable
        public String getHeader(String name) {
            String value = super.getHeader(name);
            if (value != null || queryValues(name).isEmpty()) {
                return value;
            }
            return queryValues(name).get(0);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            List<String> values = Collections.list(super.getHeaders(name));
            values.addAll(queryValues(name));
            return Collections.enumeration(values);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            List<String> names = Collections.list(super.getHeaderNames());
            for (String name : queryHeaders.keySet()) {
                if (super.getHeader(name) == null) {
                    names.add(name);
                }
            }
            return Collections.enumeration(names);
        }

        @Override
        public long getDateHeader(String name) {
            if (super.getHeader(name) != null || queryValues(name).isEmpty()) {
                return super.getDateHeader(name);
            }
            // as the servlet container answers for a header
            String value = queryValues(name).get(0);
            long date = HttpDateTime.parseToEpoch(value);
            if (date == -1) {
                throw new IllegalArgumentException("Cannot convert date: " +
                        value);
            }
            return date;
        }
    }

    /**
     * Refuses an x-amz- header the proxy does not know, which asks for
     * something the request would otherwise be answered success without.
     */
    private void checkUnknownHeaders(HttpServletRequest request) {
        if (ignoreUnknownHeaders) {
            return;
        }
        for (String headerName : Collections.list(request.getHeaderNames())) {
            headerName = headerName.toLowerCase(Locale.ROOT);
            if (!headerName.startsWith("x-amz-") ||
                    headerName.startsWith(USER_METADATA_PREFIX)) {
                continue;
            }
            if (!SUPPORTED_X_AMZ_HEADERS.contains(headerName) &&
                    !(stsHandler != null && headerName.equals(
                            AwsHttpHeaders.SECURITY_TOKEN))) {
                logger.error("Unknown header {} with URI {}",
                        headerName, request.getRequestURI());
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
            }
        }
    }

    private void doHandleAnonymous(HttpServletRequest request,
            HttpServletResponse response, InputStream is, String uri,
            String[] path, BlobStore blobStore, @Nullable RequestContext ctx)
            throws IOException {
        String method = request.getMethod();

        // The authenticated path refuses a name no bucket can have rather
        // than asking a backend about it, and so does this one: the two
        // disagreeing about what a bucket is called is how a request comes to
        // be answered differently depending on who is asking.
        if (uri.equals("/")) {
            // Nor does either take the service root for a bucket.  A form
            // POST arrives here whether it is signed or not, and one sent to
            // the root was stored in the bucket "", under a key of its
            // choosing.
            checkServiceRootMethod(method);
        } else if (path.length <= 1 || !isValidContainer(path[1])) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET);
        }

        // As the authenticated path does, and for more reason: here the
        // plain operation such a request falls back to is one anyone may
        // ask for.
        checkSupportedParameters(request);

        if (method.equals("GET") || method.equals("HEAD")) {
            checkNoResponseHeaderOverrides(request);
        }

        // A header left unread is a request half answered whoever sent it: an
        // append, x-amz-write-offset-bytes, was carried out as an ordinary
        // PUT and replaced the object it was to add to.
        checkUnknownHeaders(request);
        checkVersionId(request, blobStore);
        // Asked of an unsigned request for the reason it is asked of a signed
        // one: the store either performs the encryption these headers name or
        // must not be handed them, and which of the two it is does not depend
        // on who is asking.  Leaving it out here let an anonymous write to a
        // public-write bucket ask a store that cannot encrypt for encryption
        // and be answered success, the plaintext stored, which is what this
        // refusal exists to prevent.
        checkServerSideEncryption(request, blobStore);
        checkObjectLock(request, blobStore, path, /*anonymous=*/ true);
        checkTagging(request, blobStore, /*anonymous=*/ true);
        checkBucketAccessControls(request, blobStore, path,
                /*anonymous=*/ true);
        checkWriteParameters(request, path);

        if (path.length > 2) {
            checkReservedBlobName(path[2]);
        }

        switch (method) {
        case "GET" -> {
            if (uri.equals("/")) {
                setOperation(ctx, S3Operation.LIST_BUCKETS);
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            } else if (path.length <= 2 || path[2].isEmpty()) {
                String containerName = path[1];
                BucketCannedACL access = blobStore.getContainerAccess(
                        containerName);
                if (access == BucketCannedACL.PRIVATE) {
                    setOperation(ctx, S3Operation.LIST_OBJECTS_V2);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                // A bucket ACL granting READ -- which is all public-read
                // grants, and all an ACL can grant a reader -- carries
                // exactly ListBucket, ListBucketVersions and
                // ListBucketMultipartUploads.  So the three listings below
                // are answered unsigned and the configuration subresources
                // are not: reading an encryption or versioning
                // configuration answers to a permission no ACL grant
                // carries, and refusing it is what S3 does.  The refusals
                // are spelled out rather than left to fall through, since
                // falling through would answer a plain object listing to a
                // request that asked for something else.  Ordered as the
                // authenticated path orders the same parameters, so that a
                // request naming two of them is answered the same way on
                // both.
                if (request.getParameter("acl") != null) {
                    // Reading the ACL answers to READ_ACP, which public-read
                    // does not grant; READ alone is what it carries.
                    setOperation(ctx, S3Operation.GET_BUCKET_ACL);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                if (request.getParameter("encryption") != null) {
                    setOperation(ctx, S3Operation.GET_BUCKET_ENCRYPTION);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                if (request.getParameter("location") != null) {
                    setOperation(ctx, S3Operation.GET_BUCKET_LOCATION);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                if (request.getParameter("policy") != null) {
                    setOperation(ctx, S3Operation.GET_BUCKET_POLICY);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                if (request.getParameter("tagging") != null) {
                    setOperation(ctx, S3Operation.GET_BUCKET_TAGGING);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                if (request.getParameter("uploads") != null) {
                    setOperation(ctx, S3Operation.LIST_MULTIPART_UPLOADS);
                    handleListMultipartUploads(request, response, blobStore,
                            containerName);
                    return;
                }
                if (request.getParameter("versioning") != null) {
                    setOperation(ctx, S3Operation.GET_BUCKET_VERSIONING);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                if (request.getParameter("versions") != null) {
                    setOperation(ctx, S3Operation.LIST_OBJECT_VERSIONS);
                    handleListObjectVersions(request, response, blobStore,
                            containerName);
                    return;
                }
                setOperation(ctx, S3Operation.LIST_OBJECTS_V2);
                handleBlobList(request, response, blobStore, containerName);
                return;
            } else {
                String containerName = path[1];
                String blobName = path[2];
                if (judgesPublicReadOf(request, blobStore)) {
                    setOperation(ctx, S3Operation.GET_OBJECT);
                    readAnonymously(request, response, blobStore,
                            containerName, () -> handleGetBlob(request,
                                    response, blobStore, containerName,
                                    blobName, /*onlyIfPublicRead=*/ true));
                    return;
                }
                if (!checkPublicAccess(request, blobStore, containerName,
                        blobName)) {
                    setOperation(ctx, S3Operation.GET_OBJECT);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                // An object ACL granting READ carries GetObject and
                // GetObjectVersion, and public-read grants nothing else.
                // Each subresource below answers to a permission beyond
                // those -- the ACL to READ_ACP, the attributes to
                // s3:GetObjectAttributes, the tags to s3:GetObjectTagging,
                // the parts to s3:ListMultipartUploadParts, none of which
                // an ACL grant carries -- so each is refused rather than
                // left to fall through, which answered the object itself to
                // a request that asked about it instead.  Ordered as the
                // authenticated path orders them.
                if (request.getParameter("acl") != null) {
                    setOperation(ctx, S3Operation.GET_OBJECT_ACL);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                if (request.getParameter("attributes") != null) {
                    setOperation(ctx, S3Operation.GET_OBJECT_ATTRIBUTES);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                if (request.getParameter("tagging") != null) {
                    setOperation(ctx, S3Operation.GET_OBJECT_TAGGING);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                if (request.getParameter("uploadId") != null) {
                    setOperation(ctx, S3Operation.LIST_PARTS);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                setOperation(ctx, S3Operation.GET_OBJECT);
                // The check above answered for the object the key named
                // then, and the read below opens the one it names by then:
                // a write landing in between replaces a public object with
                // a private one, which this would go on to serve.  So the
                // read says that only a public-read object may answer it,
                // and a store able to judge the object it opens does.
                handleGetBlob(request, response, blobStore, containerName,
                        blobName, /*onlyIfPublicRead=*/ true);
                return;
            }
        }
        case "HEAD" -> {
            if (path.length <= 2 || path[2].isEmpty()) {
                String containerName = path[1];
                BucketCannedACL access = blobStore.getContainerAccess(
                        containerName);
                if (access == BucketCannedACL.PRIVATE) {
                    setOperation(ctx, S3Operation.HEAD_BUCKET);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                setOperation(ctx, S3Operation.HEAD_BUCKET);
                handleContainerExists(request, response, blobStore,
                        containerName);
            } else {
                String containerName = path[1];
                String blobName = path[2];
                if (judgesPublicReadOf(request, blobStore)) {
                    setOperation(ctx, S3Operation.HEAD_OBJECT);
                    readAnonymously(request, response, blobStore,
                            containerName, () -> handleBlobMetadata(request,
                                    response, blobStore, containerName,
                                    blobName, /*onlyIfPublicRead=*/ true));
                    return;
                }
                if (!checkPublicAccess(request, blobStore, containerName,
                        blobName)) {
                    setOperation(ctx, S3Operation.HEAD_OBJECT);
                    throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
                }
                setOperation(ctx, S3Operation.HEAD_OBJECT);
                // marked for the reason the GET above is
                handleBlobMetadata(request, response, blobStore, containerName,
                        blobName, /*onlyIfPublicRead=*/ true);
            }
            return;
        }
        case "POST" -> {
            if (path.length <= 2 || path[2].isEmpty()) {
                setOperation(ctx, S3Operation.PUT_OBJECT);
                handlePostBlob(request, response, is, blobStore, path[1]);
                return;
            }
        }
        case "PUT" -> {
            // Only a plain object write: bucket creation, ACLs, copies, and
            // multipart parts stay authenticated, since bucket WRITE grants
            // none of them.  x-amz-acl is the header spelling of ?acl and is
            // refused for the same reason: handlePutBlob would otherwise
            // honour it and let anyone who may add an object to a
            // public-write bucket publish what it wrote.
            if (path.length > 2 && !path[2].isEmpty() &&
                    request.getParameter("uploadId") == null &&
                    request.getParameter("acl") == null &&
                    !requestsNonPrivateAcl(request) &&
                    request.getHeader(AwsHttpHeaders.COPY_SOURCE) == null) {
                String containerName = path[1];
                String blobName = path[2];
                setOperation(ctx, S3Operation.PUT_OBJECT);
                checkPublicWriteAccess(blobStore, containerName);
                // An unsigned request encodes its body the same way a signed
                // one does, so it is decoded the same way: this path answers
                // before the authenticated one gets to, and a body left in
                // its aws-chunked frames is stored with the frames in it.
                handlePutBlob(request, response,
                        maybeDecodeChunked(request, is), blobStore,
                        containerName, blobName);
                return;
            }
            setOperation(ctx, S3Operation.PUT_OBJECT);
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        }
        case "DELETE" -> {
            // Only the plain delete, as for PUT: bucket WRITE lets a caller
            // delete an object, which on a versioned bucket lays a marker
            // over it, and not remove a version for good.
            if (path.length > 2 && !path[2].isEmpty() &&
                    request.getParameter("uploadId") == null &&
                    request.getParameter("versionId") == null) {
                String containerName = path[1];
                String blobName = path[2];
                setOperation(ctx, S3Operation.DELETE_OBJECT);
                checkPublicWriteAccess(blobStore, containerName);
                handleBlobRemove(request, response, blobStore, containerName,
                        blobName);
                return;
            }
            setOperation(ctx, S3Operation.DELETE_OBJECT);
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        }
        case "OPTIONS" -> {
            if (uri.equals("/")) {
                setOperation(ctx, S3Operation.OPTIONS_OBJECT);
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            } else {
                String containerName = path[1];
                setOperation(ctx, S3Operation.OPTIONS_OBJECT);
                handleOptionsBlob(request, response, blobStore, containerName);
                return;
            }
        }
        default -> { }
        }
        setOperation(ctx, S3Operation.UNKNOWN);
        logger.error("Unknown method {} with URI {}",
                method, request.getRequestURI());
        throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
    }

    private void handleGetContainerAcl(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        if (!blobStore.containerExists(containerName)) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET);
        }
        GetBucketAclResponse acl = blobStore.getContainerAcl(
                GetBucketAclRequest.builder()
                        .bucket(containerName)
                        .build());

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        writeAccessControlPolicy(response, acl.owner(), acl.grants());
    }

    private void handleSetContainerAcl(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName) throws IOException {
        BucketCannedACL access;

        String cannedAcl = request.getHeader(AwsHttpHeaders.ACL);
        if (cannedAcl == null || "private".equalsIgnoreCase(cannedAcl)) {
            access = BucketCannedACL.PRIVATE;
        } else if ("public-read".equalsIgnoreCase(cannedAcl)) {
            access = BucketCannedACL.PUBLIC_READ;
        } else if ("public-read-write".equalsIgnoreCase(cannedAcl)) {
            access = BucketCannedACL.PUBLIC_READ_WRITE;
        } else if (CANNED_ACLS.contains(cannedAcl)) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
        } else {
            throw invalidCannedAcl(cannedAcl);
        }

        byte[] body = readXmlRequestBody(request, is);
        if (body.length == 0 && cannedAcl == null) {
            // Neither way of stating an ACL was used.  Taken for private,
            // a request that had lost its header or its body made a public
            // bucket private and answered 200; S3 answers this.
            throw new S3ProxyException(S3ErrorCode.MISSING_SECURITY_HEADER);
        }
        if (body.length != 0) {
            // A request states its ACL one way or the other, and S3
            // refuses both.  The signature covers x-amz-acl, but neither a
            // presigned URL nor V2 covers the body, so a document that won
            // let the bearer of a URL signed for private publish the object
            // or open the bucket to writes.
            if (cannedAcl != null) {
                throw new S3ProxyException(S3ErrorCode.UNEXPECTED_CONTENT);
            }
            AccessControlPolicy policy = readXmlBody(
                    body, AccessControlPolicy.class);
            String accessString = mapXmlAclsToCannedPolicy(policy);
            if (accessString.equals("private")) {
                access = BucketCannedACL.PRIVATE;
            } else if (accessString.equals("public-read")) {
                access = BucketCannedACL.PUBLIC_READ;
            } else if (accessString.equals("public-read-write")) {
                access = BucketCannedACL.PUBLIC_READ_WRITE;
            } else {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
            }
        }

        blobStore.setContainerAccess(containerName, access);
        addCorsResponseHeader(request, response);
    }

    private void handleGetBlobAcl(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName)
            throws IOException {
        // Ignoring a versionId would answer with the wrong version's ACL, so
        // a store that cannot resolve one refuses the request instead.
        checkVersionId(request, blobStore);

        var aclRequest = GetObjectAclRequest.builder()
                .bucket(containerName)
                .key(blobName);
        if (blobStore.supportsVersioning()) {
            aclRequest.versionId(request.getParameter("versionId"));
        }
        GetObjectAclResponse acl = blobStore.getBlobAcl(aclRequest.build());

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        writeAccessControlPolicy(response, acl.owner(), acl.grants());
    }

    /**
     * Write the policy a store answered with, rather than one worked out
     * here: a store that keeps real grants has them relayed, and one that
     * keeps only a canned access has that spelled out for it in {@link
     * SdkResponses#objectAcl}.  The grants keep the order they arrived in.
     *
     * <p>The account named is S3Proxy's own, not the backend's.  A caller
     * authenticates to S3Proxy and holds no account with the store, and
     * every other Owner S3Proxy writes -- a bucket listing's, an upload's
     * -- names that same single identity; relaying the backend's would have
     * one backend answering with two owners depending on which call was
     * asked.  The store's owner id serves only to recognise the grants that
     * name it, which are the caller's own.
     */
    private void writeAccessControlPolicy(HttpServletResponse response,
            @Nullable Owner owner, List<Grant> grants) throws IOException {
        String storeOwnerId = owner == null ? null : owner.id();
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("AccessControlPolicy");
            xml.writeDefaultNamespace(AWS_XMLNS);

            writeOwnerStanza(xml);

            xml.writeStartElement("AccessControlList");
            for (Grant grant : grants) {
                writeGrant(xml, grant, storeOwnerId);
            }
            xml.writeEndElement();

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * One grant, spelled the way its grantee asks to be named: a user by id,
     * a group by URI, and the email form by address.  A grant naming the
     * store's own account is the caller's own and goes out under the name
     * S3Proxy answers by; any other account keeps the name the store gave
     * it, or none at all, which is what S3 answers for an account it has no
     * display name for.
     */
    private static void writeGrant(XMLStreamWriter xml, Grant grant,
            @Nullable String storeOwnerId) throws XMLStreamException {
        Grantee grantee = grant.grantee();
        if (grantee == null) {
            return;
        }
        boolean callersOwn = grantee.id() != null &&
                grantee.id().equals(storeOwnerId);
        xml.writeStartElement("Grant");

        xml.writeStartElement("Grantee");
        xml.writeNamespace("xsi", "http://www.w3.org/2001/XMLSchema-instance");
        xml.writeAttribute("xsi:type", grantee.typeAsString());

        if (grantee.uri() != null) {
            writeSimpleElement(xml, "URI", grantee.uri());
        }
        if (grantee.emailAddress() != null) {
            writeSimpleElement(xml, "EmailAddress", grantee.emailAddress());
        }
        if (grantee.id() != null) {
            writeSimpleElement(xml, "ID", callersOwn ? Constants.OWNER_ID :
                    grantee.id());
        }
        String displayName = callersOwn ? Constants.OWNER_DISPLAY_NAME :
                grantee.displayName();
        if (displayName != null) {
            writeSimpleElement(xml, "DisplayName", displayName);
        }

        xml.writeEndElement();

        writeSimpleElement(xml, "Permission", grant.permissionAsString());

        xml.writeEndElement();
    }

    private void handleSetBlobAcl(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName, String blobName)
            throws IOException {
        // Ignoring a versionId would change the wrong version's ACL, so a
        // store that cannot resolve one refuses the request instead.
        checkVersionId(request, blobStore);

        ObjectCannedACL access;

        String cannedAcl = request.getHeader(AwsHttpHeaders.ACL);
        if (cannedAcl == null || "private".equalsIgnoreCase(cannedAcl)) {
            access = ObjectCannedACL.PRIVATE;
        } else if ("public-read".equalsIgnoreCase(cannedAcl)) {
            access = ObjectCannedACL.PUBLIC_READ;
        } else if (CANNED_ACLS.contains(cannedAcl)) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
        } else {
            throw invalidCannedAcl(cannedAcl);
        }

        byte[] body = readXmlRequestBody(request, is);
        if (body.length == 0 && cannedAcl == null) {
            // Neither way of stating an ACL was used.  Taken for private,
            // a request that had lost its header or its body made a public
            // object private and answered 200; S3 answers this.
            throw new S3ProxyException(S3ErrorCode.MISSING_SECURITY_HEADER);
        }
        if (body.length != 0) {
            // A request states its ACL one way or the other, and S3
            // refuses both.  The signature covers x-amz-acl, but neither a
            // presigned URL nor V2 covers the body, so a document that won
            // let the bearer of a URL signed for private publish the object
            // or open the bucket to writes.
            if (cannedAcl != null) {
                throw new S3ProxyException(S3ErrorCode.UNEXPECTED_CONTENT);
            }
            AccessControlPolicy policy = readXmlBody(
                    body, AccessControlPolicy.class);
            String accessString = mapXmlAclsToCannedPolicy(policy);
            if (accessString.equals("private")) {
                access = ObjectCannedACL.PRIVATE;
            } else if (accessString.equals("public-read")) {
                access = ObjectCannedACL.PUBLIC_READ;
            } else {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
            }
        }

        if (blobStore.supportsVersioning()) {
            blobStore.setBlobAccess(containerName, blobName, access,
                    request.getParameter("versionId"));
        } else {
            blobStore.setBlobAccess(containerName, blobName, access);
        }
        addCorsResponseHeader(request, response);
    }

    /**
     * Map XML ACLs to a canned policy if an exact transformation exists.
     * The owner is whoever the document names rather than a name pinned
     * here, since a client writes back the policy it was handed and any
     * account may stand in it; the full-control grant has to name that same
     * owner for the document to say what a canned name says.
     */
    private static String mapXmlAclsToCannedPolicy(
            AccessControlPolicy policy) {
        // S3 answers MalformedACLError for a policy without an owner ID,
        // and for a grant without a grantee, its type, the ID or URI that
        // type names, or a permission.
        var owner = policy.owner();
        if (owner == null || owner.id() == null) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_A_C_L_ERROR);
        }
        String ownerId = owner.id();

        boolean ownerFullControl = false;
        boolean allUsersRead = false;
        boolean allUsersWrite = false;
        // grants() is null when the document holds an empty
        // <AccessControlList/>, which is how a client revokes every grant;
        // answer NotImplemented like any other ACL without a canned
        // spelling rather than 500, which the client retries with backoff.
        if (policy.aclList() != null && policy.aclList().grants() != null) {
            for (AccessControlPolicy.AccessControlList.Grant grant :
                    policy.aclList().grants()) {
                var grantee = grant.grantee();
                String permission = grant.permission();
                if (grantee == null || permission == null) {
                    throw new S3ProxyException(
                            S3ErrorCode.MALFORMED_A_C_L_ERROR);
                }
                String type = grantee.type();
                if (type == null ||
                        (type.equals("CanonicalUser") &&
                                grantee.id() == null) ||
                        (type.equals("Group") && grantee.uri() == null)) {
                    throw new S3ProxyException(
                            S3ErrorCode.MALFORMED_A_C_L_ERROR);
                }
                if (type.equals("CanonicalUser") &&
                        ownerId.equals(grantee.id()) &&
                        permission.equals("FULL_CONTROL")) {
                    ownerFullControl = true;
                } else if (type.equals("Group") &&
                        Constants.ALL_USERS_URI.equals(grantee.uri()) &&
                        permission.equals("READ")) {
                    allUsersRead = true;
                } else if (type.equals("Group") &&
                        Constants.ALL_USERS_URI.equals(grantee.uri()) &&
                        permission.equals("WRITE")) {
                    allUsersWrite = true;
                } else {
                    throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
                }
            }
        }

        if (ownerFullControl) {
            if (allUsersRead && allUsersWrite) {
                return "public-read-write";
            }
            if (allUsersWrite) {
                // no canned ACL says write-without-read
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
            }
            if (allUsersRead) {
                return "public-read";
            }
            return "private";
        } else {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
        }
    }

    /**
     * The buckets of a listing this identity may address.  Every other
     * operation names its bucket in the request URI, so doHandle resolves it
     * through the BlobStoreLocator and a locator that scopes buckets to
     * identities -- GlobBlobStoreLocator does -- refuses one belonging to
     * somebody else.  ListBuckets names none, so that check has nothing to
     * ask about and the listing would otherwise report every bucket the
     * backend holds: where two identities share a backend and the locator's
     * globs are what separate them, one tenant would read the other's bucket
     * names.  Ask the locator the question the URI could not, bucket by
     * bucket, the way {@link #authorizeCopySource} asks it for a source named
     * in a header.
     *
     * <p>This has to happen before the listing is paged, not after.  A
     * continuation token may name a bucket -- the emulated paging's is the
     * last one of its page -- so the token of a page the backend cut from
     * all of its buckets can spell out one that was then filtered from it,
     * and at one bucket to a page spells out nearly all of them.
     * handleContainerList therefore pages over the filtered listing.
     *
     * <p>Deployments with a single blob store are unaffected: their locators
     * ignore the bucket entirely and answer for the identity alone, which
     * {@link BlobStoreLocator#scopesBuckets} says, so nothing is filtered
     * and the backend pages the listing itself.
     */
    private List<Bucket> authorizedBuckets(List<Bucket> buckets,
            @Nullable String requestIdentity) {
        var authorized = new ArrayList<Bucket>(buckets.size());
        for (Bucket bucket : buckets) {
            if (blobStoreLocator.locateBlobStore(requestIdentity,
                    bucket.name(), /*blob=*/ null) != null) {
                authorized.add(bucket);
            }
        }
        return authorized;
    }

    private void handleContainerList(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            @Nullable String requestIdentity)
            throws IOException {
        int maxBuckets = MAX_BUCKETS;
        String maxBucketsString = request.getParameter("max-buckets");
        if (maxBucketsString != null) {
            try {
                maxBuckets = Integer.parseInt(maxBucketsString);
            } catch (NumberFormatException nfe) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
            }
            if (maxBuckets < 1 || maxBuckets > MAX_BUCKETS) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
            }
        }
        String prefix = request.getParameter("prefix");

        BlobStore listingStore = blobStore;
        if (blobStoreLocator.scopesBuckets()) {
            // A wrapper inherits the emulated paging, which cuts its pages
            // from the wrapper's own list(): every page is full while
            // buckets this identity may address remain, and a token names
            // one of those and is issued only while another follows.
            listingStore = new ForwardingBlobStore(blobStore) {
                @Override
                public ListBucketsResponse list() {
                    var all = super.list();
                    return all.toBuilder()
                            .buckets(authorizedBuckets(all.buckets(),
                                    requestIdentity))
                            .build();
                }
            };
        }
        var result = listingStore.list(ListBucketsRequest.builder()
                .maxBuckets(maxBuckets)
                // S3 treats an empty continuation-token as absent rather
                // than refusing it; a native store would reject the empty
                // string as a malformed token.
                .continuationToken(Strings.emptyToNull(
                        request.getParameter("continuation-token")))
                .prefix(prefix)
                .build());
        List<Bucket> page = result.buckets();
        String nextContinuationToken = result.continuationToken();

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("ListAllMyBucketsResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            writeOwnerStanza(xml);

            xml.writeStartElement("Buckets");
            for (Bucket bucket : page) {
                xml.writeStartElement("Bucket");

                writeSimpleElement(xml, "Name", bucket.name());

                Instant creationDate = bucket.creationDate();
                if (creationDate == null) {
                    // Some providers, e.g., Swift, do not provide container
                    // creation date.  Emit a bogus one to satisfy clients like
                    // s3cmd which require one.
                    creationDate = Instant.EPOCH;
                }
                writeSimpleElement(xml, "CreationDate",
                        ISO8601_MILLIS_FORMAT.format(creationDate));

                xml.writeEndElement();
            }
            xml.writeEndElement();

            // present only while more buckets remain, which is how clients
            // know to stop
            if (nextContinuationToken != null) {
                writeSimpleElement(xml, "ContinuationToken",
                        nextContinuationToken);
            }
            if (prefix != null) {
                writeSimpleElement(xml, "Prefix", prefix);
            }

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    private void handleContainerLocation(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        // Asked before anything is written: the store's NoSuchBucket is the
        // 404 S3 answers here, and it can no longer be one once a 200 and
        // the prolog are out.
        String constraint = blobStore.getBucketLocation(
                GetBucketLocationRequest.builder()
                        .bucket(containerName)
                        .build())
                .locationConstraintAsString();
        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("LocationConstraint");
            xml.writeDefaultNamespace(AWS_XMLNS);
            // An empty element is what S3 says for us-east-1, and what the
            // store says for a backend with no regions to name.
            if (constraint != null && !constraint.isEmpty()) {
                xml.writeCharacters(constraint);
            }
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /** GetBucketTagging, whose 404 the store must answer before any XML. */
    private void handleGetBucketTagging(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        var tagging = blobStore.getBucketTagging(
                GetBucketTaggingRequest.builder()
                        .bucket(containerName)
                        .build());
        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        writeTagging(response, tagging.tagSet());
    }

    /**
     * GetObjectTagging.  A store that keeps no tags answers the empty set,
     * as S3 does for an object never tagged; see issue #1279.
     */
    private void handleGetObjectTagging(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName) throws IOException {
        // Ignoring a versionId would answer with the wrong version's tags,
        // so a store that cannot resolve one refuses the request instead.
        checkVersionId(request, blobStore);
        var taggingRequest = GetObjectTaggingRequest.builder()
                .bucket(containerName)
                .key(blobName);
        if (blobStore.supportsVersioning()) {
            taggingRequest.versionId(request.getParameter("versionId"));
        }
        var tagging = blobStore.getObjectTagging(taggingRequest.build());
        if (tagging.versionId() != null) {
            response.addHeader(AwsHttpHeaders.VERSION_ID,
                    tagging.versionId());
        }
        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        writeTagging(response, tagging.tagSet());
    }

    private void writeTagging(HttpServletResponse response, List<Tag> tagSet)
            throws IOException {
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("Tagging");
            xml.writeDefaultNamespace(AWS_XMLNS);
            xml.writeStartElement("TagSet");
            for (Tag tag : tagSet) {
                xml.writeStartElement("Tag");
                writeSimpleElement(xml, "Key", tag.key());
                writeSimpleElement(xml, "Value", tag.value());
                xml.writeEndElement();
            }
            xml.writeEndElement();
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * A PutObjectTagging or PutBucketTagging body.  The store's service
     * judges the tags themselves, keys and values alike, as only a store
     * that keeps tags is handed one.
     */
    private Tagging readTagging(HttpServletRequest request, InputStream is)
            throws IOException {
        var parsed = readXmlBody(readXmlRequestBody(request, is),
                TaggingRequest.class);
        var tagSet = parsed.tagSet();
        if (tagSet == null) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }
        var tags = new ArrayList<Tag>();
        if (tagSet.tags() != null) {
            for (var tag : tagSet.tags()) {
                if (tag.key() == null) {
                    throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
                }
                tags.add(Tag.builder()
                        .key(tag.key())
                        .value(Strings.nullToEmpty(tag.value()))
                        .build());
            }
        }
        return Tagging.builder().tagSet(tags).build();
    }

    private void handlePutBucketTagging(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName) throws IOException {
        var unused = blobStore.putBucketTagging(PutBucketTaggingRequest
                .builder()
                .bucket(containerName)
                .tagging(readTagging(request, is))
                .build());
        addCorsResponseHeader(request, response);
        response.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    private void handlePutObjectTagging(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName, String blobName) throws IOException {
        var taggingRequest = PutObjectTaggingRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .tagging(readTagging(request, is));
        if (blobStore.supportsVersioning()) {
            taggingRequest.versionId(request.getParameter("versionId"));
        }
        var result = blobStore.putObjectTagging(taggingRequest.build());
        if (result.versionId() != null) {
            response.addHeader(AwsHttpHeaders.VERSION_ID, result.versionId());
        }
        addCorsResponseHeader(request, response);
    }

    private void handleDeleteObjectTagging(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName) {
        var taggingRequest = DeleteObjectTaggingRequest.builder()
                .bucket(containerName)
                .key(blobName);
        if (blobStore.supportsVersioning()) {
            taggingRequest.versionId(request.getParameter("versionId"));
        }
        var result = blobStore.deleteObjectTagging(taggingRequest.build());
        if (result.versionId() != null) {
            response.addHeader(AwsHttpHeaders.VERSION_ID, result.versionId());
        }
        addCorsResponseHeader(request, response);
        response.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    private static void handleBucketPolicy(BlobStore blobStore,
            String containerName) {
        if (!blobStore.containerExists(containerName)) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET);
        }
        throw new S3ProxyException(S3ErrorCode.NO_SUCH_POLICY);
    }

    /**
     * GetBucketVersioning.  A store without versioning still answers: its
     * buckets have never been versioned, which S3 spells as a configuration
     * with no Status element.
     */
    private void handleGetBucketVersioning(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        GetBucketVersioningResponse result;
        if (blobStore.supportsVersioning()) {
            result = blobStore.getBucketVersioning(
                    GetBucketVersioningRequest.builder()
                            .bucket(containerName)
                            .build());
        } else {
            if (!blobStore.containerExists(containerName)) {
                throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET);
            }
            result = GetBucketVersioningResponse.builder().build();
        }

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("VersioningConfiguration");
            xml.writeDefaultNamespace(AWS_XMLNS);
            // Both elements ride out as the store spelled them, which on
            // the pass-through lane is what its service sent.
            if (result.status() != null) {
                writeSimpleElement(xml, "Status", result.statusAsString());
            }
            if (result.mfaDelete() != null) {
                writeSimpleElement(xml, "MfaDelete",
                        result.mfaDeleteAsString());
            }
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    private void handleSetBucketVersioning(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName) throws IOException {
        if (!blobStore.supportsVersioning()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Versioning is not supported.");
        }

        byte[] body = readXmlRequestBody(request, is);
        VersioningConfigurationRequest vcr = readXmlBody(body,
                VersioningConfigurationRequest.class);
        // Disabled is what S3 answers for a bucket that has never asked for
        // MFA delete, so a configuration restating it asks for nothing this
        // does not already do.  Only turning it on is unsupported.
        if (vcr.mfaDelete() != null &&
                !vcr.mfaDelete().equalsIgnoreCase("Disabled")) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "MFA delete is not supported.");
        }
        BucketVersioningStatus status = vcr.status() == null ? null :
                BucketVersioningStatus.fromValue(vcr.status());
        if (status == null ||
                status == BucketVersioningStatus.UNKNOWN_TO_SDK_VERSION) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }

        var configuration = VersioningConfiguration.builder().status(status);
        if (vcr.mfaDelete() != null) {
            // Only Disabled reaches here, spelled the one way the SDK has.
            configuration.mfaDelete(MFADelete.DISABLED);
        }
        var unused = blobStore.putBucketVersioning(
                PutBucketVersioningRequest.builder()
                        .bucket(containerName)
                        .versioningConfiguration(configuration.build())
                        // A bucket whose service already has MFA delete on
                        // needs the header to turn it off again.
                        .mfa(request.getHeader(AwsHttpHeaders.MFA))
                        .build());
        addCorsResponseHeader(request, response);
    }

    /**
     * GetBucketEncryption.  The store answers: a configuration when one
     * has been put, and S3's ServerSideEncryptionConfigurationNotFoundError
     * when none has -- which is also what a backend bucket configured out
     * of band reports through the pass-through store.
     */
    private void handleGetBucketEncryption(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        if (!blobStore.supportsBucketEncryption()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Bucket default encryption is not supported.");
        }
        var configuration = blobStore.getBucketEncryption(
                GetBucketEncryptionRequest.builder()
                        .bucket(containerName)
                        .build())
                .serverSideEncryptionConfiguration();

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("ServerSideEncryptionConfiguration");
            xml.writeDefaultNamespace(AWS_XMLNS);
            for (var rule : configuration.rules()) {
                xml.writeStartElement("Rule");
                var byDefault = rule.applyServerSideEncryptionByDefault();
                if (byDefault != null) {
                    xml.writeStartElement(
                            "ApplyServerSideEncryptionByDefault");
                    writeSimpleElement(xml, "SSEAlgorithm",
                            byDefault.sseAlgorithmAsString());
                    if (byDefault.kmsMasterKeyID() != null) {
                        writeSimpleElement(xml, "KMSMasterKeyID",
                                byDefault.kmsMasterKeyID());
                    }
                    xml.writeEndElement();
                }
                if (rule.bucketKeyEnabled() != null) {
                    writeSimpleElement(xml, "BucketKeyEnabled",
                            rule.bucketKeyEnabled().toString());
                }
                xml.writeEndElement();
            }
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * PutBucketEncryption.  The configuration is vetted the way the write
     * headers are -- an algorithm S3 does not have, or a KMS key under an
     * algorithm that does not name one, is refused here so the
     * pass-through lane answers as S3 does -- and the store judges what
     * it means.
     */
    private void handleSetBucketEncryption(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName) throws IOException {
        if (!blobStore.supportsBucketEncryption()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Bucket default encryption is not supported.");
        }
        byte[] body = readXmlRequestBody(request, is);
        var configuration = readXmlBody(body,
                ServerSideEncryptionConfigurationRequest.class);
        // S3's schema requires the rule, nothing in S3 produces more than
        // one, and half-applying a list would misstate the rest of it.
        if (configuration.rules() == null ||
                configuration.rules().size() != 1) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }
        var rule = configuration.rules().iterator().next();
        var byDefault = rule.byDefault();
        String algorithm = byDefault == null ? null :
                byDefault.sseAlgorithm();
        String kmsKeyId = byDefault == null ? null :
                byDefault.kmsMasterKeyID();
        if (algorithm == null) {
            // An absent SSEAlgorithm fails S3's published schema, as does
            // one it has never had.
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }
        boolean kms = algorithm.startsWith("aws:kms");
        if (!kms && !algorithm.equals("AES256")) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }
        if (!kms && kmsKeyId != null) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "a KMSMasterKeyID is not applicable if the default sse" +
                    " algorithm is not aws:kms");
        }
        var sseByDefault = ServerSideEncryptionByDefault.builder()
                .sseAlgorithm(algorithm);
        if (kmsKeyId != null) {
            sseByDefault.kmsMasterKeyID(kmsKeyId);
        }
        var unused = blobStore.putBucketEncryption(
                PutBucketEncryptionRequest.builder()
                        .bucket(containerName)
                        .serverSideEncryptionConfiguration(
                                ServerSideEncryptionConfiguration.builder()
                                        .rules(ServerSideEncryptionRule
                                                .builder()
                                                .applyServerSideEncryptionByDefault(
                                                        sseByDefault.build())
                                                .bucketKeyEnabled(
                                                        rule.bucketKeyEnabled())
                                                .build())
                                        .build())
                        .build());
        addCorsResponseHeader(request, response);
    }

    /** DeleteBucketEncryption, idempotent the way S3's is: 204 either way. */
    private void handleDeleteBucketEncryption(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) {
        if (!blobStore.supportsBucketEncryption()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Bucket default encryption is not supported.");
        }
        var unused = blobStore.deleteBucketEncryption(
                DeleteBucketEncryptionRequest.builder()
                        .bucket(containerName)
                        .build());
        response.setStatus(HttpServletResponse.SC_NO_CONTENT);
        addCorsResponseHeader(request, response);
    }

    /**
     * One row of the interleaved versions listing: an object version, or a
     * delete marker when {@code deleteMarker} is set.
     */
    private record VersionEntry(String name, String versionId, boolean latest,
            boolean deleteMarker, @Nullable String eTag,
            @Nullable Instant lastModified, @Nullable Long size,
            @Nullable String storageClass) {
        static VersionEntry of(ObjectVersion version) {
            return new VersionEntry(version.key(), version.versionId(),
                    Boolean.TRUE.equals(version.isLatest()),
                    /*deleteMarker=*/ false, version.eTag(),
                    version.lastModified(),
                    version.size(),
                    version.storageClassAsString() == null ?
                            StorageClass.STANDARD.toString() :
                            version.storageClassAsString());
        }

        static VersionEntry of(DeleteMarkerEntry marker) {
            return new VersionEntry(marker.key(), marker.versionId(),
                    Boolean.TRUE.equals(marker.isLatest()),
                    /*deleteMarker=*/ true, /*eTag=*/ null,
                    marker.lastModified(),
                    /*size=*/ null, /*storageClass=*/ null);
        }

        /**
         * Listing order: keys ascending in the order the store lists
         * them, which is S3's or its own, then newest first.  Times are
         * compared whole, not to the millisecond, since a store may know
         * them more finely than it reports them; and of two stamped alike,
         * the latest goes first, as nothing written after it can be.
         */
        static int compareOrder(Comparator<String> keyOrder,
                VersionEntry left, VersionEntry right) {
            int compare = keyOrder.compare(left.name(), right.name());
            if (compare != 0) {
                return compare;
            }
            var leftModified = left.lastModified();
            var rightModified = right.lastModified();
            compare = (rightModified == null ? Instant.EPOCH : rightModified)
                    .compareTo(leftModified == null ? Instant.EPOCH :
                            leftModified);
            if (compare != 0) {
                return compare;
            }
            return Boolean.compare(right.latest(), left.latest());
        }
    }

    private void handleListObjectVersions(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        if (!blobStore.supportsVersioning()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Versioning is not supported.");
        }

        String encodingType = request.getParameter("encoding-type");
        var versionsRequest = ListObjectVersionsRequest.builder()
                .bucket(containerName);
        String prefix = request.getParameter("prefix");
        if (prefix != null && !prefix.isEmpty()) {
            versionsRequest.prefix(prefix);
        }
        String delimiter = request.getParameter("delimiter");
        if (delimiter != null && !delimiter.isEmpty()) {
            versionsRequest.delimiter(delimiter);
        }
        String keyMarker = request.getParameter("key-marker");
        if (keyMarker != null) {
            versionsRequest.keyMarker(keyMarker);
        }
        String versionIdMarker = request.getParameter("version-id-marker");
        if (versionIdMarker != null) {
            versionsRequest.versionIdMarker(versionIdMarker);
        }

        int maxKeys = 1000;
        String maxKeysString = request.getParameter("max-keys");
        if (maxKeysString != null) {
            try {
                maxKeys = Integer.parseInt(maxKeysString);
            } catch (NumberFormatException nfe) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
            }
            if (maxKeys < 0) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
            }
            if (maxKeys > 1000) {
                maxKeys = 1000;
            }
        }
        versionsRequest.maxKeys(maxKeys);

        ListObjectVersionsResponse page = blobStore.listVersions(
                versionsRequest.build());
        checkMarkerEncodable(encodingType, page.nextKeyMarker());

        // A multipart stub an earlier S3Proxy left behind is hidden from
        // ListObjects, so it has to be hidden here too: a client that
        // empties a bucket by listing it and deleting what it finds would
        // otherwise be handed a key it is not allowed to name.

        // The service interleaves Version and DeleteMarker elements in one
        // ordered document, but the SDK models them as two lists, each still
        // in that order.  Merge them back by that order -- keys ascending,
        // then newest first -- which recovers the original sequence except
        // for a non-latest version and marker of the same key stamped at the
        // same instant.
        var versionEntries = page.versions().stream()
                .filter(version -> !version.key().startsWith(
                        MULTIPART_STUB_PREFIX))
                .map(VersionEntry::of)
                .toList();
        var markerEntries = page.deleteMarkers().stream()
                .filter(marker -> !marker.key().startsWith(
                        MULTIPART_STUB_PREFIX))
                .map(VersionEntry::of)
                .toList();
        var merged = new ArrayList<VersionEntry>(
                versionEntries.size() + markerEntries.size());
        int vi = 0;
        int mi = 0;
        while (vi < versionEntries.size() || mi < markerEntries.size()) {
            boolean takeVersion;
            if (vi == versionEntries.size()) {
                takeVersion = false;
            } else if (mi == markerEntries.size()) {
                takeVersion = true;
            } else {
                takeVersion = VersionEntry.compareOrder(blobStore.keyOrder(),
                        versionEntries.get(vi), markerEntries.get(mi)) <= 0;
            }
            merged.add(takeVersion ?
                    versionEntries.get(vi++) : markerEntries.get(mi++));
        }

        addCorsResponseHeader(request, response);
        response.setCharacterEncoding(UTF_8);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("ListVersionsResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            writeSimpleElement(xml, "Name", containerName);

            if (prefix == null) {
                xml.writeEmptyElement("Prefix");
            } else {
                writeSimpleElement(xml, "Prefix", encodeBlob(
                        encodingType, prefix));
            }

            if (keyMarker == null) {
                xml.writeEmptyElement("KeyMarker");
            } else {
                writeSimpleElement(xml, "KeyMarker", encodeBlob(
                        encodingType, keyMarker));
            }

            if (versionIdMarker == null) {
                xml.writeEmptyElement("VersionIdMarker");
            } else {
                writeSimpleElement(xml, "VersionIdMarker", versionIdMarker);
            }

            writeSimpleElement(xml, "MaxKeys", String.valueOf(maxKeys));

            if (!Strings.isNullOrEmpty(delimiter)) {
                writeSimpleElement(xml, "Delimiter", encodeBlob(
                        encodingType, delimiter));
            }

            if (encodingType != null && encodingType.equals("url")) {
                writeSimpleElement(xml, "EncodingType", encodingType);
            }

            String nextKeyMarker = page.nextKeyMarker();
            if (nextKeyMarker != null) {
                writeSimpleElement(xml, "IsTruncated", "true");
                writeSimpleElement(xml, "NextKeyMarker", encodeBlob(
                        encodingType, nextKeyMarker));
                String nextVersionIdMarker = page.nextVersionIdMarker();
                if (nextVersionIdMarker != null) {
                    writeSimpleElement(xml, "NextVersionIdMarker",
                            nextVersionIdMarker);
                }
            } else {
                writeSimpleElement(xml, "IsTruncated", "false");
            }

            for (VersionEntry version : merged) {
                xml.writeStartElement(
                        version.deleteMarker() ? "DeleteMarker" : "Version");

                writeSimpleElement(xml, "Key", encodeBlob(encodingType,
                        version.name()));
                writeSimpleElement(xml, "VersionId", version.versionId());
                writeSimpleElement(xml, "IsLatest",
                        String.valueOf(version.latest()));
                Instant lastModified = version.lastModified();
                if (lastModified != null) {
                    writeSimpleElement(xml, "LastModified",
                            ISO8601_SECONDS_FORMAT.format(lastModified));
                }

                if (!version.deleteMarker()) {
                    String eTag = version.eTag();
                    if (eTag != null) {
                        writeSimpleElement(xml, "ETag", maybeQuoteETag(eTag));
                    }
                    Long size = version.size();
                    if (size != null) {
                        writeSimpleElement(xml, "Size", String.valueOf(size));
                    }
                }

                writeOwnerStanza(xml);

                String storageClass = version.storageClass();
                if (!version.deleteMarker() && storageClass != null) {
                    writeSimpleElement(xml, "StorageClass", storageClass);
                }

                xml.writeEndElement();
            }

            for (CommonPrefix commonPrefix : page.commonPrefixes()) {
                xml.writeStartElement("CommonPrefixes");
                writeSimpleElement(xml, "Prefix", encodeBlob(encodingType,
                        commonPrefix.prefix()));
                xml.writeEndElement();
            }

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    private void handleListMultipartUploads(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String container) throws IOException {
        String delimiter = request.getParameter("delimiter");
        String keyMarker = request.getParameter("key-marker");
        String uploadIdMarker = request.getParameter("upload-id-marker");

        int maxUploads = 1000;
        String maxUploadsString = request.getParameter("max-uploads");
        if (maxUploadsString != null) {
            try {
                maxUploads = Integer.parseInt(maxUploadsString);
            } catch (NumberFormatException nfe) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
            }
            if (maxUploads < 0) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
            }
            if (maxUploads > 1000) {
                maxUploads = 1000;
            }
        }

        String encodingType = request.getParameter("encoding-type");
        String prefix = request.getParameter("prefix");

        // The store cuts the page: one that pages its uploads itself does
        // so natively, and the others from every upload they have.
        var listing = blobStore.listMultipartUploads(
                ListMultipartUploadsRequest.builder()
                        .bucket(container)
                        .prefix(prefix)
                        .delimiter(Strings.emptyToNull(delimiter))
                        .keyMarker(Strings.emptyToNull(keyMarker))
                        .uploadIdMarker(Strings.emptyToNull(uploadIdMarker))
                        .maxUploads(maxUploads)
                        .build());
        var page = listing.uploads();
        boolean isTruncated = Boolean.TRUE.equals(listing.isTruncated());
        String nextKeyMarker = isTruncated ? listing.nextKeyMarker() : null;
        if (nextKeyMarker != null) {
            checkMarkerEncodable(encodingType, nextKeyMarker);
        }

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("ListMultipartUploadsResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            writeSimpleElement(xml, "Bucket", container);

            if (Strings.isNullOrEmpty(keyMarker)) {
                xml.writeEmptyElement("KeyMarker");
            } else {
                writeSimpleElement(xml, "KeyMarker", encodeBlob(
                        encodingType, keyMarker));
            }
            if (Strings.isNullOrEmpty(uploadIdMarker)) {
                xml.writeEmptyElement("UploadIdMarker");
            } else {
                writeSimpleElement(xml, "UploadIdMarker", uploadIdMarker);
            }
            if (nextKeyMarker != null) {
                writeSimpleElement(xml, "NextKeyMarker", encodeBlob(
                        encodingType, nextKeyMarker));
            } else {
                xml.writeEmptyElement("NextKeyMarker");
            }
            // none after a page that ends in a common prefix
            String nextUploadIdMarker = isTruncated ?
                    listing.nextUploadIdMarker() : null;
            if (!Strings.isNullOrEmpty(nextUploadIdMarker)) {
                writeSimpleElement(xml, "NextUploadIdMarker",
                        nextUploadIdMarker);
            } else {
                xml.writeEmptyElement("NextUploadIdMarker");
            }
            if (Strings.isNullOrEmpty(delimiter)) {
                xml.writeEmptyElement("Delimiter");
            } else {
                writeSimpleElement(xml, "Delimiter", encodeBlob(
                        encodingType, delimiter));
            }

            if (Strings.isNullOrEmpty(prefix)) {
                xml.writeEmptyElement("Prefix");
            } else {
                writeSimpleElement(xml, "Prefix", encodeBlob(
                        encodingType, prefix));
            }

            writeSimpleElement(xml, "MaxUploads", String.valueOf(maxUploads));
            writeSimpleElement(xml, "IsTruncated",
                    String.valueOf(isTruncated));

            if (encodingType != null && encodingType.equals("url")) {
                writeSimpleElement(xml, "EncodingType", encodingType);
            }

            for (var upload : page) {
                xml.writeStartElement("Upload");

                writeSimpleElement(xml, "Key", encodeBlob(
                        encodingType, upload.key()));
                writeSimpleElement(xml, "UploadId", upload.uploadId());
                writeInitiatorStanza(xml);
                writeOwnerStanza(xml);
                String uploadStorageClass = upload.storageClassAsString();
                writeSimpleElement(xml, "StorageClass",
                        uploadStorageClass != null ? uploadStorageClass :
                                StorageClass.STANDARD.toString());

                // A store that reports no time for an upload gets a bogus
                // one, the way a listed bucket without a creation date does:
                // S3 answers with the element always, and a client that
                // parses the listing has to find it there.
                Instant initiated = upload.initiated();
                writeSimpleElement(xml, "Initiated",
                        ISO8601_MILLIS_FORMAT.format(initiated != null ?
                                initiated : Instant.EPOCH));

                xml.writeEndElement();
            }

            for (var commonPrefix : listing.commonPrefixes()) {
                xml.writeStartElement("CommonPrefixes");
                writeSimpleElement(xml, "Prefix", encodeBlob(encodingType,
                        commonPrefix.prefix()));
                xml.writeEndElement();
            }

            xml.writeEndElement();

            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    private void handleContainerExists(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        HeadBucketResponse result = blobStore.headBucket(
                HeadBucketRequest.builder()
                        .bucket(containerName)
                        .build());
        if (result.bucketRegion() != null) {
            response.addHeader(AwsHttpHeaders.BUCKET_REGION,
                    result.bucketRegion());
        }
        addCorsResponseHeader(request, response);
    }

    private void handleContainerCreate(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName) throws IOException {
        if (containerName.isEmpty()) {
            throw new S3ProxyException(S3ErrorCode.METHOD_NOT_ALLOWED);
        }

        // Some clients send this header on every bucket they create, rclone
        // among them, so refusing it outright leaves them unable to create a
        // bucket at all.  Only a bucket that asks for object lock on a
        // store without it has to be refused: creating an ordinary bucket
        // instead would quietly give the caller less than it asked for.
        boolean objectLock = Boolean.parseBoolean(request.getHeader(
                AwsHttpHeaders.BUCKET_OBJECT_LOCK_ENABLED));
        if (objectLock && !blobStore.supportsObjectLock()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Object lock is not supported.");
        }

        String contentLengthString = request.getHeader(
                HttpHeaders.CONTENT_LENGTH);
        if (contentLengthString != null) {
            long contentLength;
            try {
                contentLength = Long.parseLong(contentLengthString);
            } catch (NumberFormatException nfe) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
            }
            if (contentLength < 0) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
            }
        }

        String locationString;
        byte[] body = readXmlRequestBody(request, is);
        if (body.length == 0) {
            locationString = null;
        } else {
            org.gaul.s3proxy.CreateBucketRequest cbr = readXmlBody(
                    body, org.gaul.s3proxy.CreateBucketRequest.class);
            locationString = cbr.locationConstraint();
        }

        // The backend determines the region; clients sending a
        // LocationConstraint other than the backend's region get no special
        // handling.
        logger.debug("Creating bucket with location: {}", locationString);

        // public-read-write grants AllUsers read as well as write.  A
        // BucketCannedACL says only whether a container is readable, so the
        // write half is dropped -- but dropping the read half too left a
        // bucket created for anonymous use answering AccessDenied to the
        // anonymous reads its own ACL had allowed.
        String acl = request.getHeader(AwsHttpHeaders.ACL);
        var createRequest = CreateBucketRequest.builder()
                .bucket(containerName);
        if (objectLock) {
            createRequest.objectLockEnabledForBucket(true);
        }
        // Whether the bucket takes ACLs at all, which S3 decides at
        // creation unless told otherwise: a bucket created without this
        // refuses them.  checkBucketAccessControls has already refused the
        // header on a store that keeps no such setting.
        String objectOwnership = request.getHeader(
                AwsHttpHeaders.OBJECT_OWNERSHIP);
        if (objectOwnership != null) {
            if (!OBJECT_OWNERSHIPS.contains(objectOwnership)) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                        "Invalid x-amz-object-ownership header: " +
                        objectOwnership);
            }
            createRequest.objectOwnership(objectOwnership);
        }
        // As PutBucketAcl takes the header.  Any other value created a
        // private bucket: one S3 refuses, or one granting what the store
        // cannot, created without saying so.
        if (acl != null && !"private".equalsIgnoreCase(acl)) {
            if ("public-read".equalsIgnoreCase(acl)) {
                createRequest.acl(BucketCannedACL.PUBLIC_READ);
            } else if ("public-read-write".equalsIgnoreCase(acl)) {
                createRequest.acl(BucketCannedACL.PUBLIC_READ_WRITE);
            } else if (CANNED_ACLS.contains(acl)) {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
            } else {
                throw invalidCannedAcl(acl);
            }
        }

        blobStore.createContainer(createRequest.build());

        response.addHeader(HttpHeaders.LOCATION, "/" + containerName);
        addCorsResponseHeader(request, response);
    }

    private void handleContainerDelete(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        if (!blobStore.containerExists(containerName)) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET);
        }

        var unused = blobStore.deleteBucket(
                SdkRequests.deleteBucketRequest(containerName));

        addCorsResponseHeader(request, response);
        response.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    private void handleBlobList(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        String encodingType = request.getParameter("encoding-type");
        String delimiter = request.getParameter("delimiter");
        String prefix = request.getParameter("prefix");
        if (prefix != null && prefix.isEmpty()) {
            prefix = null;
        }

        boolean isListV2 = false;
        String marker;
        String listType = request.getParameter("list-type");
        // S3 treats an empty continuation-token or start-after as absent
        // rather than refusing it; a native store would reject the empty
        // string as a malformed token.
        String continuationToken = Strings.emptyToNull(
                request.getParameter("continuation-token"));
        String startAfter = Strings.emptyToNull(
                request.getParameter("start-after"));
        if (listType == null) {
            marker = request.getParameter("marker");
        } else if (listType.equals("2")) {
            isListV2 = true;
            // S3 ignores start-after when continuation-token is set rather
            // than refusing the pair: the token already says where the last
            // page ended, so the two cannot disagree about where to resume.
            // Refusing it turned an ordinary paging loop -- a client that
            // names start-after once and then adds the token for each page
            // after -- into a 400 on the second request.
            if (continuationToken != null) {
                // the mirror of how NextContinuationToken is written below
                try {
                    marker = percentDecode(continuationToken);
                } catch (IllegalArgumentException iae) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                            "The continuation token provided is incorrect",
                            iae);
                }
            } else {
                marker = startAfter;
            }
        } else {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
        }
        boolean fetchOwner = !isListV2 ||
                "true".equals(request.getParameter("fetch-owner"));

        int maxKeys = 1000;
        String maxKeysString = request.getParameter("max-keys");
        if (maxKeysString != null) {
            try {
                maxKeys = Integer.parseInt(maxKeysString);
            } catch (NumberFormatException nfe) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
            }
            if (maxKeys < 0) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
            }
            if (maxKeys > 1000) {
                maxKeys = 1000;
            }
        }

        // V2 rides the store's own continuation tokens; V1 pages by keys,
        // which the default listV1 bridge serves over the V2 listing.
        List<S3Object> contents;
        List<CommonPrefix> prefixList;
        String nextToken;
        if (isListV2) {
            var listRequest = ListObjectsV2Request.builder()
                    .bucket(containerName)
                    .prefix(prefix)
                    .delimiter(delimiter)
                    .maxKeys(maxKeys);
            // marker carries the continuation token, or start-after when no
            // token was sent.
            if (continuationToken != null) {
                listRequest.continuationToken(marker);
            } else {
                listRequest.startAfter(marker);
            }
            ListObjectsV2Response set = blobStore.list(listRequest.build());
            contents = set.contents();
            prefixList = set.commonPrefixes();
            nextToken = set.nextContinuationToken();
        } else {
            ListObjectsResponse set = blobStore.listV1(
                    ListObjectsRequest.builder()
                            .bucket(containerName)
                            .prefix(prefix)
                            .delimiter(delimiter)
                            .maxKeys(maxKeys)
                            .marker(marker)
                            .build());
            contents = set.contents();
            prefixList = set.commonPrefixes();
            nextToken = set.nextMarker();
            if (nextToken == null &&
                    Boolean.TRUE.equals(set.isTruncated()) &&
                    !contents.isEmpty()) {
                nextToken = contents.get(contents.size() - 1).key();
            }
            checkMarkerEncodable(encodingType, nextToken);
        }

        // An earlier S3Proxy kept the record of an upload beside the
        // objects, under a name no client may use; one left behind by an
        // upload nobody finished is not listed.  Only the nio2 stores were
        // given one, but a name refused everywhere is hidden everywhere,
        // whatever store, or middleware renaming keys, sits beneath.
        int filteredCount = prefixList.size();
        for (S3Object object : contents) {
            if (!object.key().startsWith(MULTIPART_STUB_PREFIX)) {
                filteredCount++;
            }
        }

        addCorsResponseHeader(request, response);

        response.setCharacterEncoding(UTF_8);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("ListBucketResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            writeSimpleElement(xml, "Name", containerName);

            if (prefix == null) {
                xml.writeEmptyElement("Prefix");
            } else {
                writeSimpleElement(xml, "Prefix", encodeBlob(
                        encodingType, prefix));
            }

            if (isListV2) {
                writeSimpleElement(xml, "KeyCount",
                        String.valueOf(filteredCount));
            }
            writeSimpleElement(xml, "MaxKeys", String.valueOf(maxKeys));

            if (!isListV2) {
                if (marker == null) {
                    xml.writeEmptyElement("Marker");
                } else {
                    writeSimpleElement(xml, "Marker", encodeBlob(
                            encodingType, marker));
                }
            } else {
                if (continuationToken == null) {
                    xml.writeEmptyElement("ContinuationToken");
                } else {
                    // A token is opaque: encoding-type applies to the
                    // key-shaped fields only, and a client does not decode
                    // this one.
                    writeSimpleElement(xml, "ContinuationToken",
                            continuationToken);
                }
                if (startAfter == null) {
                    xml.writeEmptyElement("StartAfter");
                } else {
                    writeSimpleElement(xml, "StartAfter", encodeBlob(
                            encodingType, startAfter));
                }
            }

            if (!Strings.isNullOrEmpty(delimiter)) {
                writeSimpleElement(xml, "Delimiter", encodeBlob(
                        encodingType, delimiter));
            }

            if (encodingType != null && encodingType.equals("url")) {
                writeSimpleElement(xml, "EncodingType", encodingType);
            }

            String nextMarker = nextToken;
            if (nextMarker != null) {
                writeSimpleElement(xml, "IsTruncated", "true");
                if (isListV2) {
                    // opaque, so never encoding-type encoded: a client sends
                    // it back exactly as written.  That leaves it without the
                    // means a key has of crossing XML intact, and a store
                    // without tokens of its own hands out the last key, so
                    // escape it always: a token that came back changed would
                    // resume the listing somewhere else, skipping keys or
                    // serving the same page again.
                    writeSimpleElement(xml, "NextContinuationToken",
                            urlEscaper.escape(nextMarker));
                } else {
                    writeSimpleElement(xml, "NextMarker",
                            encodeBlob(encodingType, nextMarker));
                }
            } else {
                writeSimpleElement(xml, "IsTruncated", "false");
            }

            for (S3Object object : contents) {
                if (object.key().startsWith(MULTIPART_STUB_PREFIX)) {
                    continue;
                }

                xml.writeStartElement("Contents");

                writeSimpleElement(xml, "Key", encodeBlob(encodingType,
                        object.key()));

                if (object.lastModified() != null) {
                    writeSimpleElement(xml, "LastModified",
                            ISO8601_SECONDS_FORMAT.format(
                                    object.lastModified()));
                }

                String eTag = object.eTag();
                if (eTag != null) {
                    writeSimpleElement(xml, "ETag", maybeQuoteETag(eTag));
                }

                Long size = object.size();
                if (size != null) {
                    writeSimpleElement(xml, "Size", String.valueOf(size));
                }

                String storageClass = object.storageClassAsString();
                if (storageClass != null) {
                    writeSimpleElement(xml, "StorageClass", storageClass);
                }

                if (fetchOwner) {
                    writeOwnerStanza(xml);
                }

                xml.writeEndElement();
            }

            Set<String> commonPrefixes = new TreeSet<>();
            for (CommonPrefix entry : prefixList) {
                commonPrefixes.add(entry.prefix());
            }
            for (String commonPrefix : commonPrefixes) {
                xml.writeStartElement("CommonPrefixes");

                writeSimpleElement(xml, "Prefix", encodeBlob(encodingType,
                        commonPrefix));

                xml.writeEndElement();
            }

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    private void handleBlobRemove(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName)
            throws IOException {
        String ifMatch = request.getHeader(HttpHeaders.IF_MATCH);
        Long ifMatchSize = parseIfMatchSize(request);
        Instant ifMatchTime = parseIfMatchLastModifiedTime(request);
        // The store judges the conditions as it deletes, and refuses
        // those it cannot.  It honors the versionId or refuses it as
        // versioning it does not support, the way the batch delete
        // already refuses a VersionId element.
        blobStore.checkDeleteConditions(ifMatch, ifMatchSize, ifMatchTime);
        DeleteObjectResponse result = blobStore.removeBlob(
                DeleteObjectRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .versionId(request.getParameter("versionId"))
                        .ifMatch(ifMatch)
                        .ifMatchSize(ifMatchSize)
                        .ifMatchLastModifiedTime(ifMatchTime)
                        .bypassGovernanceRetention(
                                parseBypassGovernance(request))
                        .build());
        addDeleteResultHeaders(response, result);
        addCorsResponseHeader(request, response);
        response.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    private static void addDeleteResultHeaders(HttpServletResponse response,
            DeleteObjectResponse result) {
        String versionId = result.versionId();
        if (versionId != null) {
            response.addHeader(AwsHttpHeaders.VERSION_ID, versionId);
        }
        if (Boolean.TRUE.equals(result.deleteMarker())) {
            response.addHeader(AwsHttpHeaders.DELETE_MARKER, "true");
        }
    }

    /**
     * Hold a body to its Content-MD5, when the request names one, answering
     * InvalidDigest for a value that is not an MD5 and BadDigest for one
     * that does not match.  Whether it named one is the result.
     */
    private static boolean validateContentMD5(HttpServletRequest request,
            byte[] body) {
        String contentMD5 = request.getHeader(HttpHeaders.CONTENT_MD5);
        if (contentMD5 == null) {
            return false;
        }
        byte[] expected;
        try {
            expected = Base64.getDecoder().decode(contentMD5);
        } catch (IllegalArgumentException iae) {
            throw new S3ProxyException(S3ErrorCode.INVALID_DIGEST, iae);
        }
        if (expected.length != MD5.LENGTH) {
            throw new S3ProxyException(S3ErrorCode.INVALID_DIGEST);
        }
        if (!MessageDigest.isEqual(expected, MD5.hash(body))) {
            throw new S3ProxyException(S3ErrorCode.BAD_DIGEST);
        }
        return true;
    }

    /**
     * Hold a body to every digest of it the request names, Content-MD5 and
     * each x-amz-checksum-* alike, and say whether it named any.  Every one
     * is checked: Content-MD5 need not be signed, so stopping at the first
     * that matched let a bearer add one for a body of their own and keep a
     * signed checksum from being looked at.
     */
    private static boolean validateBodyDigests(HttpServletRequest request,
            byte[] body) {
        boolean named = validateContentMD5(request, body);
        for (FlexChecksum checksum : FlexChecksum.values()) {
            named |= checksum.validateHeader(request, body);
        }
        return named;
    }

    /**
     * Read a body the proxy parses rather than stores, bounded since the
     * request is otherwise attacker-controlled, and hold it to the digests
     * the request names.  Stored bodies are checked as they stream; these
     * were not checked at all, so a presigned URL or a V2 signature, which
     * cover a digest header but not the body, accepted any body next to a
     * digest signed for another -- an ACL that published what the signer
     * meant to keep private.
     */
    private byte[] readXmlRequestBody(HttpServletRequest request,
            InputStream is) throws IOException {
        byte[] body = readBoundedBody(is);
        validateBodyDigests(request, body);
        return body;
    }

    private byte[] readBoundedBody(InputStream is) throws IOException {
        byte[] body = ByteStreams.limit(is, v4MaxNonChunkedRequestSize + 1)
                .readAllBytes();
        if (body.length == v4MaxNonChunkedRequestSize + 1) {
            throw new S3ProxyException(S3ErrorCode.MAX_MESSAGE_LENGTH_EXCEEDED);
        }
        return body;
    }

    private void handleMultiBlobRemove(HttpServletRequest request,
            HttpServletResponse response, InputStream is,
            BlobStore blobStore, @Nullable String requestIdentity,
            String containerName)
            throws IOException {
        // S3 requires a digest of the key list, Content-MD5 or one of the
        // flexible checksums modern AWS SDKs send in its place.
        byte[] body = readBoundedBody(is);
        if (!validateBodyDigests(request, body)) {
            throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                    "Missing required header for this request: Content-Md5");
        }
        DeleteMultipleObjectsRequest dmor = readXmlBody(
                body, DeleteMultipleObjectsRequest.class);
        if (dmor.objects() == null) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }

        if (dmor.objects().size() > 1_000) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
        }

        // The keys are in the body rather than the URI, so a session's policy
        // is checked here, for each of them, before any is deleted.  One key
        // the policy refuses refuses the request: reporting it in the result
        // alongside the others, as S3 does, would need both delete paths
        // below to skip it.
        Session session = session(request);
        if (session != null) {
            for (DeleteMultipleObjectsRequest.S3Object s3Object :
                    dmor.objects()) {
                String key = Strings.nullToEmpty(s3Object.key());
                session.authorizeObject(s3Object.versionId() != null ?
                        "s3:DeleteObjectVersion" : "s3:DeleteObject",
                        containerName, key);
                if (Boolean.TRUE.equals(parseBypassGovernance(request))) {
                    session.authorizeObject("s3:BypassGovernanceRetention",
                            containerName, key);
                }
            }
        }

        boolean anyCondition = false;
        // The store the locator names for each key, in the body's order.
        var keyStores = new ArrayList<BlobStore>(dmor.objects().size());
        boolean anyOtherStore = false;
        var objects = new ImmutableList.Builder<ObjectIdentifier>();
        for (DeleteMultipleObjectsRequest.S3Object s3Object :
                dmor.objects()) {
            if (Strings.isNullOrEmpty(s3Object.key())) {
                throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
            }
            // These keys arrive in the body, not the URI, so they have not
            // passed the check in doHandle.
            checkReservedBlobName(s3Object.key());
            // Nor has the BlobStoreLocator been asked about them: doHandle
            // located the bucket and whichever key the URI named, if any.  A
            // locator which decides by key would otherwise refuse a key to
            // DELETE and hand it over here, so ask about each one, the way
            // authorizeCopySource asks about a source named in a header.
            // Its answer also names the store which holds the key, as it
            // does for the key of a DELETE.
            AccessGrant keyGrant = blobStoreLocator.locateBlobStore(
                    requestIdentity, containerName, s3Object.key());
            if (keyGrant == null) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
            BlobStore keyStore = keyGrant.blobStore();
            keyStores.add(keyStore);
            anyOtherStore |= !keyStore.equals(blobStore);
            if (s3Object.hasCondition()) {
                keyStore.checkDeleteConditions(s3Object.eTag(),
                        s3Object.parsedSize(),
                        s3Object.parsedLastModifiedTime());
                // Parse eagerly so a malformed value fails the request
                // before any key is deleted.
                s3Object.parsedSize();
                s3Object.parsedLastModifiedTime();
                anyCondition = true;
            }
            // On a versioning store even the literal "null" names a version
            // -- the one written while the bucket was unversioned -- so any
            // VersionId element rides along to the store.
            if (!(s3Object.versionId() != null &&
                    keyStore.supportsVersioning()) &&
                    s3Object.hasVersion()) {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                        "Versioning is not supported.");
            }
            // Nor is "null" the current object where a middleware hides the
            // versions its backend keeps; see checkVersionId.
            if (s3Object.versionId() != null &&
                    !keyStore.supportsVersioning() &&
                    keyStore.keepsVersions()) {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                        "Versioning is not supported.");
            }
            objects.add(ObjectIdentifier.builder()
                    .key(s3Object.key())
                    .versionId(s3Object.versionId())
                    .build());
        }

        // A request naming conditions deletes key by key.  A batch delete
        // carries no precondition that every store answers alike -- LocalStack
        // ignores one and deletes the object anyway -- so each key goes to
        // its store's own delete, which judges the key's conditions.  Every
        // other request goes to the store's batch delete, which answers for
        // each key and lets a store with a bulk delete of its own spend one
        // round trip rather than a thousand.  That is the store the request
        // was located in, so a key the locator places in another one also
        // sends the request key by key, each to its own store.
        DeleteObjectsResponse deleteResponse;
        if (anyCondition || anyOtherStore) {
            var deleted = new ImmutableList.Builder<DeletedObject>();
            var errors = new ImmutableList.Builder<S3Error>();
            var keyStoreIterator = keyStores.iterator();
            for (DeleteMultipleObjectsRequest.S3Object s3Object :
                    dmor.objects()) {
                // the loop above refused a missing key
                String key = requireNonNull(s3Object.key());
                String versionId = s3Object.versionId();
                BlobStore keyStore = keyStoreIterator.next();
                try {
                    DeleteObjectResponse result = keyStore.removeBlob(
                            DeleteObjectRequest.builder()
                                    .bucket(containerName)
                                    .key(key)
                                    .versionId(versionId)
                                    .ifMatch(s3Object.eTag())
                                    .ifMatchSize(s3Object.parsedSize())
                                    .ifMatchLastModifiedTime(
                                            s3Object.parsedLastModifiedTime())
                                    .bypassGovernanceRetention(
                                            parseBypassGovernance(request))
                                    .build());
                    var builder = DeletedObject.builder()
                            .key(key)
                            .versionId(versionId);
                    if (Boolean.TRUE.equals(result.deleteMarker())) {
                        builder.deleteMarker(true)
                                .deleteMarkerVersionId(result.versionId());
                    }
                    deleted.add(builder.build());
                } catch (AwsServiceException e) {
                    // One key's failure is that key's to report: DeleteObjects
                    // answers 200 carrying an Error element per key that could
                    // not be deleted.  Failing the whole request instead would
                    // tell a client nothing was deleted while the keys before
                    // this one already had been.
                    if ("NotImplemented".equals(S3Exceptions.errorCode(e))) {
                        // Not this key's failure but the request's: the
                        // service does not do what was asked of it, and would
                        // answer every other key the same way.  Reporting it
                        // per key would read as though those keys in
                        // particular could not be deleted.
                        throw e;
                    }
                    var details = e.awsErrorDetails();
                    errors.add(S3Error.builder()
                            .key(key)
                            .versionId(versionId)
                            .code(S3Exceptions.errorCodeOrStatus(e))
                            .message(details == null ? null :
                                    details.errorMessage())
                            .build());
                } catch (UnsupportedOperationException e) {
                    // the request's, as NotImplemented is
                    throw e;
                } catch (RuntimeException e) {
                    // A failure that is not S3's, an I/O error on one file
                    // say, is still only this key's: its InternalError.
                    logger.warn("DeleteObjects failed to delete {} from {}",
                            key, containerName, e);
                    errors.add(S3Error.builder()
                            .key(key)
                            .versionId(versionId)
                            .code(S3ErrorCode.INTERNAL_ERROR.getErrorCode())
                            .message(S3ErrorCode.INTERNAL_ERROR.getMessage())
                            .build());
                }
            }
            deleteResponse = DeleteObjectsResponse.builder()
                    .deleted(deleted.build())
                    .errors(errors.build())
                    .build();
        } else {
            deleteResponse = blobStore.removeBlobs(
                    DeleteObjectsRequest.builder()
                            .bucket(containerName)
                            .bypassGovernanceRetention(
                                    parseBypassGovernance(request))
                            .delete(Delete.builder()
                                    .objects(objects.build())
                                    .build())
                            .build());
        }

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("DeleteResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            if (!dmor.quiet()) {
                for (DeletedObject removed : deleteResponse.deleted()) {
                    xml.writeStartElement("Deleted");
                    writeSimpleElement(xml, "Key", removed.key());
                    if (removed.versionId() != null) {
                        writeSimpleElement(xml, "VersionId",
                                removed.versionId());
                    }
                    if (Boolean.TRUE.equals(removed.deleteMarker())) {
                        writeSimpleElement(xml, "DeleteMarker", "true");
                        if (removed.deleteMarkerVersionId() != null) {
                            writeSimpleElement(xml, "DeleteMarkerVersionId",
                                    removed.deleteMarkerVersionId());
                        }
                    }
                    xml.writeEndElement();
                }
            }
            // Reported however the request was carried out: the store answers
            // for each key it refused, whether it deleted them one at a time
            // or in one bulk request of its own.
            for (S3Error error : deleteResponse.errors()) {
                xml.writeStartElement("Error");
                writeSimpleElement(xml, "Key", error.key());
                if (error.versionId() != null) {
                    writeSimpleElement(xml, "VersionId", error.versionId());
                }
                writeSimpleElement(xml, "Code", errorCodeOf(error));
                writeSimpleElement(xml, "Message", errorMessageOf(error));
                xml.writeEndElement();
            }

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * The code to report for a key DeleteObjects refused.  Which one a
     * service uses is not a list S3Proxy can know in advance -- LocalStack
     * refuses a version it does not have with InvalidArgument where S3 says
     * NoSuchVersion -- so the store's own code is reported, and only a store
     * that named none at all is called an internal error.
     */
    private static String errorCodeOf(S3Error error) {
        return error.code() == null ?
                S3ErrorCode.INTERNAL_ERROR.getErrorCode() : error.code();
    }

    /** The message for that code, naming S3's own where it has one. */
    private static String errorMessageOf(S3Error error) {
        return errorMessageOf(error.code(), error.message());
    }

    /**
     * The message for a code, naming S3's own where it has one, and for a
     * store that named only a status, the one for the code S3 gives it.
     */
    private static String errorMessageOf(@Nullable String code,
            @Nullable String message) {
        if ("NoSuchVersion".equals(code)) {
            return "The specified version does not exist.";
        } else if ("PreconditionFailed".equals(code)) {
            return S3ErrorCode.PRECONDITION_FAILED.getMessage();
        }
        if (message != null) {
            return message;
        }
        S3ErrorCode named = S3ErrorCode.fromErrorCode(code);
        return named != null ? named.getMessage() :
                S3ErrorCode.INTERNAL_ERROR.getMessage();
    }

    private void handleBlobMetadata(HttpServletRequest request,
            HttpServletResponse response,
            BlobStore blobStore, String containerName,
            String blobName, boolean onlyIfPublicRead) throws IOException {
        checkNoWriteEncryptionHeaders(request);
        checkResponseHeaderOverrides(request);
        var headRequest = HeadObjectRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                .sseCustomerKey(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));
        if (blobStore.supportsVersioning()) {
            headRequest.versionId(request.getParameter("versionId"));
        }
        if (checksumModeEnabled(request)) {
            headRequest.checksumMode(ChecksumMode.ENABLED);
        }
        if (onlyIfPublicRead) {
            headRequest.overrideConfiguration(SdkRequests.ONLY_IF_PUBLIC_READ);
        }
        HeadObjectResponse metadata = blobStore.blobMetadata(
                headRequest.build());
        // Judged here rather than in the store, whose blobMetadata also
        // serves the frontend's own bookkeeping reads, which carry no key.
        enforceCustomerKey(request, metadata.sseCustomerKeyMD5());
        checkPartNumber(request, metadata);

        if (checkConditionalHeaders(request, response, metadata)) {
            return;
        }

        // S3 answers a HEAD of a range as it does a GET of it, less the bytes.
        SdkRequests.ByteRange served = null;
        Long size = metadata.contentLength();
        String range = requestedRange(request);
        if (range != null && size != null &&
                (request.getHeader(HttpHeaders.IF_RANGE) == null ||
                ifRangeHolds(request, metadata.eTag(),
                        metadata.lastModified()))) {
            served = requireNonNull(SdkRequests.parseRange(range))
                    .within(size);
        }
        if (served != null) {
            metadata = metadata.toBuilder()
                    .contentLength(requireNonNull(served.last()) -
                            requireNonNull(served.first()) + 1)
                    .build();
            response.addHeader(HttpHeaders.CONTENT_RANGE,
                    served.contentRange(requireNonNull(size)));
            response.addHeader(HttpHeaders.ACCEPT_RANGES, "bytes");
        }

        response.setStatus(served != null ?
                HttpServletResponse.SC_PARTIAL_CONTENT :
                HttpServletResponse.SC_OK);
        addMetadataToResponse(request, response, metadata,
                /*partialContent=*/ served != null);
        addCorsResponseHeader(request, response);
    }

    /** The carrier for an upload known only by its id and target. */
    private static MultipartUpload reconstructedMpu(String containerName,
            String blobName, String uploadId) {
        return new MultipartUpload(uploadId,
                CreateMultipartUploadRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .build());
    }

    /** The part count a composite ETag encodes, or 1 when it is not one. */
    private static int eTagPartCount(@Nullable String eTag) {
        if (eTag == null) {
            return 1;
        }
        var matcher = COMPOSITE_ETAG.matcher(unquoteETag(eTag));
        if (!matcher.matches()) {
            return 1;
        }
        try {
            return Integer.parseInt(requireNonNull(matcher.group(1)));
        } catch (NumberFormatException nfe) {
            return 1;
        }
    }

    /**
     * Vet a versionId against the store the request resolved to.  A store
     * without versioning cannot resolve a version, but ignoring the
     * parameter silently operates on the current object instead -- for a
     * DELETE that destroys data the caller never named.  "null" is the
     * version every object in an unversioned bucket carries, so it denotes
     * the current object and is allowed, unless the store {@link
     * BlobStore#keepsVersions} all the same: a middleware that turns
     * versioning off over a backend which has it.  There "null" may be the
     * version written before the bucket was versioned: a read would serve
     * a newer version than the request named, and a DELETE, which hands
     * the parameter on, would remove a version the middleware hides.  A
     * store with versioning receives the parameter in the operations that
     * consume it; the ones that do not -- object ACLs, GetObjectAttributes
     * -- refuse it individually via
     * {@link #checkVersionId(HttpServletRequest, boolean)}.
     *
     * <p>Note this cannot live in UNSUPPORTED_PARAMETERS, which rejects a
     * parameter outright, and which anonymous requests never reach.  Both
     * dispatch paths run it before acting so that public reads are vetted
     * too.
     */
    private static void checkVersionId(HttpServletRequest request,
            BlobStore blobStore) {
        if (!blobStore.supportsVersioning()) {
            checkVersionId(request, /*acceptNull=*/
                    !blobStore.keepsVersions());
        }
    }

    /**
     * Vet a versionId for an operation that cannot resolve one.  The caller
     * accepts "null" where it is sure to name the current object, which is
     * what such an operation acts on.
     */
    private static void checkVersionId(HttpServletRequest request,
            boolean acceptNull) {
        String versionId = request.getParameter("versionId");
        if (versionId != null &&
                !(acceptNull && versionId.equals("null"))) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Versioning is not supported.");
        }
    }

    /**
     * Vet the two bucket settings S3 gates ACLs behind -- the
     * ?ownershipControls and ?publicAccessBlock subresources, and the
     * x-amz-object-ownership a CreateBucket carries -- before the request
     * is dispatched.  Only a store that keeps them may see them: ignoring
     * the subresource would answer the plain operation underneath, so a
     * DELETE of ?publicAccessBlock would delete the bucket.  An unsigned
     * request is refused, since no ACL grants the permissions these answer
     * to, and both belong to a bucket and never to an object.
     */
    private static void checkBucketAccessControls(HttpServletRequest request,
            BlobStore blobStore, String[] path, boolean anonymous) {
        // A preflight asks whether the browser may send the request, which is
        // judged when it does.
        if (request.getMethod().equals("OPTIONS")) {
            return;
        }
        String parameter = null;
        for (String candidate : BUCKET_ACCESS_CONTROL_PARAMETERS) {
            if (request.getParameter(candidate) != null) {
                parameter = candidate;
                break;
            }
        }
        if (parameter == null &&
                request.getHeader(AwsHttpHeaders.OBJECT_OWNERSHIP) == null) {
            return;
        }
        if (anonymous) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        }
        if (!blobStore.supportsBucketAccessControls()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Bucket ownership controls and public access block are" +
                    " not supported.");
        }
        if (parameter == null) {
            return;
        }
        String method = request.getMethod();
        boolean object = path.length > 2 && !path[2].isEmpty();
        if (object || !(method.equals("GET") || method.equals("PUT") ||
                method.equals("DELETE"))) {
            throw new S3ProxyException(S3ErrorCode.METHOD_NOT_ALLOWED);
        }
    }

    private void handleGetBucketOwnershipControls(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        var controls = blobStore.getBucketOwnershipControls(
                GetBucketOwnershipControlsRequest.builder()
                        .bucket(containerName)
                        .build())
                .ownershipControls();

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("OwnershipControls");
            xml.writeDefaultNamespace(AWS_XMLNS);
            if (controls != null) {
                for (var rule : controls.rules()) {
                    xml.writeStartElement("Rule");
                    if (rule.objectOwnershipAsString() != null) {
                        writeSimpleElement(xml, "ObjectOwnership",
                                rule.objectOwnershipAsString());
                    }
                    xml.writeEndElement();
                }
            }
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * PutBucketOwnershipControls.  S3's schema takes one rule naming one
     * of three ownerships; anything else is refused rather than forwarded,
     * since the setting decides whether the bucket takes ACLs.
     */
    private void handlePutBucketOwnershipControls(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName) throws IOException {
        var parsed = readXmlBody(readXmlRequestBody(request, is),
                OwnershipControlsRequest.class);
        if (parsed.rules() == null || parsed.rules().size() != 1) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }
        String ownership = parsed.rules().iterator().next().objectOwnership();
        if (ownership == null || !OBJECT_OWNERSHIPS.contains(ownership)) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }
        var unused = blobStore.putBucketOwnershipControls(
                PutBucketOwnershipControlsRequest.builder()
                        .bucket(containerName)
                        .ownershipControls(OwnershipControls.builder()
                                .rules(OwnershipControlsRule.builder()
                                        .objectOwnership(ownership)
                                        .build())
                                .build())
                        .build());
        addCorsResponseHeader(request, response);
    }

    private void handleGetPublicAccessBlock(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        var block = blobStore.getPublicAccessBlock(
                GetPublicAccessBlockRequest.builder()
                        .bucket(containerName)
                        .build())
                .publicAccessBlockConfiguration();

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("PublicAccessBlockConfiguration");
            xml.writeDefaultNamespace(AWS_XMLNS);
            if (block != null) {
                writeSimpleElement(xml, "BlockPublicAcls", String.valueOf(
                        Boolean.TRUE.equals(block.blockPublicAcls())));
                writeSimpleElement(xml, "IgnorePublicAcls", String.valueOf(
                        Boolean.TRUE.equals(block.ignorePublicAcls())));
                writeSimpleElement(xml, "BlockPublicPolicy", String.valueOf(
                        Boolean.TRUE.equals(block.blockPublicPolicy())));
                writeSimpleElement(xml, "RestrictPublicBuckets",
                        String.valueOf(Boolean.TRUE.equals(
                                block.restrictPublicBuckets())));
            }
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * PutPublicAccessBlock.  A setting the body leaves out is off, as on
     * S3, so the four are forwarded as the body states them.
     */
    private void handlePutPublicAccessBlock(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName) throws IOException {
        var parsed = readXmlBody(readXmlRequestBody(request, is),
                PublicAccessBlockRequest.class);
        var unused = blobStore.putPublicAccessBlock(
                PutPublicAccessBlockRequest.builder()
                        .bucket(containerName)
                        .publicAccessBlockConfiguration(
                                PublicAccessBlockConfiguration.builder()
                                        .blockPublicAcls(
                                                parsed.blockPublicAcls())
                                        .ignorePublicAcls(
                                                parsed.ignorePublicAcls())
                                        .blockPublicPolicy(
                                                parsed.blockPublicPolicy())
                                        .restrictPublicBuckets(parsed
                                                .restrictPublicBuckets())
                                        .build())
                        .build());
        addCorsResponseHeader(request, response);
    }

    /**
     * Refuse a write naming a query parameter its operation does not take.
     * Every write dispatches on the subresource in its query and falls
     * through to the plain operation when it finds none it knows, so a
     * parameter it does not take was performed as a PutObject, a
     * DeleteObject or a DeleteBucket: ?annotation replaced and deleted
     * objects, and so did ?attributes and ?versioning, which belong to other
     * operations.  S3 keeps adding subresources, so rather than refuse each
     * by name, a write is what it is only when nothing but the parameters
     * it takes, its signature and the headers a presigner copies there are in
     * the query.  A read is left alone, since one answered as the plain
     * read changes nothing, and clients add parameters of their own to a
     * GET, which S3 ignores.
     */
    private static void checkWriteParameters(HttpServletRequest request,
            String[] path) {
        String method = request.getMethod();
        if (path.length < 2 || path[1].isEmpty() ||
                !(method.equals("PUT") || method.equals("POST") ||
                        method.equals("DELETE"))) {
            return;
        }
        boolean object = path.length > 2 && !path[2].isEmpty();
        Set<String> taken = requireNonNull(WRITE_PARAMETERS.get(
                method + (object ? " object" : " bucket")));
        for (String parameter : Collections.list(
                request.getParameterNames())) {
            if (!taken.contains(parameter) && !isSigningParameter(parameter) &&
                    !isIgnoredQueryHeader(parameter)) {
                logger.error("Unknown parameter {} with {} {}", parameter,
                        method, request.getRequestURI());
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
            }
        }
        // Two of the names a PUT of an object takes belong only to some of
        // the operations it may be, and the others would drop them: a part
        // that lost its uploadId replaced the whole object.  S3 refuses
        // both, on a CopyObject and an UploadPart too.
        if (method.equals("PUT") && object &&
                request.getParameter("acl") == null &&
                request.getParameter("legal-hold") == null &&
                request.getParameter("retention") == null &&
                request.getParameter("tagging") == null) {
            if (request.getParameter("versionId") != null) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                        "This operation does not accept a version-id.");
            }
            if (request.getParameter("partNumber") != null &&
                    request.getParameter("uploadId") == null) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                        "This operation does not accept partNumber without" +
                        " uploadId");
            }
        }
    }

    /**
     * Vet a write of tags: PUT or DELETE of ?tagging, or a write naming
     * x-amz-tagging.  Only a store that keeps tags may see one; dropping
     * it would answer success and leave the object untagged.  An unsigned
     * request is refused, since writing tags answers to s3:PutObjectTagging,
     * which no ACL grants.  Reading tags is answered everywhere.
     */
    private static void checkTagging(HttpServletRequest request,
            BlobStore blobStore, boolean anonymous) {
        String method = request.getMethod();
        if (method.equals("GET") || method.equals("HEAD") ||
                method.equals("OPTIONS")) {
            return;
        }
        if (request.getParameter("tagging") == null &&
                request.getHeader(AwsHttpHeaders.TAGGING) == null) {
            return;
        }
        if (anonymous) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        }
        if (!blobStore.supportsTagging()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Tagging is not supported.");
        }
    }

    /**
     * Vet everything a request may say about object lock before it is
     * dispatched: the three subresources, the fields a write locks its
     * object with, and the bypass a delete may carry.
     *
     * <p>Only a store that keeps locks may see any of it.  Dropping a
     * retention a write asked for would report an object protected that
     * is not, and ignoring the subresource would answer the plain
     * operation underneath -- a PUT of ?retention would overwrite the
     * object it meant to protect.  An unsigned request is refused all of
     * it: no ACL grants the permissions these answer to.  And each
     * subresource belongs to one kind of resource and two methods, so any
     * other combination is refused rather than left to fall through to
     * whatever the method does without it.
     */
    private static void checkObjectLock(HttpServletRequest request,
            BlobStore blobStore, String[] path, boolean anonymous) {
        // A preflight asks whether the browser may send the request, which is
        // judged when it does.
        if (request.getMethod().equals("OPTIONS")) {
            return;
        }
        String parameter = null;
        for (String candidate : OBJECT_LOCK_PARAMETERS) {
            if (request.getParameter(candidate) != null) {
                parameter = candidate;
                break;
            }
        }
        boolean header = false;
        for (String candidate : OBJECT_LOCK_HEADERS) {
            if (request.getHeader(candidate) != null) {
                header = true;
                break;
            }
        }
        if (parameter == null && !header) {
            return;
        }
        if (anonymous) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        }
        if (!blobStore.supportsObjectLock()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Object lock is not supported.");
        }
        if (parameter == null) {
            return;
        }
        String method = request.getMethod();
        boolean object = path.length > 2 && !path[2].isEmpty();
        if (!(method.equals("GET") || method.equals("PUT")) ||
                object == parameter.equals("object-lock")) {
            throw new S3ProxyException(S3ErrorCode.METHOD_NOT_ALLOWED);
        }
    }

    /**
     * The x-amz-object-lock-retain-until-date a write carries, or null,
     * vetted as S3 vets it.  A date that does not parse is refused, since
     * handing the store nothing would leave the object unprotected where
     * the caller named a date; so is a mode without a date or a date
     * without a mode, and a date already past, which would protect
     * nothing while reading as though it did.
     */
    @Nullable
    private static Instant parseRetainUntilDate(HttpServletRequest request) {
        String value = request.getHeader(
                AwsHttpHeaders.OBJECT_LOCK_RETAIN_UNTIL_DATE);
        String mode = request.getHeader(AwsHttpHeaders.OBJECT_LOCK_MODE);
        if ((value == null) != (mode == null)) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "x-amz-object-lock-retain-until-date and" +
                    " x-amz-object-lock-mode must both be supplied");
        }
        if (value == null) {
            return null;
        }
        Instant retainUntil = parseRetainUntil(value,
                S3ErrorCode.INVALID_ARGUMENT);
        if (!retainUntil.isAfter(Instant.now())) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "The retain until date must be in the future!");
        }
        return retainUntil;
    }

    private static Instant parseRetainUntil(String value,
            S3ErrorCode onFailure) {
        try {
            return DateTimeFormatter.ISO_OFFSET_DATE_TIME.parse(value.strip(),
                    Instant::from);
        } catch (DateTimeParseException dtpe) {
            throw new S3ProxyException(onFailure, dtpe);
        }
    }

    /**
     * The x-amz-bypass-governance-retention header as the SDK's Boolean,
     * or null when the request does not carry it.
     */
    @Nullable
    private static Boolean parseBypassGovernance(HttpServletRequest request) {
        String value = request.getHeader(
                AwsHttpHeaders.BYPASS_GOVERNANCE_RETENTION);
        return value == null ? null : Boolean.valueOf(value.strip());
    }

    /** GetObjectLockConfiguration: the store answers, or says there is none. */
    private void handleGetObjectLockConfiguration(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName) throws IOException {
        var configuration = blobStore.getObjectLockConfiguration(
                GetObjectLockConfigurationRequest.builder()
                        .bucket(containerName)
                        .build())
                .objectLockConfiguration();

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("ObjectLockConfiguration");
            xml.writeDefaultNamespace(AWS_XMLNS);
            if (configuration != null) {
                String enabled = configuration.objectLockEnabledAsString();
                if (enabled != null) {
                    writeSimpleElement(xml, "ObjectLockEnabled", enabled);
                }
                var rule = configuration.rule();
                var retention = rule == null ? null : rule.defaultRetention();
                if (retention != null) {
                    xml.writeStartElement("Rule");
                    xml.writeStartElement("DefaultRetention");
                    if (retention.modeAsString() != null) {
                        writeSimpleElement(xml, "Mode",
                                retention.modeAsString());
                    }
                    if (retention.days() != null) {
                        writeSimpleElement(xml, "Days",
                                retention.days().toString());
                    }
                    if (retention.years() != null) {
                        writeSimpleElement(xml, "Years",
                                retention.years().toString());
                    }
                    xml.writeEndElement();
                    xml.writeEndElement();
                }
            }
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * PutObjectLockConfiguration.  The body is read strictly: a field the
     * parse left unset would ask for less protection than the caller
     * wrote, so a configuration that does not say it enables the lock, or
     * a default retention missing its mode or its period, is refused
     * rather than forwarded without them.
     */
    private void handlePutObjectLockConfiguration(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName) throws IOException {
        var parsed = readXmlBody(readXmlRequestBody(request, is),
                ObjectLockConfigurationRequest.class);
        if (!"Enabled".equals(parsed.objectLockEnabled())) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }
        var configuration = ObjectLockConfiguration.builder()
                .objectLockEnabled(parsed.objectLockEnabled());
        if (parsed.rule() != null) {
            var retention = parsed.rule().defaultRetention();
            if (retention == null || !isRetentionMode(retention.mode()) ||
                    (retention.days() == null) ==
                            (retention.years() == null)) {
                throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
            }
            Integer period = retention.days() != null ? retention.days() :
                    retention.years();
            if (period == null || period <= 0) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "Default retention period must be a positive integer" +
                    " value.");
            }
            configuration.rule(ObjectLockRule.builder()
                    .defaultRetention(DefaultRetention.builder()
                            .mode(retention.mode())
                            .days(retention.days())
                            .years(retention.years())
                            .build())
                    .build());
        }
        var unused = blobStore.putObjectLockConfiguration(
                PutObjectLockConfigurationRequest.builder()
                        .bucket(containerName)
                        .objectLockConfiguration(configuration.build())
                        // What a service asks for to turn the lock on for a
                        // bucket created without it.
                        .token(request.getHeader(
                                AwsHttpHeaders.BUCKET_OBJECT_LOCK_TOKEN))
                        .build());
        addCorsResponseHeader(request, response);
    }

    private static boolean isRetentionMode(@Nullable String mode) {
        return "GOVERNANCE".equals(mode) || "COMPLIANCE".equals(mode);
    }

    private void handleGetObjectRetention(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName) throws IOException {
        var retention = blobStore.getObjectRetention(
                GetObjectRetentionRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .versionId(request.getParameter("versionId"))
                        .build())
                .retention();

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("Retention");
            xml.writeDefaultNamespace(AWS_XMLNS);
            if (retention != null && retention.modeAsString() != null) {
                writeSimpleElement(xml, "Mode", retention.modeAsString());
            }
            if (retention != null && retention.retainUntilDate() != null) {
                writeSimpleElement(xml, "RetainUntilDate",
                        RETAIN_UNTIL_FORMAT.format(
                                retention.retainUntilDate()));
            }
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * PutObjectRetention.  A retention names a mode and a date together;
     * one without the other is refused.  Neither is how a caller with the
     * bypass removes a GOVERNANCE retention, which the store judges.
     */
    private void handlePutObjectRetention(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName, String blobName) throws IOException {
        var parsed = readXmlBody(readXmlRequestBody(request, is),
                ObjectRetentionRequest.class);
        var retention = ObjectLockRetention.builder();
        if (parsed.mode() != null || parsed.retainUntilDate() != null) {
            if (!isRetentionMode(parsed.mode()) ||
                    parsed.retainUntilDate() == null) {
                throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
            }
            retention.mode(parsed.mode())
                    .retainUntilDate(parseRetainUntil(
                            parsed.retainUntilDate(),
                            S3ErrorCode.MALFORMED_X_M_L));
        }
        var unused = blobStore.putObjectRetention(
                PutObjectRetentionRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .versionId(request.getParameter("versionId"))
                        .retention(retention.build())
                        .bypassGovernanceRetention(
                                parseBypassGovernance(request))
                        .build());
        addCorsResponseHeader(request, response);
    }

    private void handleGetObjectLegalHold(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName) throws IOException {
        var legalHold = blobStore.getObjectLegalHold(
                GetObjectLegalHoldRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .versionId(request.getParameter("versionId"))
                        .build())
                .legalHold();

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("LegalHold");
            xml.writeDefaultNamespace(AWS_XMLNS);
            if (legalHold != null && legalHold.statusAsString() != null) {
                writeSimpleElement(xml, "Status", legalHold.statusAsString());
            }
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /** PutObjectLegalHold: the status is ON or OFF and nothing else. */
    private void handlePutObjectLegalHold(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName, String blobName) throws IOException {
        var parsed = readXmlBody(readXmlRequestBody(request, is),
                ObjectLegalHoldRequest.class);
        if (!"ON".equals(parsed.status()) && !"OFF".equals(parsed.status())) {
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }
        var unused = blobStore.putObjectLegalHold(
                PutObjectLegalHoldRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .versionId(request.getParameter("versionId"))
                        .legalHold(ObjectLockLegalHold.builder()
                                .status(parsed.status())
                                .build())
                        .build());
        addCorsResponseHeader(request, response);
    }

    /**
     * Vet the x-amz-server-side-encryption request family, the customer-key
     * triple and its copy-source variants included: only a store that
     * forwards them to a backend performing the encryption -- or performs
     * it itself -- may see them, on any method, as before these headers
     * were understood at all.  Silently dropping them would claim an
     * encryption nobody performed, or read around a key the write named.
     */
    private static void checkServerSideEncryption(HttpServletRequest request,
            BlobStore blobStore) {
        if (!blobStore.supportsServerSideEncryption()) {
            for (String header : SERVER_SIDE_ENCRYPTION_HEADERS) {
                if (request.getHeader(header) != null) {
                    throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                            "Server-side encryption is not supported.");
                }
            }
            return;
        }
        // Vet what any request may say against itself: an algorithm S3
        // does not have, or a KMS key under an algorithm that does not
        // name one, is malformed wherever it lands.  S3 refuses both and
        // LocalStack accepts them, so the pass-through needs the refusal
        // here to answer as S3 does in front of every service.
        String algorithm = request.getHeader(
                AwsHttpHeaders.SERVER_SIDE_ENCRYPTION);
        boolean kms = algorithm != null && algorithm.startsWith("aws:kms");
        if (algorithm != null && !kms && !algorithm.equals("AES256")) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "The encryption algorithm specified is not valid.");
        }
        if (!kms && (request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_AWS_KMS_KEY_ID) != null ||
                request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CONTEXT) != null)) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "A KMS key or context requires" +
                    " x-amz-server-side-encryption: aws:kms.");
        }
    }

    /**
     * Judge a caller's read against the customer key its headers present,
     * from the key MD5 the store reports the object resting under.
     */
    private static void enforceCustomerKey(HttpServletRequest request,
            @Nullable String storedKeyMD5) {
        CustomerKeys.enforce(storedKeyMD5,
                request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM),
                request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY),
                request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));
    }

    /**
     * The write-side encryption headers mean nothing on a read -- an
     * object's encryption is reported, not asked for -- and S3 refuses
     * them rather than ignoring them.  The customer-key triple is the
     * exception, being how a read presents the key an object rests under.
     */
    private static void checkNoWriteEncryptionHeaders(
            HttpServletRequest request) {
        if (request.getHeader(AwsHttpHeaders.SERVER_SIDE_ENCRYPTION) != null ||
                request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_AWS_KMS_KEY_ID) != null ||
                request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CONTEXT) != null) {
            throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                    "Server-side encryption headers do not apply to a" +
                    " read.");
        }
    }

    /**
     * The x-amz-server-side-encryption-bucket-key-enabled request header
     * as the SDK's Boolean, or null when the request does not state one --
     * an explicit false and an absent header differ, since only the
     * former overrides the backend bucket's own configuration.
     */
    @Nullable
    private static Boolean parseBucketKeyEnabled(HttpServletRequest request) {
        return parseBucketKeyEnabled(request.getHeader(
                AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_BUCKET_KEY_ENABLED));
    }

    /**
     * True or false in any case, as S3 takes them.  Anything else was read
     * as false, which is not what its sender meant and, unlike leaving the
     * header out, overrides the bucket's own setting; S3 refuses it.
     */
    @Nullable
    private static Boolean parseBucketKeyEnabled(@Nullable String value) {
        if (value == null) {
            return null;
        } else if (value.equalsIgnoreCase("true")) {
            return true;
        } else if (value.equalsIgnoreCase("false")) {
            return false;
        }
        throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                "Value should be either 'true' or 'false'");
    }

    /**
     * Report the encryption the backend answered, field by field.  A
     * customer-key response carries the algorithm and the key's MD5 and
     * never the key, which S3 does not echo either.
     */
    private static void addServerSideEncryptionHeaders(
            HttpServletResponse response, @Nullable String algorithm,
            @Nullable String kmsKeyId, @Nullable String kmsContext,
            @Nullable Boolean bucketKeyEnabled,
            @Nullable String customerAlgorithm,
            @Nullable String customerKeyMD5) {
        if (algorithm != null) {
            response.addHeader(AwsHttpHeaders.SERVER_SIDE_ENCRYPTION,
                    algorithm);
        }
        if (kmsKeyId != null) {
            response.addHeader(
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_AWS_KMS_KEY_ID,
                    kmsKeyId);
        }
        if (kmsContext != null) {
            response.addHeader(AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CONTEXT,
                    kmsContext);
        }
        if (bucketKeyEnabled != null) {
            response.addHeader(
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_BUCKET_KEY_ENABLED,
                    bucketKeyEnabled.toString());
        }
        if (customerAlgorithm != null) {
            response.addHeader(
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM,
                    customerAlgorithm);
        }
        if (customerKeyMD5 != null) {
            response.addHeader(
                    AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5,
                    customerKeyMD5);
        }
    }

    /**
     * Vet a partNumber read.  S3 answers with that part of a multipart
     * object, or with the whole object when the object has just one part.
     * s3proxy does not record where the parts ended once the upload
     * completed, and the boundaries cannot be recovered afterwards -- an
     * object's size and part count do not determine the part size -- so serve
     * only the cases needing no boundaries and refuse the rest.  Answering
     * those with the whole object instead would corrupt a client fetching
     * parts 1..N to reassemble them: it would concatenate N copies of
     * everything.  The AWS SDK's async client probes with partNumber=1, so
     * the single-part case has to keep working.
     *
     * <p>A backend that mints its own ETags (azureblob,
     * google-cloud-storage) leaves a multipart object indistinguishable from
     * a single-part one, so there it still reads back whole.
     *
     * <p>Note this cannot live in UNSUPPORTED_PARAMETERS, which is consulted
     * for every request -- UploadPart and UploadPartCopy use partNumber.
     */
    private static void checkPartNumber(HttpServletRequest request,
            @Nullable HeadObjectResponse metadata) {
        String value = request.getParameter("partNumber");
        if (value == null || metadata == null) {
            return;
        }
        int partNumber;
        try {
            partNumber = Integer.parseInt(value);
        } catch (NumberFormatException nfe) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
        }
        if (partNumber < 1 || partNumber > 10_000) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
        }
        if (eTagPartCount(metadata.eTag()) > 1) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Reading one part of a multipart object is not" +
                    " supported.");
        }
        if (partNumber > 1) {
            // One part, so anything past it does not exist.  InvalidPart
            // is what completing an upload answers for a part it lacks;
            // a read past the last part is this, as on S3.
            throw new S3ProxyException(S3ErrorCode.INVALID_PART_NUMBER);
        }
    }

    /**
     * Evaluate the conditional request headers for an operation that reads
     * only metadata, which the frontend settles rather than the store.
     * Returns true when the response is already complete, i.e. the caller's
     * copy is unchanged.  The object is known to exist, since its metadata
     * has already been read, so the wildcard forms answer without an ETag --
     * which a store that persists none cannot offer.
     */
    private static boolean checkConditionalHeaders(HttpServletRequest request,
            HttpServletResponse response, HeadObjectResponse metadata) {
        String ifMatch = request.getHeader(HttpHeaders.IF_MATCH);
        String ifNoneMatch = request.getHeader(HttpHeaders.IF_NONE_MATCH);
        long ifModifiedSince = dateHeaderIfValid(request,
                HttpHeaders.IF_MODIFIED_SINCE);
        long ifUnmodifiedSince = dateHeaderIfValid(request,
                HttpHeaders.IF_UNMODIFIED_SINCE);

        String eTag = metadata.eTag();
        if (eTag != null) {
            eTag = maybeQuoteETag(eTag);
        }
        // "*" names any existing object rather than a literal ETag, the way
        // the stores resolve it for a read: If-Match: * is satisfied by the
        // object being here, and If-None-Match: * says the caller already
        // has it.  If-Match is judged first, as RFC 9110 orders them.
        // Compared with the quotes put back on, as the store compares them.
        // An ETag is quoted on the wire and a client may spell one either
        // way; normalising only the stored side made a bare ETag match on the
        // GET the store answers and fail on the HEAD answered here, so the
        // two disagreed about one request.
        if (ifMatch != null && !ifMatch.equals("*") && eTag != null &&
                !maybeQuoteETag(ifMatch).equals(eTag)) {
            throw new S3ProxyException(S3ErrorCode.PRECONDITION_FAILED);
        }
        if (ifNoneMatch != null && (ifNoneMatch.equals("*") ||
                (eTag != null && maybeQuoteETag(ifNoneMatch).equals(eTag)))) {
            response.setStatus(HttpServletResponse.SC_NOT_MODIFIED);
            return true;
        }

        Instant lastModified = metadata.lastModified();
        if (lastModified != null) {
            // Only when If-None-Match is absent: an ETag that
            // differs says the object has changed, whatever its date.
            if (ifModifiedSince != -1 && ifNoneMatch == null &&
                    httpDateMillis(lastModified) <= ifModifiedSince) {
                response.setStatus(HttpServletResponse.SC_NOT_MODIFIED);
                return true;
            }
            // Only when If-Match is absent.  S3 answers a request carrying
            // both with 200 when the If-Match holds and the
            // If-Unmodified-Since does not: the stronger condition settles
            // it, and the date is not consulted.  Reading the date anyway
            // refused a request S3 would have answered.
            if (ifUnmodifiedSince != -1 && ifMatch == null &&
                    httpDateMillis(lastModified) > ifUnmodifiedSince) {
                throw new S3ProxyException(S3ErrorCode.PRECONDITION_FAILED);
            }
        }
        return false;
    }

    private void handleGetObjectAttributes(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName)
            throws IOException {
        // Resolves only the current object; ignoring a versionId would
        // answer with the wrong version's attributes, and "null" is one
        // where versions are kept.
        checkVersionId(request, /*acceptNull=*/ !blobStore.keepsVersions());
        Set<String> attributes = requestedObjectAttributes(request);

        // A read like HEAD, of much the same things, and it answers to the
        // customer key in the same way: the store is handed the key the
        // request presents, and the request is judged against the key the
        // object rests under.
        checkNoWriteEncryptionHeaders(request);
        HeadObjectResponse metadata = blobStore.blobMetadata(
                HeadObjectRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                                .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                        .sseCustomerKey(request.getHeader(AwsHttpHeaders
                                .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                        .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                                .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5))
                        .build());
        enforceCustomerKey(request, metadata.sseCustomerKeyMD5());
        if (checkConditionalHeaders(request, response, metadata)) {
            return;
        }

        var lastModified = metadata.lastModified();
        if (lastModified != null) {
            response.addDateHeader(HttpHeaders.LAST_MODIFIED,
                    lastModified.toEpochMilli());
        }

        response.setStatus(HttpServletResponse.SC_OK);
        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("GetObjectAttributesOutput");
            xml.writeDefaultNamespace(AWS_XMLNS);

            String eTag = metadata.eTag();
            if (attributes.contains("ETag") && eTag != null) {
                // unquoted here, unlike the ETag header and every other body
                writeSimpleElement(xml, "ETag", unquoteETag(eTag));
            }

            if (attributes.contains("Checksum")) {
                writeChecksumStanza(xml, metadata);
            }

            // ObjectParts is deliberately absent.  Deriving it needs the part
            // boundaries, which most backends discard once the upload
            // completes; S3 likewise omits the element for an object that was
            // not uploaded in parts.

            if (attributes.contains("StorageClass")) {
                String storageClass = metadata.storageClassAsString();
                writeSimpleElement(xml, "StorageClass", storageClass == null ?
                        StorageClass.STANDARD.toString() : storageClass);
            }

            Long size = metadata.contentLength();
            if (attributes.contains("ObjectSize") && size != null) {
                writeSimpleElement(xml, "ObjectSize", String.valueOf(size));
            }

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * The attributes a GetObjectAttributes request asks for.  The AWS SDKs
     * send a single comma-separated header but the value may also arrive
     * split across repeated headers.  Names s3proxy does not recognize are
     * ignored, leaving their elements out of the response.
     */
    private static Set<String> requestedObjectAttributes(
            HttpServletRequest request) {
        var attributes = new HashSet<String>();
        for (String header : Collections.list(request.getHeaders(
                AwsHttpHeaders.OBJECT_ATTRIBUTES))) {
            for (String attribute : Splitter.on(',').split(header)) {
                String trimmed = attribute.trim();
                if (!trimmed.isEmpty()) {
                    attributes.add(trimmed);
                }
            }
        }
        if (attributes.isEmpty()) {
            throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                    "The x-amz-object-attributes header must be specified.");
        }
        return attributes;
    }

    /**
     * Write the object's whole-object checksum, which GetObjectAttributes
     * returns unconditionally -- unlike GetObject and HeadObject, which
     * withhold it until x-amz-checksum-mode asks.  Objects stored without a
     * checksum get no element at all, as on S3.
     */
    private static void writeChecksumStanza(XMLStreamWriter xml,
            HeadObjectResponse metadata) throws XMLStreamException {
        for (var entry : metadata.metadata().entrySet()) {
            FlexChecksum checksum = FlexChecksum.fromMetadataKey(
                    entry.getKey());
            if (checksum == null) {
                continue;
            }
            String value = entry.getValue();
            xml.writeStartElement("Checksum");
            writeSimpleElement(xml, checksum.element(), value);
            writeSimpleElement(xml, "ChecksumType",
                    MpuChecksums.checksumType(value));
            xml.writeEndElement();
            return;
        }
    }

    private void handleOptionsBlob(HttpServletRequest request,
            HttpServletResponse response,
            BlobStore blobStore,
            String containerName) throws IOException {
        if (!blobStore.containerExists(containerName)) {
            // Don't leak internal information, although authenticated
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        }

        String corsOrigin = request.getHeader(HttpHeaders.ORIGIN);
        if (Strings.isNullOrEmpty(corsOrigin)) {
            throw new S3ProxyException(S3ErrorCode.INVALID_CORS_ORIGIN);
        }
        if (!corsRules.isOriginAllowed(corsOrigin)) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        }

        String corsMethod = request.getHeader(
                HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD);
        if (!corsRules.isMethodAllowed(corsMethod)) {
            throw new S3ProxyException(S3ErrorCode.INVALID_CORS_METHOD);
        }

        String corsHeaders = request.getHeader(
                HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS);
        if (!Strings.isNullOrEmpty(corsHeaders)) {
            if (corsRules.isEveryHeaderAllowed(corsHeaders)) {
                response.addHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS,
                        corsHeaders);
            } else {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
        }

        response.addHeader(HttpHeaders.VARY, HttpHeaders.ORIGIN);
        response.addHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN,
                corsRules.getAllowedOrigin(corsOrigin));
        response.addHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS,
                corsRules.getAllowedMethods());

        String exposedHeaders = corsRules.getExposedHeaders();
        if (!Strings.isNullOrEmpty(exposedHeaders)) {
            response.addHeader(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS,
                exposedHeaders);
        }

        if (corsRules.isAllowCredentials()) {
            response.addHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS,
                    "true");
        }

        response.setStatus(HttpServletResponse.SC_OK);
    }

    private void handleGetBlob(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName, boolean onlyIfPublicRead)
            throws IOException {
        checkNoWriteEncryptionHeaders(request);
        checkResponseHeaderOverrides(request);

        int status = HttpServletResponse.SC_OK;
        var getRequest = GetObjectRequest.builder()
                .bucket(containerName)
                .key(blobName);
        if (onlyIfPublicRead) {
            getRequest.overrideConfiguration(SdkRequests.ONLY_IF_PUBLIC_READ);
        }

        if (blobStore.supportsVersioning()) {
            getRequest.versionId(request.getParameter("versionId"));
        }

        getRequest.ifMatch(request.getHeader(HttpHeaders.IF_MATCH));
        getRequest.ifNoneMatch(request.getHeader(HttpHeaders.IF_NONE_MATCH));

        if (checksumModeEnabled(request)) {
            getRequest.checksumMode(ChecksumMode.ENABLED);
        }

        getRequest.sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                .sseCustomerKey(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));

        if (request.getParameter("partNumber") != null) {
            // needs the ETag to tell a multipart object apart, and the body
            // must not be fetched only to be thrown away on the error path.
            // The customer key is judged first, against the version the
            // read names: whether an object is multipart is no more to be
            // had without its key than the ETag that tells.
            GetObjectRequest read = getRequest.build();
            HeadObjectResponse metadata = blobStore.blobMetadataIfPresent(
                    HeadObjectRequest.builder()
                            .bucket(read.bucket())
                            .key(read.key())
                            .versionId(read.versionId())
                            // the mark of an anonymous read, see getBlob
                            .overrideConfiguration(read.overrideConfiguration()
                                    .orElse(null))
                            .sseCustomerAlgorithm(read.sseCustomerAlgorithm())
                            .sseCustomerKey(read.sseCustomerKey())
                            .sseCustomerKeyMD5(read.sseCustomerKeyMD5())
                            .build());
            if (metadata != null) {
                enforceCustomerKey(request, metadata.sseCustomerKeyMD5());
            }
            checkPartNumber(request, metadata);
        }

        long ifModifiedSince = dateHeaderIfValid(request,
                HttpHeaders.IF_MODIFIED_SINCE);
        // Not consulted beside an If-None-Match, as on S3.  An overwrite within
        // the second the date can tell apart changes the ETag alone, and was
        // answered 304.
        if (ifModifiedSince != -1 &&
                request.getHeader(HttpHeaders.IF_NONE_MATCH) == null) {
            getRequest.ifModifiedSince(Instant.ofEpochMilli(ifModifiedSince));
        }

        long ifUnmodifiedSince = dateHeaderIfValid(request,
                HttpHeaders.IF_UNMODIFIED_SINCE);
        if (ifUnmodifiedSince != -1) {
            getRequest.ifUnmodifiedSince(
                    Instant.ofEpochMilli(ifUnmodifiedSince));
        }

        String range = requestedRange(request);
        boolean ranged = range != null;
        getRequest.range(range);

        ResponseInputStream<GetObjectResponse> blob =
                ranged && request.getHeader(HttpHeaders.IF_RANGE) != null ?
                getBlobIfRange(request, blobStore, getRequest.build()) :
                blobStore.getBlob(getRequest.build());

        // Judged here rather than in the store, whose reads also serve the
        // frontend's own bookkeeping -- the stub before a completion, the
        // ETag before a conditional write -- which reads without a key the
        // way S3's own internals do.  The aws-s3 backend's service has
        // already judged, and this recheck of its verdict passes.  A read
        // the store refuses instead -- on a condition, on a range -- never
        // gets here, and that refusal describes the object too: the store
        // judges the key before it refuses.
        try {
            enforceCustomerKey(request, blob.response().sseCustomerKeyMD5());
        } catch (S3Exception e) {
            try {
                blob.close();
            } catch (IOException ioe) {
                // The stream is being abandoned; ignore close failures.
            }
            throw e;
        }

        // 206 only for what the store served as a range.  One it could not
        // honour and answered with the whole object is a 200, not a 206
        // that claims to be part of something.
        if (ranged && blob.response().contentRange() != null) {
            status = HttpServletResponse.SC_PARTIAL_CONTENT;
        }
        response.setStatus(status);

        addCorsResponseHeader(request, response);

        addMetadataToResponse(request, response,
                SdkResponses.toHead(blob.response()),
                status == HttpServletResponse.SC_PARTIAL_CONTENT);

        // TODO: handles only a single range due to blobstore API limitations
        String contentRange = blob.response().contentRange();
        if (contentRange != null) {
            response.addHeader(HttpHeaders.CONTENT_RANGE, contentRange);
            response.addHeader(HttpHeaders.ACCEPT_RANGES, "bytes");
        }

        try (InputStream is = blob;
             OutputStream os = response.getOutputStream()) {
            is.transferTo(os);
            os.flush();
        }
    }

    /**
     * The one range of bytes a read asks for, or null for the whole object,
     * which a Range that is not one -- "bytes=-", "bytes=a-b" -- is ignored
     * for, as RFC 9110 has it and as an unknown unit or a list of ranges is.
     * So is one that ends before it begins, and one whose first byte is too
     * long for a long, as measured on S3.  One that begins past the end of
     * the object is a different matter: 416.
     */
    @Nullable
    private static String requestedRange(HttpServletRequest request) {
        String range = request.getHeader(HttpHeaders.RANGE);
        if (range == null || !range.startsWith("bytes=") ||
                // ignore multiple ranges
                range.indexOf(',') != -1 ||
                // ignore malformed ranges missing the hyphen
                range.indexOf('-') == -1) {
            return null;
        }
        String[] ranges = range.substring("bytes=".length()).split("-", 2);
        boolean wellFormed = isRangeOffset(ranges[0]) &&
                isRangeOffset(ranges[1]) &&
                !(ranges[0].isEmpty() && ranges[1].isEmpty()) &&
                (ranges[0].isEmpty() || ranges[1].isEmpty() ||
                compareRangeOffsets(ranges[1], ranges[0]) >= 0) &&
                ranges[0].length() <= MAX_RANGE_OFFSET.length();
        if (!wellFormed) {
            return null;
        }
        // A last byte or a suffix length too long for a long means "to the
        // end".  Any other range is passed on verbatim.
        return ranges[1].length() > MAX_RANGE_OFFSET.length() ?
                "bytes=" + ranges[0] + "-" + MAX_RANGE_OFFSET : range;
    }

    /**
     * Reads a range for a caller whose If-Range says which object it has the
     * rest of: any other object is answered whole, since a part of it joined
     * to what the caller holds would be neither.  Each read is judged by
     * what it returned itself, so an overwrite between the two is answered
     * whole as well.  A range the object does not reach is refused only
     * where the object is the caller's.
     */
    private static ResponseInputStream<GetObjectResponse> getBlobIfRange(
            HttpServletRequest request, BlobStore blobStore,
            GetObjectRequest read) {
        AwsServiceException unsatisfiable = null;
        try {
            var blob = blobStore.getBlob(read);
            if (ifRangeHolds(request, blob.response().eTag(),
                    blob.response().lastModified())) {
                return blob;
            }
            closeAbandoned(blob);
        } catch (AwsServiceException ase) {
            if (ase.statusCode() !=
                    HttpServletResponse.SC_REQUESTED_RANGE_NOT_SATISFIABLE) {
                throw ase;
            }
            unsatisfiable = ase;
        }
        var whole = blobStore.getBlob(read.toBuilder().range(null).build());
        if (unsatisfiable != null && ifRangeHolds(request,
                whole.response().eTag(), whole.response().lastModified())) {
            closeAbandoned(whole);
            throw unsatisfiable;
        }
        return whole;
    }

    /**
     * Whether an object is the one If-Range names, by its ETag or by a date
     * it has not been modified since.  As measured on S3: a weak ETag is
     * compared as a strong one, and a value that is neither a quoted ETag
     * nor a date names no object.
     */
    private static boolean ifRangeHolds(HttpServletRequest request,
            @Nullable String eTag, @Nullable Instant lastModified) {
        String ifRange = requireNonNull(
                request.getHeader(HttpHeaders.IF_RANGE)).strip();
        if (ifRange.startsWith("W/")) {
            ifRange = ifRange.substring("W/".length());
        }
        if (ifRange.startsWith("\"")) {
            return eTag != null && ifRange.equals(maybeQuoteETag(eTag));
        }
        long date = dateHeaderIfValid(request, HttpHeaders.IF_RANGE);
        return date != -1 && lastModified != null &&
                httpDateMillis(lastModified) <= date;
    }

    /** Closes a payload nobody will read. */
    private static void closeAbandoned(InputStream is) {
        try {
            is.close();
        } catch (IOException ioe) {
            // The stream is being abandoned; ignore close failures.
        }
    }

    /**
     * The versionId the raw x-amz-copy-source header names, or null.  The
     * query must split from the raw header before percent-decoding: decoding
     * first would conflate a key containing an encoded "?versionId=" with
     * the version syntax.  On a store without versioning only the literal
     * "null" is accepted, denoting the current object where {@link
     * #checkVersionId(HttpServletRequest, BlobStore)} takes it to for the
     * query parameter.
     */
    @Nullable
    private static String parseCopySourceVersionId(String rawCopySource,
            BlobStore blobStore) {
        int query = rawCopySource.indexOf('?');
        if (query == -1) {
            return null;
        }
        String queryString = rawCopySource.substring(query + 1);
        if (!queryString.startsWith("versionId=")) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
        }
        String versionId = decodeCopySource(
                queryString.substring("versionId=".length()));
        if (versionId.isEmpty()) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
        }
        if (!blobStore.supportsVersioning()) {
            if (!versionId.equals("null") || blobStore.keepsVersions()) {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                        "Versioning is not supported.");
            }
            return null;
        }
        return versionId;
    }

    /** The x-amz-copy-source bucket/key with any query part removed. */
    private static String stripCopySourceQuery(String rawCopySource) {
        int query = rawCopySource.indexOf('?');
        return query == -1 ? rawCopySource : rawCopySource.substring(0, query);
    }

    /**
     * Authorize the bucket named by x-amz-copy-source.  doHandle resolves the
     * blob store from the bucket in the request URI, i.e. the copy
     * destination; the source names a second bucket that never passes through
     * that check.  A BlobStoreLocator which scopes buckets to identities --
     * GlobBlobStoreLocator does -- would otherwise still let a caller read a
     * bucket it cannot address directly by copying out of it.
     *
     * <p>Nor has the source passed doHandle's check of the bucket name, and
     * a locator can only scope a name a bucket can have: "//bucket/key" names
     * the bucket "" and "/./bucket/key" the bucket ".", which match no glob
     * and which a store keeping its buckets as directories may take for the
     * directory that holds them all.  Such a name is answered as doHandle
     * answers it.
     *
     * <p>A grant covers the bucket on the store it names, not the same name
     * on another store.  The copy runs on the destination's store and would
     * look the source up there, reaching a bucket of that backend which the
     * locator does not serve to this caller and bypassing any middleware that
     * wraps the source's own store.  Refuse a copy whose source the locator
     * serves from a different store than its destination.
     */
    private void authorizeCopySource(HttpServletRequest request,
            @Nullable String requestIdentity, BlobStore destBlobStore,
            String sourceContainerName, String sourceBlobName,
            @Nullable String sourceVersionId) {
        if (!isValidContainer(sourceContainerName)) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_BUCKET);
        }
        AccessGrant grant = blobStoreLocator.locateBlobStore(requestIdentity,
                sourceContainerName, sourceBlobName);
        if (grant == null) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        }
        if (!grant.blobStore().equals(destBlobStore)) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "Copying between buckets assigned to different backends" +
                    " is not supported.");
        }
        // A session may write where it may not read; a copy reads the
        // source as surely as a GET would.
        Session session = session(request);
        if (session != null) {
            session.authorizeObject(sourceVersionId != null ?
                    "s3:GetObjectVersion" : "s3:GetObject",
                    sourceContainerName, sourceBlobName);
        }
    }

    private static @Nullable Session session(HttpServletRequest request) {
        return (Session) request.getAttribute(SESSION_ATTRIBUTE);
    }

    /**
     * A copy directive header's value, or null when the request leaves it
     * out; a value S3 does not know is InvalidArgument.
     */
    private static @Nullable String copyDirective(HttpServletRequest request,
            String header, Set<String> values, String message) {
        String value = request.getHeader(header);
        if (value != null && !values.contains(value)) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, message);
        }
        return value;
    }

    private void handleCopyBlob(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            @Nullable String requestIdentity,
            String destContainerName, String destBlobName)
            throws IOException {
        String rawCopySource = request.getHeader(AwsHttpHeaders.COPY_SOURCE);
        String sourceVersionId = parseCopySourceVersionId(rawCopySource,
                blobStore);
        String copySourceHeader = decodeCopySource(
                stripCopySourceQuery(rawCopySource));
        if (copySourceHeader.startsWith("/")) {
            // Some clients like boto do not include the leading slash
            copySourceHeader = copySourceHeader.substring(1);
        }
        String[] path = copySourceHeader.split("/", 2);
        if (path.length != 2) {
            throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST);
        }
        String sourceContainerName = path[0];
        String sourceBlobName = path[1];
        // The source names an object in a header rather than the URI, so it
        // has not passed the check in doHandle either.
        checkReservedBlobName(sourceBlobName);
        authorizeCopySource(request, requestIdentity, blobStore,
                sourceContainerName, sourceBlobName, sourceVersionId);
        // Held to the two values S3 knows, in the case it knows them.  A
        // misspelt REPLACE was taken for COPY: the copy answered 200 and
        // dropped the metadata it was made to set.
        boolean replaceMetadata = "REPLACE".equals(copyDirective(request,
                AwsHttpHeaders.METADATA_DIRECTIVE, METADATA_DIRECTIVES,
                "Unknown metadata directive."));

        // Copying a named version of an object onto the object itself is a
        // legitimate way to restore that version, so the self-copy check
        // applies only to a copy of the current object.  A copy that names
        // how the object is to rest -- its encryption or its storage class
        // -- is how S3 has a caller change either in place, and S3 accepts
        // one that names what the object already has.  The tagging
        // directive, an ACL and the other request headers do not make the
        // copy legal there, so they do not here.
        if (sourceContainerName.equals(destContainerName) &&
                sourceBlobName.equals(destBlobName) &&
                sourceVersionId == null &&
                !replaceMetadata &&
                request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION) == null &&
                request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM) == null &&
                request.getHeader(AwsHttpHeaders.STORAGE_CLASS) == null) {
            throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                    "This copy request is illegal because it is trying to" +
                    " copy an object to itself without changing the" +
                    " object's metadata, storage class, website redirect" +
                    " location or encryption attributes.");
        }

        var copyRequest = CopyObjectRequest.builder()
                .sourceBucket(sourceContainerName)
                .sourceKey(sourceBlobName)
                .sourceVersionId(sourceVersionId)
                .destinationBucket(destContainerName)
                .destinationKey(destBlobName);
        // The copy's tags and annotations.  A store that keeps neither gives
        // the copy none whichever way these go -- copying nothing, replacing
        // with nothing, excluding nothing -- and one that keeps them, aws-s3,
        // is told what the caller asked.  The AWS CLI sends both on every
        // copy, so refusing them refused the CLI's copies.  A tag set to
        // replace with arrives in x-amz-tagging, which checkTagging has
        // refused already on a store that keeps no tags.
        copyRequest.taggingDirective(copyDirective(request,
                AwsHttpHeaders.TAGGING_DIRECTIVE, TAGGING_DIRECTIVES,
                "Unknown tagging directive."));
        copyRequest.annotationDirective(copyDirective(request,
                AwsHttpHeaders.OBJECT_ANNOTATION_DIRECTIVE,
                ANNOTATION_DIRECTIVES, "Unknown annotation directive."));
        copyRequest.tagging(request.getHeader(AwsHttpHeaders.TAGGING));
        // A lock on a copy is the destination's: it names how long the new
        // object is kept, whatever the source was under.
        copyRequest.objectLockMode(
                request.getHeader(AwsHttpHeaders.OBJECT_LOCK_MODE))
                .objectLockRetainUntilDate(parseRetainUntilDate(request))
                .objectLockLegalHoldStatus(request.getHeader(
                        AwsHttpHeaders.OBJECT_LOCK_LEGAL_HOLD));

        // The access rides down with the copy so that the store applies it as
        // it creates the object, rather than a PutObjectAcl afterwards whose
        // failure would leave the copy readable to nobody who asked for it.
        String cannedAcl = request.getHeader(AwsHttpHeaders.ACL);
        if (cannedAcl != null && !"private".equalsIgnoreCase(cannedAcl)) {
            if ("public-read".equalsIgnoreCase(cannedAcl)) {
                copyRequest.acl(ObjectCannedACL.PUBLIC_READ);
            } else if (CANNED_ACLS.contains(cannedAcl)) {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
            } else {
                throw invalidCannedAcl(cannedAcl);
            }
        }

        checkCopySourceIfNoneMatchAny(request, blobStore, sourceContainerName,
                sourceBlobName, sourceVersionId);
        copyRequest.copySourceIfMatch(copySourceIfMatch(request));
        copyRequest.copySourceIfNoneMatch(
                request.getHeader(AwsHttpHeaders.COPY_SOURCE_IF_NONE_MATCH));
        long ifModifiedSince = copySourceIfModifiedSince(request);
        if (ifModifiedSince != -1) {
            copyRequest.copySourceIfModifiedSince(
                    Instant.ofEpochMilli(ifModifiedSince));
        }
        long ifUnmodifiedSince = copySourceIfUnmodifiedSince(request);
        if (ifUnmodifiedSince != -1) {
            copyRequest.copySourceIfUnmodifiedSince(
                    Instant.ofEpochMilli(ifUnmodifiedSince));
        }

        // The destination's encryption, applied whatever the metadata
        // directive says, as on S3; the copy-source variants present the
        // key the source rests under.
        copyRequest.serverSideEncryption(
                request.getHeader(AwsHttpHeaders.SERVER_SIDE_ENCRYPTION))
                .ssekmsKeyId(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_AWS_KMS_KEY_ID))
                .ssekmsEncryptionContext(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CONTEXT))
                .bucketKeyEnabled(parseBucketKeyEnabled(request))
                .sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                .sseCustomerKey(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5))
                .copySourceSSECustomerAlgorithm(request.getHeader(
                        AwsHttpHeaders
                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                .copySourceSSECustomerKey(request.getHeader(AwsHttpHeaders
                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                .copySourceSSECustomerKeyMD5(request.getHeader(AwsHttpHeaders
                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));

        if (replaceMetadata) {
            copyRequest.metadataDirective(MetadataDirective.REPLACE);
            var userMetadata = ImmutableMap.<String, String>builder();
            for (String headerName : Collections.list(
                    request.getHeaderNames())) {
                String headerValue = Strings.nullToEmpty(request.getHeader(
                        headerName));
                if (headerName.equalsIgnoreCase(
                        HttpHeaders.CACHE_CONTROL)) {
                    copyRequest.cacheControl(headerValue);
                } else if (headerName.equalsIgnoreCase(
                        HttpHeaders.CONTENT_DISPOSITION)) {
                    copyRequest.contentDisposition(headerValue);
                } else if (headerName.equalsIgnoreCase(
                        HttpHeaders.CONTENT_ENCODING)) {
                    String stripped = stripAwsChunked(headerValue);
                    if (!stripped.isEmpty()) {
                        copyRequest.contentEncoding(stripped);
                    }
                } else if (headerName.equalsIgnoreCase(
                        HttpHeaders.CONTENT_LANGUAGE)) {
                    copyRequest.contentLanguage(headerValue);
                } else if (headerName.equalsIgnoreCase(
                        HttpHeaders.CONTENT_TYPE)) {
                    // An empty type is no type, as in parseContentMetadata.
                    copyRequest.contentType(Strings.emptyToNull(headerValue));
                } else if (startsWithIgnoreCase(headerName,
                        USER_METADATA_PREFIX)) {
                    String key = headerName.substring(
                            USER_METADATA_PREFIX.length());
                    // Reserved for a checksum this proxy validated, as in
                    // parseContentMetadata: taken from the caller it would
                    // be reported back as the object's checksum.
                    if (!startsWithIgnoreCase(key,
                            FlexChecksum.METADATA_PREFIX)) {
                        userMetadata.put(key,
                                userMetadataValue(request, headerName));
                    }
                }
            }
            long expires = dateHeaderIfValid(request, HttpHeaders.EXPIRES);
            if (expires != -1) {
                copyRequest.expires(Instant.ofEpochMilli(expires));
            }
            copyRequest.metadata(userMetadata.build());
        }

        String storageClass = request.getHeader(AwsHttpHeaders.STORAGE_CLASS);
        if (storageClass != null &&
                !storageClass.equalsIgnoreCase("STANDARD")) {
            try {
                copyRequest.storageClass(StorageClass.valueOf(storageClass));
            } catch (IllegalArgumentException iae) {
                throw new S3ProxyException(S3ErrorCode.INVALID_STORAGE_CLASS,
                        iae);
            }
        }

        // If-Match and If-None-Match guard the destination, as they do on
        // a put; the x-amz-copy-source-if-* headers above guard the source.
        // Ignoring them would overwrite an object the caller made the copy
        // conditional on, so a store that cannot judge them refuses.
        //
        // The store judges them in the request that writes, as it does for
        // a put, and If-Match is settled first the way a put settles it:
        // the wildcard asks only that the destination exist.  What S3
        // itself declines -- it takes an If-Match naming an ETag and
        // If-None-Match: * -- it answers NotImplemented.
        String ifMatch = request.getHeader(HttpHeaders.IF_MATCH);
        String ifNoneMatch = request.getHeader(HttpHeaders.IF_NONE_MATCH);
        if (ifMatch != null || ifNoneMatch != null) {
            blobStore.checkWriteConditions(ConditionalWrite.COPY, ifMatch,
                    ifNoneMatch);
            copyRequest.ifMatch(settleIfMatch(blobStore, destContainerName,
                    destBlobName, ifMatch))
                    .ifNoneMatch(ifNoneMatch);
        }

        CopyObjectResponse copyResult;
        try {
            copyResult = blobStore.copyBlob(copyRequest.build());
        } catch (NoSuchKeyException nske) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_KEY, nske);
        }

        // The LastModified the result reports is the copy's own, where the
        // store named one.  Only a store whose copy answers without a time
        // is read back for it, and that read is a second look at a key
        // another writer may have taken over in the meantime.  The
        // destination rests under whatever customer key the copy presented,
        // so the read must present it again.
        Instant copyLastModified = copyResult.copyObjectResult() == null ?
                null : copyResult.copyObjectResult().lastModified();
        if (copyLastModified == null) {
            HeadObjectResponse blobMetadata = blobStore.blobMetadataIfPresent(
                    HeadObjectRequest.builder()
                            .bucket(destContainerName)
                            .key(destBlobName)
                            .sseCustomerAlgorithm(request.getHeader(
                                    AwsHttpHeaders
                                    .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                            .sseCustomerKey(request.getHeader(AwsHttpHeaders
                                    .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                            .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                                    .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5))
                            .build());
            copyLastModified = blobMetadata == null ? null :
                    blobMetadata.lastModified();
        }
        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        String copySourceVersionId = copyResult.copySourceVersionId();
        if (copySourceVersionId != null) {
            response.addHeader(AwsHttpHeaders.COPY_SOURCE_VERSION_ID,
                    copySourceVersionId);
        }
        String destVersionId = copyResult.versionId();
        if (destVersionId != null) {
            response.addHeader(AwsHttpHeaders.VERSION_ID, destVersionId);
        }
        addServerSideEncryptionHeaders(response,
                copyResult.serverSideEncryptionAsString(),
                copyResult.ssekmsKeyId(),
                copyResult.ssekmsEncryptionContext(),
                copyResult.bucketKeyEnabled(),
                copyResult.sseCustomerAlgorithm(),
                copyResult.sseCustomerKeyMD5());
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("CopyObjectResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            if (copyLastModified != null) {
                writeSimpleElement(xml, "LastModified",
                        ISO8601_SECONDS_FORMAT.format(copyLastModified));
            }

            String eTag = copyResult.copyObjectResult() == null ?
                    null : copyResult.copyObjectResult().eTag();
            if (eTag != null) {
                writeSimpleElement(xml, "ETag", maybeQuoteETag(eTag));
            }

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    private void handlePutBlob(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName, String blobName)
            throws IOException {
        // Held before the wrappers below hide it: a checksum promised as a
        // trailer is only readable from here, and only once the body has
        // been read through to it.
        ChunkedInputStream chunked = is instanceof ChunkedInputStream c ?
                c : null;
        // Flag headers present since HttpServletResponse.getHeader returns
        // null for empty headers values.
        String contentLengthString = null;
        String decodedContentLengthString = null;
        String contentMD5String = null;
        for (String headerName : Collections.list(request.getHeaderNames())) {
            String headerValue = Strings.nullToEmpty(request.getHeader(
                    headerName));
            if (headerName.equalsIgnoreCase(HttpHeaders.CONTENT_LENGTH)) {
                contentLengthString = headerValue;
            } else if (headerName.equalsIgnoreCase(
                    AwsHttpHeaders.DECODED_CONTENT_LENGTH)) {
                decodedContentLengthString = headerValue;
            } else if (headerName.equalsIgnoreCase(HttpHeaders.CONTENT_MD5)) {
                contentMD5String = headerValue;
            }
        }
        checkDecodedContentLength(request);
        if (decodedContentLengthString != null) {
            contentLengthString = decodedContentLengthString;
        }

        HashCode contentMD5 = null;
        if (contentMD5String != null) {
            try {
                contentMD5 = HashCode.fromBytes(
                        Base64.getDecoder().decode(contentMD5String));
            } catch (IllegalArgumentException iae) {
                throw new S3ProxyException(S3ErrorCode.INVALID_DIGEST, iae);
            }
            if (contentMD5.bits() != MD5.LENGTH * Byte.SIZE) {
                throw new S3ProxyException(S3ErrorCode.INVALID_DIGEST);
            }
        }

        if (contentLengthString == null) {
            byte[] body = readBodyOfUnknownLength(request, is);
            is = new ByteArrayInputStream(body);
            contentLengthString = String.valueOf(body.length);
        }
        long contentLength;
        try {
            contentLength = Long.parseLong(contentLengthString);
        } catch (NumberFormatException nfe) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
        }
        if (contentLength < 0) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
        }
        if (contentLength > maxSinglePartObjectSize) {
            throw new S3ProxyException(S3ErrorCode.ENTITY_TOO_LARGE);
        }
        if (decodedContentLengthString != null) {
            // Not a plain limit: the trailer a chunked body ends with is
            // read only by the read that runs past the last declared byte.
            is = new BodyLimitInputStream(is, contentLength);
        }
        FlexChecksum checksum = FlexChecksum.fromRequest(request);
        String checksumValue = null;
        if (checksum != null) {
            checksumValue = request.getHeader(checksum.header());
            is = checksum.wrapValidator(is, checksumValue, contentLength);
        }

        String ifMatch = request.getHeader(HttpHeaders.IF_MATCH);
        String ifNoneMatch = request.getHeader(HttpHeaders.IF_NONE_MATCH);

        // Emulating a condition would mean a HEAD followed by an
        // unconditional write, which answers correctly only while nothing
        // else is writing the same key -- and a conditional write is asked
        // for precisely because something might be.  Rather than appear to
        // offer a guarantee it cannot keep, the store refuses what it cannot
        // judge as it writes, before the body is read.
        if (ifMatch != null || ifNoneMatch != null) {
            blobStore.checkWriteConditions(ConditionalWrite.PUT, ifMatch,
                    ifNoneMatch);
            ifMatch = settleIfMatch(blobStore, containerName, blobName,
                    ifMatch);
        }

        ObjectCannedACL access = parseObjectAcl(
                request.getHeader(AwsHttpHeaders.ACL));

        var putRequest = PutObjectRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .contentLength(contentLength)
                .ifMatch(ifMatch)
                .ifNoneMatch(ifNoneMatch)
                .tagging(request.getHeader(AwsHttpHeaders.TAGGING));
        if (access == ObjectCannedACL.PUBLIC_READ) {
            putRequest.acl(ObjectCannedACL.PUBLIC_READ);
        }
        Instant retainUntil = parseRetainUntilDate(request);
        putRequest.objectLockMode(
                request.getHeader(AwsHttpHeaders.OBJECT_LOCK_MODE))
                .objectLockRetainUntilDate(retainUntil)
                .objectLockLegalHoldStatus(request.getHeader(
                        AwsHttpHeaders.OBJECT_LOCK_LEGAL_HOLD));

        putRequest.storageClass(parseStorageClass(
                request.getHeader(AwsHttpHeaders.STORAGE_CLASS)));

        // Rides verbatim: the backend performs the encryption and judges
        // the values, and its answer rides back on the response below.
        putRequest.serverSideEncryption(
                request.getHeader(AwsHttpHeaders.SERVER_SIDE_ENCRYPTION))
                .ssekmsKeyId(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_AWS_KMS_KEY_ID))
                .ssekmsEncryptionContext(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CONTEXT))
                .bucketKeyEnabled(parseBucketKeyEnabled(request))
                .sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                .sseCustomerKey(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));

        var contentHeaders = parseContentMetadata(request, checksum,
                checksumValue);
        putRequest.cacheControl(contentHeaders.cacheControl())
                .contentDisposition(contentHeaders.contentDisposition())
                .contentEncoding(contentHeaders.contentEncoding())
                .contentLanguage(contentHeaders.contentLanguage())
                .contentType(contentHeaders.contentType())
                .expires(contentHeaders.expires())
                .metadata(contentHeaders.userMetadata());
        if (contentMD5 != null) {
            putRequest.contentMD5(Base64.getEncoder().encodeToString(
                    contentMD5.asBytes()));
        }
        // Offer the value to the store, so that one which judges it never
        // lets the object land when the body disagrees: the check above
        // rejects the request, but the write it interrupted may still be
        // finished by a retry underneath.  A store that does not judge it
        // leaves it be, and a wrapper that changes the bytes it describes
        // drops it.  Only the header form arrives in time to be handed on
        // -- a checksum sent as a trailer is not read until the body it
        // describes has already gone by -- and the metadata copy is written
        // either way for the read side to answer with.
        if (checksum != null && checksumValue != null) {
            checksum.setOn(putRequest, checksumValue);
        }

        readEmptyBody(is, contentLength);
        PutObjectResponse result = blobStore.putBlob(putRequest.build(), is);

        addCorsResponseHeader(request, response);

        String eTag = result.eTag();
        if (eTag != null) {
            response.addHeader(HttpHeaders.ETAG, maybeQuoteETag(eTag));
        }
        String versionId = result.versionId();
        if (versionId != null) {
            response.addHeader(AwsHttpHeaders.VERSION_ID, versionId);
        }
        addServerSideEncryptionHeaders(response,
                result.serverSideEncryptionAsString(), result.ssekmsKeyId(),
                result.ssekmsEncryptionContext(), result.bucketKeyEnabled(),
                result.sseCustomerAlgorithm(), result.sseCustomerKeyMD5());
        if (checksum != null) {
            response.addHeader(checksum.header(), checksumValue);
        } else {
            // The trailer form arrives too late for the write to carry it,
            // so the value is attached afterwards by a store that can amend
            // metadata in place.  A store that cannot still answers with the
            // checksum here, as S3 does; only a later checksum-mode GET or
            // HEAD goes without.
            FlexChecksum trailerChecksum = addTrailerChecksumHeader(
                    response, chunked);
            if (trailerChecksum != null && eTag != null) {
                blobStore.recordChecksumMetadata(containerName, blobName,
                        eTag, trailerChecksum.metadataKey(),
                        requireNonNull(requireNonNull(chunked).trailerValue()));
            }
        }
    }

    /**
     * Refuse an aws-chunked upload that does not say how long its body is
     * once decoded, as S3 does whether or not there is a Content-Length: that
     * counts the framing too, and is not the length of the object.
     */
    private static void checkDecodedContentLength(HttpServletRequest request) {
        String contentSha256 = request.getHeader(
                AwsHttpHeaders.CONTENT_SHA256);
        if (("STREAMING-AWS4-HMAC-SHA256-PAYLOAD".equals(contentSha256) ||
                "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER".equals(
                        contentSha256) ||
                "STREAMING-UNSIGNED-PAYLOAD-TRAILER".equals(contentSha256)) &&
                Strings.isNullOrEmpty(request.getHeader(
                        AwsHttpHeaders.DECODED_CONTENT_LENGTH))) {
            throw new S3ProxyException(S3ErrorCode.MISSING_CONTENT_LENGTH);
        }
    }

    /**
     * Decode an aws-chunked body, where the request says it sent one.  The
     * proxy does not verify per-chunk signatures for a request it did not
     * authenticate, so the signed and unsigned variants decode identically
     * here; what the trailer names is still checked against the bytes.
     */
    private InputStream maybeDecodeChunked(HttpServletRequest request,
            InputStream is) {
        String contentSha256 = request.getHeader(
                AwsHttpHeaders.CONTENT_SHA256);
        if ("STREAMING-AWS4-HMAC-SHA256-PAYLOAD".equals(contentSha256)) {
            return new ChunkedInputStream(is, v4MaxChunkSize);
        } else if ("STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER".equals(
                contentSha256) ||
                "STREAMING-UNSIGNED-PAYLOAD-TRAILER".equals(contentSha256)) {
            return new ChunkedInputStream(is, v4MaxChunkSize,
                    request.getHeader(AwsHttpHeaders.TRAILER));
        }
        return is;
    }

    /**
     * Report a checksum that rode as an aws-chunked trailer, answering the
     * algorithm reported or null when the request carried none.
     */
    @Nullable
    private static FlexChecksum addTrailerChecksumHeader(
            HttpServletResponse response,
            @Nullable ChunkedInputStream chunked) {
        if (chunked == null) {
            return null;
        }
        FlexChecksum algorithm = chunked.trailerAlgorithm();
        String value = chunked.trailerValue();
        if (algorithm == null || value == null) {
            return null;
        }
        response.addHeader(algorithm.header(), value);
        return algorithm;
    }

    private void handleStatuszRequest(HttpServletResponse response)
            throws IOException {
        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType("application/json");
        response.setCharacterEncoding(UTF_8);

        Map<String, String> body = Map.of(
                "status", "OK",
                "gitHash", GIT_HASH,
                "launchTime", launchTime.toString(),
                "currentTime", Instant.now().toString());

        try (PrintWriter writer = response.getWriter()) {
            JSON_MAPPER.writeValue(writer, body);
        }
    }

    private static String loadGitHash() {
        // Resolved against this class's package, not the classpath root: an
        // application embedding s3proxy often has a git.properties of its own
        // there and the first one found would answer for both.
        try (InputStream stream =
                S3ProxyHandler.class.getResourceAsStream("git.properties")) {
            if (stream == null) {
                return "unknown";
            }
            Properties properties = new Properties();
            properties.load(stream);
            String hash = properties.getProperty("git.commit.id.abbrev");
            if (hash == null) {
                hash = properties.getProperty("git.commit.id");
            }
            return hash != null ? hash : "unknown";
        } catch (IOException ioe) {
            logger.debug("Unable to load git.properties", ioe);
            return "unknown";
        }
    }

    private void handlePostBlob(HttpServletRequest request,
            HttpServletResponse response, InputStream is,
            BlobStore anonymousBlobStore, String containerName)
            throws IOException {
        // Each refusal below was a 400 with no body, which a client reports
        // as an unknown error; these are S3's answers.
        String contentTypeHeader = Strings.nullToEmpty(
                request.getHeader(HttpHeaders.CONTENT_TYPE));
        List<String> contentTypeParts = Splitter.on(';').splitToList(
                contentTypeHeader);
        if (!contentTypeParts.get(0).trim().equalsIgnoreCase(
                "multipart/form-data")) {
            throw new S3ProxyException(S3ErrorCode.PRECONDITION_FAILED,
                    "At least one of the pre-conditions you specified did" +
                    " not hold", (Throwable) null, Map.of("Condition",
                            "Bucket POST must be of the enclosure-type" +
                            " multipart/form-data"));
        }
        String boundary = null;
        for (int i = 1; i < contentTypeParts.size(); i++) {
            String param = contentTypeParts.get(i).trim();
            int eq = param.indexOf('=');
            if (eq > 0 && param.substring(0, eq).trim()
                    .equalsIgnoreCase("boundary")) {
                boundary = param.substring(eq + 1).trim();
                if (boundary.length() >= 2 && boundary.startsWith("\"") &&
                        boundary.endsWith("\"")) {
                    boundary = boundary.substring(1, boundary.length() - 1);
                }
                break;
            }
        }
        if (Strings.isNullOrEmpty(boundary) ||
                boundary.length() > MAX_FORM_BOUNDARY_LENGTH) {
            throw malformedPostRequest(/*cause=*/ null);
        }

        // Every field, lowercased, since both a policy condition and the form
        // field it names are matched without regard to case.  The payload is
        // deliberately absent: it is the one field whose value is not a
        // string, and the policy constrains its length rather than its bytes.
        var fields = new LinkedHashMap<String, String>();
        String fileName = null;
        byte[] payload = null;
        long fieldsLength = 0;
        FlexChecksum checksum = null;
        String checksumValue = null;
        var parser = new MultiPartFormData.Parser(boundary);
        // A fallback should the bounds below ever diverge; no part reaches it
        // while they agree.
        parser.setFilesDirectory(java.nio.file.Path.of(
                requireNonNull(System.getProperty("java.io.tmpdir"))));
        // Jetty bounds the number of parts and nothing else, so say how large
        // a body may be.  Nothing has authorized this one -- a form POST
        // carries no Authorization header, and the policy that speaks for it
        // is inside the body still being read -- so an unbounded body is one
        // anyone who can reach the proxy may send.  Bound it where the other
        // body read into memory is bounded, and hold parts in memory up to
        // the same bound rather than Jetty's default of writing every file
        // part to disk: the payload is about to be buffered whole anyway, and
        // the write turns a read-only temporary directory into a baffling 400
        // for every form upload.
        parser.setMaxLength(v4MaxNonChunkedRequestSize);
        parser.setMaxMemoryFileSize(v4MaxNonChunkedRequestSize);
        // Neither of those bounds what the headers of a part cost.  Jetty
        // keeps each header as objects many times the size of its bytes and
        // does not limit the headers of a part unless asked, so a body of
        // nothing but short headers held twenty times the bound on it.  A
        // form field carries Content-Disposition and perhaps Content-Type.
        // Bound the parts too: a bound on the headers of each bounds the
        // form only as tightly as the number of them, and Jetty's default
        // of 1000 parts would still admit 8 MB of such headers.
        parser.setPartHeadersMaxLength(MAX_POST_PART_HEADERS_LENGTH);
        parser.setMaxParts(MAX_POST_PARTS);
        var futureParts = new CompletableFuture<MultiPartFormData.Parts>();
        // The bounds above count the bytes of the body, while what the parser
        // holds for a part is every buffer any of its bytes arrived in, whole.
        // Jetty fills a buffer with a single read, and a read of the request
        // returns no more than one HTTP chunk holds, so a body framed a byte
        // to a chunk would hold a buffer for each byte.  Fill every buffer
        // instead, so that what is held is what is counted.
        // A form is read whole before its policy is checked, held before
        // anything has said who sent it.  The budget counts what arrives,
        // aws-chunked framing and all: counting what is decoded from it
        // would leave chunk extensions and trailers free.
        InputStream tracked = maybeDecodeChunked(request,
                preAuthBodyBudget.track(request, is));
        parser.parse(new InputStreamContentSource(tracked,
                ByteBufferPool.SIZED_NON_POOLING) {
            @Override
            protected int fillBufferFromInputStream(InputStream inputStream,
                    byte[] buffer, int offset) throws IOException {
                int read = inputStream.readNBytes(buffer, offset,
                        buffer.length - offset);
                return read == 0 ? -1 : read;
            }
        }, Promise.Invocable.toPromise(futureParts));
        MultiPartFormData.Parts parts;
        try {
            parts = futureParts.join();
        } catch (CompletionException ce) {
            throw multipartParseFailure(ce);
        }
        try {
            for (var part : parts) {
                // Lowercased once, and every decision below is made on the
                // result.  Folding the name one way for the policy and
                // another for the checksum lets a form send two fields that
                // are one checksum to the digest check and two fields to
                // the policy, and so verify the payload against a value
                // the policy never saw.
                String partName = part.getName();
                if (Strings.isNullOrEmpty(partName)) {
                    // A part's Content-Disposition need not name it, nor
                    // need it have one.  Such a part is no field of the
                    // form, and S3 passes over it.
                    continue;
                }
                var name = partName.toLowerCase(Locale.ROOT);
                if (name.equals("file")) {
                    // TODO: buffers entire payload
                    // The bytes as they were sent: read as a string, they
                    // are decoded by whatever charset the part's
                    // Content-Type names, and do not survive it.
                    try (var content = Content.Source.asInputStream(
                            part.getContentSource())) {
                        payload = content.readAllBytes();
                    }
                    fileName = part.getFileName();
                    // Counted with the fields below, since the key may ask
                    // for the name.
                    fieldsLength += Strings.nullToEmpty(fileName).length();
                    checkFormFieldsLength(fieldsLength);
                    continue;
                }
                // The bound on the body is the bound on the file.  A field
                // is a string: held, matched against the policy, and for the
                // key, the metadata and the content type stored with the
                // object, to be read again by whatever reads or lists it.
                // Jetty bounds neither a part's name nor its value.
                fieldsLength += name.length() + part.getLength();
                checkFormFieldsLength(fieldsLength);
                String value = part.getContentAsString(StandardCharsets.UTF_8);
                fields.put(name, value);
                FlexChecksum candidate = FlexChecksum.fromHeaderName(name);
                if (candidate != null) {
                    if (checksum != null && checksum != candidate) {
                        throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                                "Expecting a single x-amz-checksum- field.");
                    }
                    checksum = candidate;
                    checksumValue = value;
                }
            }
        } finally {
            parts.close();
        }

        String blobName = fields.get("key");
        // Substituted before the policy sees it, so a condition constrains the
        // name the object is stored under rather than the literal the form
        // sent.  A form that names ${filename} and a policy that requires the
        // key to start with "foo" agree only after this.
        if (blobName != null && blobName.contains("${filename}")) {
            String placeholder = "${filename}";
            String name = Strings.nullToEmpty(fileName);
            // Nothing has authorized this form yet, and the substitution
            // multiplies one part of it by another: a body divided between
            // placeholders and file name makes a key quadratic in its
            // length, megabytes for every kilobyte sent, which no bound on
            // the body bounds.  Work out how long the key would be, and
            // refuse one longer than S3 allows before building it rather
            // than after.  Every char encodes to at least one byte, so no
            // key S3 accepts is refused.
            long length = blobName.length();
            for (int i = blobName.indexOf(placeholder); i != -1;
                    i = blobName.indexOf(placeholder,
                            i + placeholder.length())) {
                length += name.length() - placeholder.length();
            }
            if (length > MAX_BLOB_NAME_LENGTH) {
                throw new S3ProxyException(S3ErrorCode.KEY_TOO_LONG_ERROR);
            }
            blobName = blobName.replace(placeholder, name);
            fields.put("key", blobName);
        }
        // The bucket a condition is matched against is the one being written
        // to, not a bucket field the form supplied: a form may name any bucket
        // it likes, and a policy naming the same one must still not authorize
        // a POST aimed elsewhere.
        fields.put("bucket", containerName);

        // A form may ask for a lock as a request's headers do.  Nothing
        // here hands those fields to the store, so they are refused rather
        // than dropped: the upload would succeed and the object it left
        // would be unprotected where the form asked for a retention.
        for (String field : fields.keySet()) {
            if (field.startsWith("x-amz-object-lock-")) {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                        "Object lock is not supported on a browser upload.");
            }
            // A form's tags are an XML document, which nothing here reads.
            if (field.equals("tagging")) {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                        "Tagging is not supported on a browser upload.");
            }
        }

        byte[] policy = null;
        String policyField = fields.get("policy");
        if (policyField != null) {
            policy = policyField.getBytes(StandardCharsets.ISO_8859_1);
        }
        String identity = fields.get("awsaccesskeyid");
        if (identity == null) {
            identity = fields.get("x-amz-credential");
        }
        String signature = fields.get("signature");
        if (signature == null) {
            signature = fields.get("x-amz-signature");
        }
        String algorithm = fields.get("x-amz-algorithm");
        String contentType = fields.get("content-type");

        if (blobName == null) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "Bucket POST must contain a field named 'key'.  If it is" +
                    " specified, please check the order of the fields.",
                    (Throwable) null, ImmutableMap.of(
                            "ArgumentName", "key",
                            "ArgumentValue", ""));
        }
        if (payload == null) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "POST requires exactly one file upload per request.",
                    (Throwable) null, ImmutableMap.of(
                            "ArgumentName", "file",
                            "ArgumentValue", "0"));
        }
        // S3 has no empty key, and no other request can name one: a URI
        // without a key is the bucket.  A store refuses it, but a middleware
        // that adds to the key, e.g., the ".s3enc" of encryption, hands the
        // store a name it accepts, and the object could never be deleted.
        if (blobName.isEmpty()) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "User key must have a length greater than 0.");
        }
        // This key comes from the form rather than the URI, so it has not
        // passed the check in doHandle.
        checkReservedBlobName(blobName);

        // A POST carries no Authorization header -- doHandle routes a request
        // without one here -- so either the policy or the bucket's own
        // permissions must say the caller may write.  A form carrying no
        // policy is answered as S3 answers it: the upload proceeds only when
        // the bucket grants AllUsers WRITE, and is refused otherwise.
        if (policy == null && signature == null && identity == null) {
            checkPublicWriteAccess(anonymousBlobStore, containerName);
            // Leave to add an object is not leave to publish it, so the
            // object is private whatever ACL the form asks for.  s3-tests
            // expects such a form to be taken rather than refused.
            fields.remove("acl");
            finishPostBlob(request, response, anonymousBlobStore,
                    containerName, blobName, contentType, fields, payload,
                    checksum, checksumValue);
            return;
        }
        // Carrying some but not all of them is a form built wrong rather than
        // one that meant to go unsigned, and saying so beats reporting it as a
        // refusal the caller cannot act on.
        if (policy == null || signature == null) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "Bucket POST must contain both 'policy' and a signature" +
                    " when it is authenticated.");
        }

        String headerAuthorization = null;
        S3AuthorizationHeader authHeader = null;
        boolean signatureVersion4;
        if (algorithm == null) {
            if (identity == null || signature == null) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
            signatureVersion4 = false;
            headerAuthorization = "AWS " + identity + ":" + signature;
        } else if (algorithm.equals("AWS4-HMAC-SHA256")) {
            if (identity == null || signature == null) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
            signatureVersion4 = true;
            headerAuthorization = "AWS4-HMAC-SHA256" +
                    " Credential=" + identity +
                    ", Signature=" + signature;
        } else {
            // as S3 answers a presigned URL naming another algorithm
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "X-Amz-Algorithm only supports \"AWS4-HMAC-SHA256\"",
                    (Throwable) null, ImmutableMap.of(
                            "ArgumentName", "X-Amz-Algorithm",
                            "ArgumentValue", algorithm));
        }

        try {
            authHeader = new S3AuthorizationHeader(headerAuthorization);
        } catch (IllegalArgumentException iae) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, iae);
        }

        switch (authHeader.getAuthenticationType()) {
        case AWS_V2 -> {
            switch (authenticationType) {
            case AWS_V2, AWS_V2_OR_V4, NONE -> { }
            default -> throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
        }
        case AWS_V4 -> {
            switch (authenticationType) {
            case AWS_V4, AWS_V2_OR_V4, NONE -> { }
            default -> throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
        }
        case NONE -> { }
        // as above: a parsed header is V2 or V4
        default -> throw new AssertionError("Unhandled type: " +
                authHeader.getAuthenticationType());
        }

        // Locating with the bucket and key rather than with the identity alone
        // both authorizes them -- a BlobStoreLocator which scopes buckets to
        // identities answers null for one this caller may not address -- and
        // names the store to write to, which is not necessarily the default
        // one the anonymous path arrived with.
        AccessGrant grant = blobStoreLocator.locateBlobStore(
                authHeader.getIdentity(), containerName, blobName);
        if (grant == null) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        Optional<String> credentialOptional = grant.credential();
        if (credentialOptional.isEmpty()) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        String credential = credentialOptional.orElseThrow();

        if (signatureVersion4) {
            // V4 headers always carry these fields
            byte[] kSecret = ("AWS4" + credential).getBytes(
                    StandardCharsets.UTF_8);
            byte[] kDate = hmac("HmacSHA256",
                    requireNonNull(authHeader.getDate()).getBytes(
                            StandardCharsets.UTF_8),
                    kSecret);
            byte[] kRegion = hmac("HmacSHA256",
                    requireNonNull(authHeader.getRegion()).getBytes(
                            StandardCharsets.UTF_8),
                    kDate);
            byte[] kService = hmac("HmacSHA256",
                    requireNonNull(authHeader.getService()).getBytes(
                            StandardCharsets.UTF_8),
                    kRegion);
            byte[] kSigning = hmac("HmacSHA256",
                    "aws4_request".getBytes(StandardCharsets.UTF_8), kService);
            String expectedSignature = HexFormat.of().formatHex(
                    hmac("HmacSHA256", policy, kSigning));
            if (!constantTimeEquals(signature, expectedSignature)) {
                response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                return;
            }
        } else {
            String expectedSignature = Base64.getEncoder().encodeToString(
                    hmac("HmacSHA1", policy,
                            credential.getBytes(StandardCharsets.UTF_8)));
            if (!constantTimeEquals(signature, expectedSignature)) {
                response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                return;
            }
        }

        // The signature proves only that the policy came from someone holding
        // the credential.  Whether this particular form is the one the policy
        // describes is a separate question, and asking it is the whole point
        // of the document.
        PostPolicy.parse(policy).evaluate(fields, payload.length);

        finishPostBlob(request, response, grant.blobStore(), containerName,
                blobName, contentType, fields, payload, checksum,
                checksumValue);
    }

    /** Refuse a form whose fields outgrew what S3 accepts of them. */
    private static void checkFormFieldsLength(long fieldsLength) {
        if (fieldsLength > MAX_FORM_FIELDS_LENGTH) {
            throw new S3ProxyException(
                    S3ErrorCode.MAX_POST_PRE_DATA_LENGTH_EXCEEDED_ERROR);
        }
    }

    /**
     * Say what the multipart parser refused.  A body that outgrew a limit is
     * one the proxy will not hold, which is what MaxMessageLengthExceeded
     * says; every limit arrives as an IllegalStateException naming which.
     * Anything else it rejected is a body that is not the multipart/form-data
     * it claimed to be.  Both are the caller's own doing, and neither is the
     * 500 the unchecked exception would otherwise become.
     */
    private static S3ProxyException multipartParseFailure(
            CompletionException ce) {
        Throwable cause = ce.getCause();
        if (cause instanceof S3ProxyException s3e) {
            // the pre-auth body budget refused the read
            return s3e;
        }
        if (cause instanceof IllegalStateException) {
            return new S3ProxyException(S3ErrorCode.MAX_MESSAGE_LENGTH_EXCEEDED,
                    cause);
        }
        return malformedPostRequest(cause);
    }

    /** A form POST whose body is not the multipart/form-data it claims. */
    private static S3ProxyException malformedPostRequest(
            @Nullable Throwable cause) {
        return new S3ProxyException(S3ErrorCode.MALFORMED_P_O_S_T_REQUEST,
                cause);
    }

    /**
     * S3's answer to an x-amz-acl that names no canned ACL: it was a bare
     * 400, which said only that the request was refused.
     */
    private static S3ProxyException invalidCannedAcl(String cannedAcl) {
        return new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, "",
                (Throwable) null, ImmutableMap.of(
                        "ArgumentName", AwsHttpHeaders.ACL,
                        "ArgumentValue", cannedAcl));
    }

    /** The access an object is written with, by its canned ACL if any. */
    private static ObjectCannedACL parseObjectAcl(@Nullable String cannedAcl) {
        if (cannedAcl == null || cannedAcl.equalsIgnoreCase("private")) {
            return ObjectCannedACL.PRIVATE;
        } else if (cannedAcl.equalsIgnoreCase("public-read")) {
            return ObjectCannedACL.PUBLIC_READ;
        } else if (CANNED_ACLS.contains(cannedAcl)) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
        } else {
            throw invalidCannedAcl(cannedAcl);
        }
    }

    /** The storage class an object is written with, or null for STANDARD. */
    @Nullable
    private static StorageClass parseStorageClass(
            @Nullable String storageClass) {
        if (storageClass == null || storageClass.equalsIgnoreCase("STANDARD")) {
            return null;
        }
        try {
            return StorageClass.valueOf(storageClass);
        } catch (IllegalArgumentException iae) {
            throw new S3ProxyException(S3ErrorCode.INVALID_STORAGE_CLASS, iae);
        }
    }

    /**
     * Store what a form POST uploaded and answer it the way the form asked to
     * be answered.  Shared by the authenticated path and the anonymous one,
     * which differ only in whether a policy stood between them and here.
     */
    private void finishPostBlob(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName,
            @Nullable String contentType, Map<String, String> fields,
            byte[] payload, @Nullable FlexChecksum checksum,
            @Nullable String checksumValue)
            throws IOException {
        if (checksum != null && checksumValue != null) {
            byte[] expected = checksum.decodeValue(checksumValue);
            SdkChecksum digest = checksum.newChecksum();
            digest.update(payload);
            byte[] actual = digest.getChecksumBytes();
            if (!java.util.Arrays.equals(expected, actual)) {
                throw new S3ProxyException(S3ErrorCode.BAD_DIGEST);
            }
        }
        // The form's spelling of the header a PUT is held to.  A policy can
        // only compare the field with the digest it pins, so whether the
        // payload has that digest is answered here or nowhere.
        String contentMD5 = fields.get("content-md5");
        if (contentMD5 != null) {
            byte[] expected;
            try {
                expected = Base64.getDecoder().decode(contentMD5);
            } catch (IllegalArgumentException iae) {
                throw new S3ProxyException(S3ErrorCode.INVALID_DIGEST, iae);
            }
            if (expected.length != MD5.LENGTH) {
                throw new S3ProxyException(S3ErrorCode.INVALID_DIGEST);
            }
            if (!MessageDigest.isEqual(expected, MD5.hash(payload))) {
                throw new S3ProxyException(S3ErrorCode.BAD_DIGEST);
            }
        }

        var putRequest = PutObjectRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .contentLength((long) payload.length);
        if (!Strings.isNullOrEmpty(contentType)) {
            putRequest.contentType(contentType);
        }
        // The other headers a PUT describes its object with are form fields
        // here, and are stored as handlePutBlob stores them.  The policy has
        // already judged them, so dropping one leaves a condition satisfied
        // by a value nothing kept: a policy that pins Content-Disposition to
        // attachment would have its uploads served inline.
        putRequest.cacheControl(fields.get("cache-control"))
                .contentDisposition(fields.get("content-disposition"))
                .contentEncoding(fields.get("content-encoding"))
                .contentLanguage(fields.get("content-language"));
        String expires = fields.get("expires");
        if (expires != null) {
            // Parsed as Jetty parses the Expires header of a PUT, and, as
            // there, text that is no date is accepted and stored as no
            // Expires: S3 takes any, and the stores keep an instant.
            long expiresMillis = HttpDateTime.parseToEpoch(expires);
            if (expiresMillis != -1) {
                putRequest.expires(Instant.ofEpochMilli(expiresMillis));
            }
        }
        // The canned ACL goes by its own name in a form, where S3 ignores an
        // x-amz-acl field and takes an empty acl for none.
        if (parseObjectAcl(Strings.emptyToNull(fields.get("acl"))) ==
                ObjectCannedACL.PUBLIC_READ) {
            putRequest.acl(ObjectCannedACL.PUBLIC_READ);
        }
        putRequest.storageClass(parseStorageClass(
                fields.get(AwsHttpHeaders.STORAGE_CLASS)));
        // The form's encryption fields ride the way the header family does
        // on a PUT: the backend performs the encryption and judges the
        // values.  A store that cannot encrypt refuses them here the way
        // checkServerSideEncryption refuses the headers, rather than
        // storing plaintext that asked to be encrypted.
        String serverSideEncryption = fields.get(
                AwsHttpHeaders.SERVER_SIDE_ENCRYPTION);
        String ssekmsKeyId = fields.get(
                AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_AWS_KMS_KEY_ID);
        String ssekmsContext = fields.get(
                AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CONTEXT);
        String bucketKeyEnabled = fields.get(
                AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_BUCKET_KEY_ENABLED);
        String customerAlgorithm = fields.get(
                AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM);
        String customerKey = fields.get(
                AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY);
        String customerKeyMD5 = fields.get(
                AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5);
        if (serverSideEncryption != null || ssekmsKeyId != null ||
                ssekmsContext != null || bucketKeyEnabled != null ||
                customerAlgorithm != null || customerKey != null ||
                customerKeyMD5 != null) {
            if (!blobStore.supportsServerSideEncryption()) {
                throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                        "Server-side encryption is not supported.");
            }
            putRequest.serverSideEncryption(serverSideEncryption)
                    .ssekmsKeyId(ssekmsKeyId)
                    .ssekmsEncryptionContext(ssekmsContext)
                    .bucketKeyEnabled(
                            parseBucketKeyEnabled(bucketKeyEnabled))
                    .sseCustomerAlgorithm(customerAlgorithm)
                    .sseCustomerKey(customerKey)
                    .sseCustomerKeyMD5(customerKeyMD5);
        }
        var userMetadata = new TreeMap<String, String>();
        for (var entry : fields.entrySet()) {
            if (entry.getKey().startsWith(USER_METADATA_PREFIX)) {
                String key = entry.getKey().substring(
                        USER_METADATA_PREFIX.length());
                // reserved for the validated checksum persisted below
                if (!startsWithIgnoreCase(key,
                        FlexChecksum.METADATA_PREFIX)) {
                    userMetadata.put(key, entry.getValue());
                }
            }
        }
        if (checksum != null && checksumValue != null) {
            userMetadata.put(checksum.metadataKey(), checksumValue);
        }
        if (!userMetadata.isEmpty()) {
            putRequest.metadata(userMetadata);
        }
        PutObjectResponse result = blobStore.putBlob(putRequest.build(),
                new ByteArrayInputStream(payload));

        addCorsResponseHeader(request, response);
        if (checksum != null) {
            response.addHeader(checksum.header(), checksumValue);
        }
        String eTag = result.eTag();
        if (eTag != null) {
            response.addHeader(HttpHeaders.ETAG, maybeQuoteETag(eTag));
        }
        String versionId = result.versionId();
        if (versionId != null) {
            response.addHeader(AwsHttpHeaders.VERSION_ID, versionId);
        }
        addServerSideEncryptionHeaders(response,
                result.serverSideEncryptionAsString(), result.ssekmsKeyId(),
                result.ssekmsEncryptionContext(), result.bucketKeyEnabled(),
                result.sseCustomerAlgorithm(), result.sseCustomerKeyMD5());

        // A browser posting a form has nowhere to display a response body, so
        // the form says where to send the user instead.  The redirect wins
        // over a status when both are present, as it does on S3.
        String redirect = fields.get("success_action_redirect");
        if (redirect == null) {
            redirect = fields.get("redirect");
        }
        if (redirect != null) {
            String location = redirect +
                    (redirect.contains("?") ? "&" : "?") +
                    "bucket=" + urlEscaper.escape(containerName) +
                    "&key=" + urlEscaper.escape(blobName) +
                    "&etag=" + urlEscaper.escape(
                            maybeQuoteETag(Strings.nullToEmpty(eTag)));
            response.setStatus(HttpServletResponse.SC_SEE_OTHER);
            response.addHeader(HttpHeaders.LOCATION, location);
            return;
        }

        // Only the three statuses S3 will send; anything else is treated as
        // unsaid rather than refused, which is what lets a form hard-code a
        // status a future version might add.
        String status = fields.get("success_action_status");
        if ("201".equals(status)) {
            response.setStatus(HttpServletResponse.SC_CREATED);
            response.setCharacterEncoding(UTF_8);
            response.setContentType(XML_CONTENT_TYPE);
            try (Writer writer = response.getWriter()) {
                XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                        writer);
                xml.writeStartDocument();
                xml.writeStartElement("PostResponse");
                // a form may post to the bucket with a slash or without
                String bucketUrl = request.getRequestURL().toString();
                writeSimpleElement(xml, "Location", bucketUrl +
                        (bucketUrl.endsWith("/") ? "" : "/") +
                        urlEscaper.escape(blobName));
                writeSimpleElement(xml, "Bucket", containerName);
                writeSimpleElement(xml, "Key", blobName);
                if (eTag != null) {
                    writeSimpleElement(xml, "ETag", maybeQuoteETag(eTag));
                }
                xml.writeEndElement();
                xml.flush();
            } catch (XMLStreamException xse) {
                throw new IOException(xse);
            }
        } else if ("200".equals(status)) {
            response.setStatus(HttpServletResponse.SC_OK);
        } else {
            response.setStatus(HttpServletResponse.SC_NO_CONTENT);
        }
    }

    private void handleInitiateMultipartUpload(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName)
            throws IOException {
        String checksumAlgorithm = request.getHeader(
                AwsHttpHeaders.CHECKSUM_ALGORITHM);
        FlexChecksum mpuAlgorithm = null;
        if (checksumAlgorithm != null) {
            mpuAlgorithm = FlexChecksum.fromAlgorithmName(checksumAlgorithm);
            if (mpuAlgorithm == null) {
                throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                        "Checksum algorithm provided is unsupported.");
            }
        }
        String checksumType = request.getHeader(AwsHttpHeaders.CHECKSUM_TYPE);
        // An algorithm with no composite form, CRC64NVME, defaults to
        // describing the whole object.
        boolean fullObject = mpuAlgorithm != null &&
                !mpuAlgorithm.supportsComposite();
        if (checksumType != null) {
            if (checksumType.equalsIgnoreCase("FULL_OBJECT")) {
                if (mpuAlgorithm == null || !mpuAlgorithm.supportsFullObject()) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                            "The checksum type full_object is not supported" +
                            " for checksum algorithm " +
                            (mpuAlgorithm == null ? "null" :
                                    mpuAlgorithm.lower()) + ".");
                }
                fullObject = true;
            } else if (!checksumType.equalsIgnoreCase("COMPOSITE")) {
                throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                        "Checksum type provided is unsupported.");
            } else if (mpuAlgorithm != null &&
                    !mpuAlgorithm.supportsComposite()) {
                throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                        "The COMPOSITE checksum type cannot be used with" +
                        " the " + mpuAlgorithm.lower() +
                        " checksum algorithm.");
            }
        }

        var contentHeaders = parseContentMetadata(request, null, null);
        var createRequest = CreateMultipartUploadRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .tagging(request.getHeader(AwsHttpHeaders.TAGGING))
                .cacheControl(contentHeaders.cacheControl())
                .contentDisposition(contentHeaders.contentDisposition())
                .contentEncoding(contentHeaders.contentEncoding())
                .contentLanguage(contentHeaders.contentLanguage())
                .contentType(contentHeaders.contentType())
                .expires(contentHeaders.expires())
                .metadata(contentHeaders.userMetadata())
                .serverSideEncryption(
                        request.getHeader(AwsHttpHeaders.SERVER_SIDE_ENCRYPTION))
                .ssekmsKeyId(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_AWS_KMS_KEY_ID))
                .ssekmsEncryptionContext(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CONTEXT))
                .bucketKeyEnabled(parseBucketKeyEnabled(request))
                .sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                .sseCustomerKey(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));
        createRequest.objectLockMode(
                request.getHeader(AwsHttpHeaders.OBJECT_LOCK_MODE))
                .objectLockRetainUntilDate(parseRetainUntilDate(request))
                .objectLockLegalHoldStatus(request.getHeader(
                        AwsHttpHeaders.OBJECT_LOCK_LEGAL_HOLD));

        StorageClass parsedStorageClass = null;
        String storageClass = request.getHeader(AwsHttpHeaders.STORAGE_CLASS);
        if (storageClass == null || storageClass.equalsIgnoreCase("STANDARD")) {
            // defaults to STANDARD
        } else {
            try {
                parsedStorageClass = StorageClass.valueOf(storageClass);
                createRequest.storageClass(parsedStorageClass);
            } catch (IllegalArgumentException iae) {
                throw new S3ProxyException(S3ErrorCode.INVALID_STORAGE_CLASS, iae);
            }
        }

        ObjectCannedACL access;
        String cannedAcl = request.getHeader(AwsHttpHeaders.ACL);
        if (cannedAcl == null || cannedAcl.equalsIgnoreCase("private")) {
            access = ObjectCannedACL.PRIVATE;
        } else if (cannedAcl.equalsIgnoreCase("public-read")) {
            access = ObjectCannedACL.PUBLIC_READ;
        } else if (CANNED_ACLS.contains(cannedAcl)) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED);
        } else {
            throw invalidCannedAcl(cannedAcl);
        }
        if (access == ObjectCannedACL.PUBLIC_READ) {
            createRequest.acl(ObjectCannedACL.PUBLIC_READ);
        }
        if (mpuAlgorithm != null) {
            // A store that keeps checksums itself can only do so if it is
            // told at initiation, which is the last point the completed
            // object's metadata is settled.  Backends without the notion
            // ignore the field, and the composite computed here still
            // answers for them.
            createRequest.checksumAlgorithm(
                    ChecksumAlgorithm.fromValue(mpuAlgorithm.name()));
            createRequest.checksumType(fullObject ?
                    ChecksumType.FULL_OBJECT : ChecksumType.COMPOSITE);
        }

        MultipartUpload mpu = blobStore.initiateMultipartUpload(
                createRequest.build());

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        if (mpuAlgorithm != null) {
            response.addHeader(AwsHttpHeaders.CHECKSUM_ALGORITHM,
                    mpuAlgorithm.name());
            response.addHeader(AwsHttpHeaders.CHECKSUM_TYPE,
                    fullObject ? MpuChecksums.FULL_OBJECT :
                            MpuChecksums.COMPOSITE);
        }
        var createResponse = mpu.response();
        if (createResponse != null) {
            addServerSideEncryptionHeaders(response,
                    createResponse.serverSideEncryptionAsString(),
                    createResponse.ssekmsKeyId(),
                    createResponse.ssekmsEncryptionContext(),
                    createResponse.bucketKeyEnabled(),
                    createResponse.sseCustomerAlgorithm(),
                    createResponse.sseCustomerKeyMD5());
        }
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("InitiateMultipartUploadResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            writeSimpleElement(xml, "Bucket", containerName);
            writeSimpleElement(xml, "Key", blobName);
            writeSimpleElement(xml, "UploadId", mpu.id());

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    private void handleCompleteMultipartUpload(HttpServletRequest request,
            HttpServletResponse response, InputStream is,
            final BlobStore blobStore, String containerName, String blobName,
            String uploadId) throws IOException {
        // S3 rejects malformed checksum headers before considering their
        // meaning, even when the completion would fail for other reasons.
        MpuChecksums.validateHeaderValues(request);

        // The header states the finished object's checksum, and may be all
        // of a presigned completion that its signer pinned.  A store that
        // keeps no part checksums and cannot show S3Proxy its parts --
        // google-cloud-storage, openstack-swift -- could only be compared
        // with the digests the request's own XML names, which hold the object
        // to nothing, so the header is refused there rather than accepted
        // unverified.
        boolean readsParts = blobStore.readsMultipartParts();
        FlexChecksum headerAlgorithm = MpuChecksums.headerAlgorithm(request);
        if (headerAlgorithm != null &&
                !(readsParts && blobStore.keepsMultipartPartContent()) &&
                !blobStore.judgesCompletionChecksum()) {
            throw new S3ProxyException(S3ErrorCode.NOT_IMPLEMENTED,
                    "This storage backend cannot verify " +
                    headerAlgorithm.header() + " on" +
                    " CompleteMultipartUpload.");
        }

        // Its x-amz-checksum-* headers describe the object, not this body,
        // so only Content-MD5 is held to it.
        byte[] body = readBoundedBody(is);
        validateContentMD5(request, body);
        CompleteMultipartUploadRequest cmu = readXmlBody(
                body, CompleteMultipartUploadRequest.class);
        if (cmu.parts() != null) {
            for (CompleteMultipartUploadRequest.Part part : cmu.parts()) {
                // S3 answers MalformedXML for a part without an ETag
                // element; an empty one names a part that is not there.
                if (part.eTag() == null) {
                    throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
                }
            }
        }

        // What the upload was created with is the store's to keep and to
        // give the object it assembles.
        final MultipartUpload mpu = reconstructedMpu(containerName, blobName,
                uploadId);

        // The parts are judged below, by their ETags and where a checksum
        // is asserted by their content, and only then assembled by the
        // store.  Both have to see the same parts, so none may be replaced
        // from here until the completion has been answered.
        var hold = blobStore.holdMultipartParts(uploadId);
        try {
            completeHeldMultipartUpload(request, response, blobStore,
                    containerName, blobName, uploadId, cmu, mpu,
                    readsParts, headerAlgorithm);
        } finally {
            hold.close();
        }
    }

    /**
     * Completes an upload, handing the store the listing its parts were
     * judged by when there is one.
     */
    private static CompleteMultipartUploadResponse complete(
            BlobStore blobStore, MultipartUpload mpu,
            software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest
                    request,
            @Nullable MultipartListing listing) {
        return listing == null ?
                blobStore.completeMultipartUpload(mpu, request) :
                blobStore.completeListedMultipartUpload(mpu, request, listing);
    }

    /**
     * Whether a store's failure says the upload is not there.  The stores
     * answer with S3Exceptions.noSuchUpload, an S3Exception carrying the
     * code, rather than the SDK's subclass for it.
     */
    private static boolean isNoSuchUpload(AwsServiceException e) {
        return e instanceof NoSuchKeyException ||
                e instanceof NoSuchUploadException ||
                "NoSuchUpload".equals(S3Exceptions.errorCodeOrStatus(e));
    }

    /**
     * Whether the store lists an upload of this key as in progress.  The
     * key is the first that begins with itself, so its uploads lead the
     * listing.
     */
    private static boolean isUploadOpen(BlobStore blobStore,
            String containerName, String blobName, String uploadId) {
        String keyMarker = null;
        String uploadIdMarker = null;
        while (true) {
            var page = blobStore.listMultipartUploads(
                    ListMultipartUploadsRequest.builder()
                            .bucket(containerName)
                            .prefix(blobName)
                            .keyMarker(keyMarker)
                            .uploadIdMarker(uploadIdMarker)
                            .build());
            for (var upload : page.uploads()) {
                if (!blobName.equals(upload.key())) {
                    return false;
                }
                if (uploadId.equals(upload.uploadId())) {
                    return true;
                }
            }
            if (!Boolean.TRUE.equals(page.isTruncated())) {
                return false;
            }
            keyMarker = page.nextKeyMarker();
            uploadIdMarker = page.nextUploadIdMarker();
        }
    }

    /** Completes an upload whose parts the caller holds as they are. */
    private void completeHeldMultipartUpload(HttpServletRequest request,
            HttpServletResponse response, final BlobStore blobStore,
            String containerName, String blobName, String uploadId,
            CompleteMultipartUploadRequest cmu, final MultipartUpload mpu,
            boolean readsParts, @Nullable FlexChecksum headerAlgorithm)
            throws IOException {
        final List<CompletedPart> parts = new ArrayList<>();
        var listedPartSizes = new HashMap<Integer, Long>();
        // What the parts were judged by, handed on to the store, which may
        // complete from what it read for it rather than read it again.
        MultipartListing listing = null;
        boolean storeJudgesParts = blobStore.judgesCompletionParts();
        if (storeJudgesParts) {
            // The store lists the parts itself to complete the upload, and
            // judges them against the request as it does: listing them here
            // first would cost a request per thousand parts to reach the
            // verdict the store reaches anyway.  So the parts go on as the
            // client named them, checksums and all, after only the checks
            // that need nothing but the request.
            if (cmu.parts() != null) {
                for (CompleteMultipartUploadRequest.Part part :
                        partsInOrder(uploadId, cmu.parts()).values()) {
                    var completed = CompletedPart.builder()
                            .partNumber(part.partNumber())
                            .eTag(part.eTag());
                    for (FlexChecksum algorithm : FlexChecksum.values()) {
                        String value = algorithm.value(part);
                        if (value != null) {
                            algorithm.setOn(completed, value);
                        }
                    }
                    parts.add(completed.build());
                }
            }
        } else {
            try {
                listing = blobStore.listMultipartUploadForCompletion(mpu);
            } catch (AwsServiceException e) {
                if (!isNoSuchUpload(e)) {
                    throw e;
                }
                // A store may know an upload only while it is open, or
                // recognize an id it never minted, so a completion it has
                // already finished can answer either way.
                if (respondAlreadyCompleted(request, response, blobStore,
                        containerName, blobName, cmu)) {
                    return;
                }
                throw new S3ProxyException(S3ErrorCode.NO_SUCH_UPLOAD, e);
            }
            var partsByListing = listing.parts().stream().collect(
                    Collectors.toMap(
                            part -> part.partNumber(),
                            part -> part));
            if (partsByListing.isEmpty()) {
                if (respondAlreadyCompleted(request, response, blobStore,
                        containerName, blobName, cmu)) {
                    return;
                }
                // Some stores list no parts for an upload that is gone, too.
                // One still open is judged below like any other: the part
                // the request names is not there.
                if (!isUploadOpen(blobStore, containerName, blobName,
                        uploadId)) {
                    throw new S3ProxyException(S3ErrorCode.NO_SUCH_UPLOAD);
                }
            }
            SortedMap<Integer, CompleteMultipartUploadRequest.Part>
                    requestParts = cmu.parts() == null ? new TreeMap<>() :
                            partsInOrder(uploadId, cmu.parts());
            FlexChecksum partAlgorithm = MpuChecksums.algorithm(cmu);

            for (var it = requestParts.entrySet().iterator(); it.hasNext();) {
                var entry = it.next();
                Part part = partsByListing.get(entry.getKey());
                if (part == null) {
                    throw invalidPart(uploadId, entry.getValue());
                }
                Long partSize = part.size();
                long minimumPartSize = Math.max(5 * 1024 * 1024,
                        blobStore.getMinimumMultipartPartSize());
                if (it.hasNext() && partSize != null && partSize != -1 &&
                        partSize < minimumPartSize) {
                    throw entityTooSmall(entry.getValue(), partSize,
                            minimumPartSize);
                }
                // A store that lists no ETag for a part -- Azure's block
                // list carries none -- leaves the client's unchecked.
                String listedETag = part.eTag();
                if (listedETag != null && !listedETag.isEmpty() &&
                        !equalsIgnoringSurroundingQuotes(listedETag,
                                requireNonNull(entry.getValue().eTag()))) {
                    throw invalidPart(uploadId, entry.getValue());
                }
                listedPartSizes.put(entry.getKey(), partSize);
                var completed = CompletedPart.builder()
                        .partNumber(entry.getKey())
                        .eTag(part.eTag());
                // A store that was told the algorithm at initiation builds
                // the composite from the parts, and asks for each part's
                // checksum to check against as it goes.  One that kept no
                // checksum for the part is not tracking them -- the upload
                // named no algorithm -- and reads a part checksum it never
                // recorded as naming a part it does not have.
                if (partAlgorithm != null &&
                        partAlgorithm.value(part) != null) {
                    String partChecksum = partAlgorithm.value(
                            entry.getValue());
                    if (partChecksum != null) {
                        partAlgorithm.setOn(completed, partChecksum);
                    }
                }
                parts.add(completed.build());
            }
        }

        if (parts.isEmpty()) {
            // Amazon requires at least one part
            throw new S3ProxyException(S3ErrorCode.MALFORMED_X_M_L);
        }

        // The size the caller expects the object to have, which the CRT
        // behind aws s3 cp states on every completion; refused as an unknown
        // header, every upload it made failed.  As on S3, a completion whose
        // parts come to another size is refused.  A store that reports no
        // size for some part cannot be held to it here, and aws-s3 is handed
        // it to judge as well.
        Long mpuObjectSize = parseMpuObjectSize(request);
        if (mpuObjectSize != null) {
            long total = 0;
            boolean known = true;
            for (CompletedPart part : parts) {
                Long size = listedPartSizes.get(part.partNumber());
                if (size == null || size < 0) {
                    known = false;
                    break;
                }
                total += size;
            }
            if (known && total != mpuObjectSize) {
                throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                        "The provided 'x-amz-mp-object-size' header value " +
                        mpuObjectSize + " does not match what was" +
                        " computed: " + total);
            }
        }

        // Hand the condition to the store, which resolves it as it publishes
        // the object.  Checking it here instead would only hold while nothing
        // else writes the same key, which is what the caller is guarding
        // against.  Stores that cannot answer at all say so.
        String ifMatch = request.getHeader(HttpHeaders.IF_MATCH);
        String ifNoneMatch = request.getHeader(HttpHeaders.IF_NONE_MATCH);
        if (ifMatch != null || ifNoneMatch != null) {
            blobStore.checkWriteConditions(ConditionalWrite.COMPLETE,
                    ifMatch, ifNoneMatch);
            ifMatch = settleIfMatch(blobStore, containerName, blobName,
                    ifMatch);
        }
        final String completeIfMatch = ifMatch;
        final String completeIfNoneMatch = ifNoneMatch;

        MpuChecksums.Result mpuChecksum = null;
        FlexChecksum mpuAlgorithm = MpuChecksums.algorithm(request, cmu);
        if (mpuAlgorithm == null && listing != null) {
            // S3 holds a completion that names no checksum to the algorithm
            // its upload was created with: a full-object one is computed
            // all the same, which is what aws s3 cp relies on, and a
            // composite one is refused for the part checksums it leaves out.
            mpuAlgorithm = listing.checksumAlgorithm();
            if (mpuAlgorithm == null) {
                mpuAlgorithm = blobStore.multipartChecksumAlgorithm(mpu);
            }
        }
        // A store that judges the parts answers with the checksum it made of
        // them, taken from its response below.
        if (mpuAlgorithm != null && !storeJudgesParts) {
            // S3 computes the checksum from the values recorded when the
            // parts were uploaded, and holds the ones the completion request
            // asserts to them.  Where the store reads its parts back, recover
            // the true per-part checksums from the part content; other
            // backends fall back to the asserted values and to the
            // part sizes the backend reports, and a header is only taken
            // where the store judges it too.
            ChecksumType recordedType = listing != null ?
                    listing.checksumType() : null;
            boolean fullObject = MpuChecksums.fullObjectUpload(
                    recordedType != null ? recordedType :
                            blobStore.multipartChecksumType(mpu),
                    request, mpuAlgorithm);
            // What the request alone refuses is refused before the parts
            // are read: the pass that hashes them costs the whole upload,
            // on a request that was bound to fail.
            if (!fullObject) {
                MpuChecksums.requirePartChecksums(cmu, mpuAlgorithm);
            }
            Map<Integer, MpuChecksums.PartChecksum> partChecksums =
                    readsParts ?
                    MpuChecksums.hashPartContents(blobStore, mpu,
                            mpuAlgorithm, cmu) :
                    null;
            mpuChecksum = MpuChecksums.compute(request, cmu, mpuAlgorithm,
                    partChecksums, listedPartSizes, fullObject);
        }

        // Persist a composite made from the parts' content onto the final
        // object: the stores that read their parts back add the metadata of
        // the MultipartUpload passed to completeMultipartUpload to what the
        // upload was created with.
        final MultipartUpload completeMpu = mpuChecksum != null &&
                readsParts ?
                new MultipartUpload(uploadId, mpu.request().toBuilder()
                        .metadata(Map.of(mpuChecksum.algorithm().metadataKey(),
                                mpuChecksum.value()))
                        .build()) :
                mpu;

        // The condition rides on the completion request, since completion is
        // the write that has to honour it.
        final var sdkComplete = software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest
                .builder()
                .bucket(containerName)
                .key(blobName)
                .uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(parts)
                        .build())
                .mpuObjectSize(mpuObjectSize)
                .applyMutation(builder -> {
                    // for a store that judges the object's checksum itself
                    if (headerAlgorithm != null) {
                        headerAlgorithm.setOn(builder, requireNonNull(
                                request.getHeader(headerAlgorithm.header())));
                        builder.checksumType(request.getHeader(
                                AwsHttpHeaders.CHECKSUM_TYPE));
                    }
                })
                .ifMatch(completeIfMatch)
                .ifNoneMatch(completeIfNoneMatch)
                // The completion must present the create-time customer key
                // again, as every part did.
                .sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                .sseCustomerKey(request.getHeader(
                        AwsHttpHeaders.SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5))
                .build();

        // A conditional completion has to finish before anything is sent: the
        // store decides the outcome, and once the 200 and the XML prolog are
        // out the refusal can no longer be a status code.  That costs the
        // whitespace kept flowing during a slow completion, which matters
        // less than answering 412 where S3 answers 412.  A versioning store
        // completes synchronously for the same reason: the version it mints
        // is a response header, unsendable once the prolog is out.
        // So does a store that judges the parts, or the object's checksum,
        // since that is where a completion naming the wrong ones is
        // refused, and the checksum it answers with is a response header.
        final MultipartListing completeListing = listing;
        CompleteMultipartUploadResponse syncResult = null;
        boolean storeJudgesChecksum = blobStore.judgesCompletionChecksum();
        if (completeIfMatch != null || completeIfNoneMatch != null ||
                blobStore.supportsVersioning() || storeJudgesParts ||
                storeJudgesChecksum) {
            syncResult = complete(blobStore, completeMpu, sdkComplete,
                    completeListing);
            MpuChecksums.Result answered = completionChecksum(syncResult);
            if (storeJudgesParts) {
                mpuChecksum = answered;
            } else if (storeJudgesChecksum && answered != null) {
                // made from the part checksums the store recorded, where
                // the one above trusts those the request names
                mpuChecksum = answered;
            }
        }
        final CompleteMultipartUploadResponse completedResult =
                syncResult;

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        if (completedResult != null && completedResult.versionId() != null) {
            response.addHeader(AwsHttpHeaders.VERSION_ID,
                    completedResult.versionId());
        }
        // The asynchronous completion below commits the response before the
        // outcome is known, so only the synchronous path can report the
        // encryption -- and a store that supports it always takes it, since
        // it also supports versioning.
        if (completedResult != null) {
            // The SDK's completion response models no customer-key fields,
            // so their echo comes from the request: a completion that
            // presented a key and reached this line rests under it, the
            // store having refused every other combination.
            addServerSideEncryptionHeaders(response,
                    completedResult.serverSideEncryptionAsString(),
                    completedResult.ssekmsKeyId(), /*kmsContext=*/ null,
                    completedResult.bucketKeyEnabled(),
                    request.getHeader(AwsHttpHeaders
                            .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM),
                    request.getHeader(AwsHttpHeaders
                            .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));
        }
        try (PrintWriter writer = response.getWriter()) {
            response.setStatus(HttpServletResponse.SC_OK);
            response.setContentType(XML_CONTENT_TYPE);

            if (mpuChecksum != null) {
                response.addHeader(AwsHttpHeaders.CHECKSUM_TYPE,
                        MpuChecksums.checksumType(mpuChecksum.value()));
                response.addHeader(mpuChecksum.algorithm().header(),
                        mpuChecksum.value());
            }

            // Launch async thread to allow main thread to emit newlines to
            // the client while completeMultipartUpload processes.
            final var result =
                    new AtomicReference<@Nullable CompleteMultipartUploadResponse>(
                    completedResult);
            final AtomicReference<Throwable> exception =
                    new AtomicReference<>();
            var thread = new Thread() {
                @Override
                public void run() {
                    try {
                        result.set(complete(blobStore, completeMpu,
                                sdkComplete, completeListing));
                    } catch (Throwable t) {
                        // An Error as well: one that escaped would end the
                        // thread with nothing recorded, and the success
                        // document below would go out for an object never
                        // assembled -- which every SDK takes for success.
                        exception.set(t);
                    }
                }
            };
            if (completedResult == null) {
                thread.start();
            }

            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.flush();

            // Emit whitespace in the prolog while completeMultipartUpload
            // runs so a slow completion does not idle the connection.  The
            // root element is written only once the outcome is known, so a
            // late failure can still be reported instead of truncating a
            // half-written success document.
            while (thread.isAlive()) {
                try {
                    thread.join(1000);
                } catch (InterruptedException ie) {
                    // ignore
                }
                writer.write("\n");
                writer.flush();
            }

            if (exception.get() != null) {
                // The 200 status and XML prolog are already sent, so the
                // failure cannot be signaled through the status code.  Write
                // an <Error> body -- as S3 does for a late completion failure
                // -- rather than truncating the response by rethrowing.
                // The store's own answer when it gave one: NoSuchUpload or
                // InvalidPart is the caller's to act on, where InternalError
                // is retried by every SDK.
                String lateCode = S3ErrorCode.INTERNAL_ERROR.getErrorCode();
                String lateMessage = S3ErrorCode.INTERNAL_ERROR.getMessage();
                AwsServiceException storeError = Throwables.getCausalChain(
                        exception.get()).stream()
                        .filter(AwsServiceException.class::isInstance)
                        .map(AwsServiceException.class::cast)
                        .findFirst()
                        .orElse(null);
                String storeCode = storeError == null ? null :
                        S3Exceptions.errorCodeOrStatus(storeError);
                if (storeError != null && storeCode != null) {
                    // As the Jetty handler logs a store's failure answered
                    // before the response was committed: a 5xx is the
                    // operator's to see, a refusal of the request is not.
                    if (storeError.statusCode() >= 500 &&
                            storeError.statusCode() !=
                                    HttpServletResponse.SC_NOT_IMPLEMENTED) {
                        logger.warn("completeMultipartUpload failed after" +
                                " the response was committed",
                                exception.get());
                    } else {
                        logger.debug("completeMultipartUpload failed after" +
                                " the response was committed",
                                exception.get());
                    }
                    lateCode = storeCode;
                    var details = storeError.awsErrorDetails();
                    lateMessage = errorMessageOf(storeCode,
                            details == null ? null : details.errorMessage());
                } else {
                    logger.error("completeMultipartUpload failed after the " +
                            "response was committed", exception.get());
                }
                xml.writeStartElement("Error");
                writeSimpleElement(xml, "Code", lateCode);
                writeSimpleElement(xml, "Message", lateMessage);
                String requestId = response.getHeader(
                        AwsHttpHeaders.REQUEST_ID);
                if (requestId == null) {
                    requestId = generateRequestId();
                }
                writeSimpleElement(xml, "RequestId", requestId);
                xml.writeEndElement();
                xml.flush();
                return;
            }

            xml.writeStartElement("CompleteMultipartUploadResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            // TODO: bogus value
            writeSimpleElement(xml, "Location",
                    "http://Example-Bucket.s3.amazonaws.com/" + blobName);

            writeSimpleElement(xml, "Bucket", containerName);
            writeSimpleElement(xml, "Key", blobName);

            CompleteMultipartUploadResponse completed = result.get();
            String completedETag = completed == null ? null : completed.eTag();
            if (completedETag != null) {
                writeSimpleElement(xml, "ETag",
                        maybeQuoteETag(completedETag));
            }

            if (mpuChecksum != null) {
                writeSimpleElement(xml, "ChecksumType",
                        MpuChecksums.checksumType(mpuChecksum.value()));
                writeSimpleElement(xml, mpuChecksum.algorithm().element(),
                        mpuChecksum.value());
            }

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /**
     * The parts a completion names, by number, refusing them as S3 does.
     * Verified against AWS:
     *
     * <ul>
     * <li>a part number below 1 anywhere in the list is InvalidArgument,
     * ahead of the order: [0], [0,1], [1,0], [2,0] and [-1];
     * <li>a list not in strictly ascending order is InvalidPartOrder, a
     * part out of order or named twice: [2,1], [1,1], [1,1,2], [1,2,2] and
     * [10001,1];
     * <li>no upper bound: part 10001 is only a part never uploaded, which
     * the caller refuses InvalidPart in list order, after an earlier part
     * found too small.
     * </ul>
     *
     * <p>The list was sorted and its duplicates dropped, so a completion S3
     * refuses succeeded, assembling an order the client never sent, and
     * every number outside 1 to 10,000 was InvalidPartOrder.  Jackson reads
     * the list in document order.
     */
    private static SortedMap<Integer, CompleteMultipartUploadRequest.Part>
            partsInOrder(String uploadId,
                    Collection<CompleteMultipartUploadRequest.Part> parts)
            throws S3ProxyException {
        for (CompleteMultipartUploadRequest.Part part : parts) {
            if (part.partNumber() < 1) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                        "PartNumber must be >= 1", /*cause=*/ null,
                        ImmutableMap.of(
                                "ArgumentName", "PartNumber",
                                "ArgumentValue",
                                String.valueOf(part.partNumber())));
            }
        }
        SortedMap<Integer, CompleteMultipartUploadRequest.Part> inOrder =
                new TreeMap<>();
        int previous = 0;
        for (CompleteMultipartUploadRequest.Part part : parts) {
            int partNumber = part.partNumber();
            if (partNumber <= previous) {
                throw new S3ProxyException(S3ErrorCode.INVALID_PART_ORDER,
                        S3ErrorCode.INVALID_PART_ORDER.getMessage(),
                        /*cause=*/ null, ImmutableMap.of("UploadId", uploadId));
            }
            previous = partNumber;
            inOrder.put(partNumber, part);
        }
        return inOrder;
    }

    /**
     * InvalidPart naming the part a completion listed, with the elements
     * AWS adds after the message: the upload, and the part's number and
     * ETag as the request gave them, unquoted.
     */
    private static S3ProxyException invalidPart(String uploadId,
            CompleteMultipartUploadRequest.Part part) {
        return new S3ProxyException(S3ErrorCode.INVALID_PART,
                S3ErrorCode.INVALID_PART.getMessage(), /*cause=*/ null,
                ImmutableMap.of(
                        "UploadId", uploadId,
                        "PartNumber", String.valueOf(part.partNumber()),
                        "ETag", unquoteETag(Strings.nullToEmpty(
                                part.eTag()))));
    }

    /**
     * EntityTooSmall for a part other than the last, with the elements AWS
     * adds after the message: the part's size, the least a part may be,
     * and the part's number and ETag as the request gave them, unquoted.
     */
    private static S3ProxyException entityTooSmall(
            CompleteMultipartUploadRequest.Part part, long size,
            long minimumSize) {
        return new S3ProxyException(S3ErrorCode.ENTITY_TOO_SMALL,
                S3ErrorCode.ENTITY_TOO_SMALL.getMessage(), /*cause=*/ null,
                ImmutableMap.of(
                        "ProposedSize", String.valueOf(size),
                        "MinSizeAllowed", String.valueOf(minimumSize),
                        "PartNumber", String.valueOf(part.partNumber()),
                        "ETag", unquoteETag(Strings.nullToEmpty(
                                part.eTag()))));
    }

    /**
     * The ETag completing {@code cmu} produces: the hex MD5 of the
     * concatenated part MD5s suffixed with the part count.  Null when a part
     * omits its ETag or carries one that is not a hex MD5, e.g. because the
     * backend does not compose ETags the way S3 does.
     */
    @Nullable
    private static String compositeETag(CompleteMultipartUploadRequest cmu) {
        if (cmu.parts() == null || cmu.parts().isEmpty()) {
            return null;
        }
        var digests = new TreeMap<Integer, byte[]>();
        for (CompleteMultipartUploadRequest.Part part : cmu.parts()) {
            String eTag = part.eTag();
            if (eTag == null) {
                return null;
            }
            eTag = eTag.replace("\"", "").toLowerCase();
            try {
                byte[] digest = HexFormat.of().parseHex(eTag);
                if (digest.length != MD5.LENGTH) {
                    return null;
                }
                digests.put(part.partNumber(), digest);
            } catch (IllegalArgumentException iae) {
                return null;
            }
        }
        var hasher = MD5.newDigest();
        for (byte[] digest : digests.values()) {
            hasher.update(digest);
        }
        return HexFormat.of().formatHex(hasher.digest()) + "-" +
                digests.size();
    }

    /**
     * The finished object's checksum a store that judged the completion
     * answered with, or null where it gave none -- an upload begun without
     * an algorithm.
     */
    private static MpuChecksums.@Nullable Result completionChecksum(
            CompleteMultipartUploadResponse response) {
        for (FlexChecksum algorithm : FlexChecksum.values()) {
            String value = algorithm.value(response);
            if (value != null) {
                return new MpuChecksums.Result(algorithm, value);
            }
        }
        return null;
    }

    /**
     * Repeat the result of a multipart upload that already completed, which
     * S3 allows so a client whose response was lost can retry.  s3proxy
     * keeps no record of a finished upload, so recognize the retry by the
     * object the completion left behind carrying exactly the ETag these
     * parts compose to.  Returns false when nothing matches, leaving the
     * caller to reject the unknown upload as before.
     */
    private boolean respondAlreadyCompleted(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName,
            CompleteMultipartUploadRequest cmu) throws IOException {
        String expected = compositeETag(cmu);
        if (expected == null) {
            return false;
        }
        HeadObjectResponse metadata = blobStore.blobMetadataIfPresent(
                HeadObjectRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .checksumMode(ChecksumMode.ENABLED)
                        .build());
        if (metadata == null || metadata.eTag() == null ||
                !equalsIgnoringSurroundingQuotes(expected, metadata.eTag())) {
            return false;
        }

        // Report the checksum persisted at completion, and hold a header to
        // it.  A store that keeps no record reports none: echoing the
        // request's own value back would vouch for whatever it named.
        FlexChecksum checksum = null;
        String checksumValue = null;
        for (var entry : metadata.metadata().entrySet()) {
            if (startsWithIgnoreCase(entry.getKey(),
                    FlexChecksum.METADATA_PREFIX)) {
                FlexChecksum candidate = FlexChecksum.fromMetadataKey(
                        entry.getKey());
                if (candidate != null) {
                    checksum = candidate;
                    checksumValue = entry.getValue();
                }
            }
        }
        FlexChecksum headerAlgorithm = MpuChecksums.headerAlgorithm(request);
        if (checksum == null) {
            // A store that keeps the checksum itself, as aws-s3 does,
            // reports it for the object; asked only for the algorithm this
            // request names, as the first completion was.
            FlexChecksum asked = headerAlgorithm != null ? headerAlgorithm :
                    MpuChecksums.algorithm(cmu);
            if (asked != null && asked.value(metadata) != null) {
                checksum = asked;
                checksumValue = asked.value(metadata);
            }
        }
        if (headerAlgorithm != null && checksum != null &&
                checksumValue != null) {
            String provided = requireNonNull(
                    request.getHeader(headerAlgorithm.header()));
            int dash = checksumValue.lastIndexOf('-');
            if (headerAlgorithm != checksum ||
                    !(provided.equals(checksumValue) || (dash >= 0 &&
                            provided.equals(
                                    checksumValue.substring(0, dash))))) {
                throw new S3ProxyException(S3ErrorCode.BAD_DIGEST);
            }
        }

        response.setStatus(HttpServletResponse.SC_OK);
        response.setCharacterEncoding(UTF_8);
        response.setContentType(XML_CONTENT_TYPE);
        if (checksum != null && checksumValue != null) {
            response.addHeader(AwsHttpHeaders.CHECKSUM_TYPE,
                    MpuChecksums.checksumType(checksumValue));
            response.addHeader(checksum.header(), checksumValue);
        }
        try (PrintWriter writer = response.getWriter()) {
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("CompleteMultipartUploadResult");
            xml.writeDefaultNamespace(AWS_XMLNS);
            // TODO: bogus value
            writeSimpleElement(xml, "Location",
                    "http://Example-Bucket.s3.amazonaws.com/" + blobName);
            writeSimpleElement(xml, "Bucket", containerName);
            writeSimpleElement(xml, "Key", blobName);
            writeSimpleElement(xml, "ETag",
                    maybeQuoteETag(metadata.eTag()));
            if (checksum != null && checksumValue != null) {
                writeSimpleElement(xml, "ChecksumType",
                        MpuChecksums.checksumType(checksumValue));
                writeSimpleElement(xml, checksum.element(), checksumValue);
            }
            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
        return true;
    }

    private void handleAbortMultipartUpload(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName,
            String uploadId) throws IOException {
        addCorsResponseHeader(request, response);

        MultipartUpload mpu = reconstructedMpu(containerName, blobName,
                uploadId);
        try {
            var unused = blobStore.abortMultipartUpload(mpu,
                    SdkRequests.abortRequest(mpu));
        } catch (NoSuchKeyException | NoSuchUploadException e) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_UPLOAD, e);
        }
        response.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    /**
     * A ListParts count, which is an integer no less than zero, or {@code
     * defaultValue} when the request leaves it out or empty.
     */
    private static int listPartsParameter(HttpServletRequest request,
            String name, int defaultValue) {
        String value = Strings.emptyToNull(request.getParameter(name));
        if (value == null) {
            return defaultValue;
        }
        int parsed;
        try {
            parsed = Integer.parseInt(value);
        } catch (NumberFormatException nfe) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
        }
        if (parsed < 0) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
        }
        return parsed;
    }

    private void handleListParts(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            String containerName, String blobName, String uploadId)
            throws IOException {
        // S3 takes an empty value for its default (measured on S3 for
        // LocalStack's snapshots, 2026-02-21), and more parts than it
        // answers as the most it does, as for the other listings.
        int maxParts = Math.min(listPartsParameter(request, "max-parts",
                UploadListings.MAX_PARTS), UploadListings.MAX_PARTS);
        int partNumberMarker = listPartsParameter(request,
                "part-number-marker", 0);

        MultipartUpload mpu = reconstructedMpu(containerName, blobName,
                uploadId);

        ListPartsResponse page = blobStore.listParts(mpu,
                ListPartsRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .uploadId(uploadId)
                        .maxParts(maxParts)
                        .partNumberMarker(partNumberMarker)
                        .build());

        String encodingType = request.getParameter("encoding-type");

        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("ListPartsResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            if (encodingType != null && encodingType.equals("url")) {
                writeSimpleElement(xml, "EncodingType", encodingType);
            }

            writeSimpleElement(xml, "Bucket", containerName);
            writeSimpleElement(xml, "Key", encodeBlob(
                    encodingType, blobName));
            writeSimpleElement(xml, "UploadId", uploadId);
            writeInitiatorStanza(xml);
            writeOwnerStanza(xml);
            // TODO: bogus value
            writeSimpleElement(xml, "StorageClass", "STANDARD");

            // S3 writes every one of these, IsTruncated in particular,
            // whose absence makes strict clients (e.g. the AWS SDK) read a
            // null.
            writeSimpleElement(xml, "PartNumberMarker", String.valueOf(
                    page.partNumberMarker() == null ? partNumberMarker :
                            page.partNumberMarker()));
            Integer nextPartNumberMarker = page.nextPartNumberMarker();
            if (nextPartNumberMarker != null) {
                writeSimpleElement(xml, "NextPartNumberMarker",
                        String.valueOf(nextPartNumberMarker));
            }
            writeSimpleElement(xml, "MaxParts", String.valueOf(
                    page.maxParts() == null ? maxParts : page.maxParts()));
            writeSimpleElement(xml, "IsTruncated", String.valueOf(
                    Boolean.TRUE.equals(page.isTruncated())));

            // S3 names the algorithm and type the upload was created with,
            // and each part's checksum under it, which a client resuming
            // the upload names again in its completion.  A store that keeps
            // them reports them.  Behind a wrapper that pages the parts
            // itself only the parts' checksums come through, and they name
            // the algorithm of an upload the store records a type for.
            String algorithm = page.checksumAlgorithmAsString();
            String type = page.checksumTypeAsString();
            if (algorithm == null) {
                FlexChecksum partAlgorithm = null;
                for (Part part : page.parts()) {
                    partAlgorithm = partChecksumAlgorithm(part);
                    if (partAlgorithm != null) {
                        break;
                    }
                }
                ChecksumType recorded = partAlgorithm == null ? null :
                        blobStore.multipartChecksumType(mpu);
                if (recorded != null) {
                    algorithm = requireNonNull(partAlgorithm).name();
                    type = recorded.toString();
                }
            }
            if (algorithm != null) {
                writeSimpleElement(xml, "ChecksumAlgorithm", algorithm);
            }
            if (type != null) {
                writeSimpleElement(xml, "ChecksumType", type);
            }

            for (Part part : page.parts()) {
                xml.writeStartElement("Part");

                writeSimpleElement(xml, "PartNumber", String.valueOf(
                        part.partNumber()));

                for (FlexChecksum checksum : FlexChecksum.values()) {
                    String value = checksum.value(part);
                    if (value != null) {
                        writeSimpleElement(xml, checksum.element(), value);
                    }
                }

                if (part.lastModified() != null) {
                    writeSimpleElement(xml, "LastModified",
                            ISO8601_SECONDS_FORMAT.format(
                                    part.lastModified()));
                }

                String eTag = part.eTag();
                if (eTag != null) {
                    writeSimpleElement(xml, "ETag", maybeQuoteETag(eTag));
                }

                writeSimpleElement(xml, "Size", String.valueOf(
                        part.size()));

                xml.writeEndElement();
            }

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    /** The algorithm of the checksum a listed part carries, or null. */
    private static @Nullable FlexChecksum partChecksumAlgorithm(Part part) {
        for (FlexChecksum checksum : FlexChecksum.values()) {
            if (checksum.value(part) != null) {
                return checksum;
            }
        }
        return null;
    }

    private void handleCopyPart(HttpServletRequest request,
            HttpServletResponse response, BlobStore blobStore,
            @Nullable String requestIdentity,
            String containerName, String blobName, String uploadId)
            throws IOException {
        // TODO: duplicated from handlePutBlob
        String rawCopySource = request.getHeader(AwsHttpHeaders.COPY_SOURCE);
        String sourceVersionId = parseCopySourceVersionId(rawCopySource,
                blobStore);
        String copySourceHeader = decodeCopySource(
                stripCopySourceQuery(rawCopySource));
        if (copySourceHeader.startsWith("/")) {
            // Some clients like boto do not include the leading slash
            copySourceHeader = copySourceHeader.substring(1);
        }
        String[] path = copySourceHeader.split("/", 2);
        if (path.length != 2) {
            throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST);
        }
        String sourceContainerName = path[0];
        String sourceBlobName = path[1];
        // The source names an object in a header rather than the URI, so it
        // has not passed the check in doHandle either.
        checkReservedBlobName(sourceBlobName);
        authorizeCopySource(request, requestIdentity, blobStore,
                sourceContainerName, sourceBlobName, sourceVersionId);

        var getRequest = GetObjectRequest.builder()
                .bucket(sourceContainerName)
                .key(sourceBlobName)
                .versionId(sourceVersionId)
                .sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                .sseCustomerKey(request.getHeader(AwsHttpHeaders
                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));
        String range = request.getHeader(AwsHttpHeaders.COPY_SOURCE_RANGE);
        String rawCopySourceRange = range;
        long expectedSize = -1;
        long rangeEnd = -1;
        if (range != null) {
            // Both offsets, in digits alone: bytes=5- and bytes=-5 copied
            // an open-ended or a suffix range past every check of the
            // part's size, where S3 refuses them, and a sign too.
            if (!COPY_SOURCE_RANGE.matcher(range).matches()) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "The x-amz-copy-source-range value must be of the form " +
                    "bytes=first-last where first and last are the " +
                    "zero-based offsets of the first and last bytes to copy");
            }
            try {
                String[] ranges = range.substring("bytes=".length())
                        .split("-", 2);
                long start = Long.parseLong(ranges[0]);
                long end = Long.parseLong(ranges[1]);
                if (end < start) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_RANGE);
                }
                // Compared before the one is added: the length of
                // bytes=0-9223372036854775807 does not fit a long, and
                // wrapped to a negative number that passed for small.
                if (end - start >= MAX_PART_SIZE) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_REQUEST,
                            "The specified copy source is larger than" +
                            " the maximum allowable size for a copy" +
                            " source: " + MAX_PART_SIZE);
                }
                expectedSize = end - start + 1;
                rangeEnd = end;
                getRequest.range(range);
            } catch (NumberFormatException nfe) {
                throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "The x-amz-copy-source-range value must be of the form " +
                    "bytes=first-last where first and last are the " +
                    "zero-based offsets of the first and last bytes to copy",
                    nfe);
            }
        }

        String partNumberString = request.getParameter("partNumber");
        if (partNumberString == null) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
        }
        int partNumber;
        try {
            partNumber = Integer.parseInt(partNumberString);
        } catch (NumberFormatException nfe) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "Part number must be an integer between 1 and 10000" +
                    ", inclusive", nfe, ImmutableMap.of(
                            "ArgumentName", "partNumber",
                            "ArgumentValue", partNumberString));
        }
        if (partNumber < 1 || partNumber > 10_000) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "Part number must be an integer between 1 and 10000" +
                    ", inclusive", (Throwable) null, ImmutableMap.of(
                            "ArgumentName", "partNumber",
                            "ArgumentValue", partNumberString));
        }

        MultipartUpload mpu = reconstructedMpu(containerName, blobName,
                uploadId);

        checkCopySourceIfNoneMatchAny(request, blobStore, sourceContainerName,
                sourceBlobName, sourceVersionId);
        if (blobStore.supportsCopyMultipartPart()) {
            // Backends report overlong ranges inconsistently; enforce the
            // same InvalidRange semantics as the emulated path below, which
            // checks the size from getBlob's metadata.
            if (expectedSize != -1) {
                HeadObjectResponse sourceMetadata = blobStore.blobMetadata(
                        HeadObjectRequest.builder()
                                .bucket(sourceContainerName)
                                .key(sourceBlobName)
                                .versionId(sourceVersionId)
                                .sseCustomerAlgorithm(request.getHeader(
                                        AwsHttpHeaders
                                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                                .sseCustomerKey(request.getHeader(
                                        AwsHttpHeaders
                                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                                .sseCustomerKeyMD5(request.getHeader(
                                        AwsHttpHeaders
                                        .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5))
                                .build());
                Long sourceSize = sourceMetadata.contentLength();
                // The last byte asked for must be one the source has.  Its
                // size was compared with the length of the range, which
                // let through any range that began far enough in to run
                // off the end.
                if (sourceSize != null && rangeEnd >= sourceSize) {
                    throw new S3ProxyException(S3ErrorCode.INVALID_RANGE);
                }
            }
            long nativeIfModifiedSince = copySourceIfModifiedSince(request);
            long nativeIfUnmodifiedSince =
                    copySourceIfUnmodifiedSince(request);
            var partCopyRequest = UploadPartCopyRequest.builder()
                    .sourceBucket(sourceContainerName)
                    .sourceKey(sourceBlobName)
                    .sourceVersionId(sourceVersionId)
                    .destinationBucket(containerName)
                    .destinationKey(blobName)
                    .uploadId(uploadId)
                    .partNumber(partNumber)
                    .copySourceRange(rawCopySourceRange)
                    .copySourceIfMatch(copySourceIfMatch(request))
                    .copySourceIfNoneMatch(request.getHeader(
                            AwsHttpHeaders.COPY_SOURCE_IF_NONE_MATCH))
                    .copySourceIfModifiedSince(nativeIfModifiedSince == -1 ?
                            null : Instant.ofEpochMilli(nativeIfModifiedSince))
                    .copySourceIfUnmodifiedSince(
                            nativeIfUnmodifiedSince == -1 ? null :
                            Instant.ofEpochMilli(nativeIfUnmodifiedSince))
                    .sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                            .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                    .sseCustomerKey(request.getHeader(AwsHttpHeaders
                            .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                    .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                            .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5))
                    .copySourceSSECustomerAlgorithm(request.getHeader(
                            AwsHttpHeaders
                            .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                    .copySourceSSECustomerKey(request.getHeader(AwsHttpHeaders
                            .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                    .copySourceSSECustomerKeyMD5(request.getHeader(
                            AwsHttpHeaders
                            .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5))
                    .build();
            UploadPartCopyResponse part;
            try {
                part = blobStore.copyMultipartPart(mpu, partCopyRequest);
            } catch (UnsupportedOperationException uoe) {
                // The backend copies server-side but not this request, e.g.
                // GCS cannot copy a byte range; use the streamed emulation
                // below.
                part = null;
            }
            if (part != null) {
                writeCopyPartResponse(request, response, part);
                return;
            }
        }

        var blob = blobStore.getBlob(getRequest.build());

        GetObjectResponse blobMetadata = blob.response();
        // The source answers only to the key the copy-source headers
        // present, judged here for the store that answers the family
        // itself; the aws-s3 backend's service judged the read already.
        try {
            CustomerKeys.enforce(blobMetadata.sseCustomerKeyMD5(),
                    request.getHeader(AwsHttpHeaders
                            .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM),
                    request.getHeader(AwsHttpHeaders
                            .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY),
                    request.getHeader(AwsHttpHeaders
                            .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));
        } catch (S3Exception se) {
            try {
                blob.close();
            } catch (IOException ioe) {
                // The stream is being abandoned; ignore close failures.
            }
            throw se;
        }
        String eTag = blobMetadata.eTag();
        Instant lastModified = blobMetadata.lastModified();
        try {
            // HTTP GET allow overlong ranges but S3 CopyPart does not
            Long size = blobMetadata.contentLength();
            if (expectedSize != -1 && size != null && size < expectedSize) {
                throw new S3ProxyException(S3ErrorCode.INVALID_RANGE);
            }

            String ifMatch = copySourceIfMatch(request);
            String ifNoneMatch = request.getHeader(
                    AwsHttpHeaders.COPY_SOURCE_IF_NONE_MATCH);
            long ifModifiedSince = copySourceIfModifiedSince(request);
            long ifUnmodifiedSince = copySourceIfUnmodifiedSince(request);
            if (eTag != null) {
                eTag = maybeQuoteETag(eTag);
                // Both sides quoted, as the store's own copy compares them.
                if (ifMatch != null &&
                        !maybeQuoteETag(ifMatch).equals(eTag)) {
                    throw new S3ProxyException(S3ErrorCode.PRECONDITION_FAILED);
                }
                if (ifNoneMatch != null &&
                        maybeQuoteETag(ifNoneMatch).equals(eTag)) {
                    throw new S3ProxyException(S3ErrorCode.PRECONDITION_FAILED);
                }
            }

            if (lastModified != null) {
                if (ifModifiedSince != -1 &&
                        httpDateMillis(lastModified) <= ifModifiedSince) {
                    throw new S3ProxyException(S3ErrorCode.PRECONDITION_FAILED);
                }
                // Only when the if-match is absent, as on a read: S3 copies
                // the data when the if-match holds and the
                // if-unmodified-since does not.
                if (ifUnmodifiedSince != -1 && ifMatch == null &&
                        httpDateMillis(lastModified) > ifUnmodifiedSince) {
                    throw new S3ProxyException(S3ErrorCode.PRECONDITION_FAILED);
                }
            }
        } catch (RuntimeException e) {
            // A failure here would otherwise leak the source payload's open
            // backend stream; the happy-path try-with-resources below closes
            // it only once reached.  Any failure, not only a precondition's:
            // a date header that does not parse throws
            // IllegalArgumentException from the servlet container.
            try {
                blob.close();
            } catch (IOException ioe) {
                // The stream is being abandoned; ignore close failures.
            }
            throw e;
        }

        long contentLength = requireNonNull(blobMetadata.contentLength());

        UploadPartResponse part;
        try (InputStream is = blob) {
            part = blobStore.uploadMultipartPart(mpu,
                    UploadPartRequest.builder()
                            .bucket(containerName)
                            .key(blobName)
                            .uploadId(uploadId)
                            .partNumber(partNumber)
                            .contentLength(contentLength)
                            .sseCustomerAlgorithm(request.getHeader(
                                    AwsHttpHeaders
                                    .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                            .sseCustomerKey(request.getHeader(AwsHttpHeaders
                                    .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                            .sseCustomerKeyMD5(request.getHeader(
                                    AwsHttpHeaders
                                    .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5))
                            .build(),
                    is);
            eTag = part.eTag();
        }

        // The part was written by the same call a plain part upload uses, so
        // it rests under the upload's encryption and reports it the same way;
        // emulating the copy must not lose what the write already answered.
        writeCopyPartResponse(request, response,
                SdkResponses.copiedPart(eTag, lastModified,
                        blobMetadata.versionId()).toBuilder()
                        .serverSideEncryption(
                                part.serverSideEncryptionAsString())
                        .ssekmsKeyId(part.ssekmsKeyId())
                        .bucketKeyEnabled(part.bucketKeyEnabled())
                        .sseCustomerAlgorithm(part.sseCustomerAlgorithm())
                        .sseCustomerKeyMD5(part.sseCustomerKeyMD5())
                        .build());
    }

    private void writeCopyPartResponse(HttpServletRequest request,
            HttpServletResponse response, UploadPartCopyResponse part)
            throws IOException {
        response.setCharacterEncoding(UTF_8);
        addCorsResponseHeader(request, response);
        String copySourceVersionId = part.copySourceVersionId();
        if (copySourceVersionId != null) {
            response.addHeader(AwsHttpHeaders.COPY_SOURCE_VERSION_ID,
                    copySourceVersionId);
        }
        addServerSideEncryptionHeaders(response,
                part.serverSideEncryptionAsString(), part.ssekmsKeyId(),
                /*kmsContext=*/ null, part.bucketKeyEnabled(),
                part.sseCustomerAlgorithm(), part.sseCustomerKeyMD5());
        try (Writer writer = response.getWriter()) {
            response.setContentType(XML_CONTENT_TYPE);
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            xml.writeStartElement("CopyObjectResult");
            xml.writeDefaultNamespace(AWS_XMLNS);

            var result = part.copyPartResult();
            if (result != null && result.lastModified() != null) {
                writeSimpleElement(xml, "LastModified",
                        ISO8601_SECONDS_FORMAT.format(result.lastModified()));
            }
            String eTag = result == null ? null : result.eTag();
            if (eTag != null) {
                writeSimpleElement(xml, "ETag", maybeQuoteETag(eTag));
            }

            xml.writeEndElement();
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
    }

    private void handleUploadPart(HttpServletRequest request,
            HttpServletResponse response, InputStream is, BlobStore blobStore,
            String containerName, String blobName, String uploadId)
            throws IOException {
        ChunkedInputStream chunked = is instanceof ChunkedInputStream c ?
                c : null;
        // TODO: duplicated from handlePutBlob
        String contentLengthString = null;
        String decodedContentLengthString = null;
        String contentMD5String = null;
        for (String headerName : Collections.list(request.getHeaderNames())) {
            String headerValue = Strings.nullToEmpty(request.getHeader(
                    headerName));
            if (headerName.equalsIgnoreCase(HttpHeaders.CONTENT_LENGTH)) {
                contentLengthString = headerValue;
            } else if (headerName.equalsIgnoreCase(
                    AwsHttpHeaders.DECODED_CONTENT_LENGTH)) {
                decodedContentLengthString = headerValue;
            } else if (headerName.equalsIgnoreCase(HttpHeaders.CONTENT_MD5)) {
                contentMD5String = headerValue;
            }
        }
        checkDecodedContentLength(request);
        if (decodedContentLengthString != null) {
            contentLengthString = decodedContentLengthString;
        }

        HashCode contentMD5 = null;
        if (contentMD5String != null) {
            try {
                contentMD5 = HashCode.fromBytes(
                        Base64.getDecoder().decode(contentMD5String));
            } catch (IllegalArgumentException iae) {
                throw new S3ProxyException(S3ErrorCode.INVALID_DIGEST, iae);
            }
            if (contentMD5.bits() != MD5.LENGTH * Byte.SIZE) {
                throw new S3ProxyException(S3ErrorCode.INVALID_DIGEST);
            }
        }

        if (contentLengthString == null) {
            byte[] body = readBodyOfUnknownLength(request, is);
            is = new ByteArrayInputStream(body);
            contentLengthString = String.valueOf(body.length);
        }
        long contentLength;
        try {
            contentLength = Long.parseLong(contentLengthString);
        } catch (NumberFormatException nfe) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
        }
        if (contentLength < 0) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
        }
        // Refused before the body is read, as S3 refuses it.  Nothing else
        // limited a part: a store took what it could, and Azure, whose
        // blocks stop short of this, answered a 500.
        if (contentLength > MAX_PART_SIZE) {
            throw new S3ProxyException(S3ErrorCode.ENTITY_TOO_LARGE);
        }
        if (decodedContentLengthString != null) {
            // Not a plain limit: the trailer a chunked body ends with is
            // read only by the read that runs past the last declared byte.
            is = new BodyLimitInputStream(is, contentLength);
        }
        FlexChecksum checksum = FlexChecksum.fromRequest(request);
        String checksumValue = null;
        if (checksum != null) {
            checksumValue = request.getHeader(checksum.header());
            is = checksum.wrapValidator(is, checksumValue, contentLength);
        } else if (chunked != null && decodedContentLengthString != null &&
                chunked.trailerAlgorithm() != null) {
            // The limit above reads the trailer, and checks the part against
            // it, before it hands the store the last byte, so a store that
            // has stored the part may record the trailer as its checksum.
            is = new TrailingChecksumInputStream(is, chunked,
                    chunked.trailerAlgorithm());
        }

        String partNumberString = request.getParameter("partNumber");
        if (partNumberString == null) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT);
        }
        int partNumber;
        try {
            partNumber = Integer.parseInt(partNumberString);
        } catch (NumberFormatException nfe) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "Part number must be an integer between 1 and 10000" +
                    ", inclusive", nfe, ImmutableMap.of(
                            "ArgumentName", "partNumber",
                            "ArgumentValue", partNumberString));
        }
        if (partNumber < 1 || partNumber > 10_000) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "Part number must be an integer between 1 and 10000" +
                    ", inclusive", (Throwable) null, ImmutableMap.of(
                            "ArgumentName", "partNumber",
                            "ArgumentValue", partNumberString));
        }

        MultipartUpload mpu = reconstructedMpu(containerName, blobName,
                uploadId);

        var partRequest = UploadPartRequest.builder()
                .bucket(containerName)
                .key(blobName)
                .uploadId(uploadId)
                .partNumber(partNumber)
                .contentLength(contentLength)
                .contentMD5(contentMD5String)
                .sseCustomerAlgorithm(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM))
                .sseCustomerKey(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY))
                .sseCustomerKeyMD5(request.getHeader(AwsHttpHeaders
                        .SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5));
        if (checksum != null && checksumValue != null) {
            checksum.setOn(partRequest, checksumValue);
        }

        readEmptyBody(is, contentLength);
        UploadPartResponse part = blobStore.uploadMultipartPart(mpu,
                partRequest.build(), is);

        if (part.eTag() != null) {
            response.addHeader(HttpHeaders.ETAG,
                    maybeQuoteETag(part.eTag()));
        }
        if (checksum != null) {
            response.addHeader(checksum.header(), checksumValue);
        } else {
            // A part whose checksum rode as a trailer still answers with it,
            // the way S3 does: the client keeps what this reports to name the
            // part in CompleteMultipartUpload, and a part it cannot name
            // there leaves the finished object with no checksum at all.
            addTrailerChecksumHeader(response, chunked);
        }
        addServerSideEncryptionHeaders(response,
                part.serverSideEncryptionAsString(), part.ssekmsKeyId(),
                /*kmsContext=*/ null, part.bucketKeyEnabled(),
                part.sseCustomerAlgorithm(), part.sseCustomerKeyMD5());

        addCorsResponseHeader(request, response);
    }

    private static void addResponseHeaderWithOverride(
            HttpServletRequest request, HttpServletResponse response,
            String headerName, String overrideHeaderName,
            @Nullable String value) {
        String override = request.getParameter(overrideHeaderName);
        if (override != null) {
            response.addHeader(headerName, HeaderValues.override(override));
        } else if (value != null) {
            response.addHeader(headerName, HeaderValues.stored(value));
        }
    }

    /**
     * Names an object's type as it was stored.  The servlet's response reads
     * a charset out of the type and spells it over again -- text/html;
     * charset=UTF-8 became text/html;charset=utf-8, which a client comparing
     * the two took for a change -- so go to the response beneath it.
     */
    private static void setObjectContentType(HttpServletResponse response,
            String contentType) {
        ServletContextResponse.getServletContextResponse(response)
                .getWrapped().getHeaders()
                .put(HttpHeader.CONTENT_TYPE, contentType);
    }

    @SuppressWarnings("deprecation")
    private static void addMetadataToResponse(HttpServletRequest request,
            HttpServletResponse response,
            HeadObjectResponse metadata,
            boolean partialContent) {
        addResponseHeaderWithOverride(request, response,
                HttpHeaders.CACHE_CONTROL, "response-cache-control",
                metadata.cacheControl());
        addResponseHeaderWithOverride(request, response,
                HttpHeaders.CONTENT_ENCODING, "response-content-encoding",
                metadata.contentEncoding());
        addResponseHeaderWithOverride(request, response,
                HttpHeaders.CONTENT_LANGUAGE, "response-content-language",
                metadata.contentLanguage());
        addResponseHeaderWithOverride(request, response,
                HttpHeaders.CONTENT_DISPOSITION, "response-content-disposition",
                metadata.contentDisposition());
        Long contentLength = metadata.contentLength();
        if (contentLength != null) {
            response.addHeader(HttpHeaders.CONTENT_LENGTH,
                    contentLength.toString());
        }
        String overrideContentType = request.getParameter(
                "response-content-type");
        String contentType = overrideContentType != null ?
                HeaderValues.override(overrideContentType) :
                metadata.contentType() == null ? null :
                        HeaderValues.stored(metadata.contentType());
        // S3 names a type for every object, so one a backend reports none for
        // -- written around S3Proxy, or by a client of a backend that does not
        // require one -- answers with the default rather than with no
        // Content-Type at all.  An empty type names none either, and would
        // leave a browser to guess one from the object's bytes.
        setObjectContentType(response, Strings.isNullOrEmpty(contentType) ?
                ContentMetadata.DEFAULT_CONTENT_TYPE : contentType);
        String eTag = metadata.eTag();
        if (eTag != null) {
            response.addHeader(HttpHeaders.ETAG, maybeQuoteETag(eTag));
        }
        String overrideExpires = request.getParameter("response-expires");
        if (overrideExpires != null) {
            response.addHeader(HttpHeaders.EXPIRES,
                    HeaderValues.override(overrideExpires));
        } else {
            var expires = metadata.expires();
            if (expires != null) {
                response.addDateHeader(HttpHeaders.EXPIRES,
                        expires.toEpochMilli());
            }
        }
        var lastModified = metadata.lastModified();
        if (lastModified != null) {
            response.addDateHeader(HttpHeaders.LAST_MODIFIED,
                    lastModified.toEpochMilli());
        }
        String versionId = metadata.versionId();
        if (versionId != null) {
            response.addHeader(AwsHttpHeaders.VERSION_ID, versionId);
        }
        String storageClass = metadata.storageClassAsString();
        if (storageClass != null) {
            response.addHeader(AwsHttpHeaders.STORAGE_CLASS, storageClass);
        }
        addServerSideEncryptionHeaders(response,
                metadata.serverSideEncryptionAsString(),
                metadata.ssekmsKeyId(), /*kmsContext=*/ null,
                metadata.bucketKeyEnabled(),
                metadata.sseCustomerAlgorithm(),
                metadata.sseCustomerKeyMD5());
        // The lock the version is under, which only a store that keeps
        // locks reports.
        String lockMode = metadata.objectLockModeAsString();
        if (lockMode != null) {
            response.addHeader(AwsHttpHeaders.OBJECT_LOCK_MODE, lockMode);
        }
        Instant retainUntil = metadata.objectLockRetainUntilDate();
        if (retainUntil != null) {
            response.addHeader(AwsHttpHeaders.OBJECT_LOCK_RETAIN_UNTIL_DATE,
                    RETAIN_UNTIL_FORMAT.format(retainUntil));
        }
        String legalHold = metadata.objectLockLegalHoldStatusAsString();
        if (legalHold != null) {
            response.addHeader(AwsHttpHeaders.OBJECT_LOCK_LEGAL_HOLD,
                    legalHold);
        }
        FlexChecksum storedChecksum = null;
        String storedChecksumValue = null;
        for (var entry : metadata.metadata().entrySet()) {
            String key = entry.getKey();
            if (startsWithIgnoreCase(key, FlexChecksum.METADATA_PREFIX)) {
                FlexChecksum candidate = FlexChecksum.fromMetadataKey(key);
                if (candidate != null) {
                    storedChecksum = candidate;
                    storedChecksumValue = entry.getValue();
                }
                // reserved internal state, never exposed as x-amz-meta-
                continue;
            }
            response.addHeader(USER_METADATA_PREFIX + key,
                    HeaderValues.userMetadata(entry.getValue()));
        }
        // A store that keeps flexible checksums itself answers for the
        // objects the metadata copy cannot describe: a multipart upload's
        // composite is only known once the parts are in, after the metadata
        // was fixed at initiation.  The metadata still comes first, since a
        // store may hold a checksum of its own choosing -- an algorithm the
        // client never asked for -- alongside the one it did.
        String checksumType = null;
        if (storedChecksumValue == null) {
            for (FlexChecksum candidate : FlexChecksum.values()) {
                String value = candidate.value(metadata);
                if (value != null) {
                    storedChecksum = candidate;
                    storedChecksumValue = value;
                    checksumType = metadata.checksumTypeAsString();
                    break;
                }
            }
        }
        // S3 omits the whole-object checksum from a ranged response since it
        // does not describe the bytes actually returned.
        if (storedChecksum != null && storedChecksumValue != null &&
                !partialContent && checksumModeEnabled(request)) {
            response.addHeader(storedChecksum.header(), storedChecksumValue);
            response.addHeader(AwsHttpHeaders.CHECKSUM_TYPE,
                    checksumType != null ? checksumType :
                            MpuChecksums.checksumType(storedChecksumValue));
        }
    }

    /** Whether a read asked for the object's checksum to come back with it. */
    private static boolean checksumModeEnabled(HttpServletRequest request) {
        return "ENABLED".equalsIgnoreCase(
                request.getHeader(AwsHttpHeaders.CHECKSUM_MODE));
    }

    /**
     * Whether a URI addresses a bucket and no key, without the trailing slash
     * that clients canonicalize such a request with, e.g. "/bucket" but
     * neither "/" nor "/bucket/" nor "/bucket/key".
     */
    private static boolean isBucketRootUri(String uri) {
        return uri.length() > 1 && uri.charAt(0) == '/' &&
                uri.indexOf('/', 1) == -1;
    }

    /** Parse ISO 8601 timestamp into seconds since 1970. */
    private static long parseIso8601(String date) {
        try {
            return LocalDateTime.parse(date, AMZ_DATE_FORMAT)
                    .toEpochSecond(ZoneOffset.UTC);
        } catch (DateTimeParseException dtpe) {
            throw new IllegalArgumentException(dtpe);
        }
    }

    private void isTimeSkewed(
            long date, boolean isPresigned) {
        if (date < 0) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
        }
        long now = System.currentTimeMillis() / 1000;
        if (isPresigned) {
            if (now + maximumTimeSkew < date) {
                logger.debug("request is not valid yet {} {}", date, now);
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
        } else {
            if (now + maximumTimeSkew < date || now - maximumTimeSkew > date) {
                logger.debug("time skewed {} {}", date, now);
                throw new S3ProxyException(S3ErrorCode.REQUEST_TIME_TOO_SKEWED);
            }
        }
    }

    /**
     * Whether the request declared a body that was not read to its end, e.g.
     * a PUT refused AccessDenied before its content was looked at.  Once the
     * response completes, Jetty drains whatever of the body has already
     * arrived, but it will not wait for bytes still in flight: it closes the
     * connection instead, after the error was committed without saying so.
     * A client that pooled the connection on the strength of that response
     * then writes its next request into a closing socket and reads EOF, which
     * the JDK HttpClient does not retry for a PUT.  Saying Connection: close
     * up front sends that client to a fresh socket.
     *
     * <p>This can name a body Jetty would in the end have drained, either one
     * already sitting in its buffer or one read to its length but never to
     * EOF, and so close a connection that could have been kept; that costs a
     * reconnect after an error, where the reverse costs the next request.  A
     * client still waiting on 100-continue has a body it will not now send,
     * and Jetty closes after a final status sent before the 100 anyway.
     */
    private static boolean hasUnreadBody(HttpServletRequest request)
            throws IOException {
        if (request.getContentLengthLong() <= 0 &&
                request.getHeader(HttpHeaders.TRANSFER_ENCODING) == null) {
            return false;
        }
        if (awaitsContinue(request)) {
            return true;
        }
        try {
            return !request.getInputStream().isFinished();
        } catch (IllegalStateException ise) {
            // getReader() claimed the body, so something read it as text.
            return false;
        }
    }

    /**
     * Reads and discards what is left of a request body once the error that
     * refused it has been written.  Jetty discards only what has arrived by
     * the time the response completes, and closes on anything still on its
     * way; those bytes then reach a closed socket, which answers them with a
     * reset.  A reset can cost the client the response it was still
     * reading -- Windows discards what it had received and not yet handed
     * over -- so a PUT refused 403 or 400 surfaced as a broken connection.
     * Waiting for the body lets the connection close in order.
     *
     * <p>The wait is short and bounded, since the request was refused and
     * may be anonymous: it ends once nothing has arrived for
     * {@link #DRAIN_IDLE_NANOS} or after {@link #DRAIN_TOTAL_NANOS} in all,
     * and Jetty closes as it did before.  It is bounded in time and not in
     * bytes, as S3 bounds it: S3 reads a refused body for about two seconds,
     * whatever its length, so an upload of a few MiB ends in order, where a
     * limit of 1 MiB reset every refused part of a multipart upload.  What
     * it reads it discards, so a body costs nothing to hold.  It polls
     * rather than blocks because a blocking read ends only at Jetty's idle
     * timeout.  A client still waiting on 100-continue sends nothing
     * after this answer, so there is nothing to wait for.
     */
    private static void drainUnreadBody(HttpServletRequest request) {
        if (awaitsContinue(request)) {
            return;
        }
        try {
            var is = request.getInputStream();
            var buffer = new byte[65536];
            // What the operation read counts towards the declared length.
            // A decoder that stops at the end of what it decodes leaves a
            // little behind -- the aws-chunked one leaves the CRLF after its
            // last chunk -- and counted alone, those bytes never added up to
            // the length, so the wait ran out its idle time after them: a
            // second on every aws-chunked upload, which a client refused
            // before the response completed waited out for its answer.
            long read = bodyBytesRead(request);
            long drained = 0;
            long start = System.nanoTime();
            long lastProgress = start;
            long length = request.getContentLengthLong();
            while (!is.isFinished()) {
                if (length >= 0 && read + drained >= length) {
                    return;
                }
                int available = is.available();
                if (available > 0) {
                    int count = is.read(buffer, 0,
                            Math.min(available, buffer.length));
                    if (count == -1) {
                        return;
                    }
                    // The body has ended once its declared length is read,
                    // checked above.  Jetty calls it finished only after a
                    // read meets that end, which no amount of polling
                    // brings, so without the check the wait ran out its full
                    // idle time on a body already read.
                    drained += count;
                    lastProgress = System.nanoTime();
                    continue;
                }
                long now = System.nanoTime();
                if (now - lastProgress > DRAIN_IDLE_NANOS ||
                        now - start > DRAIN_TOTAL_NANOS) {
                    return;
                }
                Thread.sleep(5);
            }
        } catch (IOException | IllegalStateException e) {
            // The client went away, or getReader() claimed the body.  The
            // response is already written and the connection closes either
            // way.
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Whether the client sent Expect: 100-continue and nothing has asked
     * for its body, so it has sent none and waits for a 100 before it does.
     * Asking for the input stream at all -- even to call isFinished() on
     * it -- makes Jetty send that 100, so this must be answered without it.
     */
    private static boolean awaitsContinue(HttpServletRequest request) {
        return "100-continue".equalsIgnoreCase(
                request.getHeader(HttpHeaders.EXPECT)) &&
                request.getAttribute(REQUEST_BODY) instanceof
                        RequestBodyInputStream body && !body.isOpened();
    }

    private static long bodyBytesRead(HttpServletRequest request) {
        return request.getAttribute(REQUEST_BODY) instanceof
                RequestBodyInputStream body ? body.getCount() : 0;
    }

    /**
     * Reads and discards a request body that the operation answered without
     * reading, once the response is written.  A copy names its source in a
     * header and takes nothing from a body a client sends it all the same;
     * left unread, a body still in flight when the response completed made
     * Jetty close the connection after a 200 that had not said so, and a
     * client that pooled it wrote its next request into the closing socket.
     * The same bounded wait as for a refused request's body.
     *
     * <p>The response is completed first, as a refused request's is.  One
     * that wrote no body -- a HEAD, a 204 -- was otherwise still unsent while
     * the body drained, so its client waited out the drain for an answer
     * that was ready.
     */
    final void drainUnreadBodyAfterResponse(HttpServletRequest request,
            HttpServletResponse response) throws IOException {
        if (hasUnreadBody(request)) {
            completeResponse(response);
            drainUnreadBody(request);
        }
    }

    /** Sends what the response holds and ends it, by whichever stream. */
    private static void completeResponse(HttpServletResponse response)
            throws IOException {
        try {
            response.getOutputStream().close();
        } catch (IllegalStateException ise) {
            // the operation wrote through getWriter()
            response.getWriter().close();
        }
    }

    static String generateRequestId() {
        return "%016X".formatted(ThreadLocalRandom.current().nextLong());
    }

    protected final void sendSimpleErrorResponse(
            HttpServletRequest request, HttpServletResponse response,
            S3ErrorCode code, String message,
            Map<String, String> elements) throws IOException {
        sendSimpleErrorResponse(request, response, code.getErrorCode(),
                code.getHttpStatusCode(), message, elements);
    }

    /**
     * Renders an S3 error document from a raw error code and status, e.g.
     * one a backend's service reported, which need not name an {@link
     * S3ErrorCode} entry.
     */
    protected final void sendSimpleErrorResponse(
            HttpServletRequest request, HttpServletResponse response,
            String code, int httpStatusCode, String message,
            Map<String, String> elements) throws IOException {
        logger.debug("sendSimpleErrorResponse: {} {}", code, elements);

        if (response.isCommitted()) {
            // Another handler already opened and closed the writer.
            return;
        }

        // Errors triggered by request-body validation may have left the body
        // partially unread (e.g. the client declared Content-Length=N but
        // sent N+k bytes; we read exactly N per the HTTP framing rules and
        // the leftover k bytes would corrupt the next request on a keep-
        // alive connection).  Close the connection on those cases so the
        // client retries on a fresh socket.  An error that refused the
        // request before reading its body closes it too; see hasUnreadBody.
        boolean unreadBody = hasUnreadBody(request);
        if (code.equals(S3ErrorCode.BAD_DIGEST.getErrorCode()) ||
                code.equals(S3ErrorCode.INVALID_DIGEST.getErrorCode()) ||
                code.equals(S3ErrorCode.INVALID_REQUEST.getErrorCode()) ||
                code.equals(S3ErrorCode.MAX_MESSAGE_LENGTH_EXCEEDED
                        .getErrorCode()) ||
                code.equals(S3ErrorCode.X_AMZ_CONTENT_S_H_A_256_MISMATCH
                        .getErrorCode()) ||
                unreadBody) {
            response.setHeader(HttpHeaders.CONNECTION, "close");
        }

        // A read that found nothing missed an absent object rather than a
        // delete marker; no unversioned key resolves to one.  Set this
        // centrally because some backends raise NoSuchKey from the blobstore
        // instead of reporting absence.  A versioning backend that did find
        // a marker has already said so; do not contradict it.
        if (code.equals(S3ErrorCode.NO_SUCH_KEY.getErrorCode()) &&
                !response.containsHeader(AwsHttpHeaders.DELETE_MARKER) &&
                (request.getMethod().equals("GET") ||
                        request.getMethod().equals("HEAD"))) {
            response.addHeader(AwsHttpHeaders.DELETE_MARKER, "false");
        }

        // A browser refuses any cross-origin response that does not name its
        // origin, whatever the response says, so an error without these
        // headers reaches the page as "No 'Access-Control-Allow-Origin' header
        // is present on the requested resource" and the Code and Message
        // written below are never read.  Every failure then looks like a CORS
        // misconfiguration rather than the expired URL, wrong key or absent
        // object it was.
        //
        // Not for a preflight: answering one without them is how the browser
        // is told the real request may not proceed, and naming an allowed
        // origin while refusing only muddles that.  Nor when a handler emitted
        // them before failing -- a second copy is precisely what browsers
        // reject.  addCorsResponseHeader writes Vary first and nothing else
        // writes it, so its presence says the headers are already there.
        if (!request.getMethod().equals("OPTIONS") &&
                !response.containsHeader(HttpHeaders.VARY)) {
            addCorsResponseHeader(request, response);
        }

        response.setStatus(httpStatusCode);

        if (request.getMethod().equals("HEAD")) {
            // The HEAD method is identical to GET except that the server MUST
            // NOT return a message-body in the response.
            return;
        }

        String requestId = response.getHeader(AwsHttpHeaders.REQUEST_ID);
        if (requestId == null) {
            requestId = generateRequestId();
        }

        // STS clients read the query protocol's error document, which wraps
        // the S3 one's Code and Message in an ErrorResponse.
        boolean sts = Boolean.TRUE.equals(
                request.getAttribute(STS_REQUEST_ATTRIBUTE));

        // The document is rendered whole and sent with its length, as S3
        // sends its errors.  Streamed through the response's writer it went
        // out unframed whenever Connection: close was set above: Jetty then
        // ends the body by closing the connection rather than chunking it,
        // and the CRT client behind aws s3 cp reads such a body as empty,
        // reporting a bare 403 where the error said AccessDenied.
        var body = new ByteArrayOutputStream();
        try (Writer writer = new OutputStreamWriter(body,
                StandardCharsets.UTF_8)) {
            XMLStreamWriter xml = xmlOutputFactory.createXMLStreamWriter(
                    writer);
            xml.writeStartDocument();
            if (sts) {
                xml.writeStartElement("ErrorResponse");
                xml.writeDefaultNamespace(StsHandler.XMLNS);
                xml.writeStartElement("Error");
                writeSimpleElement(xml, "Type",
                        httpStatusCode >= 500 ? "Receiver" : "Sender");
                writeSimpleElement(xml, "Code", code);
                writeSimpleElement(xml, "Message", message);
                xml.writeEndElement();
                writeSimpleElement(xml, "RequestId", requestId);
                xml.writeEndElement();
            } else {
                xml.writeStartElement("Error");

                writeSimpleElement(xml, "Code", code);
                writeSimpleElement(xml, "Message", message);

                for (var entry : elements.entrySet()) {
                    writeSimpleElement(xml, entry.getKey(), entry.getValue());
                }

                writeSimpleElement(xml, "RequestId", requestId);

                xml.writeEndElement();
            }
            xml.flush();
        } catch (XMLStreamException xse) {
            throw new IOException(xse);
        }
        response.setCharacterEncoding(UTF_8);
        response.setContentType(XML_CONTENT_TYPE);
        response.setContentLength(body.size());
        try (OutputStream out = response.getOutputStream()) {
            body.writeTo(out);
        }

        // only now, with the response written: the client is not kept
        // waiting for an answer while its body is thrown away
        if (unreadBody) {
            drainUnreadBody(request);
        }
    }

    private void addCorsResponseHeader(HttpServletRequest request,
          HttpServletResponse response) {
        if (!corsRules.isEnabled()) {
            return;
        }
        // Whether the headers below appear at all, and which origin they name,
        // depends on the Origin request header, so a shared cache must key on
        // it.  Without this a cache can hand one origin's response -- or a
        // no-Origin response carrying no CORS headers -- to a different
        // origin.  handleOptionsBlob sets the same header for preflights.
        response.addHeader(HttpHeaders.VARY, HttpHeaders.ORIGIN);
        String corsOrigin = request.getHeader(HttpHeaders.ORIGIN);
        // A browser sends no preflight for a simple GET, HEAD or POST and
        // reads only Access-Control-Allow-Origin from the response, so the
        // configured methods must be enforced here as well as in
        // handleOptionsBlob.  As on S3, a rule applies only when both the
        // origin and the method match.
        if (!Strings.isNullOrEmpty(corsOrigin) &&
                corsRules.isOriginAllowed(corsOrigin) &&
                corsRules.isMethodAllowed(request.getMethod())) {
            response.addHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN,
                    corsRules.getAllowedOrigin(corsOrigin));
            response.addHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS,
                    corsRules.getAllowedMethods());
            response.addHeader(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS,
                    corsRules.getExposedHeaders());
            if (corsRules.isAllowCredentials()) {
                response.addHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS,
                        "true");
            }
        }
    }

    /** The content headers and x-amz-meta-* pairs a write request carries. */
    private record RequestContentMetadata(
            Map<String, String> userMetadata,
            @Nullable String cacheControl,
            @Nullable String contentDisposition,
            @Nullable String contentEncoding,
            @Nullable String contentLanguage,
            @Nullable String contentType,
            @Nullable Instant expires) {
    }

    /**
     * The value of an x-amz-meta- header, one sent on several lines joined
     * with commas as S3 stores it and as both signatures sign it.
     */
    private static String userMetadataValue(HttpServletRequest request,
            String headerName) {
        return String.join(",", Collections.list(
                request.getHeaders(headerName)));
    }

    private static RequestContentMetadata parseContentMetadata(
            HttpServletRequest request,
            @Nullable FlexChecksum checksum,
            @Nullable String checksumValue) {
        var userMetadata = ImmutableMap.<String, String>builder();
        for (String headerName : Collections.list(request.getHeaderNames())) {
            if (startsWithIgnoreCase(headerName, USER_METADATA_PREFIX)) {
                String key = headerName.substring(
                        USER_METADATA_PREFIX.length());
                // reserved for the validated checksum persisted below
                if (startsWithIgnoreCase(key, FlexChecksum.METADATA_PREFIX)) {
                    continue;
                }
                userMetadata.put(key,
                        userMetadataValue(request, headerName));
            }
        }
        if (checksum != null && checksumValue != null) {
            userMetadata.put(checksum.metadataKey(), checksumValue);
        }
        String contentEncoding = request.getHeader(
                HttpHeaders.CONTENT_ENCODING);
        if (contentEncoding != null) {
            contentEncoding = stripAwsChunked(contentEncoding);
            if (contentEncoding.isEmpty()) {
                contentEncoding = null;
            }
        }
        long expires = dateHeaderIfValid(request, HttpHeaders.EXPIRES);
        return new RequestContentMetadata(
                userMetadata.build(),
                request.getHeader(HttpHeaders.CACHE_CONTROL),
                request.getHeader(HttpHeaders.CONTENT_DISPOSITION),
                contentEncoding,
                request.getHeader(HttpHeaders.CONTENT_LANGUAGE),
                // A header that is present but empty names no type.  A V2
                // signature reads it as an absent one, so stored as a type
                // it would let a request signed for no Content-Type replace
                // the default with none at all.
                Strings.emptyToNull(request.getContentType()),
                expires == -1 ? null : Instant.ofEpochMilli(expires));
    }

    // TODO: bogus values
    private static void writeInitiatorStanza(XMLStreamWriter xml)
            throws XMLStreamException {
        xml.writeStartElement("Initiator");

        writeSimpleElement(xml, "ID", FAKE_INITIATOR_ID);
        writeSimpleElement(xml, "DisplayName",
                FAKE_INITIATOR_DISPLAY_NAME);

        xml.writeEndElement();
    }

    /**
     * The account every answer names as owner: the single identity S3Proxy
     * presents to its callers, whatever account the backend keeps its own
     * objects under.
     */
    private static void writeOwnerStanza(XMLStreamWriter xml)
            throws XMLStreamException {
        xml.writeStartElement("Owner");

        writeSimpleElement(xml, "ID", FAKE_OWNER_ID);
        writeSimpleElement(xml, "DisplayName", FAKE_OWNER_DISPLAY_NAME);

        xml.writeEndElement();
    }

    /**
     * Write an element holding only text.  The text is often the client's
     * own -- a key, a prefix, a header echoed in an error -- and may hold
     * characters XML cannot carry, which the writer refuses by throwing.  By
     * then the status and half of the document have been sent, so the client
     * would get a 200 whose body stops inside the element: one object named
     * U+0001 would cut every listing of its bucket short.  Replace them
     * instead, as nothing can spell them in XML 1.0; a client that needs such
     * a key exactly asks for encoding-type=url, see {@link #encodeBlob}.
     */
    private static void writeSimpleElement(XMLStreamWriter xml,
            String elementName, String characters) throws XMLStreamException {
        xml.writeStartElement(elementName);
        xml.writeCharacters(xmlSafe(characters));
        xml.writeEndElement();
    }

    private static boolean equalsIgnoringSurroundingQuotes(String s1,
            String s2) {
        if (s1.length() >= 2 && s1.startsWith("\"") && s1.endsWith("\"")) {
            s1 = s1.substring(1, s1.length() - 1);
        }
        if (s2.length() >= 2 && s2.startsWith("\"") && s2.endsWith("\"")) {
            s2 = s2.substring(1, s2.length() - 1);
        }
        return s1.equals(s2);
    }

    private static String maybeQuoteETag(String eTag) {
        if (!eTag.startsWith("\"") && !eTag.endsWith("\"")) {
            eTag = "\"" + eTag + "\"";
        }
        return eTag;
    }

    private static String unquoteETag(String eTag) {
        return CharMatcher.is('"').trimFrom(eTag);
    }

    /**
     * Settle If-Match: *, which asks only whether the key exists: an
     * If-Match naming a key that does not exist is 404, since there was
     * nothing there to have matched.  Once that is answered the wildcard
     * has asked all it asks, so it does not travel on, and no store is
     * handed it.  A named If-Match goes to the store, which judges it in
     * the one operation that writes.
     *
     * @return the condition to hand the store, or null once it has been
     *         answered here
     */
    @Nullable
    private static String settleIfMatch(BlobStore blobStore,
            String containerName, String blobName, @Nullable String ifMatch) {
        if (ifMatch == null || !ifMatch.equals("*")) {
            return ifMatch;
        }
        if (!blobStore.blobExists(containerName, blobName)) {
            throw new S3ProxyException(S3ErrorCode.NO_SUCH_KEY);
        }
        return null;
    }

    /**
     * The x-amz-mp-object-size header as a number, or null when absent.  A
     * value that is not a size is InvalidArgument, naming the header.
     */
    @Nullable
    private static Long parseMpuObjectSize(HttpServletRequest request) {
        String value = request.getHeader(AwsHttpHeaders.MP_OBJECT_SIZE);
        if (value == null) {
            return null;
        }
        long size;
        try {
            size = Long.parseLong(value);
        } catch (NumberFormatException nfe) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "Invalid value for x-amz-mp-object-size: " + value, nfe,
                    Map.of());
        }
        if (size < 0) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "Invalid value for x-amz-mp-object-size: " + value);
        }
        return size;
    }

    /** The x-amz-if-match-size header as a number, or null when absent. */
    @Nullable
    private static Long parseIfMatchSize(HttpServletRequest request) {
        String value = request.getHeader(AwsHttpHeaders.IF_MATCH_SIZE);
        if (value == null) {
            return null;
        }
        try {
            return Long.valueOf(value);
        } catch (NumberFormatException nfe) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, nfe);
        }
    }

    /**
     * The x-amz-if-match-last-modified-time header as an instant, or null
     * when absent.
     */
    @Nullable
    private static Instant parseIfMatchLastModifiedTime(
            HttpServletRequest request) {
        long value;
        try {
            value = request.getDateHeader(
                    AwsHttpHeaders.IF_MATCH_LAST_MODIFIED_TIME);
        } catch (IllegalArgumentException iae) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT, iae);
        }
        return value == -1 ? null : Instant.ofEpochMilli(value);
    }

    /**
     * A date header's value in milliseconds, or -1 when it is absent or is
     * not a date.  RFC 9110 has a recipient ignore a conditional date it
     * cannot parse, and S3 accepts an Expires that is not a date -- "0" is
     * common -- so neither is a reason to refuse the request.  The servlet
     * container throws instead, which answered a 400 with no error code.
     */
    private static long dateHeaderIfValid(HttpServletRequest request,
            String headerName) {
        try {
            return request.getDateHeader(headerName);
        } catch (IllegalArgumentException iae) {
            return -1;
        }
    }

    /**
     * A copy-source date condition in milliseconds, or -1 when absent.  One
     * that is not a date is refused by name: the caller asked for a
     * condition, and copying without it would overwrite the destination
     * unconditionally.
     */
    private static long copySourceDateHeader(HttpServletRequest request,
            String headerName) {
        try {
            return request.getDateHeader(headerName);
        } catch (IllegalArgumentException iae) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "The " + headerName + " header is not a valid date", iae);
        }
    }

    /**
     * The x-amz-copy-source-if-modified-since date, or -1 where there is
     * none to consult: S3 does not beside an if-none-match.
     */
    private static long copySourceIfModifiedSince(HttpServletRequest request) {
        long date = copySourceDateHeader(request,
                AwsHttpHeaders.COPY_SOURCE_IF_MODIFIED_SINCE);
        return request.getHeader(AwsHttpHeaders.COPY_SOURCE_IF_NONE_MATCH) ==
                null ? date : -1;
    }

    /**
     * The x-amz-copy-source-if-match ETag, or null where there is none to
     * compare.  "*" is any source that exists, which the copy finds out for
     * itself; compared as an ETag it matched no source at all.
     */
    @Nullable
    private static String copySourceIfMatch(HttpServletRequest request) {
        String ifMatch = request.getHeader(
                AwsHttpHeaders.COPY_SOURCE_IF_MATCH);
        return "*".equals(ifMatch) ? null : ifMatch;
    }

    /**
     * The x-amz-copy-source-if-unmodified-since date, or -1 where there is
     * none to consult: S3 does not beside an if-match that holds, which "*"
     * does.  One naming an ETag goes to the store, which knows whether it
     * holds.
     */
    private static long copySourceIfUnmodifiedSince(
            HttpServletRequest request) {
        long date = copySourceDateHeader(request,
                AwsHttpHeaders.COPY_SOURCE_IF_UNMODIFIED_SINCE);
        return "*".equals(request.getHeader(
                AwsHttpHeaders.COPY_SOURCE_IF_MATCH)) ? -1 : date;
    }

    /**
     * Refuses a copy whose x-amz-copy-source-if-none-match is "*", which no
     * source that exists meets.  Nothing is copied either way, so the source
     * is only looked at: a missing one is NoSuchKey, as on S3, and one under
     * a customer's key answers to that key first.
     */
    private static void checkCopySourceIfNoneMatchAny(
            HttpServletRequest request, BlobStore blobStore,
            String containerName, String blobName,
            @Nullable String versionId) {
        if (!"*".equals(request.getHeader(
                AwsHttpHeaders.COPY_SOURCE_IF_NONE_MATCH))) {
            return;
        }
        String algorithm = request.getHeader(AwsHttpHeaders
                .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_ALGORITHM);
        String key = request.getHeader(AwsHttpHeaders
                .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY);
        String keyMD5 = request.getHeader(AwsHttpHeaders
                .COPY_SOURCE_SERVER_SIDE_ENCRYPTION_CUSTOMER_KEY_MD5);
        HeadObjectResponse source = blobStore.blobMetadata(
                HeadObjectRequest.builder()
                        .bucket(containerName)
                        .key(blobName)
                        .versionId(versionId)
                        .sseCustomerAlgorithm(algorithm)
                        .sseCustomerKey(key)
                        .sseCustomerKeyMD5(keyMD5)
                        .build());
        CustomerKeys.enforce(source.sseCustomerKeyMD5(), algorithm, key,
                keyMD5);
        throw new S3ProxyException(S3ErrorCode.PRECONDITION_FAILED);
    }

    /** Whether one side of a byte range is empty or all digits. */
    private static boolean isRangeOffset(String offset) {
        return CharMatcher.inRange('0', '9').matchesAllOf(offset);
    }

    /** Compares two offsets of any length, neither of which is empty. */
    private static int compareRangeOffsets(String a, String b) {
        return new java.math.BigInteger(a).compareTo(
                new java.math.BigInteger(b));
    }

    /**
     * Reads the end of a body declared empty.  What vouches for a body --
     * a pinned payload hash, a checksum, the trailer of an aws-chunked
     * upload -- is checked as the body is read, and a store handed nothing
     * to store need not read at all.  Reading here checks the empty body
     * whichever store it is going to.
     */
    private static void readEmptyBody(InputStream is, long contentLength)
            throws IOException {
        if (contentLength == 0) {
            var unused = is.read();
        }
    }

    private static boolean startsWithIgnoreCase(String string, String prefix) {
        return string.toLowerCase().startsWith(prefix.toLowerCase());
    }

    /**
     * Reads the body of an upload that declared no length, so that the length
     * is known before a backend is asked to store it.  S3 accepts an upload
     * framed with Transfer-Encoding: chunked, but most backends need a size
     * before they can stream one on, and a chunked body says nothing about how
     * large it will turn out to be -- hence the same bound, and the same
     * error beyond it, that a SigV4 request whose payload must be digested
     * already carries.  An upload that framed its body neither way is the one
     * S3 answers 411 to.
     */
    private byte[] readBodyOfUnknownLength(HttpServletRequest request,
            InputStream is) throws IOException {
        String transferEncoding = request.getHeader(
                HttpHeaders.TRANSFER_ENCODING);
        if (transferEncoding == null ||
                !transferEncoding.toLowerCase().contains("chunked")) {
            throw new S3ProxyException(S3ErrorCode.MISSING_CONTENT_LENGTH);
        }
        return readBoundedBody(is);
    }

    /**
     * Remove the transport-only "aws-chunked" token from a Content-Encoding
     * value, returning whatever real encodings remain.  Modern AWS SDKs send
     * Content-Encoding: aws-chunked when uploading via aws-chunked, but the
     * proxy decodes the body before storing, so the token must not be carried
     * forward as object metadata.
     */
    private static String stripAwsChunked(String contentEncoding) {
        var parts = new ArrayList<String>();
        boolean removed = false;
        for (String part : Splitter.on(',').split(contentEncoding)) {
            String trimmed = part.trim();
            if (trimmed.equalsIgnoreCase("aws-chunked") || trimmed.isEmpty()) {
                removed = true;
            } else {
                parts.add(trimmed);
            }
        }
        // S3 echoes Content-Encoding verbatim, so only rewrite the value when
        // there was something to remove.
        return removed ? String.join(", ", parts) : contentEncoding;
    }

    private static byte[] hmac(String algorithm, byte[] data, byte[] key) {
        try {
            Mac mac = Mac.getInstance(algorithm);
            mac.init(new SecretKeySpec(key, algorithm));
            return mac.doFinal(data);
        } catch (InvalidKeyException | NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    // Encode blob name if client requests it.  This allows for characters
    // which XML 1.0 cannot represent.
    /**
     * Percent-decode a name the request spelled with escapes.  The mirror of
     * {@link #encodeBlob}, whose escaper already writes a space as %20 and a
     * plus as %2B.  URLDecoder does not mirror it: it implements the
     * application/x-www-form-urlencoded grammar, in which a bare "+" stands
     * for a space.  A URI path and an x-amz-copy-source header are not forms,
     * and a "+" in either is a literal character of the name, so decoding one
     * as a space looks for an object nobody stored -- and, under a
     * BlobStoreLocator that scopes buckets by pattern, for a name other than
     * the one the signature covered.  Escaping the literal plus first leaves
     * the remainder of that grammar, which is percent-decoding, to do the
     * work.
     */
    private static String percentDecode(String value) {
        return URLDecoder.decode(value.replace("+", "%2B"),
                StandardCharsets.UTF_8);
    }

    /**
     * Percent-decode an x-amz-copy-source, refusing what does not decode.
     * The path of a request never arrives here undecodable, since Jetty has
     * refused it; a header it passes along as it came.  URLDecoder puts
     * U+FFFD wherever the escapes are not UTF-8, which names an object other
     * than the one asked for, and one that may well exist.  S3 answers such
     * a source, and an escape that is not two hex digits, with the error
     * raised here.  Issue #201.
     */
    private static String decodeCopySource(String value) {
        var bytes = new ByteArrayOutputStream(value.length());
        int i = 0;
        while (i < value.length()) {
            char c = value.charAt(i);
            if (c != '%') {
                int end = value.indexOf('%', i);
                if (end == -1) {
                    end = value.length();
                }
                bytes.writeBytes(value.substring(i, end).getBytes(
                        StandardCharsets.UTF_8));
                i = end;
                continue;
            }
            int high = i + 2 < value.length() ?
                    Character.digit(value.charAt(i + 1), 16) : -1;
            int low = i + 2 < value.length() ?
                    Character.digit(value.charAt(i + 2), 16) : -1;
            if (high == -1 || low == -1) {
                throw invalidCopySourceEncoding(null);
            }
            bytes.write(high << 4 | low);
            i += 3;
        }
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes.toByteArray()))
                    .toString();
        } catch (CharacterCodingException cce) {
            throw invalidCopySourceEncoding(cce);
        }
    }

    private static S3ProxyException invalidCopySourceEncoding(
            @Nullable Throwable cause) {
        return new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                "Invalid copy source encoding", cause);
    }

    private static String encodeBlob(@Nullable String encodingType,
            String blobName) {
        if (encodingType != null && encodingType.equals("url")) {
            return urlEscaper.escape(blobName);
        } else {
            return blobName;
        }
    }

    /**
     * A marker is the key a client sends back to resume a listing, so unlike
     * the keys a page shows it cannot be written approximately: resuming
     * after a key that {@link #xmlSafe} changed skips the keys between the
     * two, or serves the same ones again.  Refuse such a page before any of
     * it is written, naming what carries the key intact.
     */
    private static void checkMarkerEncodable(@Nullable String encodingType,
            @Nullable String nextMarker) {
        if (nextMarker != null && !"url".equals(encodingType) &&
                !nextMarker.equals(xmlSafe(nextMarker))) {
            throw new S3ProxyException(S3ErrorCode.INVALID_ARGUMENT,
                    "The listing continues after a key that XML 1.0 cannot" +
                    " carry. Repeat the request with encoding-type=url.");
        }
    }

    public final BlobStoreLocator getBlobStoreLocator() {
        return blobStoreLocator;
    }

    public final void setBlobStoreLocator(BlobStoreLocator locator) {
        this.blobStoreLocator = locator;
    }

    final void setPreAuthBodyBudget(PreAuthBodyBudget budget) {
        this.preAuthBodyBudget = budget;
    }

    /** Gives back what the request's body took from the pre-auth budget. */
    final void releasePreAuthBody(HttpServletRequest request) {
        preAuthBodyBudget.release(request);
    }

    private static boolean validateIpAddress(String string) {
        List<String> parts = Splitter.on('.').splitToList(string);
        if (parts.size() != 4) {
            return false;
        }
        for (String part : parts) {
            try {
                int num = Integer.parseInt(part);
                if (num < 0 || num > 255) {
                    return false;
                }
            } catch (NumberFormatException nfe) {
                return false;
            }
        }
        return true;
    }

    /**
     * Refuse a presigned URL whose window has closed, or one naming a window
     * longer than S3 will sign.  Answer AccessDenied for values that do not
     * parse rather than letting the numeric exception escape as a 500.
     *
     * <p>The query string carrying these is unauthenticated -- the signature
     * over it is checked afterwards, and not at all when the proxy runs
     * without authorization -- so this bounds how long a URL works rather than
     * establishing who may use it.
     */
    private void checkPresignedExpiry(HttpServletRequest request) {
        String expiresString = request.getParameter("Expires");
        // A v2 query signature states its window in Expires, and S3 refuses
        // one that leaves it out.  Without it the Date line of the string to
        // sign is empty, as it is for a request signed in the Authorization
        // header over x-amz-date: that request's signature, moved into the
        // query string, worked for as long as its credential did rather
        // than only while its date was within the time skew.
        if (request.getParameter("Signature") != null &&
                expiresString == null) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                    "Query-string authentication requires the Signature," +
                    " Expires and AWSAccessKeyId parameters");
        }
        if (expiresString != null) { // v2 query
            long expires;
            try {
                expires = Long.parseLong(expiresString);
            } catch (NumberFormatException nfe) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED, nfe);
            }
            long nowSeconds = System.currentTimeMillis() / 1000;
            if (nowSeconds >= expires) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                        "Request has expired");
            }
            if (expires - nowSeconds > TimeUnit.DAYS.toSeconds(365)) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
        }

        String dateString = request.getParameter("X-Amz-Date");
        //from para v4 query
        expiresString = request.getParameter("X-Amz-Expires");
        // A v4 query signature states its window in two parameters, and S3
        // refuses one that leaves either out.  Checking the window only
        // when both were there let a URL signed without X-Amz-Expires work
        // for as long as its credential did.
        if (request.getParameter("X-Amz-Signature") != null &&
                (dateString == null || expiresString == null)) {
            throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                    "Query-string authentication version 4 requires the" +
                    " X-Amz-Date and X-Amz-Expires parameters.");
        }
        if (dateString != null && expiresString != null) { //v4 query
            long date;
            long expires;
            try {
                date = parseIso8601(dateString);
                expires = Long.parseLong(expiresString);
            } catch (IllegalArgumentException iae) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED, iae);
            }
            long nowSeconds = System.currentTimeMillis() / 1000;
            if (nowSeconds >= date + expires) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                        "Request has expired");
            }
            if (expires < 0 || expires > TimeUnit.DAYS.toSeconds(7)) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED);
            }
            // Nor has a window opened that begins in the future, beyond
            // what clocks are allowed to disagree by: dating a URL ahead
            // would otherwise stretch the seven days to any length.
            if (date > nowSeconds + maximumTimeSkew) {
                throw new S3ProxyException(S3ErrorCode.ACCESS_DENIED,
                        "Request is not yet valid");
            }
        }
    }

    private static boolean constantTimeEquals(String x, String y) {
        return MessageDigest.isEqual(x.getBytes(StandardCharsets.UTF_8),
                y.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Report a signature mismatch the way S3 does, quoting the strings the
     * proxy signed.  A bare Forbidden gives the caller nothing to act on --
     * a stale clock, a rewritten Host, an unrepeated signed header and a
     * wrong secret all look identical from outside -- while the canonical
     * request shows which line diverged from the one it signed.  None of it
     * is secret: it is the caller's own request as the proxy parsed it, and
     * turning it into a signature still needs the credential.
     */
    private static S3ProxyException signatureDoesNotMatch(
            HttpServletRequest request, S3AuthorizationHeader authHeader,
            AwsSignature.@Nullable SignatureDetail detail,
            boolean presignedUrl) {
        // Ordered as S3 orders them, less the StringToSignBytes and
        // CanonicalRequestBytes hex dumps, which say nothing the text does
        // not once buildCanonicalHeaders has folded the whitespace.
        var elements = new LinkedHashMap<String, String>();
        String identity = authHeader.getIdentity();
        elements.put("AWSAccessKeyId", identity);
        if (detail != null) {
            elements.put("StringToSign", detail.stringToSign());
        }
        String provided = authHeader.getSignature();
        elements.put("SignatureProvided", provided);
        if (detail != null) {
            String canonicalRequest = detail.canonicalRequest();
            if (canonicalRequest != null) {
                elements.put("CanonicalRequest", canonicalRequest);
            }
        }

        var message = new StringBuilder("The request signature we calculated" +
                " does not match the signature you provided. Check your key" +
                " and signing method.");
        List<String> missing = AwsSignature.missingSignedHeaders(request,
                presignedUrl);
        if (!missing.isEmpty()) {
            // The likeliest cause by far, and the one the canonical request
            // states only implicitly, as a header line with nothing after the
            // colon.
            message.append(" The request omits headers it declares as signed: ")
                    .append(String.join(", ", missing)).append('.');
        }
        return new S3ProxyException(S3ErrorCode.SIGNATURE_DOES_NOT_MATCH,
                message.toString(), /*cause=*/ null, elements);
    }

    /**
     * Replace what XML 1.0 cannot carry: the control characters other than
     * tab, line feed and carriage return, U+FFFE, U+FFFF and a surrogate
     * without its pair.
     */
    private static String xmlSafe(String s) {
        var builder = new StringBuilder(s.length());
        int c;
        for (int i = 0; i < s.length(); i += Character.charCount(c)) {
            c = s.codePointAt(i);
            builder.appendCodePoint(c == 0x9 || c == 0xa || c == 0xd ||
                    (c >= 0x20 && c <= 0xd7ff) ||
                    (c >= 0xe000 && c <= 0xfffd) ||
                    c >= 0x10000 ? c : '�');
        }
        return builder.toString();
    }
}
