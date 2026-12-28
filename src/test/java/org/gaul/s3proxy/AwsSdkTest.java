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

// SigV2 (AWS Signature Version 2) tests were removed in the AWS SDK v2
// migration: v2 has no public SigV2 path for S3.  The proxy still
// implements SigV2, but only its header parsing is covered, by
// S3AuthorizationHeaderTest; nothing signs a SigV2 request end to end.
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.zip.CRC32;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import com.google.common.collect.ImmutableList;
import com.google.common.hash.Hashing;
import com.google.common.io.ByteSource;

import org.assertj.core.api.Fail;
import org.assertj.core.api.ThrowableAssert;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Constants;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.gaul.s3proxy.middleware.EncryptedBlobStore;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import software.amazon.awssdk.auth.credentials.AnonymousCredentialsProvider;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.http.SdkHttpConfigurationOption;
import software.amazon.awssdk.http.apache5.Apache5HttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.AccessControlPolicy;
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
import software.amazon.awssdk.services.s3.model.CopyObjectResponse;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.Delete;
import software.amazon.awssdk.services.s3.model.GetObjectAclResponse;
import software.amazon.awssdk.services.s3.model.GetObjectAttributesResponse;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.Grant;
import software.amazon.awssdk.services.s3.model.Grantee;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListBucketsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.ListPartsResponse;
import software.amazon.awssdk.services.s3.model.NoSuchBucketException;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectAttributes;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.ObjectLockEnabled;
import software.amazon.awssdk.services.s3.model.ObjectLockLegalHoldStatus;
import software.amazon.awssdk.services.s3.model.ObjectLockMode;
import software.amazon.awssdk.services.s3.model.ObjectLockRetentionMode;
import software.amazon.awssdk.services.s3.model.ObjectOwnership;
import software.amazon.awssdk.services.s3.model.OwnershipControlsRule;
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.Permission;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.StorageClass;
import software.amazon.awssdk.services.s3.model.Tag;
import software.amazon.awssdk.services.s3.model.Tagging;
import software.amazon.awssdk.services.s3.model.Type;
import software.amazon.awssdk.services.s3.model.UploadPartCopyResponse;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;
import software.amazon.awssdk.services.s3.presigner.model.GetObjectPresignRequest;
import software.amazon.awssdk.services.s3.presigner.model.PresignedGetObjectRequest;
import software.amazon.awssdk.services.s3.presigner.model.PutObjectPresignRequest;
import software.amazon.awssdk.services.s3.presigner.model.UploadPartPresignRequest;
import software.amazon.awssdk.utils.AttributeMap;

public final class AwsSdkTest {
    static {
        disableSslVerification();
    }

    private static final ByteSource BYTE_SOURCE = ByteSource.wrap(new byte[1]);
    private static final long MINIMUM_MULTIPART_SIZE = 5 * 1024 * 1024;
    private static final String ALL_USERS_GROUP =
            "http://acs.amazonaws.com/groups/global/AllUsers";

    private URI s3Endpoint;
    private URI s3EndpointUri;
    private S3Proxy s3Proxy;
    private BlobStore blobStore;
    private String blobStoreType;
    private String blobStoreEndpoint;
    private String containerName;
    private AwsBasicCredentials awsCreds;
    private S3Client client;
    private String servicePath;

    @BeforeEach
    public void setUp() throws Exception {
        TestUtils.S3ProxyLaunchInfo info = TestUtils.startS3Proxy(
                System.getProperty("s3proxy.test.conf", "s3proxy.conf"));
        awsCreds = AwsBasicCredentials.create(info.getS3Identity(),
                info.getS3Credential());
        blobStore = info.getBlobStore();
        s3Proxy = info.getS3Proxy();
        s3Endpoint = info.getSecureEndpoint();
        servicePath = info.getServicePath();
        s3EndpointUri = URI.create(s3Endpoint.toString() + servicePath);
        client = buildClient(awsCreds);

        containerName = createRandomContainerName();
        info.getBlobStore().createContainer(containerName);

        blobStoreType = info.getProperties().getProperty(
                Constants.PROPERTY_PROVIDER, "");
        blobStoreEndpoint = info.getProperties().getProperty(
                Constants.PROPERTY_ENDPOINT, "");
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (client != null) {
            client.close();
        }
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
        if (blobStore != null) {
            blobStore.deleteContainer(containerName);
        }
    }

    private S3Client buildClient(AwsBasicCredentials creds) {
        return buildClient(StaticCredentialsProvider.create(creds));
    }

    private S3Client buildClient(AwsCredentialsProvider creds) {
        var attributeMap = AttributeMap.builder()
                .put(SdkHttpConfigurationOption.TRUST_ALL_CERTIFICATES, true)
                .build();
        return S3Client.builder()
                .credentialsProvider(creds)
                .region(Region.US_EAST_1)
                .endpointOverride(s3EndpointUri)
                .httpClient(Apache5HttpClient.builder()
                        .buildWithDefaults(attributeMap))
                .serviceConfiguration(S3Configuration.builder()
                        .pathStyleAccessEnabled(true)
                        .build())
                .build();
    }

    private S3Presigner buildPresigner() {
        return S3Presigner.builder()
                .credentialsProvider(StaticCredentialsProvider.create(awsCreds))
                .region(Region.US_EAST_1)
                .endpointOverride(s3EndpointUri)
                .serviceConfiguration(S3Configuration.builder()
                        .pathStyleAccessEnabled(true)
                        .build())
                .build();
    }

    private void putBlob(String bucket, String key, ByteSource source)
            throws Exception {
        client.putObject(b -> b.bucket(bucket).key(key),
                RequestBody.fromInputStream(source.openStream(),
                        source.size()));
    }

    /**
     * Whether the store versions every bucket from the start: an azureblob
     * store with versioning on reports every container Enabled, since Azure
     * versions the whole account and the data plane cannot turn that off
     * for one container, so no bucket there is ever unversioned.
     */
    private boolean versionsEveryBucket() {
        return blobStoreType.equals("azureblob") &&
                blobStore.supportsVersioning();
    }

    @Test
    public void testAwsV4Signature() throws Exception {
        putBlob(containerName, "foo", BYTE_SOURCE);

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key("foo"))) {
            assertThat(object.response().contentLength()).isEqualTo(
                    BYTE_SOURCE.size());
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testAwsV4SignatureChunkedSigned() throws Exception {
        // chunkedEncodingEnabled is true by default in v2.
        putBlob(containerName, "foo", BYTE_SOURCE);

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key("foo"))) {
            assertThat(object.response().contentLength()).isEqualTo(
                    BYTE_SOURCE.size());
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testAwsV4SignatureNonChunked() throws Exception {
        client.close();
        var attributeMap = AttributeMap.builder()
                .put(SdkHttpConfigurationOption.TRUST_ALL_CERTIFICATES, true)
                .build();
        client = S3Client.builder()
                .credentialsProvider(StaticCredentialsProvider.create(awsCreds))
                .region(Region.US_EAST_1)
                .endpointOverride(s3EndpointUri)
                .httpClient(Apache5HttpClient.builder()
                        .buildWithDefaults(attributeMap))
                .serviceConfiguration(S3Configuration.builder()
                        .pathStyleAccessEnabled(true)
                        .chunkedEncodingEnabled(false)
                        .build())
                .build();

        putBlob(containerName, "foo", BYTE_SOURCE);

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key("foo"))) {
            assertThat(object.response().contentLength()).isEqualTo(
                    BYTE_SOURCE.size());
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    // v1's withPayloadSigningEnabled(false) has no clean v2 SDK equivalent;
    // the UNSIGNED-PAYLOAD path is still exercised via the anonymous client
    // in AwsSdkAnonymousTest.

    @Test
    public void testAwsV4SignatureBadIdentity() throws Exception {
        client.close();
        client = buildClient(AwsBasicCredentials.create("bad-access-key",
                awsCreds.secretAccessKey()));

        try {
            putBlob(containerName, "foo", BYTE_SOURCE);
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("InvalidAccessKeyId");
        }
    }

    @Test
    public void testAwsV4SignatureBadCredential() throws Exception {
        client.close();
        client = buildClient(AwsBasicCredentials.create(
                awsCreds.accessKeyId(), "bad-secret-key"));

        try {
            putBlob(containerName, "foo", BYTE_SOURCE);
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("SignatureDoesNotMatch");
        }
    }

    @Test
    public void testAwsV4UrlSigning() throws Exception {
        String blobName = "foo";
        putBlob(containerName, blobName, BYTE_SOURCE);

        URI url;
        try (S3Presigner presigner = buildPresigner()) {
            PresignedGetObjectRequest presigned = presigner.presignGetObject(
                    GetObjectPresignRequest.builder()
                            .signatureDuration(Duration.ofHours(1))
                            .getObjectRequest(b -> b.bucket(containerName)
                                    .key(blobName))
                            .build());
            url = presigned.url().toURI();
        }

        try (InputStream actual = url.toURL().openStream();
                InputStream expected = BYTE_SOURCE.openStream()) {
            assertThat(actual).hasSameContentAs(expected);
        }
    }

    /**
     * A PUT body is the object whatever Content-Type says of it: a form
     * content type is only metadata, not a cue to parse the body as a form,
     * which consumed it before the object could be written.
     */
    @Test
    public void testAwsV4UrlSigningPutFormContentType() throws Exception {
        String blobName = "foo";
        URI url;
        try (S3Presigner presigner = buildPresigner()) {
            url = presigner.presignPutObject(PutObjectPresignRequest.builder()
                    .signatureDuration(Duration.ofHours(1))
                    .putObjectRequest(b -> b.bucket(containerName)
                            .key(blobName))
                    .build()).url().toURI();
        }

        assertThat(putFormEncoded(url, BYTE_SOURCE.read())).isEqualTo(200);

        var response = client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(blobName));
        assertThat(response.asByteArray()).isEqualTo(BYTE_SOURCE.read());
        if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            assertThat(response.response().contentType())
                    .isEqualTo("application/x-www-form-urlencoded");
        }
    }

    /** And the same of a part. */
    @Test
    public void testAwsV4UrlSigningUploadPartFormContentType()
            throws Exception {
        String blobName = "foo";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(blobName)).uploadId();
        URI url;
        try (S3Presigner presigner = buildPresigner()) {
            url = presigner.presignUploadPart(UploadPartPresignRequest.builder()
                    .signatureDuration(Duration.ofHours(1))
                    .uploadPartRequest(b -> b.bucket(containerName)
                            .key(blobName).uploadId(uploadId).partNumber(1))
                    .build()).url().toURI();
        }

        assertThat(putFormEncoded(url, BYTE_SOURCE.read())).isEqualTo(200);

        var parts = client.listParts(b -> b.bucket(containerName)
                .key(blobName).uploadId(uploadId)).parts();
        assertThat(parts).hasSize(1);
        assertThat(parts.get(0).size()).isEqualTo(BYTE_SOURCE.size());
        client.abortMultipartUpload(b -> b.bucket(containerName)
                .key(blobName).uploadId(uploadId));
    }

    /** PUTs {@code content} to {@code url} labelled as a form. */
    private static int putFormEncoded(URI url, byte[] content)
            throws Exception {
        var connection = (HttpURLConnection) url.toURL().openConnection();
        try {
            connection.setRequestMethod("PUT");
            connection.setDoOutput(true);
            connection.setFixedLengthStreamingMode((long) content.length);
            connection.setRequestProperty("Content-Type",
                    "application/x-www-form-urlencoded");
            try (OutputStream os = connection.getOutputStream()) {
                os.write(content);
            }
            return connection.getResponseCode();
        } finally {
            connection.disconnect();
        }
    }

    // CRC64_NVME is absent because the SDK cannot compute it without the
    // optional aws-crt module; testPutObjectChecksumCrc64Nvme covers the
    // precomputed-header path instead.
    @ParameterizedTest
    @EnumSource(value = ChecksumAlgorithm.class,
            names = {"CRC32", "CRC32_C", "SHA1", "SHA256"})
    public void testPutObjectWithChecksumAlgorithm(ChecksumAlgorithm algorithm)
            throws Exception {
        var key = "testPutObjectChecksum-" + algorithm.toString();
        var byteSource = TestUtils.randomByteSource().slice(0, 1024);
        client.putObject(b -> b.bucket(containerName).key(key)
                        .checksumAlgorithm(algorithm),
                RequestBody.fromBytes(byteSource.read()));
    }

    @Test
    public void testPutObjectWithChecksumHeader() throws Exception {
        var key = "testPutObjectChecksumHeader";
        var byteSource = TestUtils.randomByteSource().slice(0, 1024);
        var content = byteSource.read();
        var crc32 = new CRC32();
        crc32.update(content);
        var checksum = Base64.getEncoder().encodeToString(
                ByteBuffer.allocate(4).putInt((int) crc32.getValue()).array());

        client.putObject(b -> b.bucket(containerName).key(key)
                        .checksumCRC32(checksum),
                RequestBody.fromBytes(content));

        try (InputStream actual = client.getObject(
                b -> b.bucket(containerName).key(key));
                InputStream expected = byteSource.openStream()) {
            assertThat(actual).hasSameContentAs(expected);
        }
    }

    @Test
    public void testPutObjectWithInvalidChecksumHeader() throws Exception {
        // A precomputed-checksum mismatch is detected mid-stream while the
        // body is forwarded to the backend, so every store must keep nothing
        // of a body whose read fails.
        var key = "testPutObjectInvalidChecksumHeader";
        var content = TestUtils.randomByteSource().slice(0, 1024).read();
        var crc32 = new CRC32();
        crc32.update(content);
        // Corrupt the real checksum so it cannot match the body.
        var checksum = Base64.getEncoder().encodeToString(ByteBuffer.allocate(4)
                .putInt((int) crc32.getValue() ^ 1).array());

        try {
            client.putObject(b -> b.bucket(containerName).key(key)
                            .checksumCRC32(checksum),
                    RequestBody.fromBytes(content));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo("BadDigest");
        }

        // The rejected upload must not be committed.
        try {
            client.getObject(b -> b.bucket(containerName).key(key));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }
    }

    @Test
    public void testPutObjectChecksumEchoAndHeadObject() throws Exception {
        var key = "testPutObjectChecksumEcho";
        var content = TestUtils.randomByteSource().slice(0, 1024).read();
        var checksum = Base64.getEncoder().encodeToString(
                Hashing.sha256().hashBytes(content).asBytes());

        PutObjectResponse putResponse = client.putObject(
                b -> b.bucket(containerName).key(key).checksumSHA256(checksum),
                RequestBody.fromBytes(content));
        assertThat(putResponse.checksumSHA256()).isEqualTo(checksum);

        // without x-amz-checksum-mode: ENABLED the checksum stays hidden
        HeadObjectResponse headResponse = client.headObject(
                b -> b.bucket(containerName).key(key));
        assertThat(headResponse.checksumSHA256()).isNull();

        headResponse = client.headObject(b -> b.bucket(containerName).key(key)
                .checksumMode(ChecksumMode.ENABLED));
        if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            assertThat(headResponse.checksumSHA256()).isEqualTo(checksum);
        }
        // the reserved persistence key must not leak as user metadata
        assertThat(headResponse.metadata()).isEmpty();
    }

    /**
     * SHA-512 and MD5 are flexible checksums like the others: verified on
     * the write, echoed by it, and kept for a read that asks.  Verified
     * against AWS, which also refuses a value that does not describe the
     * body with BadDigest.
     */
    @Test
    public void testPutObjectChecksumSha512AndMd5() throws Exception {
        var key = "testPutObjectChecksumSha512AndMd5";
        var content = TestUtils.randomByteSource().slice(0, 1024).read();
        var sha512 = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-512").digest(content));
        var md5 = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("MD5").digest(content));

        PutObjectResponse putResponse;
        try {
            putResponse = client.putObject(
                    b -> b.bucket(containerName).key(key)
                            .checksumSHA512(sha512),
                    RequestBody.fromBytes(content));
        } catch (S3Exception e) {
            // An emulator behind aws-s3 that predates these algorithms
            // refuses the header, and has nothing to get wrong here.
            assumeTrue(e.statusCode() != 501);
            throw e;
        }
        assertThat(putResponse.checksumSHA512()).isEqualTo(sha512);
        HeadObjectResponse headResponse = client.headObject(
                b -> b.bucket(containerName).key(key));
        assertThat(headResponse.checksumSHA512()).isNull();
        headResponse = client.headObject(b -> b.bucket(containerName).key(key)
                .checksumMode(ChecksumMode.ENABLED));
        if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            assertThat(headResponse.checksumSHA512()).isEqualTo(sha512);
        }

        putResponse = client.putObject(
                b -> b.bucket(containerName).key(key).checksumMD5(md5),
                RequestBody.fromBytes(content));
        assertThat(putResponse.checksumMD5()).isEqualTo(md5);
        headResponse = client.headObject(b -> b.bucket(containerName).key(key)
                .checksumMode(ChecksumMode.ENABLED));
        if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            assertThat(headResponse.checksumMD5()).isEqualTo(md5);
            // the earlier algorithm went with the object it described
            assertThat(headResponse.checksumSHA512()).isNull();
        }

        // a digest of the right length that does not describe the body
        var wrongSha512 = Base64.getEncoder().encodeToString(new byte[64]);
        var wrongMd5 = Base64.getEncoder().encodeToString(new byte[16]);
        assertThatThrownBy(() -> client.putObject(
                b -> b.bucket(containerName).key(key)
                        .checksumSHA512(wrongSha512),
                RequestBody.fromBytes(content)))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(((S3Exception) thrown)
                        .awsErrorDetails().errorCode())
                        .isEqualTo("BadDigest"));
        assertThatThrownBy(() -> client.putObject(
                b -> b.bucket(containerName).key(key).checksumMD5(wrongMd5),
                RequestBody.fromBytes(content)))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(((S3Exception) thrown)
                        .awsErrorDetails().errorCode())
                        .isEqualTo("BadDigest"));
    }

    @Test
    public void testGetObjectRangeOmitsChecksum() throws Exception {
        var key = "testGetObjectRangeChecksum";
        var content = TestUtils.randomByteSource().slice(0, 1024).read();
        var checksum = Base64.getEncoder().encodeToString(
                Hashing.sha256().hashBytes(content).asBytes());

        client.putObject(
                b -> b.bucket(containerName).key(key).checksumSHA256(checksum),
                RequestBody.fromBytes(content));

        // a whole-object GET describes every byte returned
        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(key)
                        .checksumMode(ChecksumMode.ENABLED))) {
            object.transferTo(OutputStream.nullOutputStream());
            if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
                assertThat(object.response().checksumSHA256()).isEqualTo(
                        checksum);
            }
        }

        // a ranged GET does not, so S3 omits the checksum entirely rather
        // than return one the partial body cannot satisfy
        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(key)
                        .range("bytes=4-7")
                        .checksumMode(ChecksumMode.ENABLED))) {
            assertThat(object.readAllBytes()).isEqualTo(
                    Arrays.copyOfRange(content, 4, 8));
            assertThat(object.response().checksumSHA256()).isNull();
            assertThat(object.response().checksumType()).isNull();
        }
    }

    @Test
    public void testPutObjectChecksumCrc64Nvme() throws Exception {
        var key = "testPutObjectChecksumCrc64Nvme";
        var content = new byte[1024];
        Arrays.fill(content, (byte) 'A');
        // CRC-64/NVME of 1024 'A' bytes, big-endian and base64 encoded
        var checksum = "Qeh8oXvGiSo=";

        PutObjectResponse putResponse = client.putObject(
                b -> b.bucket(containerName).key(key)
                        .checksumCRC64NVME(checksum),
                RequestBody.fromBytes(content));
        assertThat(putResponse.checksumCRC64NVME()).isEqualTo(checksum);

        HeadObjectResponse headResponse = client.headObject(
                b -> b.bucket(containerName).key(key));
        assertThat(headResponse.checksumCRC64NVME()).isNull();

        headResponse = client.headObject(b -> b.bucket(containerName).key(key)
                .checksumMode(ChecksumMode.ENABLED));
        if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            assertThat(headResponse.checksumCRC64NVME()).isEqualTo(checksum);
        }

        // a digest that does not describe the body is rejected
        try {
            client.putObject(b -> b.bucket(containerName).key(key)
                            .checksumCRC64NVME("AAAAAAAAAAA="),
                    RequestBody.fromBytes(content));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo("BadDigest");
        }
    }

    @Test
    public void testPutObjectMalformedChecksumHeader() throws Exception {
        var key = "testPutObjectMalformedChecksum";
        var content = TestUtils.randomByteSource().slice(0, 1024).read();
        // a digest that cannot be decoded is BadDigest, like one that
        // decodes but does not match the body
        for (var value : List.of("bad", Base64.getEncoder().encodeToString(
                new byte[] {1, 2, 3}))) {
            try {
                client.putObject(b -> b.bucket(containerName).key(key)
                                .checksumSHA256(value),
                        RequestBody.fromBytes(content));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).as(value).isEqualTo(400);
                assertThat(e.awsErrorDetails().errorCode()).as(value)
                        .isEqualTo("BadDigest");
            }
        }
    }

    @Test
    public void testMultipartUploadChecksum() throws Exception {
        var key = "testMultipartUploadChecksum";
        var content = TestUtils.randomByteSource().slice(0, 1024).read();
        var partChecksum = Base64.getEncoder().encodeToString(
                Hashing.sha256().hashBytes(content).asBytes());
        var compositeChecksum = Base64.getEncoder().encodeToString(
                Hashing.sha256().hashBytes(
                        Base64.getDecoder().decode(partChecksum)).asBytes()) +
                "-1";

        CreateMultipartUploadResponse createResponse =
                client.createMultipartUpload(b -> b.bucket(containerName)
                        .key(key)
                        .checksumAlgorithm(ChecksumAlgorithm.SHA256));
        assertThat(createResponse.checksumAlgorithm()).isEqualTo(
                ChecksumAlgorithm.SHA256);
        String uploadId = createResponse.uploadId();

        UploadPartResponse partResponse = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(1)
                        .checksumSHA256(partChecksum),
                RequestBody.fromBytes(content));
        assertThat(partResponse.checksumSHA256()).isEqualTo(partChecksum);

        CompleteMultipartUploadResponse completeResponse =
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .multipartUpload(CompletedMultipartUpload.builder()
                                .parts(CompletedPart.builder()
                                        .partNumber(1)
                                        .eTag(partResponse.eTag())
                                        .checksumSHA256(partChecksum)
                                        .build())
                                .build()));
        assertThat(completeResponse.checksumSHA256()).isEqualTo(
                compositeChecksum);

        // only the stores that read their parts back persist the composite
        // for later HeadObject requests
        if (blobStore.readsMultipartParts() &&
                !Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            HeadObjectResponse headResponse = client.headObject(
                    b -> b.bucket(containerName).key(key)
                            .checksumMode(ChecksumMode.ENABLED));
            assertThat(headResponse.checksumSHA256()).isEqualTo(
                    compositeChecksum);
        }
    }

    @Test
    public void testMultipartUploadFullObjectChecksum() throws Exception {
        // A full-object checksum describes the assembled object, so it is
        // the CRC the same bytes would have hashed to in one PutObject --
        // and unlike a composite it carries no "-<partCount>" suffix.
        assumeTrue(blobStore.readsMultipartParts());
        // the full-object marker rides on the stub, whose metadata must
        // survive until completion
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        var key = "testMultipartUploadFullObjectChecksum";
        var part1 = TestUtils.randomByteSource().slice(0, 5 * 1024 * 1024)
                .read();
        var part2 = TestUtils.randomByteSource()
                .slice(5 * 1024 * 1024, 1024).read();
        var whole = new byte[part1.length + part2.length];
        System.arraycopy(part1, 0, whole, 0, part1.length);
        System.arraycopy(part2, 0, whole, part1.length, part2.length);

        // Guava holds a CRC little-endian; AWS encodes it big-endian
        var part1Checksum = crc32cWireForm(part1);
        var part2Checksum = crc32cWireForm(part2);
        var wholeChecksum = crc32cWireForm(whole);

        CreateMultipartUploadResponse createResponse =
                client.createMultipartUpload(b -> b.bucket(containerName)
                        .key(key)
                        .checksumAlgorithm(ChecksumAlgorithm.CRC32_C)
                        .checksumType(ChecksumType.FULL_OBJECT));
        assertThat(createResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        String uploadId = createResponse.uploadId();

        UploadPartResponse partResponse1 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(1).checksumCRC32C(part1Checksum),
                RequestBody.fromBytes(part1));
        UploadPartResponse partResponse2 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(2).checksumCRC32C(part2Checksum),
                RequestBody.fromBytes(part2));

        CompleteMultipartUploadResponse completeResponse =
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .multipartUpload(CompletedMultipartUpload.builder()
                                .parts(
                                        CompletedPart.builder().partNumber(1)
                                                .eTag(partResponse1.eTag())
                                                .checksumCRC32C(part1Checksum)
                                                .build(),
                                        CompletedPart.builder().partNumber(2)
                                                .eTag(partResponse2.eTag())
                                                .checksumCRC32C(part2Checksum)
                                                .build())
                                .build()));
        assertThat(completeResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(completeResponse.checksumCRC32C()).isEqualTo(wholeChecksum);

        HeadObjectResponse headResponse = client.headObject(
                b -> b.bucket(containerName).key(key)
                        .checksumMode(ChecksumMode.ENABLED));
        assertThat(headResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(headResponse.checksumCRC32C()).isEqualTo(wholeChecksum);

        // GetObjectAttributes reports it without asking for checksum mode
        GetObjectAttributesResponse attributesResponse =
                client.getObjectAttributes(b -> b.bucket(containerName)
                        .key(key)
                        .objectAttributes(ObjectAttributes.CHECKSUM));
        assertThat(attributesResponse.checksum().checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(attributesResponse.checksum().checksumCRC32C()).isEqualTo(
                wholeChecksum);
    }

    /**
     * The x-amz-checksum-* header of a completion states the finished
     * object's checksum.  Where S3Proxy can hold the object to it -- the
     * stores whose parts it reads back, and aws-s3, which judges it itself --
     * the truth completes and anything else is refused.  A store that keeps
     * no part checksums and cannot show S3Proxy its parts would only compare
     * it with the request's own XML, so it refuses the header instead.
     */
    @Test
    public void testMultipartUploadObjectChecksumHeader() throws Exception {
        var key = "testMultipartUploadObjectChecksumHeader";
        var content = "multipart object checksum header"
                .getBytes(StandardCharsets.UTF_8);
        byte[] partDigest = Hashing.sha256().hashBytes(content).asBytes();
        String partChecksum = Base64.getEncoder().encodeToString(partDigest);
        String objectChecksum = Base64.getEncoder().encodeToString(
                Hashing.sha256().hashBytes(partDigest).asBytes()) + "-1";
        String otherChecksum = Base64.getEncoder().encodeToString(
                Hashing.sha256().hashBytes(new byte[32]).asBytes()) + "-1";

        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)
                .checksumAlgorithm(ChecksumAlgorithm.SHA256)).uploadId();
        UploadPartResponse part = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(1).checksumSHA256(partChecksum),
                RequestBody.fromBytes(content));
        var parts = CompletedMultipartUpload.builder()
                .parts(CompletedPart.builder().partNumber(1)
                        .eTag(part.eTag()).checksumSHA256(partChecksum)
                        .build())
                .build();

        boolean verifies = blobStore.readsMultipartParts() ||
                blobStoreType.equals("aws-s3");
        if (!verifies) {
            try {
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .checksumSHA256(objectChecksum)
                        .multipartUpload(parts));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(501);
                assertThat(e.awsErrorDetails().errorCode())
                        .isEqualTo("NotImplemented");
            }
            // without the header the upload completes as before
            client.completeMultipartUpload(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId)
                    .multipartUpload(parts));
            return;
        }

        try {
            client.completeMultipartUpload(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId)
                    .checksumSHA256(otherChecksum)
                    .multipartUpload(parts));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
        }

        CompleteMultipartUploadResponse response =
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .checksumSHA256(objectChecksum)
                        .multipartUpload(parts));
        assertThat(response.checksumSHA256()).isEqualTo(objectChecksum);
    }

    @Test
    public void testMultipartUploadFullObjectChecksumWithoutPartChecksums()
            throws Exception {
        // S3 does not ask a full-object completion for the parts' checksums,
        // so the value asserted for the object has to be held against the
        // parts' content when the request names none -- not go uncompared.
        assumeTrue(blobStore.readsMultipartParts());
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        var key = "testMultipartUploadFullObjectChecksumWithoutPartChecksums";
        var part1 = TestUtils.randomByteSource().slice(0, 5 * 1024 * 1024)
                .read();
        var part2 = TestUtils.randomByteSource()
                .slice(5 * 1024 * 1024, 1024).read();
        var whole = new byte[part1.length + part2.length];
        System.arraycopy(part1, 0, whole, 0, part1.length);
        System.arraycopy(part2, 0, whole, part1.length, part2.length);
        var wholeChecksum = crc32cWireForm(whole);

        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)
                .checksumAlgorithm(ChecksumAlgorithm.CRC32_C)
                .checksumType(ChecksumType.FULL_OBJECT)).uploadId();
        UploadPartResponse partResponse1 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(1),
                RequestBody.fromBytes(part1));
        UploadPartResponse partResponse2 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(2),
                RequestBody.fromBytes(part2));
        var parts = CompletedMultipartUpload.builder()
                .parts(
                        CompletedPart.builder().partNumber(1)
                                .eTag(partResponse1.eTag()).build(),
                        CompletedPart.builder().partNumber(2)
                                .eTag(partResponse2.eTag()).build())
                .build();

        try {
            client.completeMultipartUpload(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId)
                    .checksumType(ChecksumType.FULL_OBJECT)
                    .checksumCRC32C(crc32cWireForm(part1))
                    .multipartUpload(parts));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "BadDigest");
        }

        CompleteMultipartUploadResponse completeResponse =
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .checksumType(ChecksumType.FULL_OBJECT)
                        .checksumCRC32C(wholeChecksum)
                        .multipartUpload(parts));
        assertThat(completeResponse.checksumCRC32C()).isEqualTo(wholeChecksum);

        HeadObjectResponse headResponse = client.headObject(
                b -> b.bucket(containerName).key(key)
                        .checksumMode(ChecksumMode.ENABLED));
        assertThat(headResponse.checksumCRC32C()).isEqualTo(wholeChecksum);
    }

    private static String crc32cWireForm(byte[] content) {
        return Base64.getEncoder().encodeToString(ByteBuffer.allocate(
                Integer.BYTES).putInt(
                        Hashing.crc32c().hashBytes(content).asInt()).array());
    }

    @Test
    public void testMultipartUploadFullObjectRejectsSha() throws Exception {
        // no combination exists for a cryptographic hash, so S3 allows a
        // full-object checksum only for the CRCs
        try {
            client.createMultipartUpload(b -> b.bucket(containerName)
                    .key("testMultipartUploadFullObjectRejectsSha")
                    .checksumAlgorithm(ChecksumAlgorithm.SHA256)
                    .checksumType(ChecksumType.FULL_OBJECT));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "InvalidRequest");
        }
    }

    /**
     * CRC64NVME has no composite form: S3 defaults its uploads to
     * FULL_OBJECT and refuses COMPOSITE, and a completion that names no
     * object checksum still answers the checksum of the whole object.
     */
    @Test
    public void testMultipartUploadCrc64NvmeIsFullObject() throws Exception {
        var key = "testMultipartUploadCrc64NvmeIsFullObject";
        try {
            client.createMultipartUpload(b -> b.bucket(containerName)
                    .key(key)
                    .checksumAlgorithm(ChecksumAlgorithm.CRC64_NVME)
                    .checksumType(ChecksumType.COMPOSITE));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "InvalidRequest");
        }

        var part1 = TestUtils.randomByteSource().slice(0, 5 * 1024 * 1024)
                .read();
        var part2 = TestUtils.randomByteSource()
                .slice(5 * 1024 * 1024, 1024).read();
        var whole = new byte[part1.length + part2.length];
        System.arraycopy(part1, 0, whole, 0, part1.length);
        System.arraycopy(part2, 0, whole, part1.length, part2.length);
        var part1Checksum = crc64NvmeWireForm(part1);
        var part2Checksum = crc64NvmeWireForm(part2);
        var wholeChecksum = crc64NvmeWireForm(whole);

        CreateMultipartUploadResponse createResponse =
                client.createMultipartUpload(b -> b.bucket(containerName)
                        .key(key)
                        .checksumAlgorithm(ChecksumAlgorithm.CRC64_NVME));
        assertThat(createResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        String uploadId = createResponse.uploadId();

        UploadPartResponse partResponse1 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(1).checksumCRC64NVME(part1Checksum),
                RequestBody.fromBytes(part1));
        UploadPartResponse partResponse2 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(2).checksumCRC64NVME(part2Checksum),
                RequestBody.fromBytes(part2));

        // S3 lists the upload's algorithm and type, and each part's checksum
        if (listsPartChecksums()) {
            ListPartsResponse listParts = client.listParts(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId));
            assertThat(listParts.checksumAlgorithm()).isEqualTo(
                    ChecksumAlgorithm.CRC64_NVME);
            assertThat(listParts.checksumType()).isEqualTo(
                    ChecksumType.FULL_OBJECT);
            assertThat(listParts.parts()).extracting(
                    Part::checksumCRC64NVME).containsExactly(
                            part1Checksum, part2Checksum);
        }

        CompleteMultipartUploadResponse completeResponse =
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .multipartUpload(CompletedMultipartUpload.builder()
                                .parts(
                                        CompletedPart.builder().partNumber(1)
                                                .eTag(partResponse1.eTag())
                                                .checksumCRC64NVME(
                                                        part1Checksum)
                                                .build(),
                                        CompletedPart.builder().partNumber(2)
                                                .eTag(partResponse2.eTag())
                                                .checksumCRC64NVME(
                                                        part2Checksum)
                                                .build())
                                .build()));
        assertThat(completeResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(completeResponse.checksumCRC64NVME()).isEqualTo(
                wholeChecksum);

        // kept by the stores whose parts S3Proxy reads back, and by those
        // that make it from the part checksums they recorded
        if ((blobStore.readsMultipartParts() ||
                blobStore.judgesCompletionChecksum()) &&
                !Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            HeadObjectResponse headResponse = client.headObject(
                    b -> b.bucket(containerName).key(key)
                            .checksumMode(ChecksumMode.ENABLED));
            assertThat(headResponse.checksumType()).isEqualTo(
                    ChecksumType.FULL_OBJECT);
            assertThat(headResponse.checksumCRC64NVME()).isEqualTo(
                    wholeChecksum);
        }
    }

    /**
     * The completion aws s3 cp makes: each part sent its CRC64NVME as a
     * header, and the completion names none of them, only, when asked to,
     * the checksum of the whole object, which is held to the parts.
     */
    @Test
    public void testMultipartUploadCrc64NvmeObjectChecksumOnly()
            throws Exception {
        assumeTrue(blobStore.readsMultipartParts() ||
                blobStore.judgesCompletionChecksum());
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        var key = "testMultipartUploadCrc64NvmeObjectChecksumOnly";
        var part1 = TestUtils.randomByteSource().slice(0, 5 * 1024 * 1024)
                .read();
        var part2 = TestUtils.randomByteSource()
                .slice(5 * 1024 * 1024, 1024).read();
        var whole = new byte[part1.length + part2.length];
        System.arraycopy(part1, 0, whole, 0, part1.length);
        System.arraycopy(part2, 0, whole, part1.length, part2.length);
        var wholeChecksum = crc64NvmeWireForm(whole);

        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)
                .checksumAlgorithm(ChecksumAlgorithm.CRC64_NVME)).uploadId();
        UploadPartResponse partResponse1 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(1)
                        .checksumCRC64NVME(crc64NvmeWireForm(part1)),
                RequestBody.fromBytes(part1));
        UploadPartResponse partResponse2 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(2)
                        .checksumCRC64NVME(crc64NvmeWireForm(part2)),
                RequestBody.fromBytes(part2));
        var parts = CompletedMultipartUpload.builder()
                .parts(
                        CompletedPart.builder().partNumber(1)
                                .eTag(partResponse1.eTag()).build(),
                        CompletedPart.builder().partNumber(2)
                                .eTag(partResponse2.eTag()).build())
                .build();

        try {
            client.completeMultipartUpload(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId)
                    .checksumType(ChecksumType.FULL_OBJECT)
                    .checksumCRC64NVME(crc64NvmeWireForm(part1))
                    .multipartUpload(parts));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "BadDigest");
        }

        CompleteMultipartUploadResponse completeResponse =
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .checksumType(ChecksumType.FULL_OBJECT)
                        .checksumCRC64NVME(wholeChecksum)
                        .multipartUpload(parts));
        assertThat(completeResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(completeResponse.checksumCRC64NVME()).isEqualTo(
                wholeChecksum);

        HeadObjectResponse headResponse = client.headObject(
                b -> b.bucket(containerName).key(key)
                        .checksumMode(ChecksumMode.ENABLED));
        assertThat(headResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(headResponse.checksumCRC64NVME()).isEqualTo(wholeChecksum);
    }

    /**
     * Nor need the completion state that one: S3 computes a full-object
     * checksum by the algorithm the upload was created with, as measured,
     * and aws s3 cp completes this way unless told otherwise.
     */
    @Test
    public void testMultipartUploadChecksumNotNamedAtCompletion()
            throws Exception {
        assumeTrue(blobStore.readsMultipartParts() ||
                blobStore.judgesCompletionChecksum());
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        var part1 = TestUtils.randomByteSource().slice(0, 5 * 1024 * 1024)
                .read();
        var part2 = TestUtils.randomByteSource()
                .slice(5 * 1024 * 1024, 1024).read();
        var whole = new byte[part1.length + part2.length];
        System.arraycopy(part1, 0, whole, 0, part1.length);
        System.arraycopy(part2, 0, whole, part1.length, part2.length);

        var key = "testMultipartUploadChecksumNotNamedAtCompletion";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)
                .checksumAlgorithm(ChecksumAlgorithm.CRC64_NVME)).uploadId();
        UploadPartResponse partResponse1 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(1)
                        .checksumCRC64NVME(crc64NvmeWireForm(part1)),
                RequestBody.fromBytes(part1));
        UploadPartResponse partResponse2 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(2)
                        .checksumCRC64NVME(crc64NvmeWireForm(part2)),
                RequestBody.fromBytes(part2));

        CompleteMultipartUploadResponse completeResponse =
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .multipartUpload(m -> m.parts(
                                CompletedPart.builder().partNumber(1)
                                        .eTag(partResponse1.eTag()).build(),
                                CompletedPart.builder().partNumber(2)
                                        .eTag(partResponse2.eTag())
                                        .build())));
        assertThat(completeResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(completeResponse.checksumCRC64NVME()).isEqualTo(
                crc64NvmeWireForm(whole));

        HeadObjectResponse headResponse = client.headObject(
                b -> b.bucket(containerName).key(key)
                        .checksumMode(ChecksumMode.ENABLED));
        assertThat(headResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(headResponse.checksumCRC64NVME()).isEqualTo(
                crc64NvmeWireForm(whole));
    }

    /**
     * The SDK computes a part's CRC as it sends the part and sends it as an
     * aws-chunked trailer, which arrives after the part.  The object's
     * checksum is still made from the parts' and kept.
     */
    @Test
    public void testMultipartUploadTrailerChecksumIsKept() throws Exception {
        assumeTrue(blobStore.readsMultipartParts() ||
                blobStore.judgesCompletionChecksum());
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        var key = "testMultipartUploadTrailerChecksumIsKept";
        var part1 = TestUtils.randomByteSource().slice(0, 5 * 1024 * 1024)
                .read();
        var part2 = TestUtils.randomByteSource()
                .slice(5 * 1024 * 1024, 1024).read();
        var whole = new byte[part1.length + part2.length];
        System.arraycopy(part1, 0, whole, 0, part1.length);
        System.arraycopy(part2, 0, whole, part1.length, part2.length);
        var wholeChecksum = crc32cWireForm(whole);

        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)
                .checksumAlgorithm(ChecksumAlgorithm.CRC32_C)
                .checksumType(ChecksumType.FULL_OBJECT)).uploadId();
        UploadPartResponse partResponse1 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(1)
                        .checksumAlgorithm(ChecksumAlgorithm.CRC32_C),
                RequestBody.fromBytes(part1));
        UploadPartResponse partResponse2 = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(2)
                        .checksumAlgorithm(ChecksumAlgorithm.CRC32_C),
                RequestBody.fromBytes(part2));
        assertThat(partResponse1.checksumCRC32C()).isEqualTo(
                crc32cWireForm(part1));

        if (listsPartChecksums()) {
            ListPartsResponse listParts = client.listParts(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId));
            assertThat(listParts.checksumAlgorithm()).isEqualTo(
                    ChecksumAlgorithm.CRC32_C);
            assertThat(listParts.checksumType()).isEqualTo(
                    ChecksumType.FULL_OBJECT);
            assertThat(listParts.parts()).extracting(Part::checksumCRC32C)
                    .containsExactly(crc32cWireForm(part1),
                            crc32cWireForm(part2));
        }

        CompleteMultipartUploadResponse completeResponse =
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .multipartUpload(CompletedMultipartUpload.builder()
                                .parts(
                                        CompletedPart.builder().partNumber(1)
                                                .eTag(partResponse1.eTag())
                                                .checksumCRC32C(partResponse1
                                                        .checksumCRC32C())
                                                .build(),
                                        CompletedPart.builder().partNumber(2)
                                                .eTag(partResponse2.eTag())
                                                .checksumCRC32C(partResponse2
                                                        .checksumCRC32C())
                                                .build())
                                .build()));
        assertThat(completeResponse.checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        assertThat(completeResponse.checksumCRC32C()).isEqualTo(wholeChecksum);

        HeadObjectResponse headResponse = client.headObject(
                b -> b.bucket(containerName).key(key)
                        .checksumMode(ChecksumMode.ENABLED));
        assertThat(headResponse.checksumCRC32C()).isEqualTo(wholeChecksum);
    }

    /**
     * Whether ListParts reports the checksum each part was uploaded with.
     * The stores that keep or read back the parts' checksums do, except
     * behind the encrypting wrapper, which stores ciphertext the client's
     * checksums do not describe and so passes none down.
     */
    private boolean listsPartChecksums() {
        return (blobStore.readsMultipartParts() ||
                blobStore.judgesCompletionChecksum()) &&
                !Quirks.NO_PERSISTED_METADATA.contains(blobStoreType) &&
                !(blobStore instanceof EncryptedBlobStore);
    }

    /**
     * An upload created with no algorithm keeps no part checksums, even of
     * parts that sent one, and ListParts names none, as on S3.
     */
    @Test
    public void testListPartsWithoutAlgorithmListsNoChecksums()
            throws Exception {
        var key = "testListPartsWithoutAlgorithmListsNoChecksums";
        var content = TestUtils.randomByteSource().slice(0, 1024).read();
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)).uploadId();
        try {
            client.uploadPart(b -> b.bucket(containerName).key(key)
                            .uploadId(uploadId).partNumber(1)
                            .checksumCRC32C(crc32cWireForm(content)),
                    RequestBody.fromBytes(content));

            ListPartsResponse listParts = client.listParts(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId));
            assertThat(listParts.checksumAlgorithm()).isNull();
            assertThat(listParts.checksumType()).isNull();
            assertThat(listParts.parts()).hasSize(1);
            assertThat(listParts.parts().get(0).checksumCRC32C()).isNull();
        } finally {
            client.abortMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId(uploadId));
        }
    }

    private static String crc64NvmeWireForm(byte[] content) {
        var checksum = FlexChecksum.CRC64NVME.newChecksum();
        checksum.update(content, 0, content.length);
        return Base64.getEncoder().encodeToString(checksum.getChecksumBytes());
    }

    @Test
    public void testNotFoundIsNotADeleteMarker() throws Exception {
        // a versioned bucket's delete does leave a marker
        assumeTrue(!versionsEveryBucket());
        var key = "testNotADeleteMarker";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("body"));
        client.deleteObject(b -> b.bucket(containerName).key(key));

        // the 404 says the key is absent rather than shadowed by a delete
        // marker, which s3proxy never creates
        for (var operation : List.<Runnable>of(
                () -> client.headObject(b -> b.bucket(containerName).key(key)),
                () -> client.getObject(b -> b.bucket(containerName)
                        .key(key)))) {
            try {
                operation.run();
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(404);
                assertThat(e.awsErrorDetails().sdkHttpResponse()
                        .firstMatchingHeader("x-amz-delete-marker"))
                        .contains("false");
            }
        }
    }

    /**
     * Whether the backend offers a conditional delete naming an ETag:
     * aws-s3 evaluates it on the backend and the nio2 stores compare
     * against their own metadata, except sftp which persists no ETag.
     */
    private boolean supportsIfMatchDeletes() {
        return blobStoreType.equals("aws-s3") ||
                blobStoreType.equals("azureblob") ||
                blobStoreType.equals("filesystem") ||
                blobStoreType.equals("transient");
    }

    @Test
    public void testConditionalDeleteNotImplemented() throws Exception {
        assumeTrue(!supportsIfMatchDeletes());
        var key = "testConditionalDelete";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("body"));

        // a condition s3proxy cannot honor must not delete the object
        try {
            client.deleteObject(b -> b.bucket(containerName).key(key)
                    .ifMatch("\"badetag\""));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }

        try {
            client.deleteObjects(b -> b.bucket(containerName)
                    .delete(d -> d.objects(ObjectIdentifier.builder().key(key)
                            .eTag("\"badetag\"").build())));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }

        // the object survived both, and an unconditional delete still works
        client.headObject(b -> b.bucket(containerName).key(key));
        client.deleteObject(b -> b.bucket(containerName).key(key));
    }

    @Test
    public void testConditionalDelete() throws Exception {
        assumeTrue(supportsIfMatchDeletes());
        var key = "testConditionalDelete";
        String eTag = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("body")).eTag();

        // a mismatched ETag must not delete the object
        try {
            client.deleteObject(b -> b.bucket(containerName).key(key)
                    .ifMatch("\"badetag\""));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "PreconditionFailed");
        }
        client.headObject(b -> b.bucket(containerName).key(key));

        // the matching ETag deletes it
        client.deleteObject(b -> b.bucket(containerName).key(key)
                .ifMatch(eTag));
        try {
            client.headObject(b -> b.bucket(containerName).key(key));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }

        // the wildcard matches any existing object
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("body"));
        client.deleteObject(b -> b.bucket(containerName).key(key)
                .ifMatch("*"));
    }

    @Test
    public void testConditionalDeleteMissingKey() throws Exception {
        // the emulated model, which the Ceph s3-tests pin: delete stays
        // idempotent, so an absent object satisfies any condition
        assumeTrue(supportsIfMatchDeletes() &&
                Quirks.NIO2_BACKENDS.contains(blobStoreType));
        var key = "conditional-delete-missing";
        client.deleteObject(b -> b.bucket(containerName).key(key)
                .ifMatch("\"badetag\""));
        client.deleteObject(b -> b.bucket(containerName).key(key)
                .ifMatch("*"));
        client.deleteObject(b -> b.bucket(containerName).key(key)
                .ifMatchSize(9999L));
    }

    /**
     * GLACIER is kept in Azure's Archive tier, which Azure reads only after
     * rehydrating the blob.  S3 refuses a read or a copy of an object not
     * yet restored with 403 InvalidObjectState; Azure's 409 BlobArchived,
     * and the CannotVerifyCopySource a copy from URL reports it as, were a
     * 500 InternalError.
     */
    @Test
    public void testArchivedObjectIsInvalidObjectState() throws Exception {
        assumeTrue(blobStoreType.equals("azureblob"));
        var key = "archived";
        client.putObject(b -> b.bucket(containerName).key(key)
                .storageClass(StorageClass.GLACIER),
                RequestBody.fromString("body"));

        try {
            var unused = client.getObjectAsBytes(
                    b -> b.bucket(containerName).key(key));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(403);
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("InvalidObjectState");
        }
        try {
            client.copyObject(b -> b.sourceBucket(containerName)
                    .sourceKey(key).destinationBucket(containerName)
                    .destinationKey(key + "-copy"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(403);
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("InvalidObjectState");
        }
    }

    /**
     * Azure conditions a delete on the ETag alone, so the size and time
     * forms are refused rather than answered against a read of the object
     * that anything could overtake.
     */
    @Test
    public void testConditionalDeleteETagOnly() throws Exception {
        assumeTrue(blobStoreType.equals("azureblob"));
        var key = "conditional-delete-etag-only";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("body"));

        try {
            client.deleteObject(b -> b.bucket(containerName).key(key)
                    .ifMatchSize(4L));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }
        try {
            client.deleteObject(b -> b.bucket(containerName).key(key)
                    .ifMatchLastModifiedTime(Instant.EPOCH));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }

        // neither refusal touched the object
        client.headObject(b -> b.bucket(containerName).key(key));
        client.deleteObject(b -> b.bucket(containerName).key(key));

        // gone, its ETag condition is satisfied rather than failed: the
        // service answers the pair 404 and the delete stays idempotent.  On
        // a versioned bucket the key's current version is now a delete
        // marker, which an ETag condition is judged against instead.
        if (!versionsEveryBucket()) {
            client.deleteObject(b -> b.bucket(containerName).key(key)
                    .ifMatch("\"badetag\""));
            client.deleteObject(b -> b.bucket(containerName).key(key)
                    .ifMatch("*"));
        }
    }

    @Test
    public void testConditionalDeleteSize() throws Exception {
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        var key = "conditional-delete-size";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("body"));

        try {
            client.deleteObject(b -> b.bucket(containerName).key(key)
                    .ifMatchSize(9999L));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }
        client.headObject(b -> b.bucket(containerName).key(key));

        client.deleteObject(b -> b.bucket(containerName).key(key)
                .ifMatchSize(4L));
        try {
            client.headObject(b -> b.bucket(containerName).key(key));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }
    }

    @Test
    public void testConditionalDeleteLastModifiedTime() throws Exception {
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        var key = "conditional-delete-mtime";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("body"));
        Instant mtime = client.headObject(
                b -> b.bucket(containerName).key(key)).lastModified();

        try {
            client.deleteObject(b -> b.bucket(containerName).key(key)
                    .ifMatchLastModifiedTime(Instant.EPOCH));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }
        client.headObject(b -> b.bucket(containerName).key(key));

        client.deleteObject(b -> b.bucket(containerName).key(key)
                .ifMatchLastModifiedTime(mtime));
        try {
            client.headObject(b -> b.bucket(containerName).key(key));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }
    }

    @Test
    public void testMultiDeleteConditional() throws Exception {
        assumeTrue(supportsIfMatchDeletes());
        var key = "multi-delete-conditional";
        String eTag = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("body")).eTag();

        // the mismatch reports per-key and must not delete the object
        var mismatch = client.deleteObjects(b -> b.bucket(containerName)
                .delete(d -> d.objects(ObjectIdentifier.builder().key(key)
                        .eTag("\"badetag\"").build())));
        assertThat(mismatch.deleted()).isEmpty();
        assertThat(mismatch.errors()).hasSize(1);
        assertThat(mismatch.errors().get(0).key()).isEqualTo(key);
        assertThat(mismatch.errors().get(0).code()).isEqualTo(
                "PreconditionFailed");
        client.headObject(b -> b.bucket(containerName).key(key));

        // the matching ETag deletes it
        var deleted = client.deleteObjects(b -> b.bucket(containerName)
                .delete(d -> d.objects(ObjectIdentifier.builder().key(key)
                        .eTag(eTag).build())));
        assertThat(deleted.errors()).isEmpty();
        assertThat(deleted.deleted()).hasSize(1);
        assertThat(deleted.deleted().get(0).key()).isEqualTo(key);
        try {
            client.headObject(b -> b.bucket(containerName).key(key));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }
    }

    @Test
    public void testVersionIdNotImplemented() throws Exception {
        // a versioning backend resolves version ids rather than refusing them
        assumeTrue(!blobStore.supportsVersioning());
        var key = "testVersionId";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("body"));

        // naming a version s3proxy cannot resolve must not silently fall
        // through to the current object
        try {
            client.deleteObject(b -> b.bucket(containerName).key(key)
                    .versionId("someversion"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }

        try {
            client.getObject(b -> b.bucket(containerName).key(key)
                    .versionId("someversion"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }

        // the version travels in the body here, not the query string
        try {
            client.deleteObjects(b -> b.bucket(containerName)
                    .delete(d -> d.objects(ObjectIdentifier.builder().key(key)
                            .versionId("someversion").build())));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }

        // the object survived all three; "null" names it as every object in
        // an unversioned bucket carries that version, which a middleware
        // over a store that keeps versions cannot say of it
        if (blobStore.keepsVersions()) {
            try {
                client.headObject(b -> b.bucket(containerName).key(key)
                        .versionId("null"));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(501);
            }
        } else {
            client.headObject(b -> b.bucket(containerName).key(key)
                    .versionId("null"));
        }
        client.deleteObject(b -> b.bucket(containerName).key(key)
                .versionId("null"));
    }

    @Test
    public void testGetBucketVersioningUnversioned() throws Exception {
        assumeTrue(!versionsEveryBucket());
        // a store without versioning still answers: never versioned
        var response = client.getBucketVersioning(
                b -> b.bucket(containerName));
        assertThat(response.status()).isNull();
    }

    @Test
    public void testPutBucketVersioningNotImplemented() throws Exception {
        // a versioning backend accepts the configuration instead
        assumeTrue(!blobStore.supportsVersioning());
        try {
            client.putBucketVersioning(b -> b.bucket(containerName)
                    .versioningConfiguration(v -> v.status(
                            BucketVersioningStatus.ENABLED)));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }
    }

    @Test
    public void testListObjectVersionsNotImplemented() throws Exception {
        // a versioning backend serves the listing instead
        assumeTrue(!blobStore.supportsVersioning());
        try {
            client.listObjectVersions(b -> b.bucket(containerName));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }
    }

    @Test
    public void testGetBucketPolicyStatusNotImplemented() throws Exception {
        // this once fell through to ListObjects and answered 200 with an
        // object listing
        try {
            client.getBucketPolicyStatus(b -> b.bucket(containerName));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }
    }

    /**
     * Whether the backend resolves a conditional CompleteMultipartUpload.
     * GCS compose can only require that the target be absent and Swift's
     * manifest PUT honours only If-None-Match: *, so neither can answer a
     * condition naming an ETag and s3proxy refuses.
     */
    private boolean supportsConditionalComplete() {
        return !blobStoreType.equals("google-cloud-storage") &&
                !blobStoreType.equals("openstack-swift") &&
                !blobStoreType.equals("sftp");
    }

    @Test
    public void testCompleteMultipartUploadConditional() throws Exception {
        assumeTrue(supportsConditionalComplete());
        var key = "testCompleteMultipartUploadConditional";
        var content = new byte[5 * 1024 * 1024];
        Arrays.fill(content, (byte) 'A');

        // creating the object: the condition holds while the key is absent
        completeConditionally(key, content, b -> b.ifNoneMatch("*"));

        // and fails once it is there
        try {
            completeConditionally(key, content, b -> b.ifNoneMatch("*"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "PreconditionFailed");
        }

        // If-None-Match naming the ETag the object currently carries.  Read
        // it back rather than reusing an earlier completion's: only a
        // composite ETag is a function of the parts, and Azure and Swift mint
        // one of their own on every write.
        String current = currentETag(key);
        try {
            completeConditionally(key, content, b -> b.ifNoneMatch(current));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }

        // a different ETag does not match, so the write proceeds
        completeConditionally(key, content, b -> b.ifNoneMatch("\"badetag\""));

        // overwriting: If-Match against the current ETag
        String beforeOverwrite = currentETag(key);
        completeConditionally(key, content, b -> b.ifMatch(beforeOverwrite));
        try {
            completeConditionally(key, content, b -> b.ifMatch("\"badetag\""));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }

        client.deleteObject(b -> b.bucket(containerName).key(key));

        // an If-Match against a missing key is a 404, not a 412 -- there is
        // nothing for it to have matched, even for If-Match: *
        for (String ifMatch : new String[] {"*", "\"badetag\""}) {
            try {
                completeConditionally(key, content, b -> b.ifMatch(ifMatch));
                Fail.failBecauseExceptionWasNotThrown(
                        NoSuchKeyException.class);
            } catch (NoSuchKeyException nske) {
                assertThat(nske.statusCode()).isEqualTo(404);
            }
        }
    }

    /**
     * A condition on the completion says nothing about who may read the
     * object.  google-cloud-storage assembles more than one part with a
     * compose and sets the access after it, and took the presence of a
     * condition for a request to make the object public.
     */
    @Test
    public void testConditionalCompleteKeepsObjectPrivate() throws Exception {
        // Azure and Swift grant read at the container and report every blob
        // private; sftp keeps no access at all.
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String key = "conditional-complete-private";
        var content = new byte[(int) MINIMUM_MULTIPART_SIZE];
        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key(key)).uploadId();
        var completed = new ArrayList<CompletedPart>();
        for (int i = 1; i <= 2; ++i) {
            int partNumber = i;
            UploadPartResponse part = client.uploadPart(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId)
                    .partNumber(partNumber), RequestBody.fromBytes(content));
            completed.add(CompletedPart.builder().partNumber(partNumber)
                    .eTag(part.eTag()).build());
        }
        try {
            client.completeMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId(uploadId).ifNoneMatch("*")
                    .multipartUpload(CompletedMultipartUpload.builder()
                            .parts(completed).build()));
        } catch (S3Exception e) {
            // A backend that cannot complete conditionally says so, and has
            // nothing to get wrong here.
            client.abortMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId(uploadId));
            assumeTrue(e.statusCode() != 501);
            throw e;
        }

        assertThat(blobStore.getBlobAccess(containerName, key))
                .isEqualTo(ObjectCannedACL.PRIVATE);
    }

    /**
     * DELETE on a bucket with a subresource S3Proxy does not implement must
     * not be taken for DeleteBucket: deleting an intelligent-tiering
     * configuration deleted the bucket.
     */
    @Test
    public void testDeleteBucketSubresourceKeepsBucket() throws Exception {
        String bucket = containerName + "-tiering";
        client.createBucket(b -> b.bucket(bucket));
        try {
            try {
                client.deleteBucketIntelligentTieringConfiguration(b -> b
                        .bucket(bucket).id("archive"));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(501);
            }
            client.headBucket(b -> b.bucket(bucket));
        } finally {
            client.deleteBucket(b -> b.bucket(bucket));
        }
    }

    /**
     * A completion either leaves the object or says it did not.  Swift
     * refuses a manifest naming more segments than it is configured to
     * allow, 1000 by default, and the client library reports that refusal
     * as no ETag and no error: the store answered success for an object
     * that was never written.
     */
    @Test
    public void testCompleteMultipartUploadManyParts() throws Exception {
        // Only Swift limits the parts of an upload below S3's own 10,000,
        // and a thousand requests is a long test to run where it shows
        // nothing.
        assumeTrue(blobStoreType.equals("openstack-swift"));

        // Asked of the store itself: the frontend holds every part but the
        // last to S3's 5 MB minimum, and a thousand of those is 5 GB.
        String key = "complete-many-parts";
        int partCount = 1001;
        var mpu = blobStore.initiateMultipartUpload(
                software.amazon.awssdk.services.s3.model
                        .CreateMultipartUploadRequest.builder()
                        .bucket(containerName).key(key).build());
        var completed = new ArrayList<CompletedPart>();
        for (int i = 1; i <= partCount; ++i) {
            var part = blobStore.uploadMultipartPart(mpu,
                    software.amazon.awssdk.services.s3.model
                            .UploadPartRequest.builder()
                            .bucket(containerName).key(key)
                            .uploadId(mpu.id()).partNumber(i)
                            .contentLength(1L).build(),
                    new java.io.ByteArrayInputStream(new byte[] {'x'}));
            completed.add(CompletedPart.builder().partNumber(i)
                    .eTag(part.eTag()).build());
        }

        boolean succeeded;
        try {
            blobStore.completeMultipartUpload(mpu,
                    software.amazon.awssdk.services.s3.model
                            .CompleteMultipartUploadRequest.builder()
                            .bucket(containerName).key(key)
                            .uploadId(mpu.id())
                            .multipartUpload(CompletedMultipartUpload
                                    .builder().parts(completed).build())
                            .build());
            succeeded = true;
        } catch (RuntimeException re) {
            succeeded = false;
        }

        if (succeeded) {
            assertThat(client.headObject(b -> b.bucket(containerName)
                    .key(key)).contentLength()).isEqualTo(partCount);
        } else {
            // the upload is still there to retry or abort
            assertThat(client.listParts(b -> b.bucket(containerName)
                    .key(key).uploadId(mpu.id())).parts()).isNotEmpty();
            client.abortMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId(mpu.id()));
        }
    }

    private String currentETag(String key) {
        return client.headObject(
                b -> b.bucket(containerName).key(key)).eTag();
    }

    /** Upload one part and complete it, applying the caller's condition. */
    private String completeConditionally(String key, byte[] content,
            Consumer<software.amazon.awssdk.services.s3.model
                    .CompleteMultipartUploadRequest.Builder> condition) {
        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key(key)).uploadId();
        try {
            UploadPartResponse part = client.uploadPart(b -> b
                            .bucket(containerName).key(key).uploadId(uploadId)
                            .partNumber(1),
                    RequestBody.fromBytes(content));
            var parts = CompletedMultipartUpload.builder()
                    .parts(CompletedPart.builder().partNumber(1)
                            .eTag(part.eTag()).build())
                    .build();
            return client.completeMultipartUpload(b -> {
                b.bucket(containerName).key(key).uploadId(uploadId)
                        .multipartUpload(parts);
                condition.accept(b);
            }).eTag();
        } catch (RuntimeException re) {
            // A refused completion leaves the upload open, and its parts keep
            // the container from being deleted at teardown.
            client.abortMultipartUpload(b -> b.bucket(containerName).key(key)
                    .uploadId(uploadId));
            throw re;
        }
    }

    @Test
    public void testCompleteMultipartUploadRetry() throws Exception {
        // s3proxy keeps no record of a finished upload and recognizes the
        // retry by the object carrying the ETag the parts compose to, which
        // needs a backend whose ETags are the S3 composite.  Azure and GCS
        // mint their own, so a retry there is indistinguishable from an
        // unknown upload, and sftp persists no ETag at all.
        assumeTrue(!blobStoreType.equals("azureblob"));
        assumeTrue(!blobStoreType.equals("google-cloud-storage"));
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        var key = "testCompleteMultipartUploadRetry";
        var content = new byte[5 * 1024 * 1024];
        Arrays.fill(content, (byte) 'A');

        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key(key)
                        .contentType("text/plain")
                        .metadata(Map.of("kept", "yes"))).uploadId();
        UploadPartResponse part = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(1),
                RequestBody.fromBytes(content));
        var parts = CompletedMultipartUpload.builder()
                .parts(CompletedPart.builder().partNumber(1)
                        .eTag(part.eTag()).build())
                .build();

        CompleteMultipartUploadResponse first = client.completeMultipartUpload(
                b -> b.bucket(containerName).key(key).uploadId(uploadId)
                        .multipartUpload(parts));

        // completing again must repeat the result rather than fail, so a
        // client that lost the first response can retry
        CompleteMultipartUploadResponse retry = client.completeMultipartUpload(
                b -> b.bucket(containerName).key(key).uploadId(uploadId)
                        .multipartUpload(parts));
        assertThat(retry.eTag()).isEqualTo(first.eTag());
        // and must leave the object as the first completion made it
        HeadObjectResponse head = client.headObject(
                b -> b.bucket(containerName).key(key));
        assertThat(head.contentType()).isEqualTo("text/plain");
        assertThat(head.metadata()).containsEntry("kept", "yes");

        // an upload that never existed is still rejected
        try {
            client.completeMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId("does-not-exist")
                    .multipartUpload(CompletedMultipartUpload.builder()
                            .parts(CompletedPart.builder().partNumber(1)
                                    .eTag("\"d41d8cd98f00b204e9800998ecf8427e\"")
                                    .build())
                            .build()));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NoSuchUpload");
        }
    }

    @Test
    public void testCompleteMultipartUploadWithoutCreate() throws Exception {
        String key = "testCompleteMultipartUploadWithoutCreate";
        var parts = CompletedMultipartUpload.builder()
                .parts(CompletedPart.builder().partNumber(1)
                        .eTag("\"d41d8cd98f00b204e9800998ecf8427e\"").build())
                .build();

        try {
            client.completeMultipartUpload(b -> b.bucket(containerName).key(key)
                    .uploadId("does-not-exist").multipartUpload(parts));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NoSuchUpload");
        }
    }

    /** A signed header whose value is quoted and holds a run of spaces. */
    @Test
    public void testSignedHeaderWithQuotedSpaces() throws Exception {
        String key = "testSignedHeaderWithQuotedSpaces";
        client.putObject(b -> b.bucket(containerName).key(key)
                .contentDisposition("\"a  b   c\""),
                RequestBody.fromString("content"));
        // the write passing the signature check is the test; the value is
        // read back only where the store keeps it
        if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            assertThat(client.headObject(b -> b.bucket(containerName)
                    .key(key)).contentDisposition())
                    .isEqualTo("\"a  b   c\"");
        }
    }

    /**
     * If-Match settles a request that also carries If-Unmodified-Since: S3
     * serves, or copies, when the ETag matches although the date does not.
     */
    @Test
    public void testIfMatchSettlesIfUnmodifiedSince() throws Exception {
        // Azure is sent both conditions and requires both.
        assumeTrue(!blobStoreType.equals("azureblob"));
        String key = "testIfMatchSettlesIfUnmodifiedSince";
        String eTag = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("content")).eTag();
        Instant longAgo = Instant.parse("2000-01-01T00:00:00Z");

        try (var object = client.getObject(b -> b.bucket(containerName)
                .key(key).ifMatch(eTag).ifUnmodifiedSince(longAgo))) {
            assertThat(object.readAllBytes()).isEqualTo(
                    "content".getBytes(StandardCharsets.UTF_8));
        }
        client.copyObject(b -> b.sourceBucket(containerName).sourceKey(key)
                .destinationBucket(containerName)
                .destinationKey(key + "-copy")
                .copySourceIfMatch(eTag)
                .copySourceIfUnmodifiedSince(longAgo));
        // and without the If-Match the date is judged
        assertThatThrownBy(() -> client.getObject(b -> b
                .bucket(containerName).key(key).ifUnmodifiedSince(longAgo)))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(412));
    }

    /**
     * An upload in progress is no object: neither its parts nor whatever
     * the store keeps to track it appear in a listing of the bucket.
     */
    @Test
    public void testListingHidesAnUploadInProgress() throws Exception {
        String key = "testListingHidesAnUploadInProgress";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)).uploadId();
        client.uploadPart(b -> b.bucket(containerName).key(key)
                .uploadId(uploadId).partNumber(1),
                RequestBody.fromString("part"));

        for (String delimiter : new String[] {null, "/"}) {
            var listing = client.listObjectsV2(b -> b.bucket(containerName)
                    .delimiter(delimiter));
            assertThat(listing.contents()).as("delimiter %s", delimiter)
                    .isEmpty();
            assertThat(listing.commonPrefixes()).as("delimiter %s", delimiter)
                    .isEmpty();
        }

        client.abortMultipartUpload(b -> b.bucket(containerName).key(key)
                .uploadId(uploadId));
    }

    /**
     * A batch delete naming a version the key does not have removes
     * nothing: the current object is not that version.
     */
    @Test
    public void testDeleteObjectsWithAVersionTheKeyLacks() throws Exception {
        String key = "testDeleteObjectsWithAVersionTheKeyLacks";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("content"));

        try {
            var object = ObjectIdentifier.builder().key(key)
                    .versionId("3HL4kqtJlcpXroDTDmJ.rmSpXd3dIbrHY").build();
            client.deleteObjects(b -> b.bucket(containerName)
                    .delete(d -> d.objects(List.of(object))));
        } catch (S3Exception e) {
            // refusing the request whole is as good as refusing the entry
            assertThat(e.statusCode()).isBetween(400, 501);
        }

        assertThat(client.headObject(b -> b.bucket(containerName).key(key))
                .contentLength()).isEqualTo(7);
    }

    /**
     * An unfinished upload does not hold its bucket: S3 deletes a bucket
     * whose only contents are uploads in progress.
     */
    @Test
    public void testDeleteBucketWithAnUploadInProgress() throws Exception {
        // Swift and the nio2 stores keep the upload's parts where the
        // bucket's objects are, and refuse the delete.
        assumeTrue(!blobStoreType.equals("openstack-swift") &&
                !Quirks.NIO2_BACKENDS.contains(blobStoreType));
        String bucket = createRandomContainerName();
        client.createBucket(b -> b.bucket(bucket));
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(bucket).key("key")).uploadId();
        client.uploadPart(b -> b.bucket(bucket).key("key")
                .uploadId(uploadId).partNumber(1),
                RequestBody.fromString("part"));

        client.deleteBucket(b -> b.bucket(bucket));

        assertThatThrownBy(() -> client.headBucket(b -> b.bucket(bucket)))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(404));
    }

    /**
     * S3 refuses a completion whose part list is not strictly ascending:
     * a part out of order, or one named twice, is 400 InvalidPartOrder.
     * Verified against AWS for each list below.  S3Proxy sorted the list
     * and dropped duplicates, completing what S3 refuses.
     */
    @Test
    public void testCompletePartsOutOfOrder() throws Exception {
        String key = "testCompletePartsOutOfOrder";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)).uploadId();
        var parts = new ArrayList<CompletedPart>();
        for (int partNumber : new int[] {1, 2}) {
            byte[] body = new byte[partNumber == 1 ? 5 * 1024 * 1024 : 1];
            parts.add(CompletedPart.builder().partNumber(partNumber)
                    .eTag(client.uploadPart(b -> b.bucket(containerName)
                            .key(key).uploadId(uploadId)
                            .partNumber(partNumber),
                            RequestBody.fromBytes(body)).eTag())
                    .build());
        }
        CompletedPart one = parts.get(0);
        CompletedPart two = parts.get(1);
        for (List<CompletedPart> named : List.of(List.of(two, one),
                List.of(one, one), List.of(one, one, two),
                List.of(one, two, two))) {
            assertThatThrownBy(() -> client.completeMultipartUpload(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId)
                    .multipartUpload(CompletedMultipartUpload.builder()
                            .parts(named).build())))
                    .as(named.stream().map(CompletedPart::partNumber)
                            .toList().toString())
                    .isInstanceOfSatisfying(S3Exception.class, e -> {
                        assertThat(e.statusCode()).isEqualTo(400);
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("InvalidPartOrder");
                    });
        }

        client.completeMultipartUpload(b -> b.bucket(containerName)
                .key(key).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(one, two).build()));
        assertThat(client.headObject(b -> b.bucket(containerName).key(key))
                .contentLength()).isEqualTo(5 * 1024 * 1024 + 1);
    }

    /**
     * A completion naming a part number below 1 is InvalidArgument, ahead
     * of the order; one above 10,000 is only a part never uploaded,
     * InvalidPart, unless the order fails first.  Verified against AWS for
     * each list below.  S3Proxy answered InvalidPartOrder to all of them.
     */
    @Test
    public void testCompletePartNumbersOutOfRange() throws Exception {
        String key = "testCompletePartNumbersOutOfRange";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)).uploadId();
        // as large as a part not the last must be, lest [1,10001] be
        // refused EntityTooSmall before part 10001 is looked for
        String eTag = client.uploadPart(b -> b.bucket(containerName)
                .key(key).uploadId(uploadId).partNumber(1),
                RequestBody.fromBytes(new byte[5 * 1024 * 1024])).eTag();
        for (var entry : List.of(
                Map.entry(List.of(0, 1), "InvalidArgument"),
                Map.entry(List.of(1, 0), "InvalidArgument"),
                Map.entry(List.of(-1), "InvalidArgument"),
                Map.entry(List.of(1, 10_001), "InvalidPart"),
                Map.entry(List.of(10_001, 1), "InvalidPartOrder"))) {
            var named = entry.getKey().stream()
                    .map(n -> CompletedPart.builder().partNumber(n)
                            .eTag(eTag).build())
                    .toList();
            assertThatThrownBy(() -> client.completeMultipartUpload(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId)
                    .multipartUpload(CompletedMultipartUpload.builder()
                            .parts(named).build())))
                    .as(entry.getKey().toString())
                    .isInstanceOfSatisfying(S3Exception.class, e -> {
                        assertThat(e.statusCode()).isEqualTo(400);
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo(entry.getValue());
                    });
        }
        client.abortMultipartUpload(b -> b.bucket(containerName).key(key)
                .uploadId(uploadId));
    }

    /**
     * Two uploads to one key, completed one after the other.  S3 keeps
     * them apart and the second replaces the first.  Azure stages both on
     * the one blob and discards the second's parts when the first commits;
     * what this asks of it is that the second then fails as an upload or
     * a part that is not there, which a client can act on.
     */
    @Test
    public void testTwoUploadsToOneKey() throws Exception {
        String key = "testTwoUploadsToOneKey";
        var uploadIds = new ArrayList<String>();
        var parts = new ArrayList<CompletedPart>();
        for (String content : List.of("first", "second")) {
            String uploadId = client.createMultipartUpload(b -> b
                    .bucket(containerName).key(key)).uploadId();
            uploadIds.add(uploadId);
            parts.add(CompletedPart.builder().partNumber(1)
                    .eTag(client.uploadPart(b -> b.bucket(containerName)
                            .key(key).uploadId(uploadId).partNumber(1),
                            RequestBody.fromString(content)).eTag())
                    .build());
        }

        client.completeMultipartUpload(b -> b.bucket(containerName).key(key)
                .uploadId(uploadIds.get(0))
                .multipartUpload(m -> m.parts(parts.get(0))));
        try {
            client.completeMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId(uploadIds.get(1))
                    .multipartUpload(m -> m.parts(parts.get(1))));
        } catch (S3Exception e) {
            assertThat(blobStoreType).isEqualTo("azureblob");
            assertThat(e.awsErrorDetails().errorCode())
                    .isIn("NoSuchUpload", "InvalidPart");
            return;
        }
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(key)).asUtf8String()).isEqualTo("second");
    }

    /**
     * Pages of a delimited listing join up wherever they end, on a key or
     * on a common prefix, with and without a prefix to list.  Azure listed
     * nothing after a common prefix when there was one, and a versioned
     * listing passed over a common prefix that a page ended just before.
     */
    @Test
    public void testListPagesAcrossCommonPrefixes() throws Exception {
        for (String key : List.of("a-1", "a.txt", "a/1", "a/2", "aa", "ab/1",
                "ab/2", "b")) {
            client.putObject(b -> b.bucket(containerName).key(key),
                    RequestBody.empty());
        }
        for (String prefix : new String[] {null, "a"}) {
            var expected = new ArrayList<String>(
                    List.of("a-1", "a.txt", "a/", "aa", "ab/"));
            if (prefix == null) {
                expected.add("b");
            }
            for (int maxKeys = 1; maxKeys <= 6; ++maxKeys) {
                int pageKeys = maxKeys;
                var namesV1 = new ArrayList<String>();
                String marker = null;
                do {
                    String pageMarker = marker;
                    var page = client.listObjects(b -> b.bucket(containerName)
                            .prefix(prefix).delimiter("/").maxKeys(pageKeys)
                            .marker(pageMarker));
                    var names = new TreeSet<String>();
                    page.contents().forEach(object ->
                            names.add(object.key()));
                    page.commonPrefixes().forEach(group ->
                            names.add(group.prefix()));
                    namesV1.addAll(names);
                    marker = page.nextMarker();
                } while (marker != null);
                assertThat(namesV1).as("V1 prefix %s max-keys %s", prefix,
                        maxKeys).isEqualTo(expected);

                var namesV2 = new ArrayList<String>();
                for (var page : client.listObjectsV2Paginator(b -> b
                        .bucket(containerName).prefix(prefix).delimiter("/")
                        .maxKeys(pageKeys))) {
                    var names = new TreeSet<String>();
                    page.contents().forEach(object ->
                            names.add(object.key()));
                    page.commonPrefixes().forEach(group ->
                            names.add(group.prefix()));
                    namesV2.addAll(names);
                }
                assertThat(namesV2).as("V2 prefix %s max-keys %s", prefix,
                        maxKeys).isEqualTo(expected);
            }
        }
        // a start-after before the prefix, and one after all it covers
        assertThat(client.listObjectsV2(b -> b.bucket(containerName)
                .prefix("ab").startAfter("a-1")).contents())
                .extracting(S3Object::key).containsExactly("ab/1", "ab/2");
        assertThat(client.listObjectsV2(b -> b.bucket(containerName)
                .prefix("a").startAfter("b")).contents()).isEmpty();
        // S3 lists no common prefix that start-after lies in
        for (String startAfter : List.of("a/", "a/1", "a/2")) {
            var page = client.listObjectsV2(b -> b.bucket(containerName)
                    .prefix("a").delimiter("/").startAfter(startAfter));
            assertThat(page.contents()).as(startAfter)
                    .extracting(S3Object::key).containsExactly("aa");
            assertThat(page.commonPrefixes()).as(startAfter)
                    .extracting(group -> group.prefix())
                    .containsExactly("ab/");
        }
    }

    /** A delimiter of several characters groups keys where it occurs. */
    @Test
    public void testListMultiCharacterDelimiter() throws Exception {
        // the nio2 stores refuse every delimiter but "/"
        assumeTrue(!Quirks.NIO2_BACKENDS.contains(blobStoreType));
        // fake-gcs-server and Azurite group at the delimiter's first
        // character
        assumeTrue(!blobStoreType.equals("google-cloud-storage") &&
                !blobStoreType.equals("azureblob"));
        for (String key : List.of("a--b", "a--c", "a-d", "e", "f--g")) {
            client.putObject(b -> b.bucket(containerName).key(key),
                    RequestBody.empty());
        }
        for (int maxKeys : new int[] {1000, 2, 1}) {
            var keys = new ArrayList<String>();
            var prefixes = new ArrayList<String>();
            String token = null;
            do {
                String pageToken = token;
                var page = client.listObjectsV2(b -> b.bucket(containerName)
                        .delimiter("--").maxKeys(maxKeys)
                        .continuationToken(pageToken));
                page.contents().forEach(object -> keys.add(object.key()));
                page.commonPrefixes().forEach(
                        prefix -> prefixes.add(prefix.prefix()));
                token = page.nextContinuationToken();
            } while (token != null);
            assertThat(keys).as("max-keys %s", maxKeys)
                    .containsExactly("a-d", "e");
            assertThat(prefixes).as("max-keys %s", maxKeys)
                    .containsExactly("a--", "f--");
        }
    }

    @Test
    public void testPartOperationsWithoutCreate() throws Exception {
        String key = "testPartOperationsWithoutCreate";
        String source = "testPartOperationsWithoutCreate-source";
        client.putObject(b -> b.bucket(containerName).key(source),
                RequestBody.fromString("source"));
        var calls = new ArrayList<ThrowableAssert.ThrowingCallable>();
        calls.add(() -> client.uploadPart(b -> b.bucket(containerName)
                .key(key).uploadId("does-not-exist").partNumber(1),
                RequestBody.fromString("part")));
        calls.add(() -> client.uploadPartCopy(b -> b
                .sourceBucket(containerName).sourceKey(source)
                .destinationBucket(containerName).destinationKey(key)
                .uploadId("does-not-exist").partNumber(1)));
        // Swift lists no parts for an upload that is not open: that is how
        // the frontend tells a completion retried from a first one.
        if (!blobStoreType.equals("openstack-swift")) {
            calls.add(() -> client.listParts(b -> b.bucket(containerName)
                    .key(key).uploadId("does-not-exist")));
        }
        for (var call : calls) {
            assertThatThrownBy(call)
                    .isInstanceOfSatisfying(S3Exception.class, e -> {
                        assertThat(e.statusCode()).isEqualTo(404);
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("NoSuchUpload");
                    });
        }

        // and an aborted upload takes no more parts
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)).uploadId();
        client.abortMultipartUpload(b -> b.bucket(containerName).key(key)
                .uploadId(uploadId));
        assertThatThrownBy(() -> client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(1), RequestBody.fromString("part")))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("NoSuchUpload"));
    }

    @Test
    public void testMultipartCopy() throws Exception {
        String sourceBlobName = "testMultipartCopy-source";
        String targetBlobName = "testMultipartCopy-target";

        putBlob(containerName, sourceBlobName, BYTE_SOURCE);

        CreateMultipartUploadResponse initResult = client.createMultipartUpload(
                b -> b.bucket(containerName).key(targetBlobName));
        String uploadId = initResult.uploadId();

        long lastByte = BYTE_SOURCE.size() - 1;
        UploadPartCopyResponse copyResult = client.uploadPartCopy(b -> b
                .sourceBucket(containerName)
                .sourceKey(sourceBlobName)
                .destinationBucket(containerName)
                .destinationKey(targetBlobName)
                .uploadId(uploadId)
                .copySourceRange("bytes=0-" + lastByte)
                .partNumber(1));

        client.completeMultipartUpload(b -> b
                .bucket(containerName).key(targetBlobName).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder()
                                .partNumber(1)
                                .eTag(copyResult.copyPartResult().eTag())
                                .build())
                        .build()));

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(targetBlobName))) {
            assertThat(object.response().contentLength()).isEqualTo(
                    BYTE_SOURCE.size());
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    /**
     * A copy of an object assembled from parts has the ETag the copy
     * answered, whichever way it is asked for, and answers to it.
     */
    @Test
    public void testCopyOfAMultipartObjectKeepsItsETag() throws Exception {
        int partSize = (int) Math.max(5 * 1024 * 1024,
                blobStore.getMinimumMultipartPartSize());
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key("from")).uploadId();
        var parts = new ArrayList<CompletedPart>();
        for (int size : new int[] {partSize, 10}) {
            int partNumber = parts.size() + 1;
            parts.add(CompletedPart.builder().partNumber(partNumber)
                    .eTag(client.uploadPart(b -> b.bucket(containerName)
                            .key("from").uploadId(uploadId)
                            .partNumber(partNumber),
                            RequestBody.fromBytes(new byte[size])).eTag())
                    .build());
        }
        client.completeMultipartUpload(b -> b.bucket(containerName)
                .key("from").uploadId(uploadId)
                .multipartUpload(m -> m.parts(parts)));

        String eTag = client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("from").destinationBucket(containerName)
                .destinationKey("to")).copyObjectResult().eTag();

        assertThat(client.headObject(b -> b.bucket(containerName).key("to"))
                .eTag()).isEqualTo(eTag);
        assertThat(client.listObjectsV2(b -> b.bucket(containerName)
                .prefix("to")).contents()).extracting(S3Object::eTag)
                .containsExactly(eTag);
        var get = client.getObjectAsBytes(b -> b.bucket(containerName)
                .key("to").ifMatch(eTag));
        assertThat(get.response().eTag()).isEqualTo(eTag);
        assertThat(get.asByteArray()).hasSize(partSize + 10);
        assertThatThrownBy(() -> client.getObjectAsBytes(b -> b
                .bucket(containerName).key("to").ifNoneMatch(eTag)))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(304));
    }

    @Test
    public void testMultipartCopyPreconditionFailed() throws Exception {
        assumeTrue(!blobStoreType.equals("openstack-swift"));
        // the precondition compares against the source's stored ETag
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String sourceBlobName = "testMultipartCopyPrecondition-source";
        String targetBlobName = "testMultipartCopyPrecondition-target";

        putBlob(containerName, sourceBlobName, BYTE_SOURCE);

        CreateMultipartUploadResponse initResult = client.createMultipartUpload(
                b -> b.bucket(containerName).key(targetBlobName));
        String uploadId = initResult.uploadId();

        long lastByte = BYTE_SOURCE.size() - 1;
        // A copy-source-if-match that cannot match the source ETag must fail
        // the precondition (and must not leak the opened source stream).
        try {
            client.uploadPartCopy(b -> b
                    .sourceBucket(containerName)
                    .sourceKey(sourceBlobName)
                    .destinationBucket(containerName)
                    .destinationKey(targetBlobName)
                    .uploadId(uploadId)
                    .copySourceIfMatch("\"00000000000000000000000000000000\"")
                    .copySourceRange("bytes=0-" + lastByte)
                    .partNumber(1));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }
    }

    @Test
    public void testCopyObjectSourcePreconditionFailed() throws Exception {
        assumeTrue(!blobStoreType.equals("openstack-swift"));
        // the preconditions compare against the source's stored ETag
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String sourceBlobName = "testCopyObjectSourcePrecondition-source";
        String targetBlobName = "testCopyObjectSourcePrecondition-target";

        String sourceETag = client.putObject(
                b -> b.bucket(containerName).key(sourceBlobName),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size())).eTag();
        Instant beforeSource = client.headObject(
                b -> b.bucket(containerName).key(sourceBlobName))
                .lastModified().minus(Duration.ofHours(1));

        // Azure answers each failed source condition its own way: a bare
        // 304 for if-none-match and a 412 CannotVerifyCopySource for
        // if-unmodified-since.  S3 answers 412 for all of them.
        try {
            client.copyObject(b -> b
                    .sourceBucket(containerName)
                    .sourceKey(sourceBlobName)
                    .destinationBucket(containerName)
                    .destinationKey(targetBlobName)
                    .copySourceIfNoneMatch(sourceETag));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }
        try {
            client.copyObject(b -> b
                    .sourceBucket(containerName)
                    .sourceKey(sourceBlobName)
                    .destinationBucket(containerName)
                    .destinationKey(targetBlobName)
                    .copySourceIfUnmodifiedSince(beforeSource));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }
        assertThat(blobStore.blobExists(containerName, targetBlobName))
                .isFalse();
    }

    /**
     * A part copied from a range takes the bytes the range names, and a
     * range that runs past the end of the source names bytes that are not
     * there.  The stores that copy a part natively were asked only whether
     * the source was as long as the range, so one that began far enough in
     * went through.
     */
    @Test
    public void testMultipartUploadCopyRangePastTheEnd() throws Exception {
        String sourceBlobName = "copy-range-past-the-end-source";
        String targetBlobName = "copy-range-past-the-end-target";
        client.putObject(b -> b.bucket(containerName).key(sourceBlobName),
                RequestBody.fromString("fifteen bytes!!"));
        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key(targetBlobName)).uploadId();

        for (String range : List.of("bytes=10-19", "bytes=15-15",
                "bytes=0-9223372036854775807")) {
            try {
                client.uploadPartCopy(b -> b
                        .sourceBucket(containerName)
                        .sourceKey(sourceBlobName)
                        .destinationBucket(containerName)
                        .destinationKey(targetBlobName)
                        .uploadId(uploadId)
                        .copySourceRange(range)
                        .partNumber(1));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                // the last is refused for its length before its end
                assertThat(e.statusCode()).as(range).isIn(400, 416);
            }
        }
        assertThat(client.listParts(b -> b.bucket(containerName)
                .key(targetBlobName).uploadId(uploadId)).parts()).isEmpty();
    }

    @Test
    public void testMultipartUploadConditionalCopy() throws Exception {
        assumeTrue(!blobStoreType.equals("openstack-swift"));
        // the preconditions compare against the source's stored ETag
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String sourceBlobName = "testMultipartUploadConditionalCopy-source";
        String targetBlobName = "testMultipartUploadConditionalCopy-target";

        PutObjectResponse putResponse = client.putObject(
                b -> b.bucket(containerName).key(sourceBlobName),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size()));
        String sourceETag = putResponse.eTag();

        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key(targetBlobName)).uploadId();

        // A copy-source-if-none-match naming the source's own ETag cannot
        // pass, like the mismatched copy-source-if-match.
        try {
            client.uploadPartCopy(b -> b
                    .sourceBucket(containerName)
                    .sourceKey(sourceBlobName)
                    .destinationBucket(containerName)
                    .destinationKey(targetBlobName)
                    .uploadId(uploadId)
                    .copySourceIfNoneMatch(sourceETag)
                    .partNumber(1));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }

        // Nor can a copy-source-if-unmodified-since from before the source
        // was written.
        Instant beforeSource = client.headObject(
                b -> b.bucket(containerName).key(sourceBlobName))
                .lastModified().minus(Duration.ofHours(1));
        try {
            client.uploadPartCopy(b -> b
                    .sourceBucket(containerName)
                    .sourceKey(sourceBlobName)
                    .destinationBucket(containerName)
                    .destinationKey(targetBlobName)
                    .uploadId(uploadId)
                    .copySourceIfUnmodifiedSince(beforeSource)
                    .partNumber(1));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }

        // The satisfied precondition admits the copy, and the assembled
        // object carries the source's bytes.
        UploadPartCopyResponse copyResponse = client.uploadPartCopy(b -> b
                .sourceBucket(containerName)
                .sourceKey(sourceBlobName)
                .destinationBucket(containerName)
                .destinationKey(targetBlobName)
                .uploadId(uploadId)
                .copySourceIfMatch(sourceETag)
                .partNumber(1));

        client.completeMultipartUpload(b -> b
                .bucket(containerName).key(targetBlobName).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(copyResponse.copyPartResult().eTag())
                                .build())
                        .build()));

        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(targetBlobName)).asByteArray())
                .isEqualTo(BYTE_SOURCE.read());
    }

    @Test
    public void testBigMultipartUpload() throws Exception {
        String key = "multipart-upload";
        long partSize = MINIMUM_MULTIPART_SIZE;
        long size = partSize + 1;
        ByteSource byteSource = TestUtils.randomByteSource().slice(0, size);

        CreateMultipartUploadResponse initResponse = client.createMultipartUpload(
                b -> b.bucket(containerName).key(key));
        String uploadId = initResponse.uploadId();

        ByteSource byteSource1 = byteSource.slice(0, partSize);
        UploadPartResponse part1 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(1),
                RequestBody.fromInputStream(byteSource1.openStream(),
                        byteSource1.size()));

        ByteSource byteSource2 = byteSource.slice(partSize, size - partSize);
        UploadPartResponse part2 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(2),
                RequestBody.fromInputStream(byteSource2.openStream(),
                        byteSource2.size()));

        client.completeMultipartUpload(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(
                                CompletedPart.builder().partNumber(1)
                                        .eTag(part1.eTag()).build(),
                                CompletedPart.builder().partNumber(2)
                                        .eTag(part2.eTag()).build())
                        .build()));

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(key))) {
            assertThat(object.response().contentLength()).isEqualTo(size);
            try (InputStream expected = byteSource.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testMultipartUploadEtagPersisted() throws Exception {
        // The multipart ETag ("<md5>-<n>") that CompleteMultipartUpload
        // returns must be persisted, so a later HEAD reports the same ETag
        // rather than the MD5 of the assembled object.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String key = "multipart-etag";
        long partSize = MINIMUM_MULTIPART_SIZE;
        long size = partSize + 1;
        ByteSource byteSource = TestUtils.randomByteSource().slice(0, size);

        CreateMultipartUploadResponse initResponse =
                client.createMultipartUpload(
                        b -> b.bucket(containerName).key(key));
        String uploadId = initResponse.uploadId();

        ByteSource byteSource1 = byteSource.slice(0, partSize);
        UploadPartResponse part1 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(1),
                RequestBody.fromInputStream(byteSource1.openStream(),
                        byteSource1.size()));
        ByteSource byteSource2 = byteSource.slice(partSize, size - partSize);
        UploadPartResponse part2 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(2),
                RequestBody.fromInputStream(byteSource2.openStream(),
                        byteSource2.size()));

        CompleteMultipartUploadResponse completeResponse =
                client.completeMultipartUpload(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .multipartUpload(CompletedMultipartUpload.builder()
                                .parts(
                                        CompletedPart.builder().partNumber(1)
                                                .eTag(part1.eTag()).build(),
                                        CompletedPart.builder().partNumber(2)
                                                .eTag(part2.eTag()).build())
                                .build()));
        assertThat(completeResponse.eTag()).contains("-2");

        // A later HEAD must report the same multipart ETag, not the MD5 of
        // the assembled object.
        HeadObjectResponse head = client.headObject(
                b -> b.bucket(containerName).key(key));
        assertThat(head.eTag()).isEqualTo(completeResponse.eTag());
        assertThat(head.eTag()).contains("-2");
    }

    @Test
    public void testAbortAfterCompleteKeepsObject() throws Exception {
        String key = "abort-after-complete";
        long partSize = MINIMUM_MULTIPART_SIZE;
        long size = partSize + 1;
        ByteSource byteSource = TestUtils.randomByteSource().slice(0, size);

        CreateMultipartUploadResponse initResponse =
                client.createMultipartUpload(
                        b -> b.bucket(containerName).key(key));
        String uploadId = initResponse.uploadId();

        ByteSource byteSource1 = byteSource.slice(0, partSize);
        UploadPartResponse part1 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(1),
                RequestBody.fromInputStream(byteSource1.openStream(),
                        byteSource1.size()));

        ByteSource byteSource2 = byteSource.slice(partSize, size - partSize);
        UploadPartResponse part2 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(2),
                RequestBody.fromInputStream(byteSource2.openStream(),
                        byteSource2.size()));

        client.completeMultipartUpload(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(
                                CompletedPart.builder().partNumber(1)
                                        .eTag(part1.eTag()).build(),
                                CompletedPart.builder().partNumber(2)
                                        .eTag(part2.eTag()).build())
                        .build()));

        // A late or retried abort of the now-completed upload must not destroy
        // the object.  Backends report NoSuchUpload for a completed upload, but
        // the exact status is backend-specific; the invariant under test is
        // that the completed object survives regardless.
        try {
            client.abortMultipartUpload(b -> b.bucket(containerName).key(key)
                    .uploadId(uploadId));
        } catch (S3Exception e) {
            // expected on most backends; object survival is asserted below
        }

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(key))) {
            assertThat(object.response().contentLength()).isEqualTo(size);
            try (InputStream expected = byteSource.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testMultipartUploadWithChecksum() throws Exception {
        String key = "multipart-upload-checksum";
        long partSize = MINIMUM_MULTIPART_SIZE;
        long size = partSize + 1;
        ByteSource byteSource = TestUtils.randomByteSource().slice(0, size);

        // Named at creation: S3 records no part checksum for an upload begun
        // without an algorithm, and refuses a completion that names one as
        // InvalidPart.
        CreateMultipartUploadResponse initResponse =
                client.createMultipartUpload(
                        b -> b.bucket(containerName).key(key)
                                .checksumAlgorithm(ChecksumAlgorithm.SHA256));
        String uploadId = initResponse.uploadId();

        ByteSource byteSource1 = byteSource.slice(0, partSize);
        byte[] content1 = byteSource1.read();
        String checksum1 = Base64.getEncoder().encodeToString(sha256(content1));
        UploadPartResponse part1 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(1).checksumSHA256(checksum1),
                RequestBody.fromBytes(content1));

        ByteSource byteSource2 = byteSource.slice(partSize, size - partSize);
        byte[] content2 = byteSource2.read();
        String checksum2 = Base64.getEncoder().encodeToString(sha256(content2));
        UploadPartResponse part2 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(2).checksumSHA256(checksum2),
                RequestBody.fromBytes(content2));

        // S3 returns the composite checksum: base64(SHA256(part checksums))-N.
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(Base64.getDecoder().decode(checksum1));
        md.update(Base64.getDecoder().decode(checksum2));
        String expected =
                Base64.getEncoder().encodeToString(md.digest()) + "-2";

        CompleteMultipartUploadResponse completeResponse =
                client.completeMultipartUpload(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(
                                CompletedPart.builder().partNumber(1)
                                        .eTag(part1.eTag())
                                        .checksumSHA256(checksum1).build(),
                                CompletedPart.builder().partNumber(2)
                                        .eTag(part2.eTag())
                                        .checksumSHA256(checksum2).build())
                        .build()));

        assertThat(completeResponse.checksumSHA256()).isEqualTo(expected);
    }

    @Test
    public void testMultipartUploadMissingPartChecksum() throws Exception {
        String key = "multipart-upload-missing-checksum";
        long partSize = MINIMUM_MULTIPART_SIZE;
        long size = partSize + 1;
        ByteSource byteSource = TestUtils.randomByteSource().slice(0, size);

        CreateMultipartUploadResponse initResponse =
                client.createMultipartUpload(
                        b -> b.bucket(containerName).key(key));
        String uploadId = initResponse.uploadId();

        ByteSource byteSource1 = byteSource.slice(0, partSize);
        byte[] content1 = byteSource1.read();
        String checksum1 = Base64.getEncoder().encodeToString(sha256(content1));
        UploadPartResponse part1 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(1),
                RequestBody.fromBytes(content1));

        ByteSource byteSource2 = byteSource.slice(partSize, size - partSize);
        byte[] content2 = byteSource2.read();
        UploadPartResponse part2 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(2),
                RequestBody.fromBytes(content2));

        // Part 1 supplies a checksum but part 2 does not, so S3 rejects the
        // completion.
        try {
            client.completeMultipartUpload(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId)
                    .multipartUpload(CompletedMultipartUpload.builder()
                            .parts(
                                    CompletedPart.builder().partNumber(1)
                                            .eTag(part1.eTag())
                                            .checksumSHA256(checksum1).build(),
                                    CompletedPart.builder().partNumber(2)
                                            .eTag(part2.eTag()).build())
                            .build()));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
        }
    }

    @Test
    public void testMultipartUploadWrongPartChecksum() throws Exception {
        // the backends whose parts S3Proxy reads back to compare
        assumeTrue(blobStore.readsMultipartParts());
        String key = "multipart-upload-wrong-checksum";
        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key(key)).uploadId();
        UploadPartResponse part = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId)
                .partNumber(1),
                RequestBody.fromBytes("uploaded".getBytes(
                        StandardCharsets.UTF_8)));

        // The checksum is that of other content than the part's, so S3
        // rejects the completion as it does one naming another ETag.
        String checksum = Base64.getEncoder().encodeToString(sha256(
                "expected".getBytes(StandardCharsets.UTF_8)));
        try {
            client.completeMultipartUpload(b -> b
                    .bucket(containerName).key(key).uploadId(uploadId)
                    .multipartUpload(CompletedMultipartUpload.builder()
                            .parts(CompletedPart.builder().partNumber(1)
                                    .eTag(part.eTag())
                                    .checksumSHA256(checksum).build())
                            .build()));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "InvalidPart");
        }
    }

    private static byte[] sha256(byte[] data) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    @Test
    public void testMultipartUploadReplace() throws Exception {
        String key = "multipart-upload";
        long partSize = MINIMUM_MULTIPART_SIZE;
        long size = partSize + 1;
        ByteSource byteSource = TestUtils.randomByteSource().slice(0, size);

        // Create
        CreateMultipartUploadResponse initResponse1 =
                client.createMultipartUpload(
                        b -> b.bucket(containerName).key(key));
        String uploadId1 = initResponse1.uploadId();

        ByteSource byteSource1 = byteSource.slice(0, partSize);
        UploadPartResponse part1 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId1)
                .partNumber(1),
                RequestBody.fromInputStream(byteSource1.openStream(),
                        byteSource1.size()));

        client.completeMultipartUpload(b -> b
                .bucket(containerName).key(key).uploadId(uploadId1)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(part1.eTag()).build())
                        .build()));

        // Replace
        CreateMultipartUploadResponse initResponse2 =
                client.createMultipartUpload(
                        b -> b.bucket(containerName).key(key));
        String uploadId2 = initResponse2.uploadId();

        ByteSource byteSource2 = byteSource.slice(partSize, size - partSize);
        UploadPartResponse part2 = client.uploadPart(b -> b
                .bucket(containerName).key(key).uploadId(uploadId2)
                .partNumber(1),
                RequestBody.fromInputStream(byteSource2.openStream(),
                        byteSource2.size()));

        client.completeMultipartUpload(b -> b
                .bucket(containerName).key(key).uploadId(uploadId2)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(part2.eTag()).build())
                        .build()));

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(key))) {
            assertThat(object.response().contentLength()).isEqualTo(
                    byteSource2.size());
            try (InputStream expected = byteSource2.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testUpdateBlobXmlAcls() throws Exception {
        // NTFS has no permission bits for the store to keep an ACL in
        assumeTrue(!TestUtils.filesystemOnWindows());
        assumeTrue(blobStore.supportsBlobAccessControls());

        TestUtils.allowAcls(blobStore, containerName);

        String blobName = "testUpdateBlobXmlAcls-blob";
        putBlob(containerName, blobName, BYTE_SOURCE);

        GetObjectAclResponse acl = client.getObjectAcl(
                b -> b.bucket(containerName).key(blobName));

        var withRead = new ArrayList<>(acl.grants());
        withRead.add(Grant.builder()
                .grantee(Grantee.builder().type(Type.GROUP)
                        .uri(ALL_USERS_GROUP).build())
                .permission(Permission.READ)
                .build());
        client.putObjectAcl(b -> b.bucket(containerName).key(blobName)
                .accessControlPolicy(p -> p.owner(acl.owner())
                        .grants(withRead)));
        assertThat(client.getObjectAcl(
                b -> b.bucket(containerName).key(blobName)).grants())
                .containsExactlyInAnyOrderElementsOf(withRead);

        client.putObjectAcl(b -> b.bucket(containerName).key(blobName)
                .accessControlPolicy(p -> p.owner(acl.owner())
                        .grants(acl.grants())));
        assertThat(client.getObjectAcl(
                b -> b.bucket(containerName).key(blobName)).grants())
                .containsExactlyInAnyOrderElementsOf(acl.grants());

        var withWrite = new ArrayList<>(acl.grants());
        withWrite.add(Grant.builder()
                .grantee(Grantee.builder().type(Type.GROUP)
                        .uri(ALL_USERS_GROUP).build())
                .permission(Permission.WRITE)
                .build());
        try {
            client.putObjectAcl(b -> b.bucket(containerName).key(blobName)
                    .accessControlPolicy(p -> p.owner(acl.owner())
                            .grants(withWrite)));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("NotImplemented");
        }
    }

    // Measured against S3: PutObjectAcl answers 400 MalformedACLError for
    // a policy without an Owner and for a Grant without a Grantee or a
    // Permission.
    @Test
    public void testUpdateBlobXmlAclsMalformed() throws Exception {
        assumeTrue(blobStore.supportsBlobAccessControls());

        String blobName = "testUpdateBlobXmlAclsMalformed-blob";
        putBlob(containerName, blobName, BYTE_SOURCE);

        GetObjectAclResponse acl = client.getObjectAcl(
                b -> b.bucket(containerName).key(blobName));
        var grantee = acl.grants().get(0).grantee();
        var policies = List.of(
                AccessControlPolicy.builder().grants(acl.grants()).build(),
                AccessControlPolicy.builder().owner(acl.owner())
                        .grants(Grant.builder()
                                .permission(Permission.FULL_CONTROL).build())
                        .build(),
                AccessControlPolicy.builder().owner(acl.owner())
                        .grants(Grant.builder().grantee(grantee).build())
                        .build());
        for (AccessControlPolicy policy : policies) {
            try {
                client.putObjectAcl(b -> b.bucket(containerName)
                        .key(blobName).accessControlPolicy(policy));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(400);
                assertThat(e.awsErrorDetails().errorCode())
                        .isEqualTo("MalformedACLError");
            }
        }
    }

    /**
     * A policy that the checksum sent with it does not describe is refused
     * rather than applied.  The checksum is all that ties a presigned
     * PutObjectAcl to the policy its signer meant, and S3 holds the body to
     * Content-MD5 and to x-amz-checksum-* alike.
     */
    @Test
    public void testUpdateBlobXmlAclsBadDigest() throws Exception {
        assumeTrue(blobStore.supportsBlobAccessControls());

        String blobName = "testUpdateBlobXmlAclsBadDigest-blob";
        putBlob(containerName, blobName, BYTE_SOURCE);

        GetObjectAclResponse acl = client.getObjectAcl(
                b -> b.bucket(containerName).key(blobName));
        var withRead = new ArrayList<>(acl.grants());
        withRead.add(Grant.builder()
                .grantee(Grantee.builder().type(Type.GROUP)
                        .uri(ALL_USERS_GROUP).build())
                .permission(Permission.READ)
                .build());
        // each the digest of no bytes
        var digests = Map.of(
                "Content-MD5", "1B2M2Y8AsgTpgAmY7PhCfg==",
                "x-amz-checksum-sha256",
                "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
        for (var digest : digests.entrySet()) {
            try {
                client.putObjectAcl(b -> b.bucket(containerName).key(blobName)
                        .overrideConfiguration(o -> o.putHeader(
                                digest.getKey(), digest.getValue()))
                        .accessControlPolicy(p -> p.owner(acl.owner())
                                .grants(withRead)));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(400);
                assertThat(e.awsErrorDetails().errorCode())
                        .isEqualTo("BadDigest");
            }
            assertThat(client.getObjectAcl(
                    b -> b.bucket(containerName).key(blobName)).grants())
                    .containsExactlyInAnyOrderElementsOf(acl.grants());
        }
    }

    // Measured against S3: CompleteMultipartUpload answers 400 MalformedXML
    // for a Part without an ETag element.
    @Test
    public void testCompleteMultipartUploadMissingETag() throws Exception {
        var key = "testCompleteMultipartUploadMissingETag";
        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key(key)).uploadId();
        try {
            client.uploadPart(b -> b.bucket(containerName).key(key)
                            .uploadId(uploadId).partNumber(1),
                    RequestBody.fromBytes(new byte[1]));
            client.completeMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId(uploadId)
                    .multipartUpload(CompletedMultipartUpload.builder()
                            .parts(CompletedPart.builder().partNumber(1)
                                    .build())
                            .build()));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("MalformedXML");
        } finally {
            client.abortMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId(uploadId));
        }
    }

    // Measured against S3: CompleteMultipartUpload answers 400 MalformedXML
    // for a Part without a PartNumber element.
    @Test
    public void testCompleteMultipartUploadMissingPartNumber()
            throws Exception {
        var key = "testCompleteMultipartUploadMissingPartNumber";
        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key(key)).uploadId();
        try {
            UploadPartResponse part = client.uploadPart(b -> b
                            .bucket(containerName).key(key)
                            .uploadId(uploadId).partNumber(1),
                    RequestBody.fromBytes(new byte[1]));
            client.completeMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId(uploadId)
                    .multipartUpload(CompletedMultipartUpload.builder()
                            .parts(CompletedPart.builder().eTag(part.eTag())
                                    .build())
                            .build()));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("MalformedXML");
        } finally {
            client.abortMultipartUpload(b -> b.bucket(containerName)
                    .key(key).uploadId(uploadId));
        }
    }

    @Test
    public void testSetBlobAclMissingObjectSurfacesError() throws Exception {
        // A real ACL failure must surface rather than being swallowed as a
        // false success.  google-cloud-storage previously discarded every
        // StorageException from ACL operations; setting an ACL on a missing
        // object must return NoSuchKey, not report success.
        assumeTrue(blobStoreType.equals("google-cloud-storage"));

        try {
            client.putObjectAcl(b -> b.bucket(containerName).key("no-such-key")
                    .acl(ObjectCannedACL.PUBLIC_READ));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }
    }

    @Test
    public void testUnicodeObject() throws Exception {
        String blobName = "ŪņЇЌœđЗ/☺ unicode € rocks ™";
        putBlob(containerName, blobName, BYTE_SOURCE);

        HeadObjectResponse metadata = client.headObject(
                b -> b.bucket(containerName).key(blobName));
        assertThat(metadata).isNotNull();

        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName));
        assertThat(listing.contents()).hasSize(1);
        assertThat(listing.contents().get(0).key()).isEqualTo(blobName);
    }

    @Test
    public void testSpecialCharacters() throws Exception {
        String prefix = "special !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
        if (blobStoreType.equals("azureblob")) {
            prefix = prefix.replace("\\", "");
            // Avoid blob names that end with a dot (.), a forward slash (/), or
            // a sequence or combination of the two.
            prefix = prefix.replace("./", "/") + ".";
        } else if (blobStoreType.equals("sftp")) {
            // The server may read a backslash as a path separator, so the
            // sftp store refuses a key holding one.
            prefix = prefix.replace("\\", "");
        }
        if (TestUtils.filesystemOnWindows()) {
            // Windows cannot spell these in a file name, and drops a dot
            // that ends one.
            prefix = prefix.replaceAll("[\\\\:*?\"<>|]", "")
                    .replace("./", "/");
        }
        String blobName = prefix + "foo";
        putBlob(containerName, blobName, BYTE_SOURCE);

        String prefixForList = prefix;
        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName).prefix(prefixForList));
        assertThat(listing.contents()).hasSize(1);
        assertThat(listing.contents().get(0).key()).isEqualTo(blobName);
    }

    @Test
    public void testAtomicMpuAbort() throws Exception {
        String key = "testAtomicMpuAbort";
        putBlob(containerName, key, BYTE_SOURCE);

        CreateMultipartUploadResponse initResponse = client.createMultipartUpload(
                b -> b.bucket(containerName).key(key));
        String uploadId = initResponse.uploadId();

        client.abortMultipartUpload(b -> b
                .bucket(containerName).key(key).uploadId(uploadId));

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(key))) {
            assertThat(object.response().contentLength()).isEqualTo(
                    BYTE_SOURCE.size());
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testMultipartStubHiddenFromList() throws Exception {
        // An in-progress multipart upload must not expose its internal stub
        // blob via ListObjects, matching S3 semantics where multipart
        // internals are not visible until the upload completes.  Only the
        // nio2 backends keep the stub among the bucket's blobs and hide it
        // from list(); the others keep multipart state apart from them.
        assumeTrue(blobStore.readsMultipartParts());
        String key = UUID.randomUUID().toString();
        CreateMultipartUploadResponse initResponse =
                client.createMultipartUpload(
                        b -> b.bucket(containerName).key(key));
        String uploadId = initResponse.uploadId();

        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName));
        assertThat(listing.contents()).isEmpty();

        ListObjectsV2Response listingV2 = client.listObjectsV2(
                b -> b.bucket(containerName));
        assertThat(listingV2.keyCount()).isEqualTo(0);
        assertThat(listingV2.contents()).isEmpty();

        client.abortMultipartUpload(b -> b
                .bucket(containerName).key(key).uploadId(uploadId));
    }

    @Test
    public void testListPaginationHidesMultipartSegments() throws Exception {
        // The Swift backend stores in-progress multipart segments and markers
        // under a reserved ".s3proxy-mpu/" prefix that list() hides.  These
        // sort before ordinary keys, so a whole listing page can consist
        // entirely of hidden objects; pagination must skip past them instead
        // of terminating early and hiding the real objects that follow.
        assumeTrue(blobStoreType.equals("openstack-swift"));

        String key = "multipart-in-progress";
        long partSize = MINIMUM_MULTIPART_SIZE;
        ByteSource part = TestUtils.randomByteSource().slice(0, partSize);
        CreateMultipartUploadResponse initResponse =
                client.createMultipartUpload(
                        b -> b.bucket(containerName).key(key));
        String uploadId = initResponse.uploadId();
        for (int partNumber = 1; partNumber <= 2; ++partNumber) {
            int number = partNumber;
            client.uploadPart(b -> b.bucket(containerName).key(key)
                    .uploadId(uploadId).partNumber(number),
                    RequestBody.fromInputStream(part.openStream(),
                            part.size()));
        }

        // Real objects that all sort after the hidden multipart internals.
        List<String> expected = List.of("obj-a", "obj-b", "obj-c");
        for (String name : expected) {
            putBlob(containerName, name, BYTE_SOURCE);
        }

        // Page one key at a time so early pages hold only hidden segments.
        List<String> seen = new ArrayList<>();
        String continuationToken = null;
        do {
            String token = continuationToken;
            ListObjectsV2Response listing = client.listObjectsV2(b -> {
                b.bucket(containerName).maxKeys(1);
                if (token != null) {
                    b.continuationToken(token);
                }
            });
            for (S3Object object : listing.contents()) {
                assertThat(object.key()).doesNotStartWith(".s3proxy-mpu");
                seen.add(object.key());
            }
            continuationToken = Boolean.TRUE.equals(listing.isTruncated()) ?
                    listing.nextContinuationToken() : null;
        } while (continuationToken != null);

        assertThat(seen).containsExactlyElementsOf(expected);

        client.abortMultipartUpload(b -> b
                .bucket(containerName).key(key).uploadId(uploadId));
    }

    @Test
    public void testOverrideResponseHeader() throws Exception {
        String blobName = "foo";
        putBlob(containerName, blobName, BYTE_SOURCE);

        String cacheControl = "no-cache";
        String contentDisposition = "attachment; filename=foo.html";
        String contentEncoding = "gzip";
        String contentLanguage = "en";
        String contentType = "text/html;charset=utf-8";
        String expires = "Wed, 13 Jul 2016 21:23:51 GMT";
        long expiresTime = 1468445031000L;

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName)
                        .responseCacheControl(cacheControl)
                        .responseContentDisposition(contentDisposition)
                        .responseContentEncoding(contentEncoding)
                        .responseContentLanguage(contentLanguage)
                        .responseContentType(contentType)
                        .responseExpires(java.time.Instant.ofEpochMilli(
                                expiresTime)))) {
            assertThat((InputStream) object).isNotNull();
            object.transferTo(OutputStream.nullOutputStream());

            GetObjectResponse meta = object.response();
            assertThat(meta.cacheControl()).isEqualTo(cacheControl);
            assertThat(meta.contentDisposition()).isEqualTo(contentDisposition);
            assertThat(meta.contentEncoding()).isEqualTo(contentEncoding);
            assertThat(meta.contentLanguage()).isEqualTo(contentLanguage);
            assertThat(meta.contentType()).isEqualTo(contentType);
            assertThat(meta.expiresString()).isEqualTo(expires);
        }
    }

    @Test
    public void testDeleteMultipleObjectsEmpty() throws Exception {
        try {
            client.deleteObjects(b -> b.bucket(containerName)
                    .delete(d -> d.objects(List.of())));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("MalformedXML");
        }
    }

    @Test
    public void testDeleteMultipleObjects() throws Exception {
        String blobName = "foo";

        // without quiet
        putBlob(containerName, blobName, BYTE_SOURCE);

        var result = client.deleteObjects(b -> b.bucket(containerName)
                .delete(d -> d.objects(
                        ObjectIdentifier.builder().key(blobName).build())));
        assertThat(result.deleted()).hasSize(1);
        assertThat(result.deleted().iterator().next().key()).isEqualTo(blobName);

        // with quiet
        putBlob(containerName, blobName, BYTE_SOURCE);

        result = client.deleteObjects(b -> b.bucket(containerName)
                .delete(d -> d.objects(
                        ObjectIdentifier.builder().key(blobName).build())
                        .quiet(true)));
        assertThat(result.deleted()).isEmpty();
    }

    @Test
    public void testDeleteMultipleObjectsKeyTooLong() throws Exception {
        // These keys arrive in the body, where only the body's own limit
        // bounds them, so each is held to the 1024 bytes S3 allows a key.
        String blobName = "a/".repeat(512) + "b";
        try {
            client.deleteObjects(b -> b.bucket(containerName)
                    .delete(d -> d.objects(
                            ObjectIdentifier.builder().key(blobName).build())));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("KeyTooLongError");
        }
    }

    @Test
    public void testListPartsPaging() throws Exception {
        // As S3 pages ListParts: the next marker is the page's last part
        // whether or not more follow, and 0 for a page of none.
        String blobName = "test-list-parts-paging";
        ByteSource byteSource = TestUtils.randomByteSource().slice(0, 1);
        CreateMultipartUploadResponse result = client.createMultipartUpload(
                b -> b.bucket(containerName).key(blobName));
        try {
            for (int i = 1; i <= 3; ++i) {
                int partNumber = i;
                client.uploadPart(b -> b.bucket(containerName).key(blobName)
                                .uploadId(result.uploadId())
                                .partNumber(partNumber),
                        RequestBody.fromInputStream(byteSource.openStream(),
                                byteSource.size()));
            }

            var first = client.listParts(b -> b.bucket(containerName)
                    .key(blobName).uploadId(result.uploadId()).maxParts(2));
            assertThat(first.parts()).extracting(Part::partNumber)
                    .containsExactly(1, 2);
            assertThat(first.isTruncated()).isTrue();
            assertThat(first.maxParts()).isEqualTo(2);
            assertThat(first.partNumberMarker()).isEqualTo(0);
            assertThat(first.nextPartNumberMarker()).isEqualTo(2);

            var second = client.listParts(b -> b.bucket(containerName)
                    .key(blobName).uploadId(result.uploadId()).maxParts(2)
                    .partNumberMarker(first.nextPartNumberMarker()));
            assertThat(second.parts()).extracting(Part::partNumber)
                    .containsExactly(3);
            assertThat(second.isTruncated()).isFalse();
            assertThat(second.partNumberMarker()).isEqualTo(2);
            assertThat(second.nextPartNumberMarker()).isEqualTo(3);

            var past = client.listParts(b -> b.bucket(containerName)
                    .key(blobName).uploadId(result.uploadId())
                    .partNumberMarker(10));
            assertThat(past.parts()).isEmpty();
            assertThat(past.isTruncated()).isFalse();
            assertThat(past.partNumberMarker()).isEqualTo(10);
            assertThat(past.nextPartNumberMarker()).isEqualTo(0);

            assertThatThrownBy(() -> client.listParts(b -> b
                    .bucket(containerName).key(blobName)
                    .uploadId(result.uploadId()).maxParts(-1)))
                    .isInstanceOfSatisfying(S3Exception.class, e -> {
                        assertThat(e.statusCode()).isEqualTo(400);
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("InvalidArgument");
                    });
        } finally {
            client.abortMultipartUpload(b -> b.bucket(containerName)
                    .key(blobName).uploadId(result.uploadId()));
        }
    }

    @Test
    public void testListBuckets() throws Exception {
        var builder = ImmutableList.<String>builder();
        client.listBuckets().buckets()
                .forEach(b -> builder.add(b.name()));
        assertThat(builder.build()).contains(containerName);
    }

    @Test
    public void testContainerExists() throws Exception {
        client.headBucket(b -> b.bucket(containerName));
        try {
            client.headBucket(b -> b.bucket(createRandomContainerName()));
            Fail.failBecauseExceptionWasNotThrown(NoSuchBucketException.class);
        } catch (NoSuchBucketException e) {
            // expected
        } catch (S3Exception e) {
            // some backends return a generic 404 instead of NoSuchBucket
            assertThat(e.statusCode()).isEqualTo(404);
        }
    }

    @Test
    public void testCreateMultipartUploadNoSuchBucket() throws Exception {
        String missing = createRandomContainerName();
        assertThatThrownBy(() -> client.createMultipartUpload(
                b -> b.bucket(missing).key("key")))
                .isInstanceOfSatisfying(S3Exception.class, e -> {
                    assertThat(e.statusCode()).isEqualTo(404);
                    assertThat(e.awsErrorDetails().errorCode())
                            .isEqualTo("NoSuchBucket");
                });
    }

    @Test
    public void testListBucketsPaginated() throws Exception {
        // a shared prefix isolates this from containerName and from whatever
        // else the backend already holds
        String prefix = createRandomContainerName();
        String bucket1 = prefix + "-1";
        String bucket2 = prefix + "-2";
        client.createBucket(b -> b.bucket(bucket1));
        try {
            client.createBucket(b -> b.bucket(bucket2));
            try {
                ListBucketsResponse first = client.listBuckets(
                        b -> b.prefix(prefix).maxBuckets(1));
                assertThat(first.buckets()).hasSize(1);
                assertThat(first.buckets().get(0).name()).isEqualTo(bucket1);
                assertThat(first.prefix()).isEqualTo(prefix);
                // more remain, so the caller is told where to resume
                assertThat(first.continuationToken()).isNotNull();

                ListBucketsResponse second = client.listBuckets(
                        b -> b.prefix(prefix).maxBuckets(1)
                                .continuationToken(first.continuationToken()));
                assertThat(second.buckets()).hasSize(1);
                assertThat(second.buckets().get(0).name()).isEqualTo(bucket2);
                // the last page carries no token, which is how clients stop
                assertThat(second.continuationToken()).isNull();

                ListBucketsResponse both = client.listBuckets(
                        b -> b.prefix(prefix));
                assertThat(both.buckets()).hasSize(2);
                assertThat(both.continuationToken()).isNull();

                // the prefix excludes containerName, which sorts elsewhere
                assertThat(both.buckets().stream().map(Bucket::name))
                        .containsExactly(bucket1, bucket2);
            } finally {
                client.deleteBucket(b -> b.bucket(bucket2));
            }
        } finally {
            client.deleteBucket(b -> b.bucket(bucket1));
        }
    }

    @Test
    public void testListBucketsMaxBucketsInvalid() throws Exception {
        for (int maxBuckets : new int[] {0, -1, 10_001}) {
            try {
                client.listBuckets(b -> b.maxBuckets(maxBuckets));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.awsErrorDetails().errorCode())
                        .isEqualTo("InvalidArgument");
            }
        }
    }

    @Test
    public void testContainerCreateDelete() throws Exception {
        // In us-east-1 S3 answers 200 to creating a bucket the caller
        // already owns, and MiniStack follows it; elsewhere
        // it answers BucketAlreadyOwnedByYou, as S3Proxy's own stores do.
        // https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucket.html
        assumeTrue(!blobStoreType.equals("aws-s3"));
        String containerName2 = createRandomContainerName();
        client.createBucket(b -> b.bucket(containerName2));
        try {
            client.createBucket(b -> b.bucket(containerName2));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("BucketAlreadyOwnedByYou");
        } finally {
            // the duplicate create throws, so a delete inside the try never
            // ran; against a backend that outlives the suite the bucket
            // leaked, and CI runs s3-tests next against that same instance
            client.deleteBucket(b -> b.bucket(containerName2));
        }
    }

    @Test
    public void testContainerCreateObjectLockDisabled() throws Exception {
        // rclone sends this header on every bucket it creates, always, so
        // asking for no object lock has to create an ordinary bucket.
        String containerName2 = createRandomContainerName();
        client.createBucket(b -> b.bucket(containerName2)
                .objectLockEnabledForBucket(false));
        try {
            client.headBucket(b -> b.bucket(containerName2));
        } finally {
            client.deleteBucket(b -> b.bucket(containerName2));
        }
    }

    @Test
    public void testContainerCreateObjectLockEnabled() throws Exception {
        // A store without object lock cannot give the bucket what it asks
        // for, and an ordinary bucket in its place would be less than
        // that.  S3Proxy answers this itself, before the backend sees the
        // request.  testObjectLock covers the stores that keep locks.
        assumeTrue(!blobStore.supportsObjectLock());
        String containerName2 = createRandomContainerName();
        try {
            client.createBucket(b -> b.bucket(containerName2)
                    .objectLockEnabledForBucket(true));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("NotImplemented");
        }
    }

    @Test
    public void testContainerDelete() throws Exception {
        client.headBucket(b -> b.bucket(containerName));
        client.deleteBucket(b -> b.bucket(containerName));
        try {
            client.headBucket(b -> b.bucket(containerName));
            Fail.failBecauseExceptionWasNotThrown(NoSuchBucketException.class);
        } catch (NoSuchBucketException e) {
            // expected
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }
    }

    private void putBlobAndCheckIt(String blobName) throws Exception {
        putBlob(containerName, blobName, BYTE_SOURCE);

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName))) {
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testBlobPutGet() throws Exception {
        putBlobAndCheckIt("blob");
        putBlobAndCheckIt("blob%");
        putBlobAndCheckIt("blob%%");
    }

    @Test
    public void testBlobEscape() throws Exception {
        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName));
        assertThat(listing.contents()).isEmpty();

        putBlobAndCheckIt("blob%");

        listing = client.listObjects(b -> b.bucket(containerName));
        assertThat(listing.contents()).hasSize(1);
        assertThat(listing.contents().iterator().next().key())
                .isEqualTo("blob%");
    }

    @Test
    public void testBlobList() throws Exception {
        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName));
        assertThat(listing.contents()).isEmpty();

        var builder = ImmutableList.<String>builder();
        putBlob(containerName, "blob1", BYTE_SOURCE);
        listing = client.listObjects(b -> b.bucket(containerName));
        listing.contents().forEach(o -> builder.add(o.key()));
        assertThat(builder.build()).containsOnly("blob1");

        var builder2 = ImmutableList.<String>builder();
        putBlob(containerName, "blob2", BYTE_SOURCE);
        listing = client.listObjects(b -> b.bucket(containerName));
        listing.contents().forEach(o -> builder2.add(o.key()));
        assertThat(builder2.build()).containsOnly("blob1", "blob2");
    }

    @Test
    public void testBlobListRecursive() throws Exception {
        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName));
        assertThat(listing.contents()).isEmpty();

        putBlob(containerName, "prefix/blob1", BYTE_SOURCE);
        putBlob(containerName, "prefix/blob2", BYTE_SOURCE);

        var builder = ImmutableList.<String>builder();
        listing = client.listObjects(b -> b.bucket(containerName)
                .delimiter("/"));
        assertThat(listing.contents()).isEmpty();
        listing.commonPrefixes().forEach(cp -> builder.add(cp.prefix()));
        assertThat(builder.build()).containsOnly("prefix/");

        var builder2 = ImmutableList.<String>builder();
        listing = client.listObjects(b -> b.bucket(containerName));
        listing.contents().forEach(o -> builder2.add(o.key()));
        assertThat(builder2.build()).containsOnly("prefix/blob1",
                "prefix/blob2");
        assertThat(listing.commonPrefixes()).isEmpty();
    }

    @Test
    public void testBlobListRecursiveImplicitMarker() throws Exception {
        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName));
        assertThat(listing.contents()).isEmpty();

        putBlob(containerName, "blob1", BYTE_SOURCE);
        putBlob(containerName, "blob2", BYTE_SOURCE);

        listing = client.listObjects(b -> b.bucket(containerName).maxKeys(1));
        assertThat(listing.contents()).hasSize(1);
        assertThat(listing.contents().iterator().next().key()).isEqualTo("blob1");

        listing = client.listObjects(b -> b.bucket(containerName).maxKeys(1)
                .marker("blob1"));
        assertThat(listing.contents()).hasSize(1);
        assertThat(listing.contents().iterator().next().key()).isEqualTo("blob2");
    }

    @Test
    public void testBlobListV2() throws Exception {
        for (int i = 1; i < 5; ++i) {
            putBlob(containerName, String.valueOf(i), BYTE_SOURCE);
        }

        ListObjectsV2Response result = client.listObjectsV2(b -> b
                .bucket(containerName).maxKeys(1).startAfter("1"));
        assertThat(result.continuationToken()).isNullOrEmpty();
        assertThat(result.startAfter()).isEqualTo("1");
        assertThat(result.isTruncated()).isTrue();
        assertThat(result.contents()).hasSize(1);
        assertThat(result.contents().get(0).key()).isEqualTo("2");

        // The token is the store's own -- a key on emulating stores, opaque
        // on a native one -- so page with it rather than asserting its shape.
        String nextToken = result.nextContinuationToken();
        assertThat(nextToken).isNotEmpty();
        result = client.listObjectsV2(b -> b.bucket(containerName).maxKeys(1)
                .continuationToken(nextToken));
        assertThat(result.continuationToken()).isEqualTo(nextToken);
        assertThat(result.startAfter()).isNullOrEmpty();
        assertThat(result.isTruncated()).isTrue();
        assertThat(result.contents()).hasSize(1);
        assertThat(result.contents().get(0).key()).isEqualTo("3");

        String nextToken2 = result.nextContinuationToken();
        assertThat(nextToken2).isNotEmpty();
        result = client.listObjectsV2(b -> b.bucket(containerName).maxKeys(1)
                .continuationToken(nextToken2));
        assertThat(result.continuationToken()).isEqualTo(nextToken2);
        assertThat(result.nextContinuationToken()).isNull();
        assertThat(result.startAfter()).isNullOrEmpty();
        assertThat(result.isTruncated()).isFalse();
        assertThat(result.contents()).hasSize(1);
        assertThat(result.contents().get(0).key()).isEqualTo("4");
    }

    /**
     * A client may hold start-after for the whole listing and add the
     * continuation token as it pages, sending both.  S3 ignores start-after
     * once a token is present rather than refusing the pair, so the second
     * page follows the token.
     */
    @Test
    public void testBlobListV2StartAfterAndContinuationToken()
            throws Exception {
        for (int i = 1; i < 5; ++i) {
            putBlob(containerName, String.valueOf(i), BYTE_SOURCE);
        }

        ListObjectsV2Response result = client.listObjectsV2(b -> b
                .bucket(containerName).maxKeys(1).startAfter("1"));
        assertThat(result.contents().get(0).key()).isEqualTo("2");

        String nextToken = result.nextContinuationToken();
        result = client.listObjectsV2(b -> b.bucket(containerName).maxKeys(1)
                .startAfter("1").continuationToken(nextToken));

        // Following start-after would repeat "2"; the token moves on to "3".
        assertThat(result.contents()).hasSize(1);
        assertThat(result.contents().get(0).key()).isEqualTo("3");
        // Both are echoed back as sent, ignored or not.
        assertThat(result.startAfter()).isEqualTo("1");
        assertThat(result.continuationToken()).isEqualTo(nextToken);
    }

    /**
     * start-after names any key, not only one a page ended on: a name no
     * listing has ever returned, and one no blob carries at all.  A store
     * that reads the parameter as a token it minted refuses both, which is
     * what issue #938 reported.
     */
    @Test
    public void testBlobListV2StartAfterArbitraryKey() throws Exception {
        putBlob(containerName, "blob1", BYTE_SOURCE);
        putBlob(containerName, "blob3", BYTE_SOURCE);

        // A name falling between two keys, which no listing ever handed out.
        ListObjectsV2Response result = client.listObjectsV2(
                b -> b.bucket(containerName).startAfter("blob2"));
        assertThat(result.contents()).hasSize(1);
        assertThat(result.contents().get(0).key()).isEqualTo("blob3");
        assertThat(result.isTruncated()).isFalse();

        // One past the last key leaves nothing to report.
        result = client.listObjectsV2(
                b -> b.bucket(containerName).startAfter("blob9"));
        assertThat(result.contents()).isEmpty();
        assertThat(result.isTruncated()).isFalse();

        // One before the first excludes nothing.
        result = client.listObjectsV2(
                b -> b.bucket(containerName).startAfter("blob0"));
        assertThat(result.contents()).hasSize(2);
    }

    /**
     * A delimited listing pages by the common prefix it reported, and
     * start-after naming that prefix skips the whole group rather than
     * reporting it again: S3 compares start-after against the name it
     * reports, not the keys rolled up behind it.
     */
    @Test
    public void testBlobListV2StartAfterCommonPrefix() throws Exception {
        putBlob(containerName, "boo/bar", BYTE_SOURCE);
        putBlob(containerName, "boo/baz", BYTE_SOURCE);
        putBlob(containerName, "cquux/thud", BYTE_SOURCE);

        ListObjectsV2Response result = client.listObjectsV2(
                b -> b.bucket(containerName).delimiter("/"));
        assertThat(result.contents()).isEmpty();
        assertThat(result.commonPrefixes().stream()
                .map(CommonPrefix::prefix)).containsExactly("boo/", "cquux/");

        result = client.listObjectsV2(b -> b.bucket(containerName)
                .delimiter("/").startAfter("boo/"));
        assertThat(result.contents()).isEmpty();
        assertThat(result.commonPrefixes().stream()
                .map(CommonPrefix::prefix)).containsExactly("cquux/");
    }

    @Test
    public void testBlobMetadata() throws Exception {
        String blobName = "blob";
        putBlob(containerName, blobName, BYTE_SOURCE);

        HeadObjectResponse newMetadata = client.headObject(
                b -> b.bucket(containerName).key(blobName));
        assertThat(newMetadata.contentLength())
                .isEqualTo(BYTE_SOURCE.size());
    }

    @Test
    public void testBlobMetadataUnderscore() throws Exception {
        // S3 allows an underscore in a user-metadata name, but a backend
        // reached over HTTP may not see one: WSGI, and CGI before it, fold
        // '-' and '_' in a header name together, so OpenStack Swift drops
        // any name that contains one rather than guess which was meant.
        // Losing metadata that way is silent, so assert it survives.
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String blobName = "blob-underscore-metadata";
        // A plain name rides along as a control, but no dashed one: Azure
        // takes a metadata name only if it is a valid C# identifier, so a
        // dash there is a separate limitation from the underscore here.
        var userMetadata = Map.of(
                "under_score", "value1",
                "two_under_scores", "value2",
                "plain", "value3");

        client.putObject(b -> b.bucket(containerName).key(blobName)
                        .metadata(userMetadata),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size()));

        HeadObjectResponse metadata = client.headObject(
                b -> b.bucket(containerName).key(blobName));
        assertThat(metadata.metadata()).isEqualTo(userMetadata);
    }

    @Test
    public void testBlobRemove() throws Exception {
        String blobName = "blob";
        putBlob(containerName, blobName, BYTE_SOURCE);
        assertThat(client.headObject(
                b -> b.bucket(containerName).key(blobName))).isNotNull();

        client.deleteObject(b -> b.bucket(containerName).key(blobName));
        try {
            client.headObject(b -> b.bucket(containerName).key(blobName));
            Fail.failBecauseExceptionWasNotThrown(NoSuchKeyException.class);
        } catch (NoSuchKeyException e) {
            // expected
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }

        client.deleteObject(b -> b.bucket(containerName).key(blobName));
    }

    /**
     * A PUT that is refused stores nothing, and that includes the prefixes
     * of its key: the nio2 stores left the directories they had made for
     * it, which listed as common prefixes and held DeleteBucket to 409.
     */
    @Test
    public void testFailedPutLeavesNoPrefix() throws Exception {
        try {
            client.putObject(b -> b.bucket(containerName)
                    .key("failed-put/dir/key")
                    // the digest of no bytes
                    .contentMD5("1B2M2Y8AsgTpgAmY7PhCfg=="),
                    RequestBody.fromString("content"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
        }

        var listing = client.listObjectsV2(b -> b.bucket(containerName)
                .delimiter("/"));
        assertThat(listing.commonPrefixes()).isEmpty();
        assertThat(listing.contents()).isEmpty();
    }

    /**
     * A key ending in a slash is a directory on the nio2 stores, which keeps
     * no content, but its body is verified like any other: the stores
     * answered without reading it, so a digest that did not describe the
     * body was accepted and reported as the checksum of the marker.
     */
    @Test
    public void testDirectoryMarkerBodyIsVerified() throws Exception {
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));

        String marker = "verified-marker/";
        // A marker with content is refused, since 083c501 for the content
        // itself, before or after its digest is looked at.
        try {
            client.putObject(b -> b.bucket(containerName).key(marker)
                    // the digest of no bytes
                    .contentMD5("1B2M2Y8AsgTpgAmY7PhCfg=="),
                    RequestBody.fromString("content"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
        }
        // An empty one is held to its digest: this is the SHA-256 of
        // "content", which an empty marker would have reported as its own.
        try {
            client.putObject(b -> b.bucket(containerName).key(marker)
                    .checksumSHA256(
                            "7XACtDnprIRfIjV9giusFERzD722AW0+yUMil7nsn3M="),
                    RequestBody.empty());
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo("BadDigest");
        }

        var listing = client.listObjectsV2(b -> b.bucket(containerName)
                .delimiter("/"));
        assertThat(listing.commonPrefixes()).isEmpty();
        assertThat(listing.contents()).isEmpty();
    }

    /**
     * Nor does a directory marker answer for content it did not keep: a
     * checksum that is right for a body the store dropped is wrong for the
     * empty object a read finds, and so is one left by an earlier marker.
     */
    @Test
    public void testDirectoryMarkerChecksumDescribesMarker() throws Exception {
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String marker = "checksum-marker/";
        var content = "content".getBytes(StandardCharsets.UTF_8);
        // a body the marker cannot keep is refused, its checksum with it
        assertThatThrownBy(() -> client.putObject(b -> b
                .bucket(containerName).key(marker)
                .checksumSHA256(Base64.getEncoder().encodeToString(
                        Hashing.sha256().hashBytes(content).asBytes())),
                RequestBody.fromBytes(content)))
                .isInstanceOfSatisfying(S3Exception.class,
                        e -> assertThat(e.statusCode()).isEqualTo(400));
        HeadObjectResponse metadata;

        // the checksum of no bytes does describe the marker
        String emptySha256 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        client.putObject(b -> b.bucket(containerName).key(marker)
                .checksumSHA256(emptySha256), RequestBody.empty());
        metadata = client.headObject(b -> b.bucket(containerName).key(marker)
                .checksumMode(ChecksumMode.ENABLED));
        assertThat(metadata.checksumSHA256()).isEqualTo(emptySha256);

        // and goes when the marker is written again without it
        String emptyCrc32 = "AAAAAA==";
        client.putObject(b -> b.bucket(containerName).key(marker)
                .checksumCRC32(emptyCrc32), RequestBody.empty());
        metadata = client.headObject(b -> b.bucket(containerName).key(marker)
                .checksumMode(ChecksumMode.ENABLED));
        assertThat(metadata.checksumSHA256()).isNull();
        assertThat(metadata.checksumCRC32()).isEqualTo(emptyCrc32);
    }

    /**
     * The names a store keeps for itself are reserved at the top of a
     * bucket.  Under a prefix they are keys like any other: the nio2 stores
     * accepted such a PUT and then left the object out of every listing.
     */
    @Test
    public void testReservedNameUnderPrefixIsListed() throws Exception {
        var keys = List.of("dir/.mpus-key", "dir/.s3proxy-slash",
                "dir/.s3proxy-versions");
        for (String key : keys) {
            client.putObject(b -> b.bucket(containerName).key(key),
                    RequestBody.fromString("content"));
        }

        assertThat(client.listObjectsV2(b -> b.bucket(containerName))
                .contents()).extracting(S3Object::key)
                .containsExactlyElementsOf(keys);
        assertThat(client.listObjectsV2(b -> b.bucket(containerName)
                .prefix("dir/").delimiter("/"))
                .contents()).extracting(S3Object::key)
                .containsExactlyElementsOf(keys);
    }

    /**
     * "key" and "key/" are two keys.  A filesystem cannot hold both, and a
     * store on one may refuse the second, but whatever it does with "key/"
     * must leave the object "key" alone: the nio2 stores resolved both to
     * one file, so a PUT of "key/" rewrote the object's ETag, a GET of it
     * returned the object and a DELETE of it deleted the object.
     */
    @Test
    public void testTrailingSlashKeyIsNotTheObject() throws Exception {
        String key = "slash-is-not-the-object";
        String slashKey = key + "/";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("content"));
        String eTag = client.headObject(b -> b.bucket(containerName)
                .key(key)).eTag();

        boolean stored;
        try {
            client.putObject(b -> b.bucket(containerName).key(slashKey),
                    RequestBody.empty());
            stored = true;
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            stored = false;
        }
        assertThat(client.headObject(b -> b.bucket(containerName)
                .key(key)).eTag()).isEqualTo(eTag);

        if (stored) {
            assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                    .key(slashKey)).asByteArray()).isEmpty();
        } else {
            try {
                client.getObjectAsBytes(b -> b.bucket(containerName)
                        .key(slashKey));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(404);
            }
        }

        client.deleteObject(b -> b.bucket(containerName).key(slashKey));
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(key)).asUtf8String()).isEqualTo("content");
    }

    /**
     * "key" and "key/name" are two keys as well.  A store on a filesystem
     * may refuse the second, which needs a directory where the object is,
     * but must leave the object "key" alone: where the filesystem keeps no
     * extended attributes, as behind sftp, the nio2 stores failed the PUT
     * and then removed the object as an empty directory the PUT had made.
     */
    @Test
    public void testKeyUnderAnObjectIsNotTheObject() throws Exception {
        String key = "object-is-not-a-prefix";
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromString("content"));

        try {
            client.putObject(b -> b.bucket(containerName).key(key + "/name"),
                    RequestBody.fromString("below"));
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
        }

        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(key)).asUtf8String()).isEqualTo("content");
    }

    /**
     * The other way about: whatever a store does with "key" must leave the
     * object "key/" alone.  The nio2 stores keep "key/" as a directory and
     * publish "key" by renaming a file onto that path, which rename(2)
     * refuses but REPLACE_EXISTING may carry out by deleting an empty
     * directory: on the transient store a PUT of "key" deleted "key/".
     */
    @Test
    public void testObjectIsNotTheTrailingSlashKey() throws Exception {
        // a directory marker is a directory plus an xattr, which sftp
        // cannot keep
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String key = "object-is-not-the-slash-key";
        String slashKey = key + "/";
        client.putObject(b -> b.bucket(containerName).key(slashKey)
                .metadata(Map.of("department", "finance")),
                RequestBody.empty());

        boolean stored;
        try {
            client.putObject(b -> b.bucket(containerName).key(key),
                    RequestBody.fromString("content"));
            stored = true;
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            stored = false;
        }
        assertThat(client.headObject(b -> b.bucket(containerName)
                .key(slashKey)).metadata())
                .containsEntry("department", "finance");

        if (stored) {
            assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                    .key(key)).asUtf8String()).isEqualTo("content");
        } else {
            try {
                client.getObjectAsBytes(b -> b.bucket(containerName)
                        .key(key));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(404);
            }
            // nor is the directory lost to the keys below it
            client.putObject(b -> b.bucket(containerName)
                    .key(slashKey + "below"),
                    RequestBody.fromString("content"));
        }
    }

    @Test
    public void testDirectoryMarkerWithoutTrailingSlash() throws Exception {
        // Real S3 distinguishes "foo" from "foo/" as literal keys. The
        // nio2blob backends use POSIX paths and used to conflate them.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        // a directory marker is a directory plus an xattr, which sftp
        // cannot keep
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String dirName = "testrun-7560";
        String marker = dirName + "/";
        client.putObject(b -> b.bucket(containerName).key(marker),
                RequestBody.empty());

        // sanity: HEAD/GET on the marker itself works
        assertThat(client.headObject(
                b -> b.bucket(containerName).key(marker))).isNotNull();

        // HEAD without trailing slash must 404
        try {
            client.headObject(b -> b.bucket(containerName).key(dirName));
            Fail.failBecauseExceptionWasNotThrown(NoSuchKeyException.class);
        } catch (NoSuchKeyException e) {
            // expected
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }

        // GET without trailing slash must 404
        try {
            client.getObject(b -> b.bucket(containerName).key(dirName));
            Fail.failBecauseExceptionWasNotThrown(NoSuchKeyException.class);
        } catch (NoSuchKeyException e) {
            // expected
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }

        // CopyObject with non-slash source must 404
        try {
            client.copyObject(b -> b.sourceBucket(containerName)
                    .sourceKey(dirName)
                    .destinationBucket(containerName)
                    .destinationKey("copy-dest"));
            Fail.failBecauseExceptionWasNotThrown(NoSuchKeyException.class);
        } catch (NoSuchKeyException e) {
            // expected
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }

        // DELETE without trailing slash must NOT remove the marker.
        // (S3 DeleteObject is idempotent, so the call itself succeeds.)
        client.deleteObject(b -> b.bucket(containerName).key(dirName));
        assertThat(client.headObject(
                b -> b.bucket(containerName).key(marker))).isNotNull();
    }

    @Test
    public void testDeleteDirectoryMarkerWithContents() throws Exception {
        // Deleting a directory-marker key whose directory still holds objects
        // must succeed and remove only the marker, not fail with 500 because
        // the underlying directory is non-empty.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        // a directory marker is a directory plus an xattr, which sftp
        // cannot keep, so it refuses the marker
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String marker = "testdir-9142/";
        client.putObject(b -> b.bucket(containerName).key(marker),
                RequestBody.empty());
        putBlob(containerName, marker + "child", BYTE_SOURCE);

        // Deleting the marker succeeds even though the directory is non-empty.
        client.deleteObject(b -> b.bucket(containerName).key(marker));

        // The marker object is gone...
        try {
            client.headObject(b -> b.bucket(containerName).key(marker));
            Fail.failBecauseExceptionWasNotThrown(NoSuchKeyException.class);
        } catch (NoSuchKeyException e) {
            // expected
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
        }

        // ...but the object beneath it remains.
        assertThat(client.headObject(
                b -> b.bucket(containerName).key(marker + "child")))
                .isNotNull();
    }

    @Test
    public void testDirectoryMarkerMetadataIsReplaced() throws Exception {
        // A marker is the directory itself and its attributes are written in
        // place.  Neither overwriting the marker nor deleting it from above
        // the keys that keep its directory may leave the old metadata to be
        // served with the next marker stored there.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String marker = "testdir-stale-metadata/";
        client.putObject(b -> b.bucket(containerName).key(marker)
                .contentDisposition("attachment; filename=old")
                .metadata(Map.of("old", "value")),
                RequestBody.empty());
        putBlob(containerName, marker + "child", BYTE_SOURCE);

        client.putObject(b -> b.bucket(containerName).key(marker)
                .cacheControl("no-store")
                .metadata(Map.of("new", "value")),
                RequestBody.empty());
        HeadObjectResponse overwritten = client.headObject(
                b -> b.bucket(containerName).key(marker));
        assertThat(overwritten.metadata()).isEqualTo(Map.of("new", "value"));
        assertThat(overwritten.contentDisposition()).isNull();
        assertThat(overwritten.cacheControl()).isEqualTo("no-store");

        client.deleteObject(b -> b.bucket(containerName).key(marker));
        client.putObject(b -> b.bucket(containerName).key(marker),
                RequestBody.empty());
        HeadObjectResponse recreated = client.headObject(
                b -> b.bucket(containerName).key(marker));
        assertThat(recreated.metadata()).isEmpty();
        assertThat(recreated.cacheControl()).isNull();
    }

    @Test
    public void testDirectoryMarkerListMetadata() throws Exception {
        // Per the S3 API every <Contents> entry in a ListObjects(V1/V2)
        // response must carry <Size>, <LastModified> and <ETag>, even for a
        // "directory placeholder" key (one ending in "/"). The nio2 backends
        // used to omit them for such keys, so spec-abiding clients (e.g.
        // Hadoop's S3A connector) read a null/absent size and NPE.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        // a directory marker is a directory plus an xattr, which sftp
        // cannot keep
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String marker = "dir-marker/";
        client.putObject(b -> b.bucket(containerName).key(marker),
                RequestBody.empty());

        // sanity: the server knows the marker's size via HEAD
        assertThat(client.headObject(
                b -> b.bucket(containerName).key(marker)).contentLength())
                .isEqualTo(0L);

        // ListObjectsV2 must report Size/LastModified/ETag for the marker.
        ListObjectsV2Response v2 = client.listObjectsV2(
                b -> b.bucket(containerName));
        S3Object v2Marker = v2.contents().stream()
                .filter(o -> o.key().equals(marker))
                .findFirst().orElse(null);
        assertThat(v2Marker).isNotNull();
        assertThat(v2Marker.size()).isEqualTo(0L);
        assertThat(v2Marker.lastModified()).isNotNull();
        assertThat(v2Marker.eTag()).isNotBlank();

        // ListObjects (v1) must do the same.
        ListObjectsResponse v1 = client.listObjects(
                b -> b.bucket(containerName));
        S3Object v1Marker = v1.contents().stream()
                .filter(o -> o.key().equals(marker))
                .findFirst().orElse(null);
        assertThat(v1Marker).isNotNull();
        assertThat(v1Marker.size()).isEqualTo(0L);
        assertThat(v1Marker.lastModified()).isNotNull();
        assertThat(v1Marker.eTag()).isNotBlank();
    }

    @Test
    public void testDirectoryMarkerListSelfPrefix() throws Exception {
        // Listing with a prefix equal to a directory-marker key
        // ("dir-marker/") must return that marker object itself, exactly as
        // real S3 returns keys >= prefix that start with the prefix. Hadoop
        // S3A's empty-directory probe (list prefix="<dir>/" delimiter="/")
        // relies on this; otherwise getFileStatus(<dir>) throws
        // FileNotFoundException, breaking HBase bulk load.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        // a directory marker is a directory plus an xattr, which sftp
        // cannot keep
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String marker = "dir-marker/";
        client.putObject(b -> b.bucket(containerName).key(marker),
                RequestBody.empty());

        // The key equals the prefix, so its remainder after the prefix is
        // empty and it belongs in <Contents>, not <CommonPrefixes>.
        ListObjectsV2Response v2 = client.listObjectsV2(b -> b
                .bucket(containerName).prefix(marker).delimiter("/"));
        S3Object v2Self = v2.contents().stream()
                .filter(o -> o.key().equals(marker))
                .findFirst().orElse(null);
        assertThat(v2Self).isNotNull();
        assertThat(v2Self.size()).isEqualTo(0L);

        // ListObjects (v1) with the same prefix must do the same.
        ListObjectsResponse v1 = client.listObjects(b -> b
                .bucket(containerName).prefix(marker).delimiter("/"));
        S3Object v1Self = v1.contents().stream()
                .filter(o -> o.key().equals(marker))
                .findFirst().orElse(null);
        assertThat(v1Self).isNotNull();
        assertThat(v1Self.size()).isEqualTo(0L);
    }

    @Test
    public void testSlashKeyIsDistinctObject() throws Exception {
        // Real S3 accepts "/" as a legitimate object key distinct from the
        // bucket. In the nio2 backends "/" resolves to the filesystem root, so
        // it is stored under a reserved child rather than being munged onto
        // the container directory (which previously let DELETE/PUT of "/"
        // mutate the bucket). s3fs-fuse depends on this: touching the mount
        // point PUTs the bucket-root directory marker whose key is "/".
        //
        // Driven at the BlobStore layer: a key of "/" produces a "//" request
        // path whose empty segment the AWS SDK's SigV4 canonicalization signs
        // incompatibly (a client artifact, not a server behavior), so it 403s
        // before reaching the backend. The s3fs integration test covers the
        // end-to-end HTTP path with a client that signs "//" correctly.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        // the "/" object is backed by a directory-marker blob, whose
        // identity is an xattr that sftp cannot keep
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        TestUtils.putBlob(blobStore, containerName, "sibling.txt",
                ByteSource.wrap(new byte[4]));

        // PUT key "/" as a 0-byte directory marker with user metadata,
        // mimicking an s3fs mount-point stamp.
        blobStore.putBlob(TestUtils.putRequest(containerName, "/",
                ByteSource.empty()).toBuilder()
                .metadata(Map.of("mode", "16832"))
                .build(), ByteSource.empty().openStream());

        // The bucket and the unrelated object survive the PUT.
        assertThat(blobStore.containerExists(containerName)).isTrue();
        assertThat(blobStore.blobExists(containerName, "sibling.txt")).isTrue();

        // "/" round-trips as its own distinct 0-byte object with the metadata.
        var meta = blobStore.blobMetadata(containerName, "/");
        assertThat(meta.contentLength()).isEqualTo(0L);
        assertThat(meta.metadata()).containsEntry("mode", "16832");

        // The reserved backing store is hidden, but the key it stands for
        // is listed like any other: an object no listing shows is one its
        // owner cannot find to delete, and the bucket cannot be deleted
        // around it.
        ListObjectsV2Response list = client.listObjectsV2(
                b -> b.bucket(containerName));
        assertThat(list.contents().stream().map(S3Object::key))
                .containsExactly("/", "sibling.txt");
        assertThat(list.contents().get(0).size()).isEqualTo(0L);
        list = client.listObjectsV2(
                b -> b.bucket(containerName).delimiter("/"));
        assertThat(list.commonPrefixes()).extracting(CommonPrefix::prefix)
                .containsExactly("/");
        assertThat(list.contents().stream().map(S3Object::key))
                .containsExactly("sibling.txt");
        // as the prefix itself it is an object, whatever the delimiter
        list = client.listObjectsV2(
                b -> b.bucket(containerName).prefix("/").delimiter("/"));
        assertThat(list.commonPrefixes()).isEmpty();
        assertThat(list.contents().stream().map(S3Object::key))
                .containsExactly("/");
        // and it keeps its place in the order when a listing is paged
        assertThat(client.listObjectsV2(
                b -> b.bucket(containerName).startAfter("/")).contents()
                .stream().map(S3Object::key)).containsExactly("sibling.txt");
        // ListObjectVersions takes what is current from the same listing
        if (blobStore.supportsVersioning()) {
            assertThat(client.listObjectVersions(
                    b -> b.bucket(containerName)).versions())
                    .extracting(version -> version.key())
                    .containsExactly("/", "sibling.txt");
        }
        // the backing store's own name matches no prefix
        for (String prefix : List.of(".s3proxy-s", ".s3proxy-slash",
                ".s3proxy-slash/")) {
            list = client.listObjectsV2(
                    b -> b.bucket(containerName).prefix(prefix));
            assertThat(list.contents()).isEmpty();
            assertThat(list.commonPrefixes()).isEmpty();
        }

        // DELETE "/" removes only that object, never the bucket or the sibling.
        blobStore.removeBlob(containerName, "/");
        assertThat(blobStore.containerExists(containerName)).isTrue();
        assertThat(blobStore.blobExists(containerName, "sibling.txt")).isTrue();
        assertThat(blobStore.blobExists(containerName, "/")).isFalse();
    }

    @Test
    public void testSlashKeyDeleteDoesNotDeleteEmptyBucket() throws Exception {
        // The original vulnerability: DELETE bucket/%2F ran
        // Files.delete(containerPath) and silently removed an empty bucket.
        // Removing key "/" must be an idempotent no-op on the empty bucket.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));

        blobStore.removeBlob(containerName, "/");
        assertThat(blobStore.containerExists(containerName)).isTrue();
    }

    @Test
    public void testSlashKeyDoesNotKeepBucketFromDelete() throws Exception {
        // The key "/" was left out of every listing, so a bucket holding it
        // listed as empty while DeleteBucket refused it as not.  Emptying a
        // bucket from its listing has to be enough to delete it.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        blobStore.putBlob(TestUtils.putRequest(containerName, "/",
                ByteSource.empty()), ByteSource.empty().openStream());

        ListObjectsV2Response list = client.listObjectsV2(
                b -> b.bucket(containerName));
        assertThat(list.contents().stream().map(S3Object::key))
                .containsExactly("/");
        for (S3Object object : list.contents()) {
            blobStore.removeBlob(containerName, object.key());
        }
        client.deleteBucket(b -> b.bucket(containerName));
        assertThat(blobStore.containerExists(containerName)).isFalse();
    }

    /**
     * If-Match and If-None-Match on a copy guard the destination, in the
     * forms S3 takes: an If-Match naming an ETag and If-None-Match: *.
     * Every store that judges them is covered; the rest refuse the request.
     */
    @Test
    public void testCopyObjectDestinationConditions() throws Exception {
        // Swift and sftp judge no condition on a copy
        assumeTrue(!blobStoreType.equals("openstack-swift") &&
                !blobStoreType.equals("sftp"));
        String source = "testCopyObjectDestinationConditions-source";
        String dest = "testCopyObjectDestinationConditions-dest";
        String sourceETag = client.putObject(
                b -> b.bucket(containerName).key(source),
                RequestBody.fromString("new")).eTag();

        // nothing there to have matched
        assertThatThrownBy(() -> client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey(source)
                .destinationBucket(containerName).destinationKey(dest)
                .ifMatch(sourceETag)))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(
                        ((S3Exception) thrown).statusCode()).isEqualTo(404));

        // If-None-Match: * writes a destination that is not there
        client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey(source)
                .destinationBucket(containerName).destinationKey(dest)
                .ifNoneMatch("*"));
        // and refuses one that is
        String destETag = client.putObject(
                b -> b.bucket(containerName).key(dest),
                RequestBody.fromString("old")).eTag();
        assertThatThrownBy(() -> client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey(source)
                .destinationBucket(containerName).destinationKey(dest)
                .ifNoneMatch("*")))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(
                        ((S3Exception) thrown).statusCode()).isEqualTo(412));

        // an ETag the destination does not have
        assertThatThrownBy(() -> client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey(source)
                .destinationBucket(containerName).destinationKey(dest)
                .ifMatch("\"0123456789abcdef0123456789abcdef\"")))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(
                        ((S3Exception) thrown).statusCode()).isEqualTo(412));
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(dest)).asUtf8String()).isEqualTo("old");

        // and the one it has
        client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey(source)
                .destinationBucket(containerName).destinationKey(dest)
                .ifMatch(destETag));
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(dest)).asUtf8String()).isEqualTo("new");
    }

    /**
     * The ETag a copy reports is the ETag of the object it left.  azureblob
     * set a REPLACE copy's metadata in a second request, which changes the
     * ETag, so the one in the response had already gone stale.
     */
    @Test
    public void testCopyObjectReplaceReportsItsETag() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("replace-source")
                .metadata(Map.of("from", "source")),
                RequestBody.fromString("content"));

        var copy = client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("replace-source").destinationBucket(containerName)
                .destinationKey("replace-copy")
                .metadataDirective("REPLACE")
                .metadata(Map.of("to", "copy")));

        var head = client.headObject(b -> b.bucket(containerName)
                .key("replace-copy"));
        // sftp keeps none of an object's metadata
        if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            assertThat(head.metadata()).containsExactly(
                    Map.entry("to", "copy"));
        }
        assertThat(copy.copyObjectResult().eTag()).isEqualTo(head.eTag());
    }

    /** The bucket is what is missing, not the source, which is there. */
    @Test
    public void testCopyObjectToAMissingBucket() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("copy-source"),
                RequestBody.fromString("content"));
        String missing = createRandomContainerName();
        for (String directive : List.of("COPY", "REPLACE")) {
            assertThatThrownBy(() -> client.copyObject(b -> b
                    .sourceBucket(containerName).sourceKey("copy-source")
                    .destinationBucket(missing).destinationKey("copy")
                    .metadataDirective(directive)))
                    .as(directive)
                    .isInstanceOfSatisfying(S3Exception.class, e -> {
                        assertThat(e.statusCode()).isEqualTo(404);
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("NoSuchBucket");
                    });
        }
    }

    /**
     * REPLACE replaces the content headers with the rest of the metadata: S3
     * clears those the copy does not name.  Azure kept all of the source's,
     * and Swift its Cache-Control and Expires.
     */
    @Test
    public void testCopyObjectReplaceDropsContentHeaders() throws Exception {
        boolean emulated = blobStoreEndpoint.startsWith("http:");
        // fake-gcs-server keeps those a copy does not name, unlike GCS
        assumeTrue(!blobStoreType.equals("google-cloud-storage") ||
                !emulated);

        client.putObject(b -> b.bucket(containerName).key("headers-source")
                .cacheControl("max-age=3600")
                .contentDisposition("attachment; filename=old.jpg")
                .contentEncoding("compress")
                .contentLanguage("fr")
                .contentType("text/plain")
                .expires(Instant.parse("2040-01-01T00:00:00Z")),
                RequestBody.fromString("content"));

        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("headers-source").destinationBucket(containerName)
                .destinationKey("headers-copy")
                .metadataDirective("REPLACE")
                .contentType("text/html"));

        var head = client.headObject(b -> b.bucket(containerName)
                .key("headers-copy"));
        assertThat(head.cacheControl()).isNull();
        assertThat(head.contentDisposition()).isNull();
        // MiniStack keeps this one, unlike S3
        if (!blobStoreType.equals("aws-s3") || !emulated) {
            assertThat(head.contentEncoding()).isNull();
        }
        assertThat(head.contentLanguage()).isNull();
        assertThat(head.expiresString()).isNull();
        // sftp keeps none of an object's metadata
        if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
            assertThat(head.contentType()).isEqualTo("text/html");
        }
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key("headers-copy")).asUtf8String()).isEqualTo("content");
    }

    /**
     * A copy that replaces the metadata may not set the entry this proxy
     * keeps a validated checksum under, which a checksum-mode read reports
     * back as the object's checksum.
     */
    @Test
    public void testCopyObjectReplaceCannotForgeAChecksum() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("forge-source"),
                RequestBody.fromString("content"));

        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("forge-source").destinationBucket(containerName)
                .destinationKey("forge-copy")
                .metadataDirective("REPLACE")
                .metadata(Map.of("s3proxy_checksum_crc32", "AAAAAA==")));

        var head = client.headObject(b -> b.bucket(containerName)
                .key("forge-copy").checksumMode(ChecksumMode.ENABLED));
        assertThat(head.checksumCRC32()).isNotEqualTo("AAAAAA==");
        assertThat(head.metadata()).isEmpty();
    }

    /**
     * Expires is metadata like the other content headers, kept by a copy
     * and replaced by one that replaces; the storage class is the copy's
     * own.  The nio2 stores carried neither.
     */
    @Test
    public void testCopyObjectExpiresAndStorageClass() throws Exception {
        assumeTrue(blobStoreType.equals("transient") ||
                blobStoreType.equals("filesystem"));

        var expires = Instant.parse("2040-01-01T00:00:00Z");
        var later = Instant.parse("2050-01-01T00:00:00Z");
        client.putObject(b -> b.bucket(containerName).key("expires-source")
                .expires(expires).storageClass(StorageClass.STANDARD_IA),
                RequestBody.fromString("content"));
        String expiresString = client.headObject(b -> b
                .bucket(containerName).key("expires-source"))
                .expiresString();
        assertThat(expiresString).isNotNull();

        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("expires-source").destinationBucket(containerName)
                .destinationKey("expires-copy"));
        var copy = client.headObject(b -> b.bucket(containerName)
                .key("expires-copy"));
        assertThat(copy.expiresString()).isEqualTo(expiresString);
        // not the source's: a copy rests in STANDARD unless it asks
        assertThat(copy.storageClass()).isNotEqualTo(
                StorageClass.STANDARD_IA);

        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("expires-source").destinationBucket(containerName)
                .destinationKey("expires-replace")
                .metadataDirective("REPLACE").expires(later)
                .storageClass(StorageClass.GLACIER));
        var replace = client.headObject(b -> b.bucket(containerName)
                .key("expires-replace"));
        assertThat(replace.expiresString()).isNotNull()
                .isNotEqualTo(expiresString);
        assertThat(replace.storageClass()).isEqualTo(StorageClass.GLACIER);
    }

    /** A copy into another storage class keeps the source's metadata. */
    @Test
    public void testCopyObjectStorageClassKeepsMetadata() throws Exception {
        // As in testStorageClass
        assumeTrue(!blobStoreType.equals("openstack-swift"));
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));
        // fake-gcs-server drops the class that a copy names
        assumeTrue(!blobStoreType.equals("google-cloud-storage") ||
                !blobStoreEndpoint.startsWith("http:"));

        client.putObject(b -> b.bucket(containerName).key("class-source")
                .contentType("text/x-class").metadata(Map.of("k", "v")),
                RequestBody.fromString("content"));
        for (var directive : List.of("COPY", "REPLACE")) {
            client.copyObject(b -> b.sourceBucket(containerName)
                    .sourceKey("class-source")
                    .destinationBucket(containerName)
                    .destinationKey("class-copy")
                    .metadataDirective(directive)
                    .contentType("text/x-class").metadata(Map.of("k", "v"))
                    .storageClass(StorageClass.STANDARD_IA));
            var copy = client.headObject(b -> b.bucket(containerName)
                    .key("class-copy"));
            assertThat(copy.storageClass()).as(directive)
                    .isEqualTo(StorageClass.STANDARD_IA);
            assertThat(copy.contentType()).as(directive)
                    .isEqualTo("text/x-class");
            assertThat(copy.metadata()).as(directive)
                    .containsEntry("k", "v");
        }
    }

    @Test
    public void testMultipartUploadPublicRead() throws Exception {
        // NTFS has no permission bits for the store to keep an ACL in
        assumeTrue(!TestUtils.filesystemOnWindows());
        // Azure and Swift grant read at the container
        assumeTrue(!blobStoreType.equals("azureblob") &&
                !blobStoreType.equals("openstack-swift"));
        TestUtils.allowAcls(blobStore, containerName);

        // The access an upload is created with is the access the object it
        // completes has, although the completion does not restate it.
        String key = "multipart-public-read";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(key)
                .acl(ObjectCannedACL.PUBLIC_READ)).uploadId();
        var part = client.uploadPart(b -> b.bucket(containerName).key(key)
                        .uploadId(uploadId).partNumber(1),
                RequestBody.fromString("content"));
        client.completeMultipartUpload(b -> b.bucket(containerName).key(key)
                .uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(part.eTag()).build())
                        .build()));

        assertThat(blobStore.getBlobAccess(containerName, key))
                .isEqualTo(ObjectCannedACL.PUBLIC_READ);
    }

    @Test
    public void testCopyObjectPublicRead() throws Exception {
        // NTFS has no permission bits for the store to keep an ACL in
        assumeTrue(!TestUtils.filesystemOnWindows());
        // Azure and Swift grant read at the container, so a per-blob ACL has
        // nowhere to live and the copy is refused instead.
        assumeTrue(!blobStoreType.equals("azureblob") &&
                !blobStoreType.equals("openstack-swift"));
        TestUtils.allowAcls(blobStore, containerName);

        client.putObject(b -> b.bucket(containerName).key("source"),
                RequestBody.fromString("content"));

        // The access a copy is created with must be the access it has, the
        // same as for a plain put.
        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("source").destinationBucket(containerName)
                .destinationKey("public-copy")
                .acl(ObjectCannedACL.PUBLIC_READ));

        assertThat(blobStore.getBlobAccess(containerName, "public-copy"))
                .isEqualTo(ObjectCannedACL.PUBLIC_READ);
        // The source is untouched by the copy's ACL
        assertThat(blobStore.getBlobAccess(containerName, "source"))
                .isEqualTo(ObjectCannedACL.PRIVATE);
    }

    /**
     * The AWS CLI names how a copy treats tags and annotations on every
     * copy it makes, so S3's values for either must copy, and a value S3
     * does not know is InvalidArgument.  See issue #1279.
     */
    @Test
    public void testCopyObjectTaggingAndAnnotationDirectives()
            throws Exception {
        client.putObject(b -> b.bucket(containerName).key("source"),
                RequestBody.fromString("content"));

        for (String tagging : List.of("COPY", "REPLACE")) {
            for (String annotation : List.of("COPY", "EXCLUDE")) {
                String key = "copy-" + tagging + "-" + annotation;
                client.copyObject(b -> b.sourceBucket(containerName)
                        .sourceKey("source").destinationBucket(containerName)
                        .destinationKey(key)
                        .taggingDirective(tagging)
                        .annotationDirective(annotation));
                assertThat(client.getObjectAsBytes(b -> b
                        .bucket(containerName).key(key)).asUtf8String())
                        .isEqualTo("content");
            }
        }

        assertThatThrownBy(() -> client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey("source")
                .destinationBucket(containerName).destinationKey("bad")
                .taggingDirective("MERGE")))
                .isInstanceOfSatisfying(S3Exception.class, e -> {
                    assertThat(e.statusCode()).isEqualTo(400);
                    assertThat(e.awsErrorDetails().errorCode())
                            .isEqualTo("InvalidArgument");
                });
        assertThatThrownBy(() -> client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey("source")
                .destinationBucket(containerName).destinationKey("bad")
                .annotationDirective("REPLACE")))
                .isInstanceOfSatisfying(S3Exception.class, e -> {
                    assertThat(e.statusCode()).isEqualTo(400);
                    assertThat(e.awsErrorDetails().errorCode())
                            .isEqualTo("InvalidArgument");
                });
    }

    /**
     * aws-s3 relays the tags S3 holds rather than the empty set the stores
     * without tags answer, so the AWS CLI carries them to a copy it makes
     * in parts instead of dropping them.  A copy keeps them, as S3's does,
     * unless the copy replaces them.  See issue #1279.
     */
    @Test
    public void testGetObjectTaggingRelaysAwsS3Tags() throws Exception {
        assumeTrue(blobStoreType.equals("aws-s3"));
        // S3Proxy refuses to write tags, so the store writes them itself.
        var content = ByteSource.wrap("content".getBytes(
                StandardCharsets.UTF_8));
        blobStore.putBlob(TestUtils.putRequest(containerName, "tagged",
                content).toBuilder()
                .tagging("color=blue")
                .build(), content.openStream());
        var expected = List.of(Tag.builder().key("color").value("blue")
                .build());

        assertThat(client.getObjectTagging(b -> b.bucket(containerName)
                .key("tagged")).tagSet()).isEqualTo(expected);

        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("tagged").destinationBucket(containerName)
                .destinationKey("copied"));
        assertThat(client.getObjectTagging(b -> b.bucket(containerName)
                .key("copied")).tagSet()).isEqualTo(expected);
        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("tagged").destinationBucket(containerName)
                .destinationKey("replaced").taggingDirective("REPLACE"));
        assertThat(client.getObjectTagging(b -> b.bucket(containerName)
                .key("replaced")).tagSet()).isEmpty();
    }

    /**
     * A write naming a query parameter its operation does not take is
     * refused rather than performed as the plain write.  S3 keeps adding
     * subresources -- ?annotation replaced and deleted objects before it was
     * refused by name -- so one S3Proxy has never heard of must not
     * overwrite or delete anything, and neither may one S3Proxy knows from
     * another operation, such as ?acl on a DELETE.
     */
    @Test
    public void testUnknownWriteParameterIsRefused() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("kept"),
                RequestBody.fromString("content"));

        for (String parameter : List.of("s3-feature-from-the-future",
                "acl", "attributes")) {
            assertThatThrownBy(() -> client.deleteObject(b -> b
                    .bucket(containerName).key("kept")
                    .overrideConfiguration(o -> o.putRawQueryParameter(
                            parameter, ""))))
                    .as(parameter)
                    .isInstanceOfSatisfying(S3Exception.class, e ->
                            assertThat(e.statusCode()).isEqualTo(501));
        }
        for (String parameter : List.of("s3-feature-from-the-future",
                "attributes", "versioning")) {
            assertThatThrownBy(() -> client.putObject(b -> b
                    .bucket(containerName).key("kept")
                    .overrideConfiguration(o -> o.putRawQueryParameter(
                            parameter, "")),
                    RequestBody.fromString("replaced")))
                    .as(parameter)
                    .isInstanceOfSatisfying(S3Exception.class, e ->
                            assertThat(e.statusCode()).isEqualTo(501));
        }
        assertThatThrownBy(() -> client.createMultipartUpload(b -> b
                .bucket(containerName).key("kept")
                .overrideConfiguration(o -> o.putRawQueryParameter(
                        "s3-feature-from-the-future", ""))))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(501));
        assertThatThrownBy(() -> client.deleteBucket(b -> b
                .bucket(containerName)
                .overrideConfiguration(o -> o.putRawQueryParameter(
                        "acl", ""))))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(501));

        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key("kept")).asUtf8String()).isEqualTo("content");
        assertThat(client.listMultipartUploads(b -> b.bucket(containerName))
                .uploads()).isEmpty();

        // A read is answered as it was: clients add parameters of their
        // own to a GET, a cache buster for one, and S3 ignores them.
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key("kept").overrideConfiguration(o -> o
                        .putRawQueryParameter("v", "123")))
                .asUtf8String()).isEqualTo("content");
    }

    /**
     * S3Proxy keeps no annotations.  Before ?annotation was refused, putting
     * one replaced the object with it, deleting one deleted the object, and
     * listing them answered the object's bytes as a 500.
     */
    @Test
    public void testAnnotationsAreRefusedAndLeaveTheObject() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("annotated"),
                RequestBody.fromString("content"));

        assertThatThrownBy(() -> client.putObjectAnnotation(b -> b
                .bucket(containerName).key("annotated")
                .annotationName("name"),
                RequestBody.fromString("payload")))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(501));
        assertThatThrownBy(() -> client.listObjectAnnotations(b -> b
                .bucket(containerName).key("annotated")))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(501));
        assertThatThrownBy(() -> client.deleteObjectAnnotation(b -> b
                .bucket(containerName).key("annotated")
                .annotationName("name")))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(501));

        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key("annotated")).asUtf8String()).isEqualTo("content");
    }

    /**
     * S3Proxy keeps no tags, so an object's are the empty set S3 answers for
     * one never tagged, which is all the AWS CLI needs to copy it in parts,
     * and a bucket's are S3's NoSuchTagSet.  Writing either is still
     * refused.  See issue #1279.
     */
    @Test
    public void testGetTaggingOfUntaggedObjectAndBucket() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("untagged"),
                RequestBody.fromString("content"));

        assertThat(client.getObjectTagging(b -> b.bucket(containerName)
                .key("untagged")).tagSet()).isEmpty();
        assertThatThrownBy(() -> client.getObjectTagging(b -> b
                .bucket(containerName).key("missing")))
                .isInstanceOf(NoSuchKeyException.class);
        assertThatThrownBy(() -> client.getBucketTagging(b -> b
                .bucket(containerName)))
                .isInstanceOfSatisfying(S3Exception.class, e -> {
                    assertThat(e.statusCode()).isEqualTo(404);
                    assertThat(e.awsErrorDetails().errorCode())
                            .isEqualTo("NoSuchTagSet");
                });
        assertThatThrownBy(() -> client.getBucketTagging(b -> b
                .bucket(containerName + "-missing")))
                .isInstanceOf(NoSuchBucketException.class);

        if (blobStore.supportsTagging()) {
            return;
        }
        // A store that keeps no tags refuses every write of them rather
        // than drop them: on the object, the bucket, or a write's own.
        var tagging = Tagging.builder().tagSet(Tag.builder()
                .key("k").value("v").build()).build();
        List<ThrowableAssert.ThrowingCallable> writes = List.of(
                () -> client.putObjectTagging(b -> b.bucket(containerName)
                        .key("untagged").tagging(tagging)),
                () -> client.deleteObjectTagging(b -> b
                        .bucket(containerName).key("untagged")),
                () -> client.putBucketTagging(b -> b.bucket(containerName)
                        .tagging(tagging)),
                () -> client.deleteBucketTagging(b -> b
                        .bucket(containerName)),
                () -> client.putObject(b -> b.bucket(containerName)
                        .key("untagged").tagging("k=v"),
                        RequestBody.fromString("replaced")),
                () -> client.copyObject(b -> b.sourceBucket(containerName)
                        .sourceKey("untagged")
                        .destinationBucket(containerName)
                        .destinationKey("untagged-copy")
                        .taggingDirective("REPLACE").tagging("k=v")),
                () -> client.createMultipartUpload(b -> b
                        .bucket(containerName).key("untagged-upload")
                        .tagging("k=v")));
        for (var write : writes) {
            assertThatThrownBy(write)
                    .isInstanceOfSatisfying(S3Exception.class, e ->
                            assertThat(e.statusCode()).isEqualTo(501));
        }
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key("untagged")).asUtf8String()).isEqualTo("content");
        assertThat(client.listObjectsV2(b -> b.bucket(containerName))
                .contents()).hasSize(1);
        assertThat(client.listMultipartUploads(b -> b.bucket(containerName))
                .uploads()).isEmpty();
    }

    /**
     * A store that keeps tags, aws-s3, is handed every write of them: a
     * put's, a multipart upload's and a copy's own, and the object's and
     * the bucket's tag sets.  See issue #1279.
     */
    @Test
    public void testTaggingWrites() throws Exception {
        assumeTrue(blobStore.supportsTagging());

        client.putObject(b -> b.bucket(containerName).key("put")
                .tagging("a=1&b=two%20words"),
                RequestBody.fromString("content"));
        assertThat(objectTags("put")).containsExactlyInAnyOrder(
                Map.entry("a", "1"), Map.entry("b", "two words"));

        client.putObjectTagging(b -> b.bucket(containerName).key("put")
                .tagging(Tagging.builder().tagSet(Tag.builder().key("c")
                        .value("3").build()).build()));
        assertThat(objectTags("put")).containsExactly(Map.entry("c", "3"));
        client.deleteObjectTagging(b -> b.bucket(containerName).key("put"));
        assertThat(objectTags("put")).isEmpty();

        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key("upload").tagging("d=4"))
                .uploadId();
        var part = client.uploadPart(b -> b.bucket(containerName)
                .key("upload").uploadId(uploadId).partNumber(1),
                RequestBody.fromString("content"));
        client.completeMultipartUpload(b -> b.bucket(containerName)
                .key("upload").uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(part.eTag()).build())
                        .build()));
        assertThat(objectTags("upload")).containsExactly(Map.entry("d", "4"));

        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("upload").destinationBucket(containerName)
                .destinationKey("copy").taggingDirective("REPLACE")
                .tagging("e=5"));
        assertThat(objectTags("copy")).containsExactly(Map.entry("e", "5"));

        client.putBucketTagging(b -> b.bucket(containerName)
                .tagging(Tagging.builder().tagSet(Tag.builder().key("f")
                        .value("6").build()).build()));
        assertThat(client.getBucketTagging(b -> b.bucket(containerName))
                .tagSet()).containsExactly(Tag.builder().key("f").value("6")
                        .build());
        client.deleteBucketTagging(b -> b.bucket(containerName));
        assertThatThrownBy(() -> client.getBucketTagging(b -> b
                .bucket(containerName)))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.awsErrorDetails().errorCode())
                                .isEqualTo("NoSuchTagSet"));
    }

    private List<Map.Entry<String, String>> objectTags(String key) {
        return client.getObjectTagging(b -> b.bucket(containerName).key(key))
                .tagSet().stream()
                .map(tag -> Map.entry(tag.key(), tag.value()))
                .toList();
    }

    /**
     * The ownership a CreateBucket naming an ACL needs on a store that keeps
     * S3's setting for it, since a bucket there takes no ACL unless it says
     * so; null elsewhere.  S3 itself also blocks public access on a new
     * bucket and so refuses a public ACL at creation regardless, which the
     * emulators these tests run against do not.
     */
    private @Nullable ObjectOwnership objectWriterIfControlled() {
        return blobStore.supportsBucketAccessControls() ?
                ObjectOwnership.OBJECT_WRITER : null;
    }

    @Test
    public void testCreateContainerPublicRead() throws Exception {
        // NTFS has no permission bits for the store to keep an ACL in
        assumeTrue(!TestUtils.filesystemOnWindows());
        // The access a container is created with must be the access it has.
        // Backends that carry it in a second call after the create can report
        // success having applied only the first half.
        String publicContainer = createRandomContainerName();
        blobStore.createContainer(CreateBucketRequest.builder()
                .bucket(publicContainer)
                .acl(BucketCannedACL.PUBLIC_READ)
                .objectOwnership(objectWriterIfControlled())
                .build());
        try {
            assertThat(blobStore.getContainerAccess(publicContainer))
                    .isEqualTo(BucketCannedACL.PUBLIC_READ);
        } finally {
            blobStore.deleteContainer(publicContainer);
        }
    }

    @Test
    public void testCreateContainerPublicReadWrite() throws Exception {
        // NTFS has no permission bits for the store to keep an ACL in
        assumeTrue(!TestUtils.filesystemOnWindows());
        assumeTrue(!Quirks.NO_PUBLIC_WRITE_ACCESS.contains(blobStoreType));
        String publicContainer = createRandomContainerName();
        blobStore.createContainer(CreateBucketRequest.builder()
                .bucket(publicContainer)
                .acl(BucketCannedACL.PUBLIC_READ_WRITE)
                .objectOwnership(objectWriterIfControlled())
                .build());
        try {
            assertThat(blobStore.getContainerAccess(publicContainer))
                    .isEqualTo(BucketCannedACL.PUBLIC_READ_WRITE);
        } finally {
            blobStore.deleteContainer(publicContainer);
        }
    }

    @Test
    public void testPublicReadWriteBucketAnonymousWrite() throws Exception {
        // NTFS has no permission bits for the store to keep an ACL in
        assumeTrue(!TestUtils.filesystemOnWindows());
        assumeTrue(!Quirks.NO_PUBLIC_WRITE_ACCESS.contains(blobStoreType));

        TestUtils.allowAcls(blobStore, containerName);
        client.putBucketAcl(b -> b.bucket(containerName)
                .acl(BucketCannedACL.PUBLIC_READ_WRITE));

        var grants = client.getBucketAcl(b -> b.bucket(containerName))
                .grants();
        assertThat(grants).anyMatch(grant ->
                grant.permission() == Permission.READ &&
                ALL_USERS_GROUP.equals(grant.grantee().uri()));
        assertThat(grants).anyMatch(grant ->
                grant.permission() == Permission.WRITE &&
                ALL_USERS_GROUP.equals(grant.grantee().uri()));

        try (S3Client anonymousClient = buildClient(
                AnonymousCredentialsProvider.create())) {
            anonymousClient.putObject(
                    b -> b.bucket(containerName).key("anonymous-blob"),
                    RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                            BYTE_SOURCE.size()));
            assertThat(blobStore.blobExists(containerName, "anonymous-blob"))
                    .isTrue();

            anonymousClient.deleteObject(
                    b -> b.bucket(containerName).key("anonymous-blob"));
            assertThat(blobStore.blobExists(containerName, "anonymous-blob"))
                    .isFalse();
        }
    }

    @Test
    public void testPublicReadBucketRefusesAnonymousWrite() throws Exception {
        // The write half is granted by public-read-write alone; a merely
        // readable bucket must go on refusing anonymous writes.
        TestUtils.allowAcls(blobStore, containerName);
        client.putBucketAcl(b -> b.bucket(containerName)
                .acl(BucketCannedACL.PUBLIC_READ));

        try (S3Client anonymousClient = buildClient(
                AnonymousCredentialsProvider.create())) {
            try {
                anonymousClient.putObject(
                        b -> b.bucket(containerName).key("anonymous-blob"),
                        RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                                BYTE_SOURCE.size()));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(403);
            }
            try {
                anonymousClient.deleteObject(
                        b -> b.bucket(containerName).key("anonymous-blob"));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(403);
            }
            assertThat(blobStore.blobExists(containerName, "anonymous-blob"))
                    .isFalse();
        }
    }

    @Test
    public void testSlashKeyAccessIsolatedFromContainer() throws Exception {
        // A blob ACL and a container ACL are both the OTHERS_READ POSIX bit on
        // their respective paths. If "/" aliased the container directory,
        // get/setBlobAccess("/") would read and write the bucket ACL. The
        // reserved backing store keeps the two independent.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));
        // the "/" object is backed by a directory-marker blob, whose
        // identity is an xattr that sftp cannot keep
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        TestUtils.putBlob(blobStore, containerName, "/",
                ByteSource.empty());

        blobStore.setContainerAccess(containerName,
                BucketCannedACL.PUBLIC_READ);
        // Skip on filesystems that cannot represent POSIX permissions; there
        // the ACL bit does not exist and there is nothing to isolate.
        assumeTrue(blobStore.getContainerAccess(containerName) ==
                BucketCannedACL.PUBLIC_READ);

        // Making the "/" object private must not touch the bucket ACL.
        blobStore.setBlobAccess(containerName, "/", ObjectCannedACL.PRIVATE);
        assertThat(blobStore.getContainerAccess(containerName))
                .isEqualTo(BucketCannedACL.PUBLIC_READ);
        assertThat(blobStore.getBlobAccess(containerName, "/"))
                .isEqualTo(ObjectCannedACL.PRIVATE);

        // And the reverse: bucket private, "/" object public.
        blobStore.setContainerAccess(containerName, BucketCannedACL.PRIVATE);
        blobStore.setBlobAccess(containerName, "/", ObjectCannedACL.PUBLIC_READ);
        assertThat(blobStore.getContainerAccess(containerName))
                .isEqualTo(BucketCannedACL.PRIVATE);
        assertThat(blobStore.getBlobAccess(containerName, "/"))
                .isEqualTo(ObjectCannedACL.PUBLIC_READ);
    }

    @Test
    public void testReservedSlashBlobNameRejected() throws Exception {
        // The reserved name backing "/" must not be addressable as an ordinary
        // key, or a client could interfere with the "/" object's storage.
        // InvalidArgument, as for the store's other reserved names: the
        // bare 400 it was had the frontend answer BadDigest, which a client
        // retries.
        assumeTrue(Quirks.NIO2_BACKENDS.contains(blobStoreType));

        try {
            client.putObject(
                    b -> b.bucket(containerName).key(".s3proxy-slash"),
                    RequestBody.fromString("x"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("InvalidArgument");
        }
    }

    @Test
    public void testSinglepartUploadJettyCachedHeader() throws Exception {
        // the observation needs a Content-Type that survives the write
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String blobName = "singlepart-upload-jetty-cached";
        String contentType = "text/plain";

        client.putObject(b -> b.bucket(containerName).key(blobName)
                        .contentType(contentType),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size()));

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName))) {
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
            assertThat(object.response().contentType()).isEqualTo(contentType);
        }
    }

    @Test
    public void testSinglepartUpload() throws Exception {
        String blobName = "singlepart-upload";
        String cacheControl = "max-age=3600";
        String contentDisposition = "attachment; filename=new.jpg";
        String contentEncoding = "gzip";
        String contentLanguage = "fr";
        String contentType = "audio/mp4";
        var userMetadata = Map.of(
                "key1", "value1",
                "key2", "value2");

        client.putObject(b -> {
            b.bucket(containerName).key(blobName).contentType(contentType)
                    .metadata(userMetadata);
            if (!Quirks.NO_CACHE_CONTROL_SUPPORT.contains(blobStoreType)) {
                b.cacheControl(cacheControl);
            }
            b.contentDisposition(contentDisposition);
            if (!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType)) {
                b.contentEncoding(contentEncoding);
            }
            if (!Quirks.NO_CONTENT_LANGUAGE.contains(blobStoreType)) {
                b.contentLanguage(contentLanguage);
            }
        }, RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                BYTE_SOURCE.size()));

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName))) {
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
            GetObjectResponse meta = object.response();
            if (!Quirks.NO_CACHE_CONTROL_SUPPORT.contains(blobStoreType)) {
                assertThat(meta.cacheControl()).isEqualTo(cacheControl);
            }
            if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
                assertThat(meta.contentDisposition()).isEqualTo(
                        contentDisposition);
            }
            if (!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType)) {
                assertThat(meta.contentEncoding()).isEqualTo(contentEncoding);
            }
            if (!Quirks.NO_CONTENT_LANGUAGE.contains(blobStoreType)) {
                assertThat(meta.contentLanguage()).isEqualTo(contentLanguage);
            }
            if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
                assertThat(meta.contentType()).isEqualTo(contentType);
                assertThat(meta.metadata()).isEqualTo(userMetadata);
            }
        }
    }

    @Test
    public void testContentEncodingMultipleTokens() throws Exception {
        assumeTrue(!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType));
        // Swift keeps a Content-Encoding naming one encoding but drops one
        // naming several, so it cannot observe what this checks.
        assumeTrue(!blobStoreType.equals("openstack-swift"));

        String blobName = "content-encoding-tokens";
        client.putObject(b -> b.bucket(containerName).key(blobName)
                        .contentEncoding("deflate, gzip"),
                RequestBody.fromString("body"));
        assertThat(client.headObject(b -> b.bucket(containerName).key(blobName))
                .contentEncoding()).isEqualTo("deflate, gzip");

        // aws-chunked describes the transfer, not the stored object, so it
        // never becomes metadata.
        client.putObject(b -> b.bucket(containerName).key(blobName)
                        .contentEncoding("gzip, aws-chunked"),
                RequestBody.fromString("body"));
        assertThat(client.headObject(b -> b.bucket(containerName).key(blobName))
                .contentEncoding()).isEqualTo("gzip");

        client.putObject(b -> b.bucket(containerName).key(blobName)
                        .contentEncoding("aws-chunked"),
                RequestBody.fromString("body"));
        assertThat(client.headObject(b -> b.bucket(containerName).key(blobName))
                .contentEncoding()).isNull();
    }

    /**
     * The CRT behind aws s3 cp states the object's size on every completion,
     * which was refused NotImplemented as an unknown header.  A size the
     * parts come to completes; another is refused, as on S3.
     */
    @Test
    public void testMultipartUploadObjectSize() throws Exception {
        String blobName = "multipart-upload-object-size";
        CreateMultipartUploadResponse result = client.createMultipartUpload(
                b -> b.bucket(containerName).key(blobName));
        ByteSource byteSource = TestUtils.randomByteSource().slice(
                0, MINIMUM_MULTIPART_SIZE + 1);
        ByteSource byteSource1 = byteSource.slice(0, MINIMUM_MULTIPART_SIZE);
        ByteSource byteSource2 = byteSource.slice(MINIMUM_MULTIPART_SIZE, 1);
        long size = byteSource.size();
        UploadPartResponse part1 = client.uploadPart(b -> b
                .bucket(containerName).key(blobName)
                .uploadId(result.uploadId()).partNumber(1),
                RequestBody.fromInputStream(byteSource1.openStream(),
                        byteSource1.size()));
        UploadPartResponse part2 = client.uploadPart(b -> b
                .bucket(containerName).key(blobName)
                .uploadId(result.uploadId()).partNumber(2),
                RequestBody.fromInputStream(byteSource2.openStream(),
                        byteSource2.size()));
        var completed = CompletedMultipartUpload.builder()
                .parts(CompletedPart.builder().partNumber(1)
                                .eTag(part1.eTag()).build(),
                        CompletedPart.builder().partNumber(2)
                                .eTag(part2.eTag()).build())
                .build();

        try {
            client.completeMultipartUpload(b -> b
                    .bucket(containerName).key(blobName)
                    .uploadId(result.uploadId())
                    .mpuObjectSize(size + 1)
                    .multipartUpload(completed));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("InvalidRequest");
        }

        client.completeMultipartUpload(b -> b
                .bucket(containerName).key(blobName)
                .uploadId(result.uploadId())
                .mpuObjectSize(size)
                .multipartUpload(completed));
        assertThat(client.headObject(b -> b.bucket(containerName)
                .key(blobName)).contentLength()).isEqualTo(size);
    }

    @Test
    public void testMultipartUpload() throws Exception {
        String blobName = "multipart-upload";
        String cacheControl = "max-age=3600";
        String contentDisposition = "attachment; filename=new.jpg";
        String contentEncoding = "gzip";
        String contentLanguage = "fr";
        String contentType = "audio/mp4";
        var userMetadata = Map.of(
                "key1", "value1",
                "key2", "value2");

        CreateMultipartUploadResponse result = client.createMultipartUpload(
                b -> {
                    b.bucket(containerName).key(blobName)
                            .contentType(contentType).metadata(userMetadata);
                    if (!Quirks.NO_CACHE_CONTROL_SUPPORT.contains(
                            blobStoreType)) {
                        b.cacheControl(cacheControl);
                    }
                    b.contentDisposition(contentDisposition);
                    if (!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType)) {
                        b.contentEncoding(contentEncoding);
                    }
                    if (!Quirks.NO_CONTENT_LANGUAGE.contains(blobStoreType)) {
                        b.contentLanguage(contentLanguage);
                    }
                });

        ByteSource byteSource = TestUtils.randomByteSource().slice(
                0, MINIMUM_MULTIPART_SIZE + 1);
        ByteSource byteSource1 = byteSource.slice(0, MINIMUM_MULTIPART_SIZE);
        ByteSource byteSource2 = byteSource.slice(MINIMUM_MULTIPART_SIZE, 1);
        UploadPartResponse part1 = client.uploadPart(b -> b
                .bucket(containerName).key(blobName)
                .uploadId(result.uploadId()).partNumber(1),
                RequestBody.fromInputStream(byteSource1.openStream(),
                        byteSource1.size()));
        UploadPartResponse part2 = client.uploadPart(b -> b
                .bucket(containerName).key(blobName)
                .uploadId(result.uploadId()).partNumber(2),
                RequestBody.fromInputStream(byteSource2.openStream(),
                        byteSource2.size()));

        client.completeMultipartUpload(b -> b
                .bucket(containerName).key(blobName)
                .uploadId(result.uploadId())
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(
                                CompletedPart.builder().partNumber(1)
                                        .eTag(part1.eTag()).build(),
                                CompletedPart.builder().partNumber(2)
                                        .eTag(part2.eTag()).build())
                        .build()));
        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName));
        assertThat(listing.contents()).hasSize(1);

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName))) {
            try (InputStream expected = byteSource.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
            GetObjectResponse meta = object.response();
            if (!Quirks.NO_CACHE_CONTROL_SUPPORT.contains(blobStoreType)) {
                assertThat(meta.cacheControl()).isEqualTo(cacheControl);
            }
            if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
                assertThat(meta.contentDisposition()).isEqualTo(
                        contentDisposition);
            }
            if (!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType)) {
                assertThat(meta.contentEncoding()).isEqualTo(contentEncoding);
            }
            if (!Quirks.NO_CONTENT_LANGUAGE.contains(blobStoreType)) {
                assertThat(meta.contentLanguage()).isEqualTo(contentLanguage);
            }
            if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
                assertThat(meta.contentType()).isEqualTo(contentType);
                assertThat(meta.metadata()).isEqualTo(userMetadata);
            }
        }
    }

    // this test runs for several minutes
    @Disabled
    @Test
    public void testMaximumMultipartUpload() throws Exception {
        // skip with remote blobstores to avoid excessive run-times
        assumeTrue(blobStoreType.equals("filesystem") ||
                blobStoreType.equals("transient"));

        String blobName = "multipart-upload";
        int numParts = 32;
        long partSize = MINIMUM_MULTIPART_SIZE;
        ByteSource byteSource = TestUtils.randomByteSource().slice(
                0, partSize * numParts);

        CreateMultipartUploadResponse result = client.createMultipartUpload(
                b -> b.bucket(containerName).key(blobName));
        var parts = ImmutableList.<CompletedPart>builder();

        for (int i = 0; i < numParts; ++i) {
            ByteSource partByteSource = byteSource.slice(
                    i * partSize, partSize);
            int partNumber = i + 1;
            UploadPartResponse partResult = client.uploadPart(b -> b
                    .bucket(containerName).key(blobName)
                    .uploadId(result.uploadId()).partNumber(partNumber),
                    RequestBody.fromInputStream(partByteSource.openStream(),
                            partByteSource.size()));
            parts.add(CompletedPart.builder().partNumber(partNumber)
                    .eTag(partResult.eTag()).build());
        }

        client.completeMultipartUpload(b -> b
                .bucket(containerName).key(blobName)
                .uploadId(result.uploadId())
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(parts.build()).build()));
        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName));
        assertThat(listing.contents()).hasSize(1);

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName))) {
            assertThat(object.response().contentLength()).isEqualTo(
                    partSize * numParts);
            try (InputStream expected = byteSource.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    /**
     * An upload ID is whatever the client sends, and a store that keeps an
     * upload under a name must not take the name of an object for one:
     * azureblob deleted the object an "upload ID" spelled.
     */
    @Test
    public void testAbortMultipartUploadNamingAnObject() throws Exception {
        String blobName = "abort-names-an-object";
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromString("content"));

        try {
            client.abortMultipartUpload(b -> b.bucket(containerName)
                    .key("another-key").uploadId(blobName));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NoSuchUpload");
        }

        assertThat(client.headObject(b -> b.bucket(containerName)
                .key(blobName)).contentLength()).isEqualTo(7);
    }

    /**
     * A part refused for its Content-MD5 must leave the part it would have
     * replaced as it was: azureblob compared the digest only after staging
     * the block, so completing with the earlier part assembled the refused
     * bytes.
     */
    @Test
    public void testUploadPartBadDigestKeepsEarlierPart() throws Exception {
        String blobName = "upload-part-bad-digest";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(blobName)).uploadId();
        var good = client.uploadPart(b -> b.bucket(containerName)
                .key(blobName).uploadId(uploadId).partNumber(1),
                RequestBody.fromString("good"));

        try {
            // the MD5 of no bytes at all
            client.uploadPart(b -> b.bucket(containerName).key(blobName)
                    .uploadId(uploadId).partNumber(1)
                    .contentMD5("1B2M2Y8AsgTpgAmY7PhCfg=="),
                    RequestBody.fromString("evil"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(400);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "BadDigest");
        }

        client.completeMultipartUpload(b -> b.bucket(containerName)
                .key(blobName).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(good.eTag()).build())
                        .build()));
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(blobName)).asUtf8String()).isEqualTo("good");
    }

    /**
     * A part for an upload that was never created, or is over, is refused:
     * there is nothing for it to become part of.
     */
    @Test
    public void testUploadPartUnknownUpload() throws Exception {
        // The other stores accept the part and keep it where no completion
        // will find it.
        assumeTrue(blobStoreType.equals("azureblob") ||
                blobStoreType.equals("google-cloud-storage"));

        String blobName = "upload-part-unknown-upload";
        String aborted = client.createMultipartUpload(b -> b
                .bucket(containerName).key(blobName)).uploadId();
        client.abortMultipartUpload(b -> b.bucket(containerName)
                .key(blobName).uploadId(aborted));

        for (String uploadId : List.of("bogus", aborted)) {
            try {
                client.uploadPart(b -> b.bucket(containerName).key(blobName)
                        .uploadId(uploadId).partNumber(1),
                        RequestBody.fromString("content"));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(404);
                assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                        "NoSuchUpload");
            }
        }

        // nor is a part copied from another object
        assumeTrue(blobStoreType.equals("google-cloud-storage"));
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromString("content"));
        for (String uploadId : List.of("bogus", aborted)) {
            try {
                client.uploadPartCopy(b -> b
                        .sourceBucket(containerName).sourceKey(blobName)
                        .destinationBucket(containerName)
                        .destinationKey(blobName)
                        .uploadId(uploadId).partNumber(1));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).isEqualTo(404);
                assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                        "NoSuchUpload");
            }
        }
    }

    /**
     * An upload may consist of a single part of no bytes, which is how some
     * clients write an empty object.  azureblob cannot stage an empty block
     * and answered 500.
     */
    @Test
    public void testMultipartUploadEmptyPart() throws Exception {
        String blobName = "multipart-upload-empty-part";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(blobName)).uploadId();
        UploadPartResponse part = client.uploadPart(b -> b
                .bucket(containerName).key(blobName).uploadId(uploadId)
                .partNumber(1), RequestBody.empty());

        assertThat(client.listParts(b -> b.bucket(containerName)
                .key(blobName).uploadId(uploadId)).parts())
                .extracting(p -> p.size()).containsExactly(0L);

        client.completeMultipartUpload(b -> b.bucket(containerName)
                .key(blobName).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(part.eTag()).build())
                        .build()));

        assertThat(client.headObject(b -> b.bucket(containerName)
                .key(blobName)).contentLength()).isZero();
    }

    /** Nor does an empty last part add to, or take from, the ones before. */
    @Test
    public void testMultipartUploadEmptyLastPart() throws Exception {
        String blobName = "multipart-upload-empty-last-part";
        var content = new byte[(int) MINIMUM_MULTIPART_SIZE];
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(blobName)).uploadId();
        UploadPartResponse first = client.uploadPart(b -> b
                .bucket(containerName).key(blobName).uploadId(uploadId)
                .partNumber(1), RequestBody.fromBytes(content));
        UploadPartResponse last = client.uploadPart(b -> b
                .bucket(containerName).key(blobName).uploadId(uploadId)
                .partNumber(2), RequestBody.empty());

        client.completeMultipartUpload(b -> b.bucket(containerName)
                .key(blobName).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                        .eTag(first.eTag()).build(),
                                CompletedPart.builder().partNumber(2)
                                        .eTag(last.eTag()).build())
                        .build()));

        assertThat(client.headObject(b -> b.bucket(containerName)
                .key(blobName)).contentLength())
                .isEqualTo(MINIMUM_MULTIPART_SIZE);
    }

    /**
     * A part sent after its upload was completed has nothing to join, and
     * must not reach the finished object: openstack-swift keeps a completed
     * upload's parts as the object's segments, and wrote the late part over
     * one of them.
     */
    @Test
    public void testUploadPartAfterComplete() throws Exception {
        // The other stores accept the part, though to no effect.
        assumeTrue(blobStoreType.equals("openstack-swift") ||
                blobStoreType.equals("azureblob") ||
                blobStoreType.equals("google-cloud-storage"));

        String blobName = "upload-part-after-complete";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(blobName)).uploadId();
        UploadPartResponse part = client.uploadPart(b -> b
                .bucket(containerName).key(blobName).uploadId(uploadId)
                .partNumber(1), RequestBody.fromString("first"));
        client.completeMultipartUpload(b -> b.bucket(containerName)
                .key(blobName).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(part.eTag()).build())
                        .build()));

        try {
            client.uploadPart(b -> b.bucket(containerName).key(blobName)
                    .uploadId(uploadId).partNumber(1),
                    RequestBody.fromString("later"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NoSuchUpload");
        }
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(blobName)).asUtf8String()).isEqualTo("first");
    }

    /**
     * ListMultipartUploads folds keys by the delimiter into common prefixes,
     * selects by prefix, and pages by its markers, each entry once.  The
     * delimiter used to be taken and ignored, every upload under a folder
     * listed one by one.
     */
    @Test
    public void testListMultipartUploadsDelimiterAndPaging() throws Exception {
        // aws-s3 relays its backend's listing.  S3 folds, but a common
        // prefix does not advance its next key marker: a page that ends in
        // one names the last upload before it, or none at all, so the prefix
        // comes again on the next page, and at one entry a page S3 never
        // gets past it.  MiniStack does the same.  The other
        // stores list each prefix once and resume after it.
        boolean pagesPrefixes = !blobStoreType.equals("aws-s3");
        for (String key : List.of("a", "dir/x", "dir/y", "dir/sub/z", "e",
                "e")) {
            client.createMultipartUpload(b -> b.bucket(containerName)
                    .key(key));
        }

        var folded = client.listMultipartUploads(b -> b
                .bucket(containerName).delimiter("/"));
        assertThat(folded.uploads()).extracting(
                software.amazon.awssdk.services.s3.model.MultipartUpload::key)
                .containsExactly("a", "e", "e");
        assertThat(folded.commonPrefixes()).extracting(CommonPrefix::prefix)
                .containsExactly("dir/");
        assertThat(folded.isTruncated()).isFalse();

        var below = client.listMultipartUploads(b -> b.bucket(containerName)
                .prefix("dir/").delimiter("/"));
        assertThat(below.uploads()).extracting(
                software.amazon.awssdk.services.s3.model.MultipartUpload::key)
                .containsExactly("dir/x", "dir/y");
        assertThat(below.commonPrefixes()).extracting(CommonPrefix::prefix)
                .containsExactly("dir/sub/");

        for (String delimiter : pagesPrefixes ?
                new String[] {null, "/"} : new String[] {null}) {
            var listed = new ArrayList<String>();
            String keyMarker = null;
            String uploadIdMarker = null;
            // six entries at one a page, and a backend that cannot page
            // on fails here rather than holding the lane forever
            for (int pages = 0; ; ++pages) {
                assertThat(pages).as("delimiter %s", delimiter)
                        .isLessThan(7);
                String km = keyMarker;
                String um = uploadIdMarker;
                var page = client.listMultipartUploads(b -> b
                        .bucket(containerName).delimiter(delimiter)
                        .maxUploads(1).keyMarker(km).uploadIdMarker(um));
                assertThat(page.uploads().size() +
                        page.commonPrefixes().size()).isLessThanOrEqualTo(1);
                page.uploads().forEach(u -> listed.add(u.key()));
                page.commonPrefixes().forEach(p -> listed.add(p.prefix()));
                if (!page.isTruncated()) {
                    break;
                }
                keyMarker = page.nextKeyMarker();
                uploadIdMarker = page.nextUploadIdMarker();
            }
            assertThat(listed).as("delimiter %s", delimiter)
                    .containsExactlyElementsOf(delimiter == null ?
                            List.of("a", "dir/sub/z", "dir/x", "dir/y", "e",
                                    "e") :
                            List.of("a", "dir/", "e", "e"));
        }
    }

    @Test
    public void testMultipartUploadAbort() throws Exception {
        String blobName = "multipart-upload-abort";
        ByteSource byteSource = TestUtils.randomByteSource().slice(
                0, MINIMUM_MULTIPART_SIZE);

        CreateMultipartUploadResponse result = client.createMultipartUpload(
                b -> b.bucket(containerName).key(blobName));

        // TODO: google-cloud-storage and openstack-swift cannot list multipart
        // uploads
        var multipartListing = client.listMultipartUploads(
                b -> b.bucket(containerName));
        assertThat(multipartListing.uploads()).hasSize(1);

        var partListing = client.listParts(b -> b.bucket(containerName)
                .key(blobName).uploadId(result.uploadId()));
        assertThat(partListing.parts()).isEmpty();

        client.uploadPart(b -> b.bucket(containerName).key(blobName)
                        .uploadId(result.uploadId()).partNumber(1),
                RequestBody.fromInputStream(byteSource.openStream(),
                        byteSource.size()));

        multipartListing = client.listMultipartUploads(
                b -> b.bucket(containerName));
        assertThat(multipartListing.uploads()).hasSize(1);

        partListing = client.listParts(b -> b.bucket(containerName)
                .key(blobName).uploadId(result.uploadId()));
        assertThat(partListing.parts()).hasSize(1);

        client.abortMultipartUpload(b -> b.bucket(containerName).key(blobName)
                .uploadId(result.uploadId()));

        multipartListing = client.listMultipartUploads(
                b -> b.bucket(containerName));
        assertThat(multipartListing.uploads()).isEmpty();

        ListObjectsResponse listing = client.listObjects(
                b -> b.bucket(containerName));
        assertThat(listing.contents()).isEmpty();
    }

    @Test
    public void testListPartsOrder() throws Exception {
        // ListParts answers in ascending part-number order.  A store that
        // keeps its parts as named objects lists them by name, where part 10
        // comes before part 2, so this only shows above nine parts.
        String blobName = "multipart-upload-part-order";
        int numParts = 12;
        ByteSource byteSource = TestUtils.randomByteSource().slice(0, 1);

        CreateMultipartUploadResponse result = client.createMultipartUpload(
                b -> b.bucket(containerName).key(blobName));
        for (int i = 1; i <= numParts; ++i) {
            int partNumber = i;
            client.uploadPart(b -> b.bucket(containerName).key(blobName)
                            .uploadId(result.uploadId())
                            .partNumber(partNumber),
                    RequestBody.fromInputStream(byteSource.openStream(),
                            byteSource.size()));
        }

        var partListing = client.listParts(b -> b.bucket(containerName)
                .key(blobName).uploadId(result.uploadId()));
        var listed = new ArrayList<Integer>();
        for (var part : partListing.parts()) {
            listed.add(part.partNumber());
        }
        var ascending = new ArrayList<Integer>();
        for (int i = 1; i <= numParts; ++i) {
            ascending.add(i);
        }
        assertThat(listed).containsExactlyElementsOf(ascending);

        client.abortMultipartUpload(b -> b.bucket(containerName).key(blobName)
                .uploadId(result.uploadId()));
    }

    @Test
    public void testListMultipartUploadsInitiated() throws Exception {
        // The time a listing reports is the upload's own, taken from the
        // store, so it says when the upload began and does not move under a
        // client that lists twice.
        String blobName = "multipart-upload-initiated";
        ByteSource byteSource = TestUtils.randomByteSource().slice(
                0, MINIMUM_MULTIPART_SIZE);
        Instant beforeCreate = Instant.now();

        CreateMultipartUploadResponse result = client.createMultipartUpload(
                b -> b.bucket(containerName).key(blobName));

        var listing = client.listMultipartUploads(
                b -> b.bucket(containerName));
        assertThat(listing.uploads()).hasSize(1);
        Instant initiated = listing.uploads().get(0).initiated();

        client.uploadPart(b -> b.bucket(containerName).key(blobName)
                        .uploadId(result.uploadId()).partNumber(1),
                RequestBody.fromInputStream(byteSource.openStream(),
                        byteSource.size()));

        listing = client.listMultipartUploads(b -> b.bucket(containerName));
        assertThat(listing.uploads()).hasSize(1);
        assertThat(listing.uploads().get(0).initiated()).isEqualTo(initiated);

        // ...and it is a time the store kept: a store that reports none
        // falls back to a bogus one, which lands far outside this window.
        // A store that truncates the time to the second stamps it just
        // before this test read the clock, hence the second of slack.
        assertThat(initiated).isBetween(beforeCreate.minusSeconds(1),
                Instant.now().plusSeconds(1));

        client.abortMultipartUpload(b -> b.bucket(containerName).key(blobName)
                .uploadId(result.uploadId()));
    }

    @Test
    public void testCopyObjectLastModified() throws Exception {
        // The time a copy reports is the copy's own: a store that names one
        // in its answer is believed and one that does not is read back for
        // it, but either way it has to describe the object now standing at
        // the destination.
        String fromName = "from-name";
        String toName = "to-name";
        client.putObject(b -> b.bucket(containerName).key(fromName),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size()));

        CopyObjectResponse result = client.copyObject(
                b -> b.sourceBucket(containerName).sourceKey(fromName)
                        .destinationBucket(containerName)
                        .destinationKey(toName));
        Instant reported = result.copyObjectResult().lastModified();
        assertThat(reported).isNotNull();

        // The copy result carries whole seconds, as the header does.
        Instant stored = client.headObject(
                b -> b.bucket(containerName).key(toName)).lastModified();
        assertThat(reported).isEqualTo(
                stored.truncatedTo(ChronoUnit.SECONDS));
    }

    @Test
    public void testCopyObjectPreserveMetadata() throws Exception {
        String fromName = "from-name";
        String toName = "to-name";
        String cacheControl = "max-age=3600";
        String contentDisposition = "attachment; filename=old.jpg";
        String contentEncoding = "gzip";
        String contentLanguage = "en";
        String contentType = "audio/ogg";
        var userMetadata = Map.of(
                "key1", "value1",
                "key2", "value2");

        client.putObject(b -> {
            b.bucket(containerName).key(fromName).contentType(contentType)
                    .metadata(userMetadata);
            if (!Quirks.NO_CACHE_CONTROL_SUPPORT.contains(blobStoreType)) {
                b.cacheControl(cacheControl);
            }
            b.contentDisposition(contentDisposition);
            if (!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType)) {
                b.contentEncoding(contentEncoding);
            }
            if (!Quirks.NO_CONTENT_LANGUAGE.contains(blobStoreType)) {
                b.contentLanguage(contentLanguage);
            }
        }, RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                BYTE_SOURCE.size()));

        client.copyObject(b -> b.sourceBucket(containerName).sourceKey(fromName)
                .destinationBucket(containerName).destinationKey(toName));

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(toName))) {
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
            GetObjectResponse meta = object.response();
            assertThat(meta.contentLength()).isEqualTo(BYTE_SOURCE.size());
            if (!Quirks.NO_CACHE_CONTROL_SUPPORT.contains(blobStoreType)) {
                assertThat(meta.cacheControl()).isEqualTo(cacheControl);
            }
            if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
                assertThat(meta.contentDisposition()).isEqualTo(
                        contentDisposition);
            }
            if (!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType)) {
                assertThat(meta.contentEncoding()).isEqualTo(contentEncoding);
            }
            if (!Quirks.NO_CONTENT_LANGUAGE.contains(blobStoreType)) {
                assertThat(meta.contentLanguage()).isEqualTo(contentLanguage);
            }
            if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
                assertThat(meta.contentType()).isEqualTo(contentType);
                assertThat(meta.metadata()).isEqualTo(userMetadata);
            }
        }
    }

    @Test
    public void testCopyObjectReplaceMetadata() throws Exception {
        String fromName = "from-name";
        String toName = "to-name";

        client.putObject(b -> {
            b.bucket(containerName).key(fromName).contentType("audio/ogg")
                    .metadata(Map.of("key1", "value1", "key2", "value2"));
            if (!Quirks.NO_CACHE_CONTROL_SUPPORT.contains(blobStoreType)) {
                b.cacheControl("max-age=3600");
            }
            b.contentDisposition("attachment; filename=old.jpg");
            if (!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType)) {
                b.contentEncoding("compress");
            }
            if (!Quirks.NO_CONTENT_LANGUAGE.contains(blobStoreType)) {
                b.contentLanguage("en");
            }
        }, RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                BYTE_SOURCE.size()));

        String cacheControl = "max-age=1800";
        String contentDisposition = "attachment; filename=new.jpg";
        String contentEncoding = "gzip";
        String contentLanguage = "fr";
        String contentType = "audio/mp4";
        var userMetadata = Map.of(
                "key3", "value3",
                "key4", "value4");
        client.copyObject(b -> {
            b.sourceBucket(containerName).sourceKey(fromName)
                    .destinationBucket(containerName).destinationKey(toName)
                    .metadataDirective(software.amazon.awssdk.services.s3.model
                            .MetadataDirective.REPLACE)
                    .contentType(contentType).metadata(userMetadata);
            if (!Quirks.NO_CACHE_CONTROL_SUPPORT.contains(blobStoreType)) {
                b.cacheControl(cacheControl);
            }
            b.contentDisposition(contentDisposition);
            if (!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType)) {
                b.contentEncoding(contentEncoding);
            }
            if (!Quirks.NO_CONTENT_LANGUAGE.contains(blobStoreType)) {
                b.contentLanguage(contentLanguage);
            }
        });

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(toName))) {
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
            GetObjectResponse meta = object.response();
            if (!Quirks.NO_CACHE_CONTROL_SUPPORT.contains(blobStoreType)) {
                assertThat(meta.cacheControl()).isEqualTo(cacheControl);
            }
            if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
                assertThat(meta.contentDisposition()).isEqualTo(
                        contentDisposition);
            }
            if (!Quirks.NO_CONTENT_ENCODING.contains(blobStoreType)) {
                assertThat(meta.contentEncoding()).isEqualTo(contentEncoding);
            }
            if (!Quirks.NO_CONTENT_LANGUAGE.contains(blobStoreType)) {
                assertThat(meta.contentLanguage()).isEqualTo(contentLanguage);
            }
            if (!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType)) {
                assertThat(meta.contentType()).isEqualTo(contentType);
                assertThat(meta.metadata()).isEqualTo(userMetadata);
            }
        }
    }

    /**
     * Whether the backend offers a conditional write carrying If-Match.
     * Swift and sftp cannot make one safe, so s3proxy answers NotImplemented
     * rather than emulate a guarantee it would not keep.
     */
    private boolean supportsIfMatchWrites() {
        return !blobStoreType.equals("openstack-swift") &&
                !blobStoreType.equals("sftp");
    }

    @Test
    public void testPutIfMatchNotImplemented() throws Exception {
        assumeTrue(!supportsIfMatchWrites());

        try {
            client.putObject(b -> b.bucket(containerName)
                            .key("put-if-match-unsupported").ifMatch("*"),
                    RequestBody.fromString("body"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(501);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }
    }

    @Test
    public void testPutIfMatchMissingKey() throws Exception {
        assumeTrue(supportsIfMatchWrites());
        String blobName = "put-if-match-missing";

        // If-Match against a key that does not exist is 404 for every form
        // of the condition, not the 412 that a mismatched ETag yields
        for (var condition : List.of("*", "\"badetag\"")) {
            try {
                client.putObject(b -> b.bucket(containerName).key(blobName)
                                .ifMatch(condition),
                        RequestBody.fromString("body"));
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.statusCode()).as(condition).isEqualTo(404);
                assertThat(e.awsErrorDetails().errorCode()).as(condition)
                        .isEqualTo("NoSuchKey");
            }
        }

        // a mismatched ETag against a key that does exist stays 412
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromString("body"));
        try {
            client.putObject(b -> b.bucket(containerName).key(blobName)
                            .ifMatch("\"badetag\""),
                    RequestBody.fromString("other"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }
    }

    @Test
    public void testPutIfMatchWildcard() throws Exception {
        assumeTrue(supportsIfMatchWrites());
        String blobName = "put-if-match-wildcard";
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromString("first"));

        // the key exists, so the condition holds whatever its ETag; Azure and
        // LocalStack reject this form outright, so s3proxy settles it itself
        client.putObject(b -> b.bucket(containerName).key(blobName)
                        .ifMatch("*"),
                RequestBody.fromString("second"));
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(blobName)).asUtf8String()).isEqualTo("second");
    }

    @Test
    public void testPutIfMatchETag() throws Exception {
        assumeTrue(supportsIfMatchWrites());
        // naming an ETag needs one that survived the write
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));
        String blobName = "put-if-match-etag";

        String eTag = client.putObject(b -> b.bucket(containerName)
                        .key(blobName),
                RequestBody.fromString("first")).eTag();

        // the ETag a write reported is the one a later write can name, even
        // where the backend's own token is nothing like an MD5
        String overwritten = client.putObject(b -> b.bucket(containerName)
                        .key(blobName).ifMatch(eTag),
                RequestBody.fromString("second")).eTag();
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(blobName)).asUtf8String()).isEqualTo("second");
        assertThat(client.headObject(b -> b.bucket(containerName)
                .key(blobName)).eTag()).isEqualTo(overwritten);

        // the object has moved on, so the ETag that named it no longer does
        try {
            client.putObject(b -> b.bucket(containerName).key(blobName)
                            .ifMatch(eTag),
                    RequestBody.fromString("third"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(blobName)).asUtf8String()).isEqualTo("second");
    }

    @Test
    public void testPutIfNoneMatchWildcard() throws Exception {
        String blobName = "put-if-none-match";

        client.putObject(b -> b.bucket(containerName).key(blobName)
                        .ifNoneMatch("*"),
                RequestBody.fromString("first"));

        // The object now exists so an atomic create must fail.
        try {
            client.putObject(b -> b.bucket(containerName).key(blobName)
                            .ifNoneMatch("*"),
                    RequestBody.fromString("second"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName))) {
            assertThat(new String(object.readAllBytes(),
                    StandardCharsets.UTF_8)).isEqualTo("first");
        }
    }

    @Test
    public void testConditionalGet() throws Exception {
        // comparing against a named ETag needs the stored ETag
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String blobName = "blob-name";
        PutObjectResponse result = client.putObject(b -> b.bucket(containerName)
                        .key(blobName),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size()));

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName)
                        .ifMatch(result.eTag()))) {
            assertThat((InputStream) object).isNotNull();
            object.transferTo(OutputStream.nullOutputStream());
        }

        try {
            client.getObject(b -> b.bucket(containerName).key(blobName)
                    .ifNoneMatch(result.eTag()));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            // 304 Not Modified
            assertThat(e.statusCode()).isEqualTo(304);
        }
    }

    @Test
    public void testConditionalGetWildcard() throws Exception {
        // If-Match: * matches any existing object, so the GET succeeds;
        // If-None-Match: * also matches any existing object, so the GET is
        // 304 Not Modified.  Real S3 and Swift evaluate the wildcard natively;
        // google-cloud-storage, azureblob, and the nio2 backends
        // emulate the conditional inside s3proxy, which this also exercises.

        String blobName = "blob-name";
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size()));

        // If-Match: * on an existing object succeeds.
        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName).ifMatch("*"))) {
            assertThat((InputStream) object).isNotNull();
            object.transferTo(OutputStream.nullOutputStream());
        }

        // If-None-Match: * on an existing object is 304 Not Modified.
        try {
            client.getObject(b -> b.bucket(containerName).key(blobName)
                    .ifNoneMatch("*"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(304);
        }
    }

    @Test
    public void testConditionalHeadWildcard() throws Exception {
        // As testConditionalGetWildcard, for the read that fetches only
        // metadata.  No backend is excluded here:
        // s3proxy settles a HEAD's conditions itself and never passes them
        // down, so the answer is its own whatever the store would have said.
        String blobName = "blob-name";
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size()));

        // If-Match: * on an existing object succeeds.
        HeadObjectResponse response = client.headObject(
                b -> b.bucket(containerName).key(blobName).ifMatch("*"));
        assertThat(response.contentLength()).isEqualTo(BYTE_SOURCE.size());

        // If-None-Match: * on an existing object is 304 Not Modified.
        try {
            client.headObject(b -> b.bucket(containerName).key(blobName)
                    .ifNoneMatch("*"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(304);
        }
    }

    /**
     * A suffix range of no bytes, bytes=-0, cannot be satisfied, and S3
     * answers it 416.  Any other suffix of an empty object is the whole of
     * it, which RFC 9110 counts satisfiable and S3 answers 200 with the
     * empty object and no Content-Range, since none can name a range of no
     * bytes.  azureblob resolves a suffix against the blob's size itself
     * and answered both 500.
     */
    @Test
    public void testSuffixRangeOfNoBytes() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("range-empty"),
                RequestBody.empty());
        client.putObject(b -> b.bucket(containerName).key("range-full"),
                RequestBody.fromString("content"));

        assertThatThrownBy(() -> client.getObjectAsBytes(b -> b
                .bucket(containerName).key("range-full").range("bytes=-0")))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(
                        ((S3Exception) thrown).statusCode()).isEqualTo(416));

        var empty = client.getObjectAsBytes(b -> b.bucket(containerName)
                .key("range-empty").range("bytes=-5"));
        assertThat(empty.response().sdkHttpResponse().statusCode())
                .isEqualTo(200);
        assertThat(empty.response().contentRange()).isNull();
        assertThat(empty.asByteArray()).isEmpty();
    }

    /**
     * Deleting an object that is not there succeeds; deleting one from a
     * bucket that is not there does not.
     */
    @Test
    public void testDeleteObjectInMissingBucket() throws Exception {

        try {
            client.deleteObject(b -> b.bucket(containerName + "-missing")
                    .key("key"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(404);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NoSuchBucket");
        }
    }

    /**
     * The same of a batch, whose objects a backend may report missing alike
     * whether or not their bucket is there.
     */
    @Test
    public void testDeleteObjectsInMissingBucket() throws Exception {
        var delete = Delete.builder().objects(
                ObjectIdentifier.builder().key("first").build(),
                ObjectIdentifier.builder().key("second").build()).build();

        assertThat(client.deleteObjects(b -> b.bucket(containerName)
                .delete(delete)).deleted()).hasSize(2);
        assertThatThrownBy(() -> client.deleteObjects(b -> b
                .bucket(containerName + "-missing").delete(delete)))
                .isInstanceOfSatisfying(S3Exception.class, e -> {
                    assertThat(e.statusCode()).isEqualTo(404);
                    assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                            "NoSuchBucket");
                });
    }

    /** HEAD reports the content headers an object was stored with. */
    @Test
    public void testHeadObjectContentHeaders() throws Exception {
        // sftp keeps none of an object's metadata
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        String blobName = "head-content-headers";
        client.putObject(b -> b.bucket(containerName).key(blobName)
                .contentType("text/plain")
                .contentDisposition("attachment; filename=\"a.txt\"")
                .contentEncoding("identity"),
                RequestBody.fromString("content"));

        HeadObjectResponse head = client.headObject(
                b -> b.bucket(containerName).key(blobName));
        assertThat(head.contentType()).isEqualTo("text/plain");
        assertThat(head.contentDisposition())
                .isEqualTo("attachment; filename=\"a.txt\"");
        assertThat(head.contentEncoding()).isEqualTo("identity");
    }

    /**
     * The ETag an object reports is the one its conditions are judged by,
     * whatever its backend's own: openstack-swift reports a composite ETag
     * for an object assembled from parts and left If-Match and
     * If-None-Match to Swift, which compared them with another.
     */
    @Test
    public void testConditionalGetMultipartObject() throws Exception {
        String blobName = "conditional-get-multipart";
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key(blobName)).uploadId();
        UploadPartResponse part = client.uploadPart(b -> b
                .bucket(containerName).key(blobName).uploadId(uploadId)
                .partNumber(1), RequestBody.fromString("content"));
        client.completeMultipartUpload(b -> b.bucket(containerName)
                .key(blobName).uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(part.eTag()).build())
                        .build()));
        String eTag = client.headObject(b -> b.bucket(containerName)
                .key(blobName)).eTag();

        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(blobName).ifMatch(eTag)).asUtf8String())
                .isEqualTo("content");
        try {
            client.getObjectAsBytes(b -> b.bucket(containerName)
                    .key(blobName).ifNoneMatch(eTag));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(304);
        }
        try {
            client.getObjectAsBytes(b -> b.bucket(containerName)
                    .key(blobName).ifMatch("\"0123456789abcdef\""));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(412);
        }
    }

    @Test
    public void testConditionalGetModifiedSince() throws Exception {
        // HTTP conditional dates have one-second granularity while backend
        // timestamps may carry sub-second precision.  A request whose
        // If-Modified-Since equals the object's own Last-Modified must be
        // treated as "not modified" (304), and If-Unmodified-Since with the
        // same value as "unmodified" (200).

        String blobName = "conditional-since";
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size()));
        HeadObjectResponse head = client.headObject(
                b -> b.bucket(containerName).key(blobName));
        Instant lastModified = head.lastModified();

        // If-Modified-Since == Last-Modified -> 304 Not Modified
        try {
            client.getObject(b -> b.bucket(containerName).key(blobName)
                    .ifModifiedSince(lastModified));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(304);
        }

        // If-Unmodified-Since == Last-Modified -> 200 OK
        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName)
                        .ifUnmodifiedSince(lastModified))) {
            assertThat((InputStream) object).isNotNull();
            object.transferTo(OutputStream.nullOutputStream());
        }

        // HEAD judges the same two conditions, in the frontend
        try {
            client.headObject(b -> b.bucket(containerName).key(blobName)
                    .ifModifiedSince(lastModified));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(304);
        }
        client.headObject(b -> b.bucket(containerName).key(blobName)
                .ifUnmodifiedSince(lastModified));

        // and so does the source of a copy
        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey(blobName).destinationBucket(containerName)
                .destinationKey(blobName + "-copy")
                .copySourceIfUnmodifiedSince(lastModified));
    }

    @Test
    public void testStorageClass() throws Exception {
        // Swift does not support per-object storage classes
        assumeTrue(!blobStoreType.equals("openstack-swift"));
        // sftp reports the default class because nothing persists it
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));
        String blobName = "test-storage-class";
        client.putObject(b -> b.bucket(containerName).key(blobName)
                        .storageClass(StorageClass.STANDARD_IA),
                RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                        BYTE_SOURCE.size()));
        HeadObjectResponse meta = client.headObject(
                b -> b.bucket(containerName).key(blobName));
        assertThat(meta.storageClassAsString()).isEqualTo("STANDARD_IA");

        // GET must report the storage class consistently with HEAD.  Scoped to
        // the SDK backends that map it; other backends carry the tier on
        // getBlob differently.
        if (blobStoreType.equals("aws-s3") ||
                blobStoreType.equals("azureblob")) {
            try (ResponseInputStream<GetObjectResponse> object =
                    client.getObject(b -> b.bucket(containerName)
                            .key(blobName))) {
                assertThat(object.response().storageClassAsString())
                        .isEqualTo("STANDARD_IA");
            }
        }
    }

    @Test
    public void testGetObjectRange() throws Exception {
        var blobName = "test-range";
        var byteSource = TestUtils.randomByteSource().slice(0, 1024);
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromInputStream(byteSource.openStream(),
                        byteSource.size()));

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName)
                        .range("bytes=42-101"))) {
            assertThat(object.response().contentLength()).isEqualTo(
                    101 - 42 + 1);
            try (var expected = byteSource.slice(42, 101 - 42 + 1)
                    .openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testGetObjectSuffixRange() throws Exception {
        var blobName = "test-suffix-range";
        var byteSource = TestUtils.randomByteSource().slice(0, 1024);
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromInputStream(byteSource.openStream(),
                        byteSource.size()));

        // bytes=-100 returns the last 100 bytes of the object.
        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName)
                        .range("bytes=-100"))) {
            assertThat(object.response().contentLength()).isEqualTo(100);
            try (var expected = byteSource.slice(1024 - 100, 100)
                    .openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testGetObjectRangeExceedingLength() throws Exception {
        var blobName = "test-range-exceeding";
        var byteSource = TestUtils.randomByteSource().slice(0, 1024);
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromInputStream(byteSource.openStream(),
                        byteSource.size()));

        // A range whose end lies past the object returns only the bytes up to
        // the end of the object.  Content-Length and Content-Range must
        // reflect what is actually sent, not the over-large requested end;
        // otherwise the client stalls waiting for bytes that never come.
        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName)
                        .range("bytes=42-100000"))) {
            assertThat(object.response().contentLength()).isEqualTo(1024 - 42);
            assertThat(object.response().contentRange()).isEqualTo(
                    "bytes 42-1023/1024");
            try (var expected = byteSource.slice(42, 1024 - 42).openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    @Test
    public void testUnknownHeader() throws Exception {
        String blobName = "test-unknown-header";
        try {
            // An x-amz- header S3Proxy does not know names a feature it
            // lacks, so it is refused rather than ignored.
            client.putObject(b -> b.bucket(containerName).key(blobName)
                            .overrideConfiguration(o -> o.putHeader(
                                    "x-amz-s3proxy-unknown", "value")),
                    RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                            BYTE_SOURCE.size()));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("NotImplemented");
        }
    }

    @Test
    public void testGetBucketPolicy() throws Exception {
        try {
            client.getBucketPolicy(b -> b.bucket(containerName));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("NoSuchPolicy");
        }
    }

    /**
     * The two settings S3 gates ACLs behind, on a store that keeps them:
     * both are set, read back and removed through their subresources.
     */
    @Test
    public void testBucketAccessControls() throws Exception {
        assumeTrue(blobStore.supportsBucketAccessControls());
        String bucket = createRandomContainerName();
        client.createBucket(b -> b.bucket(bucket));
        try {
            client.putBucketOwnershipControls(b -> b.bucket(bucket)
                    .ownershipControls(c -> c.rules(
                            OwnershipControlsRule.builder()
                                    .objectOwnership(ObjectOwnership
                                            .BUCKET_OWNER_ENFORCED)
                                    .build())));
            assertThat(client.getBucketOwnershipControls(
                    b -> b.bucket(bucket)).ownershipControls().rules())
                    .extracting(rule -> rule.objectOwnership())
                    .containsExactly(ObjectOwnership.BUCKET_OWNER_ENFORCED);

            client.putPublicAccessBlock(b -> b.bucket(bucket)
                    .publicAccessBlockConfiguration(c -> c
                            .blockPublicAcls(true)
                            .ignorePublicAcls(false)
                            .blockPublicPolicy(true)
                            .restrictPublicBuckets(false)));
            var block = client.getPublicAccessBlock(b -> b.bucket(bucket))
                    .publicAccessBlockConfiguration();
            assertThat(block.blockPublicAcls()).isTrue();
            assertThat(block.ignorePublicAcls()).isFalse();
            assertThat(block.blockPublicPolicy()).isTrue();
            assertThat(block.restrictPublicBuckets()).isFalse();

            client.deletePublicAccessBlock(b -> b.bucket(bucket));
            client.deleteBucketOwnershipControls(b -> b.bucket(bucket));
            client.headBucket(b -> b.bucket(bucket));
        } finally {
            client.deleteBucket(b -> b.bucket(bucket));
        }
    }

    /** The ownership a CreateBucket names is the one the bucket has. */
    @Test
    public void testContainerCreateObjectOwnership() throws Exception {
        assumeTrue(blobStore.supportsBucketAccessControls());
        String bucket = createRandomContainerName();
        client.createBucket(b -> b.bucket(bucket)
                .objectOwnership(ObjectOwnership.OBJECT_WRITER));
        try {
            assertThat(client.getBucketOwnershipControls(
                    b -> b.bucket(bucket)).ownershipControls().rules())
                    .extracting(rule -> rule.objectOwnership())
                    .containsExactly(ObjectOwnership.OBJECT_WRITER);
        } finally {
            client.deleteBucket(b -> b.bucket(bucket));
        }
    }

    /** An ownership S3 does not have is refused, not handed on. */
    @Test
    public void testContainerCreateInvalidObjectOwnership() throws Exception {
        assumeTrue(blobStore.supportsBucketAccessControls());
        String bucket = createRandomContainerName();
        assertThatThrownBy(() -> client.createBucket(b -> b.bucket(bucket)
                .overrideConfiguration(o -> o.putHeader(
                        "x-amz-object-ownership", "Bogus"))))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(((S3Exception) thrown)
                        .awsErrorDetails().errorCode())
                        .isEqualTo("InvalidArgument"));
    }

    /** A store without the setting refuses a bucket that asks for one. */
    @Test
    public void testContainerCreateObjectOwnershipNotImplemented()
            throws Exception {
        assumeTrue(!blobStore.supportsBucketAccessControls());
        String bucket = createRandomContainerName();
        assertThatThrownBy(() -> client.createBucket(b -> b.bucket(bucket)
                .objectOwnership(ObjectOwnership.OBJECT_WRITER)))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(((S3Exception) thrown)
                        .awsErrorDetails().errorCode())
                        .isEqualTo("NotImplemented"));
        assertThatThrownBy(() -> client.getPublicAccessBlock(
                b -> b.bucket(containerName)))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(((S3Exception) thrown)
                        .awsErrorDetails().errorCode())
                        .isEqualTo("NotImplemented"));
    }

    @Test
    public void testBucketSubresourceDeleteDoesNotDeleteBucket()
            throws Exception {
        // DELETE on a bucket dispatches to DeleteBucket without inspecting
        // the subresource, so an unhandled one must be rejected earlier.
        // ?policy is rejected only here; GetBucketPolicy still answers.
        try {
            client.deleteBucketPolicy(b -> b.bucket(containerName));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("NotImplemented");
        }
        assertThat(client.listBuckets().buckets().stream()
                .anyMatch(b -> b.name().equals(containerName))).isTrue();

        // The ownership controls and the public access block have a real
        // DELETE on a store that keeps them, and are refused on the rest.
        // Either way only the setting may go, never the bucket.
        for (var operation : List.<Runnable>of(
                () -> client.deleteBucketOwnershipControls(
                        b -> b.bucket(containerName)),
                () -> client.deletePublicAccessBlock(
                        b -> b.bucket(containerName)))) {
            try {
                operation.run();
                if (!blobStore.supportsBucketAccessControls()) {
                    Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
                }
            } catch (S3Exception e) {
                if (!blobStore.supportsBucketAccessControls()) {
                    assertThat(e.awsErrorDetails().errorCode())
                            .isEqualTo("NotImplemented");
                }
            }
            assertThat(client.listBuckets().buckets().stream()
                    .anyMatch(b -> b.name().equals(containerName))).isTrue();
        }

        // ?encryption is a subresource with a real DELETE now: whether the
        // backend answers it or refuses it, it must remove only the
        // configuration and never the bucket.
        try {
            client.deleteBucketEncryption(b -> b.bucket(containerName));
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("NotImplemented");
        }
        assertThat(client.listBuckets().buckets().stream()
                .anyMatch(b -> b.name().equals(containerName))).isTrue();
    }

    @Test
    public void testObjectLockDoesNotOverwriteObject() throws Exception {
        // PUT on an object dispatches to PutObject without inspecting the
        // subresource, so ?legal-hold and ?retention would otherwise store
        // their request body as the object.
        String blobName = "object-lock-subresource";
        client.putObject(b -> b.bucket(containerName).key(blobName),
                RequestBody.fromBytes(BYTE_SOURCE.read()));

        for (var operation : List.<Runnable>of(
                () -> client.putObjectLegalHold(b -> b.bucket(containerName)
                        .key(blobName).legalHold(h -> h.status(
                                ObjectLockLegalHoldStatus.ON))),
                () -> client.putObjectRetention(b -> b.bucket(containerName)
                        .key(blobName).retention(r -> r
                                .mode(ObjectLockRetentionMode.GOVERNANCE)
                                .retainUntilDate(Instant.parse(
                                        "2038-01-01T00:00:00Z")))),
                () -> client.getObjectLegalHold(b -> b.bucket(containerName)
                        .key(blobName)),
                () -> client.getObjectRetention(b -> b.bucket(containerName)
                        .key(blobName)))) {
            try {
                operation.run();
                // A store that keeps locks answers these as S3 does, which
                // for a bucket without the lock is a refusal of its own.
                // Either way the object below is what was written.
                if (!blobStore.supportsObjectLock()) {
                    Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
                }
            } catch (S3Exception e) {
                if (!blobStore.supportsObjectLock()) {
                    assertThat(e.awsErrorDetails().errorCode())
                            .isEqualTo("NotImplemented");
                }
            }
        }

        try (ResponseInputStream<GetObjectResponse> object = client.getObject(
                b -> b.bucket(containerName).key(blobName))) {
            try (InputStream expected = BYTE_SOURCE.openStream()) {
                assertThat((InputStream) object).hasSameContentAs(expected);
            }
        }
    }

    /**
     * Object lock on a store that keeps it: the lock a write names is
     * reported on a read, the retention and the legal hold are read and
     * changed through their subresources, and a locked version is refused
     * deletion until the caller bypasses a GOVERNANCE retention.
     */
    @Test
    public void testObjectLock() throws Exception {
        assumeTrue(blobStore.supportsObjectLock());
        String bucket = createRandomContainerName();
        String key = "locked";
        client.createBucket(b -> b.bucket(bucket)
                .objectLockEnabledForBucket(true));
        String versionId = null;
        try {
            assertThat(client.getObjectLockConfiguration(
                    b -> b.bucket(bucket)).objectLockConfiguration()
                    .objectLockEnabled()).isEqualTo(ObjectLockEnabled.ENABLED);

            client.putObjectLockConfiguration(b -> b.bucket(bucket)
                    .objectLockConfiguration(c -> c
                            .objectLockEnabled(ObjectLockEnabled.ENABLED)
                            .rule(r -> r.defaultRetention(d -> d
                                    .mode(ObjectLockRetentionMode.GOVERNANCE)
                                    .days(1)))));
            var retention = client.getObjectLockConfiguration(
                    b -> b.bucket(bucket)).objectLockConfiguration().rule()
                    .defaultRetention();
            assertThat(retention.mode())
                    .isEqualTo(ObjectLockRetentionMode.GOVERNANCE);
            assertThat(retention.days()).isEqualTo(1);

            // whole seconds, as S3 keeps the date
            Instant until = Instant.now().plus(1, ChronoUnit.HOURS)
                    .truncatedTo(ChronoUnit.SECONDS);
            versionId = client.putObject(b -> b.bucket(bucket).key(key)
                            .objectLockMode(ObjectLockMode.GOVERNANCE)
                            .objectLockRetainUntilDate(until),
                    RequestBody.fromString("payload")).versionId();
            String version = versionId;

            var head = client.headObject(b -> b.bucket(bucket).key(key));
            assertThat(head.objectLockMode())
                    .isEqualTo(ObjectLockMode.GOVERNANCE);
            assertThat(head.objectLockRetainUntilDate()).isEqualTo(until);
            var read = client.getObjectRetention(
                    b -> b.bucket(bucket).key(key)).retention();
            assertThat(read.mode())
                    .isEqualTo(ObjectLockRetentionMode.GOVERNANCE);
            assertThat(read.retainUntilDate()).isEqualTo(until);

            // extending needs no bypass
            Instant later = until.plus(1, ChronoUnit.HOURS);
            client.putObjectRetention(b -> b.bucket(bucket).key(key)
                    .retention(r -> r
                            .mode(ObjectLockRetentionMode.GOVERNANCE)
                            .retainUntilDate(later)));
            assertThat(client.getObjectRetention(
                    b -> b.bucket(bucket).key(key)).retention()
                    .retainUntilDate()).isEqualTo(later);

            client.putObjectLegalHold(b -> b.bucket(bucket).key(key)
                    .legalHold(h -> h.status(ObjectLockLegalHoldStatus.ON)));
            assertThat(client.getObjectLegalHold(
                    b -> b.bucket(bucket).key(key)).legalHold().status())
                    .isEqualTo(ObjectLockLegalHoldStatus.ON);
            assertThat(client.headObject(b -> b.bucket(bucket).key(key))
                    .objectLockLegalHoldStatus())
                    .isEqualTo(ObjectLockLegalHoldStatus.ON);
            client.putObjectLegalHold(b -> b.bucket(bucket).key(key)
                    .legalHold(h -> h.status(ObjectLockLegalHoldStatus.OFF)));

            // the version is protected, and stays readable
            assertThatThrownBy(() -> client.deleteObject(b -> b
                    .bucket(bucket).key(key).versionId(version)))
                    .isInstanceOf(S3Exception.class)
                    .satisfies(thrown -> assertThat(
                            ((S3Exception) thrown).statusCode())
                            .isEqualTo(403));
            assertThat(client.getObjectAsBytes(b -> b.bucket(bucket).key(key)
                    .versionId(version)).asUtf8String())
                    .isEqualTo("payload");

            // a retention names a mode and a date together
            assertThatThrownBy(() -> client.putObject(b -> b.bucket(bucket)
                            .key("half")
                            .objectLockMode(ObjectLockMode.GOVERNANCE),
                    RequestBody.fromString("payload")))
                    .isInstanceOf(S3Exception.class)
                    .satisfies(thrown -> assertThat(
                            ((S3Exception) thrown).statusCode())
                            .isEqualTo(400));
        } finally {
            // GOVERNANCE gives way to the bypass, so the bucket can go.
            var versions = client.listObjectVersions(b -> b.bucket(bucket));
            for (var version : versions.versions()) {
                client.deleteObject(b -> b.bucket(bucket).key(version.key())
                        .versionId(version.versionId())
                        .bypassGovernanceRetention(true));
            }
            for (var marker : versions.deleteMarkers()) {
                client.deleteObject(b -> b.bucket(bucket).key(marker.key())
                        .versionId(marker.versionId())
                        .bypassGovernanceRetention(true));
            }
            client.deleteBucket(b -> b.bucket(bucket));
        }
    }

    @Test
    public void testBucketObjectLockNotImplemented() throws Exception {
        // PUT on a bucket dispatches to CreateBucket, and GET to a listing
        // that a client parses as an empty ObjectLockConfiguration -- which
        // reads as "locking is configured" when nothing of the sort is.
        assumeTrue(!blobStore.supportsObjectLock());
        for (var operation : List.<Runnable>of(
                () -> client.putObjectLockConfiguration(
                        b -> b.bucket(containerName).objectLockConfiguration(
                                c -> c.objectLockEnabled(
                                        ObjectLockEnabled.ENABLED))),
                () -> client.getObjectLockConfiguration(
                        b -> b.bucket(containerName)))) {
            try {
                operation.run();
                Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
            } catch (S3Exception e) {
                assertThat(e.awsErrorDetails().errorCode())
                        .isEqualTo("NotImplemented");
            }
        }
    }

    @Test
    public void testGetObjectPartNumberSinglePart() throws Exception {
        var key = "testGetObjectPartNumberSinglePart";
        var content = BYTE_SOURCE.read();
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromBytes(content));

        // one part, so part 1 is the whole object -- the AWS async client
        // probes this way, and it needs no part boundaries to answer
        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key(key).partNumber(1)).asByteArray()).isEqualTo(content);
        client.headObject(b -> b.bucket(containerName).key(key)
                .partNumber(1));

        // nothing follows the only part
        try {
            client.getObject(b -> b.bucket(containerName).key(key)
                    .partNumber(2));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(416);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "InvalidPartNumber");
        }
    }

    @Test
    public void testGetObjectPartNumberMultipartNotImplemented()
            throws Exception {
        // a composite ETag is what marks the object as multipart, so this
        // needs a backend that composes ETags the way S3 does and stores
        // them
        assumeTrue(!Quirks.OPAQUE_ETAG.contains(blobStoreType));
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        var key = "testGetObjectPartNumberMultipart";
        var part1 = TestUtils.randomByteSource().slice(0, 5 * 1024 * 1024)
                .read();
        var part2 = TestUtils.randomByteSource()
                .slice(5 * 1024 * 1024, 1024).read();
        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key(key)).uploadId();
        UploadPartResponse first = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(1), RequestBody.fromBytes(part1));
        UploadPartResponse second = client.uploadPart(b -> b
                        .bucket(containerName).key(key).uploadId(uploadId)
                        .partNumber(2), RequestBody.fromBytes(part2));
        client.completeMultipartUpload(b -> b.bucket(containerName).key(key)
                .uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder().parts(
                        CompletedPart.builder().partNumber(1)
                                .eTag(first.eTag()).build(),
                        CompletedPart.builder().partNumber(2)
                                .eTag(second.eTag()).build()).build()));

        // s3proxy no longer knows where the parts ended, and answering with
        // the whole object would corrupt a client reassembling them
        try {
            client.getObject(b -> b.bucket(containerName).key(key)
                    .partNumber(1));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.statusCode()).isEqualTo(501);
            assertThat(e.awsErrorDetails().errorCode()).isEqualTo(
                    "NotImplemented");
        }
    }

    @Test
    public void testGetObjectAttributes() throws Exception {
        // the reported ETag and checksum only survive where they persist
        assumeTrue(!Quirks.NO_PERSISTED_METADATA.contains(blobStoreType));

        var key = "testGetObjectAttributes";
        var content = BYTE_SOURCE.read();
        var checksum = crc32cWireForm(content);
        PutObjectResponse putResponse = client.putObject(
                b -> b.bucket(containerName).key(key)
                        .checksumCRC32C(checksum),
                RequestBody.fromBytes(content));

        GetObjectAttributesResponse response = client.getObjectAttributes(
                b -> b.bucket(containerName).key(key).objectAttributes(
                        ObjectAttributes.E_TAG, ObjectAttributes.CHECKSUM,
                        ObjectAttributes.OBJECT_PARTS,
                        ObjectAttributes.STORAGE_CLASS,
                        ObjectAttributes.OBJECT_SIZE));

        // the ETag comes back unquoted, unlike everywhere else in S3
        assertThat(response.eTag()).isEqualTo(
                putResponse.eTag().replace("\"", ""));
        assertThat(response.objectSize()).isEqualTo(content.length);
        assertThat(response.storageClass()).isEqualTo(StorageClass.STANDARD);
        // a single PutObject checksum describes the whole object
        assertThat(response.checksum().checksumCRC32C()).isEqualTo(checksum);
        assertThat(response.checksum().checksumType()).isEqualTo(
                ChecksumType.FULL_OBJECT);
        // s3proxy cannot reconstruct the parts, and S3 likewise omits them
        // for an object not uploaded in parts
        assertThat(response.objectParts()).isNull();
    }

    @Test
    public void testGetObjectAttributesSubset() throws Exception {
        var key = "testGetObjectAttributesSubset";
        var content = BYTE_SOURCE.read();
        client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromBytes(content));

        GetObjectAttributesResponse response = client.getObjectAttributes(
                b -> b.bucket(containerName).key(key).objectAttributes(
                        ObjectAttributes.OBJECT_SIZE));

        assertThat(response.objectSize()).isEqualTo(content.length);
        assertThat(response.eTag()).isNull();
        assertThat(response.storageClass()).isNull();
    }

    @Test
    public void testGetObjectAttributesWithoutChecksum() throws Exception {
        var key = "testGetObjectAttributesWithoutChecksum";
        // Written through the store rather than the client: the SDK sends a
        // CRC32 trailer with every upload unless told not to, and an object
        // that arrived with a checksum reports one, as it does on S3.
        TestUtils.putBlob(blobStore, containerName, key, BYTE_SOURCE);

        GetObjectAttributesResponse response = client.getObjectAttributes(
                b -> b.bucket(containerName).key(key).objectAttributes(
                        ObjectAttributes.CHECKSUM));

        // an object stored without a checksum reports none at all
        assertThat(response.checksum()).isNull();
    }

    @Test
    public void testGetObjectAttributesMissingKey() throws Exception {
        try {
            client.getObjectAttributes(b -> b.bucket(containerName)
                    .key("testGetObjectAttributesMissingKey")
                    .objectAttributes(ObjectAttributes.E_TAG));
            Fail.failBecauseExceptionWasNotThrown(NoSuchKeyException.class);
        } catch (NoSuchKeyException nske) {
            assertThat(nske.awsErrorDetails().errorCode()).isEqualTo(
                    "NoSuchKey");
        }
    }

    @Test
    public void testPutBucketPolicyNotImplemented() throws Exception {
        try {
            client.putBucketPolicy(b -> b.bucket(containerName)
                    .policy("{\"Version\":\"2012-10-17\",\"Statement\":[]}"));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("NotImplemented");
        }
    }

    @Test
    public void testUnknownParameter() throws Exception {
        try {
            client.putBucketLogging(b -> b.bucket(containerName)
                    .bucketLoggingStatus(s -> { }));
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("NotImplemented");
        }
    }

    @Test
    public void testBlobStoreLocator() throws Exception {
        // Only the in-memory backend works without configuration.
        assumeTrue(blobStoreType.isEmpty() ||
                blobStoreType.equals("transient"));
        final BlobStore blobStore1 = blobStore;
        final BlobStore blobStore2 = TestUtils.createTransientBlobStore();
        s3Proxy.setBlobStoreLocator(new BlobStoreLocator() {
            @Override
            public @Nullable AccessGrant locateBlobStore(
                    String identity, String container, String blob) {
                if (identity.equals(awsCreds.accessKeyId())) {
                    return new AccessGrant(awsCreds.secretAccessKey(),
                            blobStore1);
                } else if (identity.equals("other-identity")) {
                    return new AccessGrant("credential", blobStore2);
                } else {
                    return null;
                }
            }
        });

        // check first access key
        var buckets = client.listBuckets().buckets();
        assertThat(buckets).hasSize(1);
        assertThat(buckets.get(0).name()).isEqualTo(containerName);

        // check second access key
        client.close();
        client = buildClient(AwsBasicCredentials.create("other-identity",
                "credential"));
        buckets = client.listBuckets().buckets();
        assertThat(buckets).isEmpty();

        // check invalid access key
        client.close();
        client = buildClient(AwsBasicCredentials.create("bad-identity",
                "credential"));
        try {
            client.listBuckets();
            Fail.failBecauseExceptionWasNotThrown(S3Exception.class);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().errorCode())
                    .isEqualTo("InvalidAccessKeyId");
        }
    }

    @Test
    public void testCopyRelativePath() throws Exception {
        try {
            client.copyObject(b -> b.sourceBucket(containerName)
                    .sourceKey("../evil.txt").destinationBucket(containerName)
                    .destinationKey("good.txt"));
            Fail.failBecauseExceptionWasNotThrown(AwsServiceException.class);
        } catch (AwsServiceException | SdkClientException e) {
            // expected
        }
    }

    @Test
    public void testDeleteRelativePath() throws Exception {
        try {
            client.deleteObject(b -> b.bucket(containerName)
                    .key("../evil.txt"));
            if (Quirks.NIO2_BACKENDS.contains(blobStoreType)) {
                Fail.failBecauseExceptionWasNotThrown(
                        AwsServiceException.class);
            }
        } catch (AwsServiceException | SdkClientException e) {
            // expected
        }
    }

    @Test
    public void testGetRelativePath() throws Exception {
        try {
            client.getObject(b -> b.bucket(containerName).key("../evil.txt"));
            Fail.failBecauseExceptionWasNotThrown(AwsServiceException.class);
        } catch (AwsServiceException | SdkClientException e) {
            // expected
        }
    }

    @Test
    public void testPutRelativePath() throws Exception {
        try {
            client.putObject(b -> b.bucket(containerName).key("../evil.txt"),
                    RequestBody.fromInputStream(BYTE_SOURCE.openStream(),
                            BYTE_SOURCE.size()));
            if (Quirks.NIO2_BACKENDS.contains(blobStoreType)) {
                Fail.failBecauseExceptionWasNotThrown(
                        AwsServiceException.class);
            }
        } catch (AwsServiceException | SdkClientException e) {
            // expected
        }
    }

    @Test
    public void testListRelativePath() throws Exception {
        try {
            client.listObjects(b -> b.bucket(containerName)
                    .prefix("../evil/"));
            if (Quirks.NIO2_BACKENDS.contains(blobStoreType)) {
                Fail.failBecauseExceptionWasNotThrown(
                        AwsServiceException.class);
            }
        } catch (AwsServiceException | SdkClientException e) {
            // expected
        }
    }

    private static final class NullX509TrustManager
            implements X509TrustManager {
        @Override
        @Nullable
        public X509Certificate[] getAcceptedIssuers() {
            return null;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] certs,
                String authType) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] certs,
                String authType) {
        }
    }

    static void disableSslVerification() {
        try {
            // Create a trust manager that does not validate certificate chains
            var trustAllCerts = new TrustManager[] {
                new NullX509TrustManager() };

            // Install the all-trusting trust manager
            SSLContext sc = SSLContext.getInstance("SSL");
            sc.init(null, trustAllCerts, new java.security.SecureRandom());
            HttpsURLConnection.setDefaultSSLSocketFactory(
                    sc.getSocketFactory());

            // Create all-trusting host name verifier
            var allHostsValid = new HostnameVerifier() {
                @Override
                public boolean verify(String hostname, SSLSession session) {
                    return true;
                }
            };

            // Install the all-trusting host verifier
            HttpsURLConnection.setDefaultHostnameVerifier(allHostsValid);
        } catch (KeyManagementException | NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    static String createRandomContainerName() {
        return "s3proxy-" + new Random().nextInt(Integer.MAX_VALUE);
    }

    private static void assertRefused(Throwable thrown, int status,
            String code, String message) {
        assertThat(thrown).isInstanceOf(S3Exception.class);
        var e = (S3Exception) thrown;
        assertThat(e.statusCode()).isEqualTo(status);
        assertThat(e.awsErrorDetails().errorCode()).isEqualTo(code);
        assertThat(e.awsErrorDetails().errorMessage()).isEqualTo(message);
    }

    /**
     * A request for an object's ACL that names a copy source is neither.
     * It ran as the copy, replacing the object with the source and never
     * reading the ACL.  Measured on S3, 2026-12-28.
     */
    @Test
    public void testPutObjectAclWithCopySource() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("acl-source"),
                RequestBody.fromString("source"));
        client.putObject(b -> b.bucket(containerName).key("acl-target"),
                RequestBody.fromString("target"));

        assertThatThrownBy(() -> client.putObjectAcl(b -> b
                .bucket(containerName).key("acl-target")
                .acl(ObjectCannedACL.PRIVATE)
                .overrideConfiguration(o -> o.putHeader("x-amz-copy-source",
                        containerName + "/acl-source"))))
                .satisfies(e -> assertRefused(e, 400, "InvalidArgument",
                        "You can only specify a copy source header for" +
                        " copy requests."));

        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key("acl-target")).asUtf8String()).isEqualTo("target");
    }

    /**
     * Nor is a part of an upload an ACL: the part was stored.  Measured on
     * S3, 2026-12-28.
     */
    @Test
    public void testUploadPartWithAcl() throws Exception {
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key("acl-part")).uploadId();
        try {
            assertThatThrownBy(() -> client.uploadPart(b -> b
                    .bucket(containerName).key("acl-part")
                    .uploadId(uploadId).partNumber(1)
                    .overrideConfiguration(o -> o.putRawQueryParameter(
                            "acl", "")), RequestBody.fromString("part")))
                    .satisfies(e -> assertRefused(e, 400, "InvalidArgument",
                            "Conflicting query string parameters: acl," +
                            " partNumber, uploadId"));
            assertThat(client.listParts(b -> b.bucket(containerName)
                    .key("acl-part").uploadId(uploadId)).parts()).isEmpty();
        } finally {
            client.abortMultipartUpload(b -> b.bucket(containerName)
                    .key("acl-part").uploadId(uploadId));
        }
    }

    /**
     * An ACL request that states no ACL, in a header or a body, is refused
     * rather than taken for private.  Measured on S3, 2026-12-28.
     */
    @Test
    public void testPutAclWithoutAnAcl() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("acl-none"),
                RequestBody.fromString("content"));

        assertThatThrownBy(() -> client.putObjectAcl(b -> b
                .bucket(containerName).key("acl-none")))
                .satisfies(e -> assertRefused(e, 400,
                        "MissingSecurityHeader",
                        "Your request was missing a required header"));
        assertThatThrownBy(() -> client.putBucketAcl(b -> b
                .bucket(containerName)))
                .satisfies(e -> assertRefused(e, 400,
                        "MissingSecurityHeader",
                        "Your request was missing a required header"));
    }

    /**
     * Replacing an object's metadata does not change its bytes, so the
     * checksum it was stored with is still its checksum.  The copy dropped
     * it with the rest of the source's metadata.  Measured on S3,
     * 2026-12-28.
     */
    @Test
    public void testCopyObjectReplaceKeepsTheChecksum() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("sum")
                .checksumAlgorithm(ChecksumAlgorithm.CRC32)
                .metadata(Map.of("color", "blue")),
                RequestBody.fromString("content"));
        String checksum = client.headObject(b -> b.bucket(containerName)
                .key("sum").checksumMode(ChecksumMode.ENABLED))
                .checksumCRC32();
        // a store that keeps no checksum has none to lose
        assumeTrue(checksum != null);

        client.copyObject(b -> b.sourceBucket(containerName)
                .sourceKey("sum").destinationBucket(containerName)
                .destinationKey("sum").metadataDirective("REPLACE")
                .metadata(Map.of("shape", "round")));

        var head = client.headObject(b -> b.bucket(containerName)
                .key("sum").checksumMode(ChecksumMode.ENABLED));
        assertThat(head.checksumCRC32()).isEqualTo(checksum);
        assertThat(head.metadata()).containsExactlyEntriesOf(
                Map.of("shape", "round"));
    }

    /**
     * A part copy names both ends of its range.  An open end and a suffix
     * were copied, past every check of the part's size.  Measured on S3,
     * 2026-12-28.
     */
    @Test
    public void testUploadPartCopyRangeForm() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("range-source"),
                RequestBody.fromString("0123456789"));
        String uploadId = client.createMultipartUpload(b -> b
                .bucket(containerName).key("range-target")).uploadId();
        try {
            for (String range : List.of("bytes=5-", "bytes=-5",
                    "bytes=+0-4", "bytes=0-+4")) {
                assertThatThrownBy(() -> client.uploadPartCopy(b -> b
                        .sourceBucket(containerName)
                        .sourceKey("range-source")
                        .destinationBucket(containerName)
                        .destinationKey("range-target")
                        .uploadId(uploadId).partNumber(1)
                        .copySourceRange(range)))
                        .as(range)
                        .satisfies(e -> assertRefused(e, 400,
                                "InvalidArgument",
                                "The x-amz-copy-source-range value must be" +
                                " of the form bytes=first-last where first" +
                                " and last are the zero-based offsets of" +
                                " the first and last bytes to copy"));
            }
            client.uploadPartCopy(b -> b.sourceBucket(containerName)
                    .sourceKey("range-source")
                    .destinationBucket(containerName)
                    .destinationKey("range-target")
                    .uploadId(uploadId).partNumber(1)
                    .copySourceRange("bytes=0-4"));
        } finally {
            client.abortMultipartUpload(b -> b.bucket(containerName)
                    .key("range-target").uploadId(uploadId));
        }
    }

    /**
     * A metadata directive is COPY or REPLACE, spelt so.  Anything else
     * was taken for COPY, and the copy answered 200 without the metadata
     * it was sent to set.  Measured on S3, 2026-12-28.
     */
    @Test
    public void testCopyObjectUnknownMetadataDirective() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("directive"),
                RequestBody.fromString("content"));

        for (String directive : List.of("REPLACEE", "replace")) {
            assertThatThrownBy(() -> client.copyObject(b -> b
                    .sourceBucket(containerName).sourceKey("directive")
                    .destinationBucket(containerName)
                    .destinationKey("directive-copy")
                    .metadataDirective(directive)
                    .metadata(Map.of("shape", "round"))))
                    .as(directive)
                    .satisfies(e -> assertRefused(e, 400, "InvalidArgument",
                            "Unknown metadata directive."));
        }
    }

    /**
     * "null" names the null version, which in a bucket that was never
     * versioned is the object.  Measured on S3, 2026-12-28.
     */
    @Test
    public void testGetNullVersionOfUnversionedBucket() throws Exception {
        assumeTrue(blobStoreType.equals("transient") ||
                blobStoreType.equals("transient-nio2") ||
                blobStoreType.equals("filesystem") ||
                blobStoreType.equals("filesystem-nio2"));

        client.putObject(b -> b.bucket(containerName).key("unversioned"),
                RequestBody.fromString("content"));

        assertThat(client.getObjectAsBytes(b -> b.bucket(containerName)
                .key("unversioned").versionId("null")).asUtf8String())
                .isEqualTo("content");
        assertThat(client.headObject(b -> b.bucket(containerName)
                .key("unversioned").versionId("null")).contentLength())
                .isEqualTo(7);
    }

    /**
     * A part past an object's last is not there to read, which is not the
     * InvalidPart a completion answers.  Measured on S3, 2026-12-28.
     */
    @Test
    public void testGetPartPastTheLast() throws Exception {
        client.putObject(b -> b.bucket(containerName).key("one-part"),
                RequestBody.fromString("content"));

        assertThatThrownBy(() -> client.getObjectAsBytes(b -> b
                .bucket(containerName).key("one-part").partNumber(2)))
                .satisfies(e -> assertRefused(e, 416, "InvalidPartNumber",
                        "The requested partnumber is not satisfiable"));
        assertThatThrownBy(() -> client.headObject(b -> b
                .bucket(containerName).key("one-part").partNumber(2)))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(416));
    }

    /**
     * The bucket-key header is true or false, in any case.  Another value
     * was read as false.  Measured on S3, 2026-12-28.
     */
    @Test
    public void testBucketKeyEnabledIsABoolean() throws Exception {
        // a store that cannot encrypt refuses the header family whole
        assumeTrue(blobStore.supportsServerSideEncryption());

        for (String value : List.of("yes", "1")) {
            assertThatThrownBy(() -> client.putObject(b -> b
                    .bucket(containerName).key("bucket-key")
                    .overrideConfiguration(o -> o.putHeader(
                            "x-amz-server-side-encryption-bucket-key-enabled",
                            value)), RequestBody.fromString("content")))
                    .as(value)
                    .satisfies(e -> assertRefused(e, 400, "InvalidArgument",
                            "Value should be either 'true' or 'false'"));
        }
    }

    /**
     * The canonical query string is sorted by the names as they are
     * encoded, which puts "a%3Ab" ahead of "a.b".  Sorted as sent, a
     * request S3 verifies was refused.  Measured on S3, 2026-12-28.
     */
    @Test
    public void testSignatureSortsEncodedParameterNames() throws Exception {
        client.listObjectsV2(b -> b.bucket(containerName)
                .overrideConfiguration(o -> o
                        .putRawQueryParameter("a.b", "1")
                        .putRawQueryParameter("a:b", "2")));
    }

    /**
     * A request is signed in its Authorization header or in its query
     * string, not both.  Signed in the header and carrying the query
     * parameters too, it was authenticated by the one and then read as the
     * other, a presigned URL, whose body is not hashed.  Measured on S3,
     * 2026-12-28.
     */
    @Test
    public void testHeaderAndQuerySignature() throws Exception {
        for (String parameter : List.of("X-Amz-Algorithm", "Signature")) {
            assertThatThrownBy(() -> client.listObjectsV2(b -> b
                    .bucket(containerName)
                    .overrideConfiguration(o -> o.putRawQueryParameter(
                            parameter, "AWS4-HMAC-SHA256"))))
                    .as(parameter)
                    .satisfies(e -> assertRefused(e, 400, "InvalidArgument",
                            "Only one auth mechanism allowed; only the" +
                            " X-Amz-Algorithm query parameter, Signature" +
                            " query string parameter or the Authorization" +
                            " header should be specified"));
        }
    }
}
