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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Constants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.http.SdkHttpConfigurationOption;
import software.amazon.awssdk.http.apache5.Apache5HttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.BucketVersioningStatus;
import software.amazon.awssdk.services.s3.model.CompletedMultipartUpload;
import software.amazon.awssdk.services.s3.model.CompletedPart;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.MetadataDirective;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectIdentifier;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.utils.AttributeMap;

/**
 * Object versioning (issue #74) against whichever store the conf names:
 * writes stack rather than replace, a delete leaves a marker over the
 * history instead of removing it, and every version stays addressable by
 * its id.  The transient store implements this natively and the
 * google-cloud-storage backend translates it onto GCS generations; a store
 * that cannot express Suspended skips those tests through
 * {@code suspendVersioning}.  The filesystem store shares the transient
 * code but answers {@code supportsVersioning() == false}, which is what
 * keeps these requests a 501 there -- see
 * {@code Nio2VersioningSupportTest}.
 */
public final class VersionedBlobStoreTest {
    private static final byte[] FIRST = "first".getBytes(
            StandardCharsets.UTF_8);
    private static final byte[] SECOND = "second".getBytes(
            StandardCharsets.UTF_8);

    /** The port Azurite's blob service listens on in the Azurite lanes. */
    private static final int AZURITE_PORT = 10000;

    private S3Proxy s3Proxy;
    private BlobStore blobStore;
    private URI blobStoreEndpoint;
    private String blobStoreType;
    private S3Client client;
    private String containerName;

    @BeforeEach
    public void setUp() throws Exception {
        TestUtils.S3ProxyLaunchInfo info = TestUtils.startS3Proxy(
                System.getProperty("s3proxy.test.conf", "s3proxy.conf"));
        blobStore = info.getBlobStore();
        s3Proxy = info.getS3Proxy();

        var creds = AwsBasicCredentials.create(info.getS3Identity(),
                info.getS3Credential());
        var attributeMap = AttributeMap.builder()
                .put(SdkHttpConfigurationOption.TRUST_ALL_CERTIFICATES, true)
                .build();
        client = S3Client.builder()
                .credentialsProvider(StaticCredentialsProvider.create(creds))
                .region(Region.US_EAST_1)
                .endpointOverride(URI.create(
                        info.getSecureEndpoint().toString() +
                        info.getServicePath()))
                .httpClient(Apache5HttpClient.builder()
                        .buildWithDefaults(attributeMap))
                .serviceConfiguration(S3Configuration.builder()
                        .pathStyleAccessEnabled(true)
                        .build())
                .build();

        // A store that answers 501 to the whole family has nothing here to
        // check; the frontend's refusal is AwsSdkTest's business.
        assumeTrue(blobStore.supportsVersioning());

        blobStoreEndpoint = URI.create(info.getProperties().getProperty(
                Constants.PROPERTY_ENDPOINT, "http://stub"));
        blobStoreType = info.getProperties().getProperty(
                Constants.PROPERTY_PROVIDER, "");

        containerName = "container-" + new Random().nextInt(Integer.MAX_VALUE);
        blobStore.createContainer(containerName);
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

    /** Whether the backend is Azurite rather than Azure itself. */
    private boolean isAzurite() {
        return blobStoreType.equals("azureblob") &&
                blobStoreEndpoint.getPort() == AZURITE_PORT;
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (client != null) {
            client.close();
        }
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
        if (blobStore != null && containerName != null) {
            blobStore.deleteContainer(containerName);
        }
    }

    private void enableVersioning() {
        client.putBucketVersioning(b -> b.bucket(containerName)
                .versioningConfiguration(v -> v.status(
                        BucketVersioningStatus.ENABLED)));
    }

    private void suspendVersioning() {
        try {
            client.putBucketVersioning(b -> b.bucket(containerName)
                    .versioningConfiguration(v -> v.status(
                            BucketVersioningStatus.SUSPENDED)));
        } catch (S3Exception se) {
            // GCS versioning is on or off, so that store refuses S3's third
            // state rather than half-emulating the null-version rule.
            Assumptions.abort("store cannot suspend versioning: " + se);
        }
    }

    private String put(String key, byte[] content) {
        return client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromBytes(content)).versionId();
    }

    private byte[] get(String key) {
        return client.getObjectAsBytes(
                b -> b.bucket(containerName).key(key)).asByteArray();
    }

    private byte[] get(String key, String versionId) {
        return client.getObjectAsBytes(b -> b.bucket(containerName).key(key)
                .versionId(versionId)).asByteArray();
    }

    private String eTag(String key, String versionId) {
        return client.headObject(b -> b.bucket(containerName).key(key)
                .versionId(versionId)).eTag();
    }

    /**
     * Gives up the test where the store answers a conditional delete 501
     * rather than emulating it against its own metadata.  The probe names a
     * key that is not there, so it deletes nothing, and a store that judges
     * the condition answers it 404 NoSuchKey, as S3 does.
     */
    private void assumeConditionalDeletes() {
        try {
            client.deleteObject(b -> b.bucket(containerName)
                    .key("conditional-delete-probe").ifMatch("\"probe\""));
        } catch (S3Exception se) {
            var details = se.awsErrorDetails();
            if (details != null &&
                    "NotImplemented".equals(details.errorCode())) {
                Assumptions.abort(
                        "store cannot delete conditionally: " + se);
            } else if (se.statusCode() == 404) {
                return;
            }
            throw se;
        }
    }

    /**
     * Skips a test on a store that refuses a conditional delete naming a
     * version, as S3 itself does: AWS answers If-Match on a delete that
     * names a version with 501 NotImplemented, whether or not the ETag
     * matches, and honors it only on a delete of the current object.  A
     * store that judges it, as the transient one does, runs the test.
     * Needs versioning enabled on the bucket.
     */
    private void assumeVersionedConditionalDeletes() {
        String probe = "conditional-version-delete-probe";
        String versionId = put(probe, FIRST);
        String eTag = eTag(probe, versionId);
        try {
            client.deleteObject(b -> b.bucket(containerName).key(probe)
                    .versionId(versionId).ifMatch(eTag));
        } catch (S3Exception se) {
            var details = se.awsErrorDetails();
            if (details != null &&
                    "NotImplemented".equals(details.errorCode())) {
                Assumptions.abort("store refuses a conditional delete" +
                        " naming a version, as S3 does: " + se);
            }
            throw se;
        }
    }

    @Test
    public void testBucketStartsUnversioned() {
        assumeTrue(!versionsEveryBucket());
        assertThat(client.getBucketVersioning(b -> b.bucket(containerName))
                .status()).isNull();
    }

    @Test
    public void testStatusRoundTrips() {
        enableVersioning();
        assertThat(client.getBucketVersioning(b -> b.bucket(containerName))
                .status()).isEqualTo(BucketVersioningStatus.ENABLED);

        suspendVersioning();
        assertThat(client.getBucketVersioning(b -> b.bucket(containerName))
                .status()).isEqualTo(BucketVersioningStatus.SUSPENDED);
    }

    /** A write to a bucket that was never enabled carries no version. */
    @Test
    public void testUnversionedWriteHasNoVersionId() {
        assumeTrue(!versionsEveryBucket());
        assertThat(put("blob", FIRST)).isNull();
        assertThat(get("blob")).isEqualTo(FIRST);
    }

    @Test
    public void testWritesStackRatherThanReplace() {
        enableVersioning();
        String first = put("blob", FIRST);
        String second = put("blob", SECOND);

        assertThat(first).isNotNull();
        assertThat(second).isNotNull().isNotEqualTo(first);
        assertThat(get("blob")).isEqualTo(SECOND);
        assertThat(get("blob", first)).isEqualTo(FIRST);
        assertThat(get("blob", second)).isEqualTo(SECOND);

        var listing = client.listObjectVersions(b -> b.bucket(containerName));
        assertThat(listing.versions()).hasSize(2);
        assertThat(listing.versions().get(0).versionId()).isEqualTo(second);
        assertThat(listing.versions().get(0).isLatest()).isTrue();
        assertThat(listing.versions().get(1).versionId()).isEqualTo(first);
        assertThat(listing.versions().get(1).isLatest()).isFalse();
        assertThat(listing.versions().get(1).size()).isEqualTo(FIRST.length);

        // The current version alone is an object.
        assertThat(client.listObjectsV2(b -> b.bucket(containerName))
                .contents().stream().map(o -> o.key()))
                .containsExactly("blob");
    }

    @Test
    public void testDeleteLeavesAMarkerOverTheHistory() {
        enableVersioning();
        String first = put("blob", FIRST);

        var deleted = client.deleteObject(
                b -> b.bucket(containerName).key("blob"));
        assertThat(deleted.deleteMarker()).isTrue();
        assertThat(deleted.versionId()).isNotNull().isNotEqualTo(first);

        // Gone as far as an ordinary read is concerned...
        assertThatThrownBy(() -> get("blob"))
                .isInstanceOf(NoSuchKeyException.class);
        assertThat(client.listObjectsV2(b -> b.bucket(containerName))
                .contents()).isEmpty();
        // ...while the version it hid is still there to be read.
        assertThat(get("blob", first)).isEqualTo(FIRST);

        var listing = client.listObjectVersions(b -> b.bucket(containerName));
        assertThat(listing.deleteMarkers()).hasSize(1);
        assertThat(listing.deleteMarkers().get(0).versionId())
                .isEqualTo(deleted.versionId());
        assertThat(listing.deleteMarkers().get(0).isLatest()).isTrue();
        assertThat(listing.versions()).hasSize(1);
        assertThat(listing.versions().get(0).isLatest()).isFalse();
    }

    @Test
    public void testDeletingTheMarkerBringsTheObjectBack() {
        enableVersioning();
        put("blob", FIRST);
        String markerId = client.deleteObject(
                b -> b.bucket(containerName).key("blob")).versionId();

        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId(markerId));

        assertThat(get("blob")).isEqualTo(FIRST);
        assertThat(client.listObjectVersions(b -> b.bucket(containerName))
                .deleteMarkers()).isEmpty();
    }

    /**
     * The object brought back is one to a conditional write as it is to a
     * read: a write that asks for nothing to be there is refused, where the
     * google-cloud-storage store laid it over the object.
     */
    @Test
    public void testObjectBroughtBackRefusesIfNoneMatch() {
        enableVersioning();
        bringBack("blob");
        put("source", SECOND);

        assertPreconditionFailed(() -> client.putObject(
                b -> b.bucket(containerName).key("blob").ifNoneMatch("*"),
                RequestBody.fromBytes(SECOND)));
        assertPreconditionFailed(() -> client.copyObject(
                b -> b.sourceBucket(containerName).sourceKey("source")
                        .destinationBucket(containerName)
                        .destinationKey("blob").ifNoneMatch("*")));
        assertThat(get("blob")).isEqualTo(FIRST);
    }

    /** Nor is its ETag any other's, to a write that names the one to match. */
    @Test
    public void testObjectBroughtBackHonorsIfMatch() {
        enableVersioning();
        String eTag = bringBack("blob");

        assertPreconditionFailed(() -> client.putObject(
                b -> b.bucket(containerName).key("blob")
                        .ifMatch("\"" + "0".repeat(32) + "\""),
                RequestBody.fromBytes(SECOND)));
        assertThat(get("blob")).isEqualTo(FIRST);
        client.putObject(b -> b.bucket(containerName).key("blob")
                .ifMatch(eTag), RequestBody.fromBytes(SECOND));
        assertThat(get("blob")).isEqualTo(SECOND);

        String copied = bringBack("copy");
        assertPreconditionFailed(() -> client.copyObject(
                b -> b.sourceBucket(containerName).sourceKey("blob")
                        .destinationBucket(containerName)
                        .destinationKey("copy")
                        .ifMatch("\"" + "0".repeat(32) + "\"")));
        client.copyObject(b -> b.sourceBucket(containerName).sourceKey("blob")
                .destinationBucket(containerName).destinationKey("copy")
                .ifMatch(copied));
        assertThat(get("copy")).isEqualTo(SECOND);
    }

    /**
     * Nor to a delete, which lays a marker over it when the ETag is its own.
     * As measured on AWS.
     */
    @Test
    public void testObjectBroughtBackHonorsConditionalDelete() {
        assumeConditionalDeletes();
        enableVersioning();
        String eTag = bringBack("blob");

        assertPreconditionFailed(() -> client.deleteObject(
                b -> b.bucket(containerName).key("blob")
                        .ifMatch("\"" + "0".repeat(32) + "\"")));
        assertThat(get("blob")).isEqualTo(FIRST);

        var deleted = client.deleteObject(b -> b.bucket(containerName)
                .key("blob").ifMatch(eTag));
        assertThat(deleted.deleteMarker()).isTrue();
        assertThatThrownBy(() -> get("blob"))
                .isInstanceOf(NoSuchKeyException.class);
        var listing = client.listObjectVersions(b -> b.bucket(containerName));
        assertThat(listing.deleteMarkers()).hasSize(1);
        assertThat(listing.deleteMarkers().get(0).versionId())
                .isEqualTo(deleted.versionId());
        assertThat(listing.versions()).hasSize(1);
    }

    /** Puts, deletes and restores the key, answering its ETag. */
    private String bringBack(String key) {
        String eTag = client.putObject(b -> b.bucket(containerName).key(key),
                RequestBody.fromBytes(FIRST)).eTag();
        String markerId = client.deleteObject(
                b -> b.bucket(containerName).key(key)).versionId();
        client.deleteObject(b -> b.bucket(containerName).key(key)
                .versionId(markerId));
        return eTag;
    }

    private static void assertPreconditionFailed(ThrowingCallable call) {
        assertThatThrownBy(call).isInstanceOfSatisfying(S3Exception.class,
                e -> assertThat(e.statusCode()).isEqualTo(412));
    }

    /** Reading a delete marker by id is refused rather than answered. */
    @Test
    public void testReadingADeleteMarkerIsRefused() {
        enableVersioning();
        put("blob", FIRST);
        String markerId = client.deleteObject(
                b -> b.bucket(containerName).key("blob")).versionId();

        assertThatThrownBy(() -> get("blob", markerId))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(
                        ((S3Exception) thrown).statusCode()).isEqualTo(405));
    }

    /**
     * A read of a deleted key is a 404 naming the marker, whatever range or
     * conditions it carries.  A backend that keeps the marker as an empty
     * object judges those against it, and answered 416, 412 or 304.
     */
    @Test
    public void testReadingADeletedKeyIsNotFoundWhateverItAsksFor() {
        enableVersioning();
        String eTag = client.putObject(b -> b.bucket(containerName)
                .key("blob"), RequestBody.fromBytes(FIRST)).eTag();
        client.deleteObject(b -> b.bucket(containerName).key("blob"));

        var get = GetObjectRequest.builder()
                .bucket(containerName).key("blob");
        for (var request : List.of(
                get.copy().build(),
                get.copy().range("bytes=0-1").build(),
                get.copy().range("bytes=1-").build(),
                get.copy().range("bytes=-1").build(),
                get.copy().range("bytes=-0").build(),
                get.copy().ifMatch(eTag).build(),
                get.copy().ifNoneMatch("*").build(),
                get.copy().ifModifiedSince(
                        Instant.now().minusSeconds(1)).build(),
                get.copy().ifUnmodifiedSince(
                        Instant.parse("2020-01-01T00:00:00Z")).build())) {
            assertThatThrownBy(() -> client.getObjectAsBytes(request))
                    .as("%s", request)
                    .isInstanceOfSatisfying(NoSuchKeyException.class, e ->
                            assertThat(e.awsErrorDetails().sdkHttpResponse()
                                    .firstMatchingHeader(
                                            "x-amz-delete-marker"))
                                    .contains("true"));
        }
    }

    /**
     * The tags of a version are that version's, named in x-amz-version-id,
     * and a version that does not exist has none to read.
     */
    @Test
    public void testGetObjectTaggingOfAVersion() {
        enableVersioning();
        String first = put("blob", FIRST);
        String second = put("blob", SECOND);

        var current = client.getObjectTagging(b -> b.bucket(containerName)
                .key("blob"));
        assertThat(current.tagSet()).isEmpty();
        assertThat(current.versionId()).isEqualTo(second);
        var named = client.getObjectTagging(b -> b.bucket(containerName)
                .key("blob").versionId(first));
        assertThat(named.tagSet()).isEmpty();
        assertThat(named.versionId()).isEqualTo(first);

        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId(first));
        assertThatThrownBy(() -> client.getObjectTagging(b -> b
                .bucket(containerName).key("blob").versionId(first)))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(404));
    }

    /**
     * A key whose current version is a delete marker holds no object, so an
     * If-Match write to it is NoSuchKey, whatever ETag it names -- even the
     * one of the version the marker hides -- and leaves the marker there.
     */
    @Test
    public void testIfMatchOnADeleteMarkerIsNoSuchKey() {
        enableVersioning();
        String first = put("blob", FIRST);
        String hidden = eTag("blob", first);
        client.deleteObject(b -> b.bucket(containerName).key("blob"));

        for (String ifMatch : List.of(hidden, "\"badetag\"")) {
            assertThatThrownBy(() -> client.putObject(
                    b -> b.bucket(containerName).key("blob").ifMatch(ifMatch),
                    RequestBody.fromBytes(SECOND)))
                    .isInstanceOf(S3Exception.class)
                    .satisfies(thrown -> assertThat(
                            ((S3Exception) thrown).statusCode())
                            .isEqualTo(404));
        }

        assertThatThrownBy(() -> get("blob"))
                .isInstanceOf(NoSuchKeyException.class);
        var listing = client.listObjectVersions(b -> b.bucket(containerName));
        assertThat(listing.deleteMarkers()).hasSize(1);
        assertThat(listing.versions()).hasSize(1);
    }

    @Test
    public void testDeletingAVersionRemovesItsData() {
        enableVersioning();
        String first = put("blob", FIRST);
        put("blob", SECOND);

        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId(first));

        assertThat(get("blob")).isEqualTo(SECOND);
        assertThatThrownBy(() -> get("blob", first))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(
                        ((S3Exception) thrown).awsErrorDetails().errorCode())
                        .isEqualTo("NoSuchVersion"));
        assertThat(client.listObjectVersions(b -> b.bucket(containerName))
                .versions()).hasSize(1);
    }

    /** Deleting the current version uncovers the one below it. */
    @Test
    public void testDeletingTheCurrentVersionUncoversTheOlder() {
        enableVersioning();
        String first = put("blob", FIRST);
        String second = put("blob", SECOND);

        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId(second));

        assertThat(get("blob")).isEqualTo(FIRST);
        var listing = client.listObjectVersions(b -> b.bucket(containerName));
        assertThat(listing.versions()).hasSize(1);
        assertThat(listing.versions().get(0).versionId()).isEqualTo(first);
        assertThat(listing.versions().get(0).isLatest()).isTrue();
    }

    /**
     * A suspended bucket mints the "null" version, of which S3 keeps one: the
     * versions written while it was enabled stay, the null one is replaced.
     * The write announces no version id -- there is no version to point the
     * caller at -- while the one it wrote stays addressable as "null".
     */
    @Test
    public void testSuspendedWritesReplaceTheNullVersion() {
        enableVersioning();
        String enabled = put("blob", FIRST);
        suspendVersioning();

        assertThat(put("blob", SECOND)).isNull();
        assertThat(put("blob", FIRST)).isNull();

        assertThat(get("blob")).isEqualTo(FIRST);
        assertThat(get("blob", "null")).isEqualTo(FIRST);
        var versions = client.listObjectVersions(
                b -> b.bucket(containerName)).versions();
        assertThat(versions.stream().map(v -> v.versionId()))
                .containsExactly("null", enabled);
    }

    /**
     * A copy that replaces the metadata lands as one version, which the
     * response names and a read serves: a backend that set the metadata in
     * a second write would leave a version the caller never made, and
     * report the first.
     */
    @Test
    public void testReplaceCopyIsOneVersion() {
        enableVersioning();
        put("blob", FIRST);

        var copy = client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey("blob")
                .destinationBucket(containerName).destinationKey("copy")
                .metadataDirective(MetadataDirective.REPLACE)
                .metadata(Map.of("color", "blue")));

        var versions = client.listObjectVersions(b -> b
                .bucket(containerName).prefix("copy")).versions();
        assertThat(versions).hasSize(1);
        assertThat(versions.get(0).versionId()).isEqualTo(copy.versionId());
        var head = client.headObject(b -> b.bucket(containerName)
                .key("copy"));
        assertThat(head.versionId()).isEqualTo(copy.versionId());
        assertThat(head.metadata()).containsExactlyEntriesOf(
                Map.of("color", "blue"));
        assertThat(get("copy")).isEqualTo(FIRST);
    }

    @Test
    public void testCopyCanNameASourceVersion() {
        // Azurite refuses the SAS for one blob version (sr=bv) that the
        // azureblob store signs the copy source with, which Azure accepts.
        assumeTrue(!isAzurite());
        enableVersioning();
        String first = put("blob", FIRST);
        put("blob", SECOND);

        var copy = client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey("blob")
                .sourceVersionId(first)
                .destinationBucket(containerName).destinationKey("copy"));
        assertThat(copy.copySourceVersionId()).isEqualTo(first);
        assertThat(get("copy")).isEqualTo(FIRST);

        // The restore idiom: copy an old version onto the key itself.
        var restore = client.copyObject(b -> b
                .sourceBucket(containerName).sourceKey("blob")
                .sourceVersionId(first)
                .destinationBucket(containerName).destinationKey("blob"));
        assertThat(restore.versionId()).isNotNull().isNotEqualTo(first);
        assertThat(get("blob")).isEqualTo(FIRST);
    }

    @Test
    public void testMultipartUploadIsVersioned() {
        enableVersioning();
        String single = put("blob", FIRST);

        String uploadId = client.createMultipartUpload(
                b -> b.bucket(containerName).key("blob")).uploadId();
        var part = client.uploadPart(b -> b.bucket(containerName).key("blob")
                .uploadId(uploadId).partNumber(1),
                RequestBody.fromBytes(SECOND));
        var completed = client.completeMultipartUpload(b -> b
                .bucket(containerName).key("blob").uploadId(uploadId)
                .multipartUpload(CompletedMultipartUpload.builder()
                        .parts(CompletedPart.builder().partNumber(1)
                                .eTag(part.eTag()).build())
                        .build()));

        assertThat(completed.versionId()).isNotNull().isNotEqualTo(single);
        assertThat(get("blob")).isEqualTo(SECOND);
        assertThat(get("blob", single)).isEqualTo(FIRST);
    }

    /**
     * A listing resumes after its marker whether or not the version the
     * marker names is still there: listing a page, deleting it and going
     * on from the markers is how a versioned bucket is emptied.
     */
    @Test
    public void testListVersionsResumesAfterADeletedVersion() {
        enableVersioning();
        put("blob", FIRST);
        String second = put("blob", SECOND);
        String third = put("blob", FIRST);
        put("other", FIRST);

        var firstPage = client.listObjectVersions(b -> b
                .bucket(containerName).maxKeys(1));
        assertThat(firstPage.versions().get(0).versionId()).isEqualTo(third);
        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId(third));

        var rest = client.listObjectVersions(b -> b.bucket(containerName)
                .keyMarker(firstPage.nextKeyMarker())
                .versionIdMarker(firstPage.nextVersionIdMarker()));
        assertThat(rest.versions().stream().map(v -> v.key()))
                .containsExactly("blob", "blob", "other");
        assertThat(rest.versions().get(0).versionId()).isEqualTo(second);
    }

    /**
     * Overwriting a key replaces what a read of it returns; at no point
     * does the key hold nothing.  The transient store moved the current
     * version aside before putting the new one in its place, and a read
     * between the two answered 404.
     */
    @Test
    public void testOverwriteNeverLeavesTheKeyAbsent() throws Exception {
        assumeTrue(blobStoreType.equals("transient"));
        enableVersioning();
        put("blob", FIRST);

        var done = new AtomicBoolean();
        var executor = Executors.newSingleThreadExecutor();
        try {
            var reads = executor.submit(() -> {
                int count = 0;
                while (!done.get()) {
                    get("blob");
                    ++count;
                }
                return count;
            });
            try {
                // Written through the store: a write through the frontend
                // attaches its checksum afterwards, and a read that falls
                // between the two fails for a reason of its own.
                for (int i = 0; i < 500; ++i) {
                    blobStore.putBlob(PutObjectRequest.builder()
                            .bucket(containerName).key("blob")
                            .contentLength((long) SECOND.length).build(),
                            new ByteArrayInputStream(SECOND));
                }
            } finally {
                done.set(true);
            }
            // a read that found nothing fails here
            assertThat(reads.get()).isPositive();
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    public void testListVersionsPagesAndRollsUpPrefixes() {
        enableVersioning();
        List<String> ids = List.of(put("dir/blob", FIRST),
                put("dir/blob", SECOND), put("top", FIRST));

        var firstPage = client.listObjectVersions(b -> b
                .bucket(containerName).maxKeys(2));
        assertThat(firstPage.isTruncated()).isTrue();
        assertThat(firstPage.versions()).hasSize(2);
        assertThat(firstPage.nextKeyMarker()).isEqualTo("dir/blob");

        var secondPage = client.listObjectVersions(b -> b
                .bucket(containerName)
                .keyMarker(firstPage.nextKeyMarker())
                .versionIdMarker(firstPage.nextVersionIdMarker()));
        assertThat(secondPage.isTruncated()).isFalse();
        assertThat(secondPage.versions().stream().map(v -> v.key()))
                .containsExactly("top");
        assertThat(secondPage.versions().get(0).versionId())
                .isEqualTo(ids.get(2));

        var rolled = client.listObjectVersions(b -> b
                .bucket(containerName).delimiter("/"));
        assertThat(rolled.commonPrefixes().stream().map(p -> p.prefix()))
                .containsExactly("dir/");
        assertThat(rolled.versions().stream().map(v -> v.key()))
                .containsExactly("top");
    }

    @Test
    public void testAclOfAVersionThatDoesNotExistIsRefused() {
        enableVersioning();
        put("blob", FIRST);
        // A well-formed id that names nothing: mint one, then delete it.
        // A fabricated string would test the store's id syntax instead --
        // S3 answers those InvalidArgument, not NoSuchVersion.
        String gone = put("blob", SECOND);
        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId(gone));

        assertThatThrownBy(() -> client.getObjectAcl(b ->
                b.bucket(containerName).key("blob").versionId(gone)))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(
                        ((S3Exception) thrown).awsErrorDetails().errorCode())
                        .isEqualTo("NoSuchVersion"));
    }

    /**
     * A conditional delete naming a version is judged against that version
     * and removes it: the condition is not answered by whichever version
     * happens to stand for the key, and honoring it leaves no marker.
     */
    @Test
    public void testConditionalDeleteJudgesTheVersionItNames() {
        assumeConditionalDeletes();
        enableVersioning();
        assumeVersionedConditionalDeletes();
        String first = put("blob", FIRST);
        String firstETag = eTag("blob", first);
        String second = put("blob", SECOND);
        String secondETag = eTag("blob", second);

        // The current version's ETag cannot pass for the older version this
        // request addresses.
        assertThatThrownBy(() -> client.deleteObject(b ->
                b.bucket(containerName).key("blob").versionId(first)
                        .ifMatch(secondETag)))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(
                        ((S3Exception) thrown).statusCode()).isEqualTo(412));
        assertThat(get("blob", first)).isEqualTo(FIRST);

        // Its own ETag removes that version alone.
        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId(first).ifMatch(firstETag));

        assertThat(get("blob")).isEqualTo(SECOND);
        var listing = client.listObjectVersions(b -> b.bucket(containerName));
        assertThat(listing.deleteMarkers()).isEmpty();
        assertThat(listing.versions()).hasSize(1);
        assertThat(listing.versions().get(0).versionId()).isEqualTo(second);
    }

    /** The same, for the conditions a batch delete carries per key. */
    @Test
    public void testBatchConditionalDeleteJudgesTheVersionItNames() {
        assumeConditionalDeletes();
        enableVersioning();
        assumeVersionedConditionalDeletes();
        String first = put("blob", FIRST);
        String firstETag = eTag("blob", first);
        String second = put("blob", SECOND);
        String secondETag = eTag("blob", second);

        var mismatch = client.deleteObjects(b -> b.bucket(containerName)
                .delete(d -> d.objects(ObjectIdentifier.builder()
                        .key("blob").versionId(first).eTag(secondETag)
                        .build())));
        assertThat(mismatch.deleted()).isEmpty();
        assertThat(mismatch.errors()).hasSize(1);
        assertThat(mismatch.errors().get(0).code()).isEqualTo(
                "PreconditionFailed");
        assertThat(get("blob", first)).isEqualTo(FIRST);

        var deleted = client.deleteObjects(b -> b.bucket(containerName)
                .delete(d -> d.objects(ObjectIdentifier.builder()
                        .key("blob").versionId(first).eTag(firstETag)
                        .build())));
        assertThat(deleted.errors()).isEmpty();
        assertThat(deleted.deleted()).hasSize(1);
        assertThat(deleted.deleted().get(0).key()).isEqualTo("blob");
        assertThat(deleted.deleted().get(0).versionId()).isEqualTo(first);

        assertThat(get("blob")).isEqualTo(SECOND);
        var listing = client.listObjectVersions(b -> b.bucket(containerName));
        assertThat(listing.deleteMarkers()).isEmpty();
        assertThat(listing.versions()).hasSize(1);
        assertThat(listing.versions().get(0).versionId()).isEqualTo(second);
    }

    /**
     * A delete marker stands for no object, so a conditional delete naming
     * one has nothing to compare and removes it, which is how S3 undeletes
     * a key.
     */
    @Test
    public void testConditionalDeleteRemovesADeleteMarker() {
        assumeConditionalDeletes();
        enableVersioning();
        assumeVersionedConditionalDeletes();
        put("blob", FIRST);
        String markerId = client.deleteObject(
                b -> b.bucket(containerName).key("blob")).versionId();

        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId(markerId).ifMatch("*"));

        assertThat(get("blob")).isEqualTo(FIRST);
        assertThat(client.listObjectVersions(b -> b.bucket(containerName))
                .deleteMarkers()).isEmpty();
    }

    /** Versions and markers keep a bucket from being deleted, as on S3. */
    @Test
    public void testVersionsKeepTheBucketAlive() {
        enableVersioning();
        put("blob", FIRST);
        client.deleteObject(b -> b.bucket(containerName).key("blob"));

        assertThatThrownBy(() -> client.deleteBucket(
                b -> b.bucket(containerName)))
                .isInstanceOf(S3Exception.class)
                .satisfies(thrown -> assertThat(
                        ((S3Exception) thrown).awsErrorDetails().errorCode())
                        .isEqualTo("BucketNotEmpty"));
    }

    /**
     * The versions are what keeps it, not where a store puts them: with the
     * last one gone the bucket goes, whether a version left by being
     * deleted or by becoming the current one again.
     */
    @Test
    public void testBucketIsDeletedOnceItsVersionsAreGone() {
        enableVersioning();
        String first = put("blob", FIRST);
        String second = put("blob", SECOND);
        String marker = client.deleteObject(
                b -> b.bucket(containerName).key("blob")).versionId();
        String other = put("dir/other", FIRST);
        String otherMarker = client.deleteObject(
                b -> b.bucket(containerName).key("dir/other")).versionId();

        for (String versionId : List.of(marker, first, second)) {
            client.deleteObject(b -> b.bucket(containerName).key("blob")
                    .versionId(versionId));
        }
        for (String versionId : List.of(otherMarker, other)) {
            client.deleteObject(b -> b.bucket(containerName).key("dir/other")
                    .versionId(versionId));
        }

        client.deleteBucket(b -> b.bucket(containerName));
        assertThat(blobStore.containerExists(containerName)).isFalse();
        // tearDown deletes once more, which must stay a quiet no-op.
    }

    /**
     * The same when the suspended write that takes the marker's place asks
     * for If-None-Match: *, which publishes by another path.
     */
    @Test
    public void testBucketIsDeletedOnceItsNullMarkerIsReplacedConditionally() {
        enableVersioning();
        suspendVersioning();
        put("blob", FIRST);
        client.deleteObject(b -> b.bucket(containerName).key("blob"));
        client.putObject(b -> b.bucket(containerName).key("blob")
                .ifNoneMatch("*"), RequestBody.fromBytes(SECOND));
        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId("null"));

        client.deleteBucket(b -> b.bucket(containerName));
        assertThat(blobStore.containerExists(containerName)).isFalse();
    }

    /**
     * Nor does a null delete marker keep it once a suspended write has
     * taken its place as the key's one null version.
     */
    @Test
    public void testBucketIsDeletedOnceItsNullMarkerIsReplaced() {
        enableVersioning();
        suspendVersioning();
        put("blob", FIRST);
        client.deleteObject(b -> b.bucket(containerName).key("blob"));
        put("blob", SECOND);
        client.deleteObject(b -> b.bucket(containerName).key("blob")
                .versionId("null"));

        client.deleteBucket(b -> b.bucket(containerName));
        assertThat(blobStore.containerExists(containerName)).isFalse();
        // tearDown deletes once more, which must stay a quiet no-op.
    }

    /**
     * The internal {@code deleteContainer} -- test teardown and the JUnit
     * rule -- removes that same bucket whole, archived versions and
     * markers included; a store that only deleted the current objects
     * would leave the bucket stuck alive.
     */
    @Test
    public void testDeleteContainerRemovesEveryVersion() {
        enableVersioning();
        put("blob", FIRST);
        put("blob", SECOND);
        client.deleteObject(b -> b.bucket(containerName).key("blob"));

        blobStore.deleteContainer(containerName);
        assertThat(blobStore.containerExists(containerName)).isFalse();
        // tearDown deletes once more, which must stay a quiet no-op.
    }
}
