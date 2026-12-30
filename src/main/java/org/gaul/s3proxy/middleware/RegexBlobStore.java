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
import java.util.AbstractMap.SimpleEntry;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.common.base.Strings;

import org.gaul.s3proxy.S3ProxyConstants;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Constants;
import org.gaul.s3proxy.blobstore.ForwardingBlobStore;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import software.amazon.awssdk.core.ResponseInputStream;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.AbortMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.ChecksumType;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CompleteMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.CopyObjectRequest;
import software.amazon.awssdk.services.s3.model.CopyObjectResponse;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.DeleteObjectsRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectsResponse;
import software.amazon.awssdk.services.s3.model.GetObjectAclRequest;
import software.amazon.awssdk.services.s3.model.GetObjectAclResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.GetObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingRequest;
import software.amazon.awssdk.services.s3.model.PutObjectTaggingResponse;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

/**
 * This class implements a middleware to apply regex to blob names.
 * The regex are configured as:
 * s3proxy.regex-blobstore.match.&lt;regex name&gt; = &lt;regex match
 * expression&gt;
 * s3proxy.regex-blobstore.replace.&lt;regex name&gt; = &lt;regex replace
 * expression&gt;
 *
 * You can add multiple regex, they will be applied in the order of their
 * names, stopping as soon as the first regex matches.  A number within a
 * name sorts by its value, so that rule2 comes before rule10.  The order in
 * which the properties are written does not count, since Properties does not
 * keep it.
 */
public final class RegexBlobStore extends ForwardingBlobStore {
    private static final Logger logger = LoggerFactory.getLogger(
            RegexBlobStore.class);
    private static final Pattern NUMBER = Pattern.compile("[0-9]+");

    private final List<Entry<Pattern, String>> regexs;

    private RegexBlobStore(BlobStore blobStore,
            List<Entry<Pattern, String>> regexs) {
        super(blobStore);
        this.regexs = requireNonNull(regexs);
    }

    static BlobStore newRegexBlobStore(BlobStore delegate,
            List<Entry<Pattern, String>> regexs) {
        return new RegexBlobStore(delegate, regexs);
    }

    public static List<Map.Entry<Pattern, String>> parseRegexs(
            Properties properties) {
        List<Entry<String, String>> configRegex = new ArrayList<>();
        List<Entry<Pattern, String>> regexs = new ArrayList<>();

        for (String key : properties.stringPropertyNames()) {
            if (key.startsWith(S3ProxyConstants.PROPERTY_REGEX_BLOBSTORE)) {
                String propKey = key.substring(
                        S3ProxyConstants.PROPERTY_REGEX_BLOBSTORE.length() + 1);
                String value = requireNonNull(
                        properties.getProperty(key));

                configRegex.add(new SimpleEntry<>(propKey, value));
            }
        }

        // The first rule to match a name is the one applied, so the rules
        // need an order, and a properties file has none: its names come
        // back in hash order, which differs from one JVM to the next.  The
        // rule names give one that the configuration controls.
        // A number within a name sorts by its value, so that rule2 comes
        // before rule10, as a list numbered past nine is meant.
        configRegex.sort(Entry.comparingByKey(
                Comparator.comparing(RegexBlobStore::padNumbers)
                        .thenComparing(Comparator.naturalOrder())));

        for (Entry<String, String> entry : configRegex) {
            String key = entry.getKey();
            if (key.startsWith(
                    S3ProxyConstants.PROPERTY_REGEX_BLOBSTORE_MATCH)) {
                String regexName = key.substring(S3ProxyConstants
                        .PROPERTY_REGEX_BLOBSTORE_MATCH.length() + 1);
                String regex = entry.getValue();
                Pattern pattern = Pattern.compile(regex);

                String replace = properties.getProperty(String.join(
                        ".", S3ProxyConstants.PROPERTY_REGEX_BLOBSTORE,
                        S3ProxyConstants.PROPERTY_REGEX_BLOBSTORE_REPLACE,
                        regexName));

                checkArgument(
                        replace != null,
                        "Regex %s has no replace property associated",
                        regexName);

                logger.info(
                        "Adding new regex with name {} replaces with {} to {}",
                        regexName, regex, replace);

                regexs.add(new SimpleEntry<>(pattern, replace));
            }
        }

        return List.copyOf(regexs);
    }

    /** Pads the numbers in a name so that they sort by value. */
    private static String padNumbers(String name) {
        return NUMBER.matcher(name).replaceAll(number -> Strings.padStart(
                number.group(), /*minLength=*/ 19, '0'));
    }

    @Override
    public boolean blobExists(String container, String name) {
        return super.blobExists(container, replaceBlobName(name));
    }

    @Override
    public PutObjectResponse putBlob(PutObjectRequest request,
            InputStream payload) {
        String name = request.key();
        String newName = replaceBlobName(name);
        logger.debug("Renaming blob name from {} to {}", name, newName);

        return super.putBlob(request.toBuilder().key(newName).build(),
                payload);
    }

    @Override
    public CopyObjectResponse copyBlob(CopyObjectRequest request) {
        return super.copyBlob(request.toBuilder()
                .sourceKey(replaceBlobName(request.sourceKey()))
                .destinationKey(replaceBlobName(request.destinationKey()))
                .build());
    }

    @Override
    public HeadObjectResponse blobMetadata(HeadObjectRequest request) {
        return super.blobMetadata(request.toBuilder()
                .key(replaceBlobName(request.key()))
                .build());
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getBlob(
            GetObjectRequest request) {
        return super.getBlob(request.toBuilder()
                .key(replaceBlobName(request.key()))
                .build());
    }

    @Override
    public DeleteObjectResponse removeBlob(DeleteObjectRequest request) {
        return super.removeBlob(request.toBuilder()
                .key(replaceBlobName(request.key()))
                .build());
    }

    /**
     * One batch of renamed keys, rather than one delete a key.  Rules may
     * rename two keys onto one object, which the batch cannot answer for
     * separately; those requests still delete one key at a time.
     */
    @Override
    public DeleteObjectsResponse removeBlobs(DeleteObjectsRequest request) {
        String container = request.bucket();
        return RenamedBatchDelete.removeBlobs(delegate(), request,
                key -> container, this::replaceBlobName,
                () -> super.removeBlobs(request));
    }

    @Override
    public ObjectCannedACL getBlobAccess(String container, String name) {
        return super.getBlobAccess(container, replaceBlobName(name));
    }

    @Override
    public GetObjectAclResponse getBlobAcl(GetObjectAclRequest request) {
        return super.getBlobAcl(request.toBuilder()
                .key(replaceBlobName(request.key()))
                .build());
    }

    @Override
    public GetObjectTaggingResponse getObjectTagging(
            GetObjectTaggingRequest request) {
        return super.getObjectTagging(request.toBuilder()
                .key(replaceBlobName(request.key()))
                .build());
    }

    @Override
    public PutObjectTaggingResponse putObjectTagging(
            PutObjectTaggingRequest request) {
        return super.putObjectTagging(request.toBuilder()
                .key(replaceBlobName(request.key()))
                .build());
    }

    @Override
    public DeleteObjectTaggingResponse deleteObjectTagging(
            DeleteObjectTaggingRequest request) {
        return super.deleteObjectTagging(request.toBuilder()
                .key(replaceBlobName(request.key()))
                .build());
    }

    @Override
    public void setBlobAccess(String container, String name,
            ObjectCannedACL access) {
        super.setBlobAccess(container, replaceBlobName(name), access);
    }

    @Override
    public boolean recordChecksumMetadata(String container, String name,
            String eTag, String metadataKey, String value) {
        return super.recordChecksumMetadata(container,
                replaceBlobName(name), eTag, metadataKey, value);
    }

    @Override
    public MultipartUpload initiateMultipartUpload(
            CreateMultipartUploadRequest request) {
        return super.initiateMultipartUpload(request.toBuilder()
                .key(replaceBlobName(request.key()))
                .build());
    }

    @Override
    public AbortMultipartUploadResponse abortMultipartUpload(
            MultipartUpload mpu, AbortMultipartUploadRequest request) {
        return super.abortMultipartUpload(rewriteMultipartUpload(mpu),
                request);
    }

    @Override
    public CompleteMultipartUploadResponse completeMultipartUpload(MultipartUpload mpu,
            CompleteMultipartUploadRequest request) {
        return super.completeMultipartUpload(rewriteMultipartUpload(mpu),
                request.toBuilder()
                        .key(replaceBlobName(request.key()))
                        .build());
    }

    @Override
    public UploadPartResponse uploadMultipartPart(MultipartUpload mpu,
            UploadPartRequest request, InputStream is) {
        return super.uploadMultipartPart(rewriteMultipartUpload(mpu),
                request, is);
    }

    @Override
    public List<Part> listMultipartUpload(MultipartUpload mpu) {
        return super.listMultipartUpload(rewriteMultipartUpload(mpu));
    }

    @Override
    public ResponseInputStream<GetObjectResponse> getMultipartPart(
            MultipartUpload mpu, int partNumber) {
        return super.getMultipartPart(rewriteMultipartUpload(mpu),
                partNumber);
    }

    @Override
    public @Nullable FlexChecksum multipartChecksumAlgorithm(
            MultipartUpload mpu) {
        return super.multipartChecksumAlgorithm(rewriteMultipartUpload(mpu));
    }

    @Override
    public @Nullable ChecksumType multipartChecksumType(MultipartUpload mpu) {
        return super.multipartChecksumType(rewriteMultipartUpload(mpu));
    }

    private MultipartUpload rewriteMultipartUpload(MultipartUpload mpu) {
        String name = mpu.blobName();
        String newName = replaceBlobName(name);
        if (name.equals(newName)) {
            return mpu;
        }
        return new MultipartUpload(mpu.id(), mpu.request().toBuilder()
                .key(newName)
                .build(),
                mpu.response());
    }


    /**
     * Maps a blob name through the first regex that matches it.
     *
     * <p>A multipart stub is S3Proxy's own bookkeeping and not a client's
     * key: the handler names it, refuses that name to clients and hides it
     * from listings.  So a stub keeps its name, since renamed it would rest
     * where any client may name it, and a key which the regexes map onto a
     * reserved name is refused, as the handler would have refused it had it
     * seen the name after the mapping.
     */
    private String replaceBlobName(String name) {
        String newName = name;

        if (name.startsWith(Constants.MULTIPART_STUB_PREFIX)) {
            return name;
        }

        for (var entry : this.regexs) {
            Pattern pattern = entry.getKey();
            Matcher match = pattern.matcher(name);

            if (match.find()) {
                newName = match.replaceAll(entry.getValue());
                if (newName.startsWith(
                        Constants.MULTIPART_STUB_PREFIX)) {
                    throw S3Exceptions.invalidArgument("The key " +
                            Constants.MULTIPART_STUB_PREFIX +
                            "... is reserved by S3Proxy.");
                }
                return newName;
            }

        }

        return newName;
    }
    // Disable versioning: the name rewrite does not extend to the
    // versioned operations.
    @Override
    public boolean supportsVersioning() {
        return false;
    }

}
