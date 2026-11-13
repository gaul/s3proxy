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

import java.util.Properties;

import com.google.common.base.Strings;
import com.google.common.base.Supplier;
import com.google.common.base.Suppliers;

import org.gaul.s3proxy.awssdk.AwsS3SdkBlobStore;
import org.gaul.s3proxy.azureblob.AzureBlobStore;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.Constants;
import org.gaul.s3proxy.blobstore.Credentials;
import org.gaul.s3proxy.gcloudsdk.GCloudBlobStore;
import org.gaul.s3proxy.nio2blob.FilesystemNio2BlobStore;
import org.gaul.s3proxy.nio2blob.TransientNio2BlobStore;
import org.gaul.s3proxy.openstackswift.OpenStackSwiftBlobStore;
import org.gaul.s3proxy.sftp.SftpBlobStore;

public final class BlobStores {

    private BlobStores() {
    }

    /**
     * Creates a store authenticating with the credentials the properties
     * name, which stay as they were written for the life of the store.
     */
    public static BlobStore create(String provider, Properties properties) {
        String identity = property(properties, Constants.PROPERTY_IDENTITY,
                "");
        String credential = property(properties,
                Constants.PROPERTY_CREDENTIAL, "");
        String sessionToken = property(properties,
                Constants.PROPERTY_SESSION_TOKEN, "");
        return create(provider, properties, Suppliers.ofInstance(
                new Credentials(identity, credential,
                        Strings.emptyToNull(sessionToken))));
    }

    /**
     * Creates a store authenticating with whatever {@code creds} answers at
     * the moment it signs a request.  A caller holding credentials that
     * expire -- an assumed role, a shared access signature, an OAuth token --
     * passes a supplier that mints fresh ones rather than a fixed value, and
     * the store follows it without being rebuilt.
     */
    public static BlobStore create(String provider, Properties properties,
            Supplier<Credentials> creds) {
        provider = resolveProviderAlias(provider);
        String endpoint = property(properties, Constants.PROPERTY_ENDPOINT,
                "");
        String region = property(properties, Constants.PROPERTY_REGION, "");

        return switch (provider) {
        case "filesystem" -> {
            String baseDir = properties.getProperty(
                    "jclouds.filesystem.basedir");
            if (baseDir == null) {
                throw new IllegalArgumentException(
                        "Properties file must contain: " +
                        "jclouds.filesystem.basedir");
            }
            yield new FilesystemNio2BlobStore(baseDir);
        }
        case "transient" -> new TransientNio2BlobStore();
        case "aws-s3" -> {
            String conditionalWrites = property(properties,
                    "s3proxy.aws-s3.conditional-writes", "native");
            String chunkedEncodingEnabled = property(properties,
                    "s3proxy.aws-s3.chunked-encoding-enabled", "true");
            String stripETagQuotes = property(properties,
                    "s3proxy.aws-s3.strip-etag-quotes", "false");
            yield new AwsS3SdkBlobStore(creds, endpoint,
                    region.isEmpty() ? "us-east-1" : region,
                    conditionalWrites, chunkedEncodingEnabled,
                    stripETagQuotes);
        }
        case "azureblob" -> {
            String eTagMode = property(properties,
                    "s3proxy.azureblob.etag", "opaque");
            String auth = properties.getProperty("s3proxy.azureblob.auth");
            // Azure Blob versioning is enabled per storage account on the
            // management plane, invisible to the data-plane SDK; the operator
            // asserts here that the account has it on so the store honors S3
            // versioning rather than answering NotImplemented.
            boolean versioning = Boolean.parseBoolean(property(properties,
                    "s3proxy.azureblob.versioning", "false"));
            // A container nobody has configured reports Enabled and keeps
            // every version, unless the operator opts in to versioning per
            // bucket, as S3 does, which deletes the versions Azure keeps of
            // a container nobody has enabled.
            String perBucketValue = property(properties,
                    "s3proxy.azureblob.versioning.per-bucket", "false");
            boolean perBucket = switch (perBucketValue) {
            case "false" -> false;
            case "true" -> true;
            default -> throw new IllegalArgumentException(
                    "Invalid s3proxy.azureblob.versioning.per-bucket: " +
                    perBucketValue + ".  Supported values: true, false");
            };
            yield new AzureBlobStore(creds, endpoint, eTagMode, auth,
                    versioning, perBucket);
        }
        case "google-cloud-storage" -> {
            String eTagMode = property(properties,
                    "s3proxy.google-cloud-storage.etag", "md5");
            yield new GCloudBlobStore(creds, endpoint, eTagMode);
        }
        case "openstack-swift" -> {
            String projectName = property(properties,
                    OpenStackSwiftBlobStore.PROPERTY_PROJECT_NAME, "");
            String projectDomainName = property(properties,
                    OpenStackSwiftBlobStore.PROPERTY_PROJECT_DOMAIN_NAME,
                    "Default");
            String userDomainName = property(properties,
                    OpenStackSwiftBlobStore.PROPERTY_USER_DOMAIN_NAME,
                    "Default");
            String swiftRegion = property(properties,
                    OpenStackSwiftBlobStore.PROPERTY_REGION, "");
            yield new OpenStackSwiftBlobStore(creds, endpoint, projectName,
                    projectDomainName, userDomainName, swiftRegion);
        }
        case "sftp" -> {
            String baseDir = property(properties,
                    SftpBlobStore.PROPERTY_BASEDIR, "/s3proxy");
            String hostKey = property(properties,
                    SftpBlobStore.PROPERTY_HOST_KEY, "");
            yield new SftpBlobStore(creds, endpoint, baseDir, hostKey);
        }
        default -> throw new IllegalArgumentException("Unknown provider: " +
                provider + ". Supported providers: filesystem, transient," +
                " aws-s3, azureblob, google-cloud-storage, openstack-swift," +
                " sftp");
        };
    }

    /**
     * Maps a retired provider name to its current one, so that a
     * configuration written for an earlier release keeps working.  The -sdk
     * and -nio2 suffixes distinguished these stores from the jclouds
     * implementations they grew up alongside; with jclouds gone the short
     * names are canonical.  Resolving here rather than in Main covers every
     * caller, including the JUnit rule and anything embedding S3Proxy as a
     * library.  A name that is already current, or that names nothing, is
     * returned unchanged for create to reject.
     */
    static String resolveProviderAlias(String provider) {
        return switch (provider) {
        case "transient-nio2" -> "transient";
        case "filesystem-nio2" -> "filesystem";
        case "aws-s3-sdk", "s3" -> "aws-s3";
        case "azureblob-sdk" -> "azureblob";
        case "google-cloud-storage-sdk" -> "google-cloud-storage";
        case "openstack-swift-sdk" -> "openstack-swift";
        default -> provider;
        };
    }

    /** The property, or the default when the properties do not set it. */
    private static String property(Properties properties, String key,
            String defaultValue) {
        String value = properties.getProperty(key);
        return value != null ? value : defaultValue;
    }
}
