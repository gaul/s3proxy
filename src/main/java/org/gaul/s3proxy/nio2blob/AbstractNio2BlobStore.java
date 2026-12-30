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

package org.gaul.s3proxy.nio2blob;

import static java.util.Objects.requireNonNull;

import java.io.Closeable;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.BufferOverflowException;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.CopyOption;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryNotEmptyException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserDefinedFileAttributeView;
import java.security.DigestInputStream;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.regex.Pattern;

import com.google.common.base.Splitter;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;
import com.google.common.collect.ImmutableSortedSet;
import com.google.common.collect.MapMaker;
import com.google.common.hash.HashCode;
import com.google.common.hash.Hashing;
import com.google.common.io.ByteSource;
import com.google.common.io.ByteStreams;
import com.google.common.primitives.Longs;

import org.gaul.s3proxy.blobstore.BlobStore;
import org.gaul.s3proxy.blobstore.ConditionalWrite;
import org.gaul.s3proxy.blobstore.ContentMetadata;
import org.gaul.s3proxy.blobstore.CustomerKeys;
import org.gaul.s3proxy.blobstore.DeleteConditions;
import org.gaul.s3proxy.blobstore.KeyOrder;
import org.gaul.s3proxy.blobstore.MD5;
import org.gaul.s3proxy.blobstore.ReservedNames;
import org.gaul.s3proxy.blobstore.S3Exceptions;
import org.gaul.s3proxy.blobstore.SdkRequests;
import org.gaul.s3proxy.blobstore.SdkResponses;
import org.gaul.s3proxy.blobstore.TrailingChecksum;
import org.gaul.s3proxy.blobstore.UploadListings;
import org.gaul.s3proxy.blobstore.domain.Blob;
import org.gaul.s3proxy.blobstore.domain.BlobMetadata;
import org.gaul.s3proxy.blobstore.domain.Encryption;
import org.gaul.s3proxy.blobstore.domain.MultipartUpload;
import org.gaul.s3proxy.checksum.FlexChecksum;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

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
import software.amazon.awssdk.services.s3.model.CopyObjectResult;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.CreateBucketResponse;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadRequest;
import software.amazon.awssdk.services.s3.model.CreateMultipartUploadResponse;
import software.amazon.awssdk.services.s3.model.DeleteBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketEncryptionResponse;
import software.amazon.awssdk.services.s3.model.DeleteBucketRequest;
import software.amazon.awssdk.services.s3.model.DeleteBucketResponse;
import software.amazon.awssdk.services.s3.model.DeleteMarkerEntry;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.DeleteObjectResponse;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.GetBucketEncryptionResponse;
import software.amazon.awssdk.services.s3.model.GetBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.GetBucketVersioningResponse;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.HeadBucketResponse;
import software.amazon.awssdk.services.s3.model.HeadObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadObjectResponse;
import software.amazon.awssdk.services.s3.model.ListBucketsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsResponse;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Request;
import software.amazon.awssdk.services.s3.model.ListObjectsV2Response;
import software.amazon.awssdk.services.s3.model.ListPartsRequest;
import software.amazon.awssdk.services.s3.model.ListPartsResponse;
import software.amazon.awssdk.services.s3.model.MetadataDirective;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;
import software.amazon.awssdk.services.s3.model.ObjectCannedACL;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
import software.amazon.awssdk.services.s3.model.ObjectVersionStorageClass;
import software.amazon.awssdk.services.s3.model.Part;
import software.amazon.awssdk.services.s3.model.PutBucketEncryptionRequest;
import software.amazon.awssdk.services.s3.model.PutBucketEncryptionResponse;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningRequest;
import software.amazon.awssdk.services.s3.model.PutBucketVersioningResponse;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.PutObjectResponse;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.model.S3Object;
import software.amazon.awssdk.services.s3.model.ServerSideEncryptionByDefault;
import software.amazon.awssdk.services.s3.model.ServerSideEncryptionConfiguration;
import software.amazon.awssdk.services.s3.model.ServerSideEncryptionRule;
import software.amazon.awssdk.services.s3.model.StorageClass;
import software.amazon.awssdk.services.s3.model.UploadPartRequest;
import software.amazon.awssdk.services.s3.model.UploadPartResponse;

public abstract class AbstractNio2BlobStore implements BlobStore {
    private static final Logger logger = LoggerFactory.getLogger(
            AbstractNio2BlobStore.class);
    private static final String XATTR_CACHE_CONTROL = "cache-control";
    private static final String XATTR_CONTENT_DISPOSITION =
            "content-disposition";
    private static final String XATTR_CONTENT_ENCODING =
            "content-encoding";
    private static final String XATTR_CONTENT_LANGUAGE =
            "content-language";
    private static final String XATTR_CONTENT_MD5 = "content-md5";
    private static final String XATTR_CONTENT_TYPE = "content-type";
    private static final String XATTR_EXPIRES = "expires";
    private static final String XATTR_STORAGE_TIER = "storage-tier";
    /**
     * Marks an uploaded part that was written with holes, which joining the
     * parts must copy the same way to keep.
     */
    private static final String XATTR_SPARSE = "sparse";
    private static final String XATTR_USER_METADATA_PREFIX =
            "user-metadata.";
    /**
     * What every attribute name began with through 4.2.0.  The JDK puts a
     * user attribute in the operating system's user namespace itself, so
     * those names reached the filesystem as "user.user.content-md5", which
     * OpenZFS on Linux refuses outright (#1264).  Names are now written
     * without it, and read with it where an older release wrote them.
     */
    private static final String LEGACY_XATTR_PREFIX = "user.";
    private static final Set<String> NO_ATTRIBUTES = Set.of();
    /** The attributes a write sets from the request, beside user metadata. */
    private static final Set<String> METADATA_ATTRIBUTES = Set.of(
            XATTR_CACHE_CONTROL, XATTR_CONTENT_DISPOSITION,
            XATTR_CONTENT_ENCODING, XATTR_CONTENT_LANGUAGE,
            XATTR_CONTENT_TYPE, XATTR_EXPIRES, XATTR_STORAGE_TIER);
    /** How many times a publish makes its parent directory again. */
    private static final int PUBLISH_ATTEMPTS = 100;
    /** The version id of a version listing's row for a common prefix. */
    private static final String COMMON_PREFIX_ROW = "";
    /** How many times a read starts over when a write replaces its file. */
    private static final int ATTRIBUTE_READ_ATTEMPTS = 100;
    // Reserved prefix for the store's own multipart bookkeeping: the stub
    // recording that an upload exists and the file behind each uploaded part.
    // These names are hidden from list(), which is why a client must not be
    // able to write one -- an object nobody can see is an object nobody can
    // delete, and these names decide what another client's in-flight upload
    // publishes. Reserved from client keys; see checkNotReserved.
    private static final String MULTIPART_PREFIX = ".mpus-";
    // Reserved container-level directory holding that bookkeeping: an
    // upload's stub is "<uploadId>-<key>-stub" in it and each part
    // "<uploadId>-<key>-<partNumber>".  Kept apart from the bucket's
    // objects so that listing an upload's parts, or the bucket's uploads,
    // reads this directory rather than every entry of the container's
    // own; the key stays in the names because SFTP keeps no attributes to
    // hold it in.  Uploads begun before it lay under MULTIPART_PREFIX at
    // the top of the container, which is still hidden and reserved.
    private static final String MULTIPART_DIR = ".s3proxy-mpus";
    /** Between an upload ID and the digest of a key; see multipartPrefix. */
    private static final char MULTIPART_DIGEST_SEPARATOR = '+';
    // Reserved in-container name that backs the object whose S3 key is exactly
    // "/". Path.resolve("/") yields the filesystem root, so this key cannot be
    // stored at its literal path; it previously had to be munged onto the
    // container directory itself, which let object operations (DELETE, PUT,
    // ACL) mutate bucket-level state. Redirecting it to a dedicated child keeps
    // it an ordinary directory-marker blob while isolating it from the
    // container inode. Reserved from client keys, and listed under the key
    // "/" it stands for rather than under this name.
    private static final String SLASH_BLOB_NAME = ".s3proxy-slash";
    // Reserved container-level directory holding every version of a key but
    // the current one, plus delete markers. The current version stays at its
    // natural path so that reads, listings and multipart assembly need to
    // know nothing about versioning. Hidden from list() and reserved from
    // client keys, like the multipart names above.
    private static final String VERSIONS_DIR = ".s3proxy-versions";
    // Reserved container-level directory where a write assembles its file
    // before renaming it onto its key.  Kept inside the container so that
    // the rename stays on one filesystem, and out of the key's own
    // directory, where the unfinished file listed and read as an object, a
    // crash left it one for good, and its longer name took 37 characters
    // off the longest key segment the filesystem could hold.  Hidden from
    // list() and reserved from client keys, like the names above.
    private static final String TEMPORARY_DIR = ".s3proxy-tmp";
    /**
     * The granularity at which a write looks for zeros to leave as a hole:
     * the block size of the filesystems that keep sparse files.
     */
    private static final int SPARSE_BLOCK_SIZE = 4096;
    private static final int SPARSE_BUFFER_SIZE = 16 * SPARSE_BLOCK_SIZE;
    private static final byte[] SPARSE_ZEROS = new byte[SPARSE_BLOCK_SIZE];
    private static final String XATTR_VERSION_ID = "version-id";
    private static final String XATTR_VERSION_KEY = "version-key";
    private static final String XATTR_DELETE_MARKER = "delete-marker";
    private static final String XATTR_VERSIONING = "versioning";
    // The container's default encryption, the ?encryption subresource:
    // what a write naming no encryption of its own comes to rest under,
    // the way S3 applies bucket default encryption.
    private static final String XATTR_BUCKET_ENCRYPTION_ALGORITHM =
            "bucket-encryption-algorithm";
    private static final String XATTR_BUCKET_ENCRYPTION_KMS_KEY_ID =
            "bucket-encryption-kms-key-id";
    private static final String XATTR_BUCKET_ENCRYPTION_BUCKET_KEY =
            "bucket-encryption-bucket-key-enabled";
    // The encryption an object rests under, written only by a store that
    // answers supportsServerSideEncryption().  An object encrypted the way
    // every unasked-for object is carries none of these: absent algorithm
    // reads back as the default, so the common case costs no attribute.
    private static final String XATTR_SSE_ALGORITHM = "sse-algorithm";
    private static final String XATTR_SSE_KMS_KEY_ID = "sse-kms-key-id";
    private static final String XATTR_SSE_KMS_CONTEXT = "sse-kms-context";
    private static final String XATTR_SSE_BUCKET_KEY =
            "sse-bucket-key-enabled";
    // A customer-key object keeps the key's MD5 and never the key: enough
    // to recognize the key when a later request presents it, and no more
    // than S3 itself echoes on responses.
    private static final String XATTR_SSE_C_ALGORITHM =
            "sse-c-algorithm";
    private static final String XATTR_SSE_C_KEY_MD5 = "sse-c-key-md5";
    /**
     * Everything a write leaves on a directory marker beside its ETag: what
     * a marker written again, or deleted while keys below it keep its
     * directory, has to take off it.  Named one by one, since the
     * container's own directory carries attributes too -- its versioning,
     * its default encryption -- that are not a marker's to remove.
     */
    private static final Set<String> MARKER_ATTRIBUTES =
            ImmutableSet.<String>builder()
                    .addAll(METADATA_ATTRIBUTES)
                    .add(XATTR_SSE_ALGORITHM, XATTR_SSE_KMS_KEY_ID,
                            XATTR_SSE_KMS_CONTEXT, XATTR_SSE_BUCKET_KEY,
                            XATTR_SSE_C_ALGORITHM, XATTR_SSE_C_KEY_MD5)
                    .build();
    /** The version id every write to an unversioned container carries. */
    private static final String NULL_VERSION_ID = "null";
    /** Every other version id this store mints: see mintVersionId. */
    private static final Pattern MINTED_VERSION_ID =
            Pattern.compile("v[0-9]{16,19}");
    private static final int UUID_STRING_LENGTH =
            UUID.randomUUID().toString().length();
    private static final byte[] DIRECTORY_MD5 = MD5.hash(new byte[0]);
    /** Where the ETag of an object under a customer key comes from. */
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /**
     * Orders the versions of one key.  A file name carries it rather than the
     * version id, because the id of every write to a suspended container is
     * "null" and orders nothing; and rather than the modification time,
     * because that is the version's own timestamp, which two writes in one
     * millisecond share.
     */
    private static final AtomicLong VERSION_SEQUENCE = new AtomicLong();
    /**
     * A strictly increasing timestamp.  The frontend interleaves versions and
     * delete markers by (key, lastModified desc), so two of them stamped in
     * the same millisecond would list in an arbitrary order.
     */
    private static final AtomicLong LAST_MILLIS = new AtomicLong();

    private final Path root;
    /**
     * Serializes the read-then-rename that moves a key's current version
     * aside and publishes its successor.  Two writers racing there both find
     * the same current version, and the second one's rename replaces the
     * first's -- losing a version the caller was told had been stored.
     * Within one process this closes it; across processes nothing here
     * could, which is why only the transient store offers versioning.
     *
     * <p>An ACL request that names a version holds it as well, from finding
     * the version's file to reading or changing it: the current version's
     * file is the key's own path, which that rename gives to the successor.
     *
     * <p>Every store also holds it for what it does to a directory, be that
     * the object of a slash key or where the keys below it live -- storing
     * that object, deleting either -- and for the rename or link that puts a
     * file at a key's path.  "key" and "key/" share a path, and a directory
     * is acted on through the path after looking what is there.  Without the
     * lock the object "key" published in between is given the directory
     * marker's ETag, metadata and customer key, or is deleted in its place.
     *
     * <p>A lock rather than a monitor, since requests may run on virtual
     * threads and this is held across file I/O: before Java 24 a virtual
     * thread pins its carrier while it holds or waits for a monitor, and
     * enough of them waiting here would leave none to run its holder.
     */
    private final ReentrantLock versionLock = new ReentrantLock();
    /**
     * Keeps a key naming one file for as long as a read takes to look at
     * it.  A read asks the path for the file's attributes and then opens
     * the path, and a file published between the two is the one opened: the
     * read then answers with one object's metadata and another's bytes, and
     * a read made for a caller who must find the object public-read judges
     * the permissions of a file other than the one it serves.  So a read
     * holds the shared side from its first look until the file is open, and
     * whatever makes a file appear under a key -- a put's rename or link,
     * the promotion of an older version -- holds the exclusive side for
     * that one call.  Readers do not wait on one another, nor on a write
     * still receiving its payload.  As with versionLock, this closes it
     * within one process and nothing here could across several.
     */
    private final ReadWriteLock publishLock = new ReentrantReadWriteLock();

    /**
     * Keeps an upload's parts as they are while a completion judges and
     * then assembles them: held by the completion throughout, and by a part
     * for the rename that publishes it.  The assembly opens the parts by
     * name, so without this a part renamed into place after the completion
     * compared its ETag or hashed its content is published in place of the
     * one that was approved.  One lock per upload ID, kept for as long as
     * something holds or awaits it, so that uploads never wait for each
     * other.  Like versionLock it binds this process alone.
     */
    private final ConcurrentMap<String, Lock> partLocks =
            new MapMaker().weakValues().makeMap();

    protected AbstractNio2BlobStore(Path root) {
        // Every path below is normalized before it is checked to lie
        // under this one, which a root spelled ./data or /srv/data/. then
        // never did: the store started, and refused every bucket.
        this.root = root.toAbsolutePath().normalize();
        // Everything about an object but its bytes lives in user extended
        // attributes, and a filesystem without them -- NFSv3, vfat, some
        // container bind mounts -- accepts the object and drops the rest.
        // Each write logs that only at debug, so say it once, here, where an
        // operator will see it.  A root that does not exist yet has nothing
        // to ask; the filesystem store refuses one anyway.
        if (Files.isDirectory(root) && !supportsUserAttributes(root)) {
            logger.warn("{} does not keep user extended attributes, so" +
                    " objects stored there lose their Content-Type and" +
                    " user metadata, and report an ETag derived from the" +
                    " file rather than its MD5; use a filesystem that" +
                    " keeps them, such as NFS 4.2 over one that does.  See" +
                    " https://github.com/gaul/s3proxy/issues/1210", root);
        }
    }

    protected final Path getRoot() {
        return root;
    }

    /**
     * The character the host keeping the files reads as a path separator.
     * That is the filesystem's own wherever the filesystem is that host's.
     * A store whose paths are resolved somewhere else, by rules this side
     * does not see, answers for that host instead; see
     * {@link #checkNoNativeSeparator}.
     */
    protected String nativeSeparator() {
        return root.getFileSystem().getSeparator();
    }

    /**
     * The longest name the filesystem under this store keeps for one file
     * or directory, counted as that filesystem counts it.  NIO has no way
     * to ask, and 255 is the answer of every filesystem S3Proxy is run on --
     * ext4, XFS, Btrfs, ZFS, APFS and NTFS alike.  A store whose filesystem
     * has no such limit says so here.  See {@link #checkSegmentLength}.
     */
    protected int maxNameLength() {
        return 255;
    }

    @Override
    public final ListBucketsResponse list() {
        var set = ImmutableSortedSet.<Bucket>orderedBy(
                Comparator.comparing(Bucket::name));
        try (var stream = Files.newDirectoryStream(root)) {
            for (var path : stream) {
                BasicFileAttributes attr;
                try {
                    attr = Files.readAttributes(path,
                            BasicFileAttributes.class);
                } catch (IOException ioe) {
                    // A container deleted while being enumerated simply does
                    // not appear.
                    if (vanished(ioe, path)) {
                        continue;
                    }
                    throw ioe;
                }
                if (!attr.isDirectory()) {
                    // A bucket is a directory.  A file left in the root --
                    // a lost+found entry, an editor's backup -- listed as a
                    // bucket that every other request then answered
                    // NoSuchBucket for.
                    continue;
                }
                var creationTime =
                        Instant.ofEpochMilli(attr.creationTime().toMillis());
                set.add(SdkResponses.bucket(
                        requireNonNull(path.getFileName()).toString(), creationTime));
            }
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        return ListBucketsResponse.builder()
                .buckets(set.build())
                .build();
    }

    @Override
    public final ListObjectsV2Response list(ListObjectsV2Request request) {
        return list(request, /*includeMultipart=*/ false);
    }

    /**
     * Lists, optionally including the multipart bookkeeping this store hides
     * from clients.  Only the store's own multipart methods ask for it: a
     * request naming the reserved prefix used to turn the filter off, which
     * made hidden mean hidden by default rather than hidden.
     */
    private ListObjectsV2Response list(ListObjectsV2Request request,
            boolean includeMultipart) {
        String marker0 = request.continuationToken() != null ?
                request.continuationToken() : request.startAfter();
        Integer maxKeys = request.maxKeys();
        // One more than the page shows, to tell whether there is more.
        var page = new ListPage(marker0, maxKeys == null ?
                Integer.MAX_VALUE : maxKeys + 1);
        walk(request, includeMultipart, page);

        var sorted = page.entries;
        String marker = null;
        if (maxKeys != null && sorted.size() > maxKeys) {
            if (maxKeys == 0) {
                sorted.clear();
            } else {
                sorted.pollLast();
                marker = sorted.last().name();
            }
        }
        var contents = ImmutableList.<S3Object>builder();
        var prefixes = ImmutableList.<CommonPrefix>builder();
        for (var entry : sorted) {
            if (entry.object() != null) {
                contents.add(entry.object());
            } else {
                prefixes.add(SdkResponses.commonPrefix(entry.name()));
            }
        }
        return SdkResponses.objectsPage(contents.build(), prefixes.build(),
                marker);
    }

    /**
     * Walks what a listing request covers, handing each entry to
     * {@code sink}, which keeps what it needs of them: a listing used to
     * gather every entry below the prefix and cut max-keys out of them
     * afterwards, holding heap in proportion to the bucket for every
     * request, anonymous ones on a public bucket included.
     */
    private void walk(ListObjectsV2Request request, boolean includeMultipart,
            ListSink sink) {
        String container = request.bucket();
        var containerPath = requireContainerPath(container);

        var delimiter = request.delimiter();
        if ("".equals(delimiter)) {
            delimiter = null;
        } else if (delimiter != null && !delimiter.equals("/")) {
            // S3 takes any delimiter, so this store's limit is no fault of
            // the request: NotImplemented, rather than the bare 400 an
            // IllegalArgumentException answered.
            throw S3Exceptions.notImplemented(
                    "Delimiters other than / are not supported");
        }

        var prefix = request.prefix();
        var dirPrefix = containerPath;
        // The object whose key is "/" rests under a name of its own; see
        // resolveBlobPath.  No other key begins with a slash, so it is all
        // that a prefix of "/" matches, and the walk starts where nothing
        // lies below.
        var slashBlob = containerPath.resolve(SLASH_BLOB_NAME);
        var slashPrefix = "/".equals(prefix);
        if (slashPrefix) {
            dirPrefix = slashBlob;
        } else if (prefix != null) {
            var unused = resolveName(containerPath, prefix, "prefix");
            int idx = prefix.lastIndexOf('/');
            if (idx != -1) {
                dirPrefix = dirPrefix.resolve(prefix.substring(0, idx));
            }
        } else {
            prefix = "";
        }
        // The walk starts at the prefix's directory, which is held to the
        // container: "../<container>" and an absolute path to the container
        // both resolve to it, but their directory is the one holding every
        // container, and the walk listed them all.
        checkValidPath(containerPath, dirPrefix);
        var filterMultipart = !includeMultipart;
        // No key holds a "." or ".." segment, or an empty one, so none
        // begins with a prefix whose directory does.  Resolving one would
        // start the walk at another directory than the prefix spells, and
        // "./" is the container by a name listHelper does not know it
        // under, so nothing reserved was hidden.
        if (!dirPrefix.equals(dirPrefix.normalize()) ||
                prefix.contains("//")) {
            return;
        }
        // listHelper hides a reserved name where it meets one, directly
        // under the container.  A walk starting below the container has
        // already passed that name, so it is looked for here: a prefix of
        // ".mpus-<uploadId>-dir/" listed the parts of an upload to "dir/...".
        // The prefix "/" is the one way in, to the "/" key's backing store.
        // The name is folded as a key's is before it is compared: where the
        // filesystem ignores case, ".S3PROXY-MPUS/" opens the directory of
        // the open uploads and listed their ids and keys.  No key lies
        // under a name that folds to a reserved one, so nothing is lost.
        if (!slashPrefix && !dirPrefix.equals(containerPath) && isReservedName(
                ReservedNames.fold(containerPath.relativize(dirPrefix)
                        .getName(0).toString()),
                filterMultipart)) {
            return;
        }
        logger.debug("Listing blobs at: {} with prefix: {}", dirPrefix,
                prefix);
        try {
            // Only where the walk starts can the directory be a file, or
            // missing, which some servers answer an attempt to read with no
            // error saying so; below it, listEntry has just found each
            // directory to be one, and asking again cost a round trip per
            // directory over SFTP.
            if (Files.isDirectory(dirPrefix)) {
                listHelper(sink, containerPath, dirPrefix, prefix,
                        delimiter, filterMultipart);
            }

            // listHelper leaves the "/" key's reserved name out, and a
            // client can store that key: left out too, it was an object no
            // listing showed, holding the bucket undeletable.  List it
            // under its key, as the directory marker it is stored as.
            if (prefix.isEmpty() && Files.isDirectory(slashBlob)) {
                try {
                    listEntry(sink, containerPath, slashBlob,
                            prefix, delimiter, filterMultipart);
                } catch (IOException ioe) {
                    // deleted mid-request: there is nothing left to list
                    if (!vanished(ioe, slashBlob)) {
                        throw ioe;
                    }
                }
            }

            // A directory-marker object whose key equals the requested prefix
            // (e.g. prefix "dir-marker/") is the prefix directory itself, into
            // which listHelper descends and lists children -- so it never
            // emits the marker. Real S3 returns keys >= prefix that start with
            // the prefix, including this exact key, so add it here. It is a
            // BLOB (not a prefix) because its remainder after the prefix is
            // empty, placing it in <Contents> regardless of the delimiter.
            // The "/" key's backing store answers to the prefix "/" alone,
            // never to its own name.
            if (prefix.endsWith("/") && Files.isDirectory(dirPrefix) &&
                    (slashPrefix || !dirPrefix.equals(slashBlob))) {
                try {
                    addDirectoryMarker(sink, dirPrefix, prefix);
                } catch (IOException ioe) {
                    // The prefix directory was deleted mid-request: there is
                    // no marker left to report.
                    if (!vanished(ioe, dirPrefix)) {
                        throw ioe;
                    }
                }
            }
        } catch (IOException ioe) {
            logger.error("unexpected exception", ioe);
            throw new RuntimeException(ioe);
        }
    }

    /**
     * One listing entry in lexicographic paging order: an object, or a
     * common prefix when {@code object} is null.  Prefixes interleave with
     * keys for paging exactly as S3 orders the combined document.
     */
    private record ListEntry(String name, @Nullable S3Object object)
            implements Comparable<ListEntry> {
        static ListEntry prefix(String name) {
            return new ListEntry(name, null);
        }

        static ListEntry object(S3Object object) {
            return new ListEntry(object.key(), object);
        }

        @Override
        public int compareTo(ListEntry other) {
            return KeyOrder.UTF_8.compare(name, other.name);
        }
    }

    /** Where a walk of the store's tree puts the entries it finds. */
    private interface ListSink {
        /**
         * Whether an entry of this name could be kept, asked before what
         * costs a read of its attributes is spent on it.
         */
        boolean wants(String name);

        /**
         * Whether any entry beginning with {@code prefix} could be kept,
         * asked before the walk descends into a directory: everything
         * below one has its name as a prefix.
         */
        default boolean wantsUnder(String prefix) {
            return true;
        }

        void add(ListEntry entry);
    }

    /**
     * One page of a listing, gathered as the walk goes: the entries after
     * the marker, no more than {@code limit} of them, the first in name
     * order.  A name already kept is not added again, as the sorted set it
     * replaces did not.
     */
    private static final class ListPage implements ListSink {
        private final TreeSet<ListEntry> entries = new TreeSet<>();
        @Nullable private final String marker;
        private final int limit;

        ListPage(@Nullable String marker, int limit) {
            this.marker = marker;
            this.limit = limit;
        }

        @Override
        public boolean wants(String name) {
            if (marker != null && KeyOrder.UTF_8.compare(name, marker) <= 0) {
                return false;
            }
            return entries.size() < limit ||
                    KeyOrder.UTF_8.compare(name, entries.last().name()) < 0;
        }

        /**
         * Nothing below a directory is kept when every name it could hold
         * sorts at or before the marker -- the marker sorts after the
         * directory's prefix without beginning with it -- or when the page
         * is full and the prefix sorts at or after its last entry, which
         * the walk only ever lowers.  A page well into a listing used to
         * read every directory ahead of it again, which made paging
         * through a bucket quadratic in its size.
         */
        @Override
        public boolean wantsUnder(String prefix) {
            if (marker != null && KeyOrder.UTF_8.compare(marker, prefix) > 0 &&
                    !marker.startsWith(prefix)) {
                return false;
            }
            return entries.size() < limit ||
                    KeyOrder.UTF_8.compare(prefix,
                            entries.last().name()) < 0;
        }

        @Override
        public void add(ListEntry entry) {
            if (!wants(entry.name())) {
                return;
            }
            entries.add(entry);
            if (entries.size() > limit) {
                entries.pollLast();
            }
        }
    }

    private void listHelper(ListSink builder,
            Path containerPath, Path parent, String prefix,
            @Nullable String delimiter, boolean filterMultipart)
            throws IOException {
        logger.debug("recursing at: {} with prefix: {}", parent, prefix);
        try (var stream = openDirectoryStreamIfPresent(parent)) {
            if (stream == null) {
                // The directory was removed between the caller finding it
                // and this descent; nothing to list.
                return;
            }
            try {
                for (var path : stream) {
                    logger.debug("examining: {}", path);
                    // The store's own names are reserved, and so hidden,
                    // only directly under the container.  Deeper down the
                    // same name is a client's key like any other, which a
                    // PUT accepts: hiding it there kept an object out of
                    // every listing while it held the bucket undeletable.
                    if (containerPath.equals(path.getParent()) &&
                            isReservedName(requireNonNull(
                                    path.getFileName()).toString(),
                                    filterMultipart)) {
                        continue;
                    }
                    // Matched as the key it is.  The prefix matched as a
                    // path lost a last segment of "." to normalization, and
                    // listed every key of the directory: a client clearing
                    // what begins with a dot would have cleared the bucket.
                    if (!relativeName(containerPath, path).startsWith(
                            prefix)) {
                        continue;
                    }
                    try {
                        listEntry(builder, containerPath, path,
                                prefix, delimiter, filterMultipart);
                    } catch (IOException ioe) {
                        // An object deleted while being enumerated simply
                        // does not appear.
                        if (vanished(ioe, path)) {
                            continue;
                        }
                        throw ioe;
                    }
                }
            } catch (DirectoryIteratorException die) {
                // The directory vanished mid-iteration: its remaining
                // entries went with it.
                var cause = requireNonNull(die.getCause());
                if (!vanished(cause, parent)) {
                    throw cause;
                }
            }
        }
    }

    /**
     * Whether a directory holds an object at some depth, or is a directory
     * marker itself: what a listing by delimiter needs to report it as a
     * common prefix.  A directory made on the disk, or left behind when the
     * files under it were removed there, holds no key, and listed as a
     * prefix it was one that no listing without a delimiter showed
     * anything under, so that a client deleting it key by key found
     * nothing to delete and saw it again (#1300).  The walk stops at the
     * first file, so a directory written through S3 costs a read of itself
     * and a stat of its first entries; extended attributes are read only
     * when the tree holds no file at all.  Names reserved by the store
     * appear only directly under the container, never below a directory
     * listed there.
     */
    private static boolean holdsObject(Path dir) throws IOException {
        var pending = new ArrayDeque<Path>();
        var visited = new ArrayList<Path>();
        pending.push(dir);
        while (!pending.isEmpty()) {
            var current = pending.pop();
            try (var stream = openDirectoryStreamIfPresent(current)) {
                if (stream == null) {
                    // removed meanwhile, and what it held with it
                    continue;
                }
                visited.add(current);
                try {
                    for (var path : stream) {
                        BasicFileAttributes attr;
                        try {
                            attr = Files.readAttributes(path,
                                    BasicFileAttributes.class);
                        } catch (IOException ioe) {
                            if (vanished(ioe, path)) {
                                continue;
                            }
                            throw ioe;
                        }
                        // listEntry lists any entry but a directory as an
                        // object
                        if (!attr.isDirectory()) {
                            return true;
                        }
                        pending.push(path);
                    }
                } catch (DirectoryIteratorException die) {
                    var cause = requireNonNull(die.getCause());
                    if (!vanished(cause, current)) {
                        throw cause;
                    }
                }
            }
        }
        for (var path : visited) {
            if (safeGetXattrs(path).attributes().contains(
                    XATTR_CONTENT_MD5)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a name directly under the container is one of the store's
     * own, which no listing reports.
     */
    private static boolean isReservedName(String name,
            boolean filterMultipart) {
        if (filterMultipart && (name.startsWith(MULTIPART_PREFIX) ||
                name.equals(MULTIPART_DIR))) {
            return true;
        }
        // The reserved backing store for the "/" key is not listed under
        // its own name; list() adds the key "/" it stands for.
        if (name.equals(SLASH_BLOB_NAME)) {
            return true;
        }
        // Non-current versions are objects of ListObjectVersions alone;
        // ListObjects reports what is current.
        if (name.equals(VERSIONS_DIR)) {
            return true;
        }
        // nor is a write still being assembled an object
        return name.equals(TEMPORARY_DIR);
    }

    private void listEntry(ListSink builder,
            Path containerPath, Path path, String prefix,
            @Nullable String delimiter, boolean filterMultipart)
            throws IOException {
        // the "/" key's backing store lists under its key, not its name
        var name = path.equals(containerPath.resolve(SLASH_BLOB_NAME)) ?
                "" : relativeName(containerPath, path);
        // The entry is an object of this name, or a directory, whose own
        // entry and everything below it begin with name + "/".  When the
        // page can keep neither, its attributes are not read: a page used
        // to stat every entry of each directory it walked, those before
        // the marker and after the page's end too, so paging through a
        // directory cost a stat of each of its entries for every page.
        if (!builder.wants(name) && !builder.wantsUnder(name + "/")) {
            return;
        }
        if (!addFile(builder, path, name)) {
            if (!"/".equals(delimiter) && builder.wantsUnder(name + "/")) {
                listHelper(builder, containerPath, path, prefix,
                        delimiter, filterMultipart);
            }
            // nor are its extended attributes, which only an entry the
            // page keeps reports
            if (!builder.wants(name + "/")) {
                return;
            }

            // With a delimiter this entry is a common prefix, whether or
            // not a directory marker was stored there -- but only if some
            // key lies under it, as S3 has a prefix only because of one.
            if ("/".equals(delimiter)) {
                if (!holdsObject(path)) {
                    return;
                }
                logger.debug("adding prefix: {}", name);
                builder.add(ListEntry.prefix(name + "/"));
                return;
            }

            // Without one only an explicitly stored directory marker (a
            // key ending in "/") surfaces, as an ordinary zero-byte object
            // in Contents.  It carries the XATTR_CONTENT_MD5 xattr, and its
            // Size, LastModified and ETag are reported like any other
            // object's.
            addDirectoryMarker(builder, path, name + "/");
        }
    }

    /** What reads the attributes of a path a write may replace. */
    private interface AttributeReader<T extends @Nullable Object> {
        T read() throws IOException;
    }

    /**
     * Reads what a listing says of one entry as getBlobInternal reads an
     * object: under the shared side of publishLock, so that a put landing
     * meanwhile does not pair the size of one object with the ETag of
     * another, and again if a write this lock does not hold back, another
     * process's, took an attribute away, which failed the whole listing.
     * Held for the one entry, as a put waits for it.
     */
    private <T extends @Nullable Object> T readEntry(
            AttributeReader<T> reader) throws IOException {
        for (int attempt = 0; ; ++attempt) {
            publishLock.readLock().lock();
            try {
                return reader.read();
            } catch (AttributesChangedException ace) {
                if (attempt == ATTRIBUTE_READ_ATTEMPTS) {
                    throw ace;
                }
            } finally {
                publishLock.readLock().unlock();
            }
        }
    }

    /**
     * Adds the object a file is to a listing, if the page wants it, and
     * returns whether the path is a file rather than a directory.
     */
    private boolean addFile(ListSink builder, Path path, String name)
            throws IOException {
        boolean wanted = builder.wants(name);
        var file = readEntry(() -> {
            var attr = Files.readAttributes(path, BasicFileAttributes.class);
            // the attributes of an object that cannot make the page are
            // not read further
            if (attr.isDirectory() || !wanted) {
                return new FileEntry(!attr.isDirectory(), null);
            }
            var xattrs = safeGetXattrs(path);
            String eTag = readETagXattr(xattrs);
            if (eTag == null) {
                eTag = fileETag(attr);
            }
            StorageClass storageClass = StorageClass.STANDARD;
            if (xattrs.view() != null) {
                var tierString = readStringAttributeIfPresent(
                        xattrs.view(), xattrs.attributes(),
                        XATTR_STORAGE_TIER);
                if (tierString != null) {
                    storageClass = parseStorageClass(tierString);
                }
            }
            return new FileEntry(true, ListEntry.object(
                    SdkResponses.objectEntry(name, eTag,
                            Instant.ofEpochMilli(
                                    attr.lastModifiedTime().toMillis()),
                            attr.size(), storageClass)));
        });
        if (file.entry() != null) {
            logger.debug("adding: {}", name);
            builder.add(file.entry());
        }
        return file.isFile();
    }

    /** What addFile found: the entry is null where the page wants none. */
    private record FileEntry(boolean isFile, @Nullable ListEntry entry) { }

    /**
     * Adds the object of a key ending in a slash to a listing, if one was
     * stored in the directory rather than only below it.
     */
    private void addDirectoryMarker(ListSink builder, Path path, String key)
            throws IOException {
        var entry = this.<@Nullable ListEntry>readEntry(() -> {
            var xattrs = safeGetXattrs(path);
            if (!xattrs.attributes().contains(XATTR_CONTENT_MD5)) {
                return null;
            }
            var attr = Files.readAttributes(path, BasicFileAttributes.class);
            // "key" and "key/" share a path, and the first can have taken
            // the place of the second
            return !attr.isDirectory() ? null :
                    ListEntry.object(SdkResponses.objectEntry(key,
                            readETagXattr(xattrs), Instant.ofEpochMilli(
                                    attr.lastModifiedTime().toMillis()),
                            0L, StorageClass.STANDARD));
        });
        if (entry != null) {
            logger.debug("adding marker: {}", key);
            builder.add(entry);
        }
    }

    @Override
    public final HeadBucketResponse headBucket(HeadBucketRequest request) {
        var unused = requireContainerPath(request.bucket());
        return HeadBucketResponse.builder().build();
    }

    @Override
    public final CreateBucketResponse createContainer(
            CreateBucketRequest request) {
        String container = request.bucket();
        try {
            Files.createDirectories(getRoot());
            Files.createDirectory(resolveContainer(container));
        } catch (FileAlreadyExistsException faee) {
            throw S3Exceptions.bucketAlreadyOwnedByYou(container);
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }

        BucketCannedACL acl = request.acl();
        setContainerAccess(container,
                acl == BucketCannedACL.PUBLIC_READ ||
                acl == BucketCannedACL.PUBLIC_READ_WRITE ?
                acl : BucketCannedACL.PRIVATE);

        return CreateBucketResponse.builder().build();
    }

    @Override
    public final ResponseInputStream<GetObjectResponse> getBlob(
            GetObjectRequest request) {
        Blob blob = getBlobInternal(request.bucket(), request.key(), request,
                /*openStream=*/ true);
        if (blob == null) {
            throw S3Exceptions.noSuchKey(request.bucket(), request.key(),
                    "no such object");
        }
        return SdkResponses.getResponse(
                SdkResponses.toGetResponse(blob.getMetadata(),
                        blob.getContentRange()),
                requireNonNull(blob.getPayload()));
    }

    /**
     * Reads an object, again if a write replaced it while its attributes
     * were being read.  That leaves a name listed on the old file and
     * missing from the new, which failed the read: 500, or 400 on the
     * in-memory store.  The object is whole before and after the write, so
     * reading it again answers with one or the other.
     */
    @Nullable
    private Blob getBlobInternal(String container, String key,
            GetObjectRequest options, boolean openStream) {
        for (int attempt = 0; ; ++attempt) {
            try {
                // The shared side of publishLock, from the first look at
                // the key's path until its file is open.
                publishLock.readLock().lock();
                try {
                    return readBlob(container, key, options, openStream);
                } finally {
                    publishLock.readLock().unlock();
                }
            } catch (RuntimeException re) {
                if (attempt == ATTRIBUTE_READ_ATTEMPTS ||
                        !(re.getCause() instanceof
                                AttributesChangedException)) {
                    throw re;
                }
            }
        }
    }

    @Nullable
    private Blob readBlob(String container, String key,
            GetObjectRequest options, boolean openStream) {
        var containerPath = requireContainerPath(container);
        checkVersionId(options.versionId());
        var path = resolveBlobPath(containerPath, key);
        String versionId = null;
        if (supportsVersioning() &&
                readContainerStatus(containerPath) != null) {
            var resolved = resolveVersion(container, containerPath, path, key,
                    options.versionId());
            if (resolved == null) {
                return null;
            }
            path = resolved.path();
            versionId = resolved.versionId();
        } else if (options.versionId() != null &&
                !NULL_VERSION_ID.equals(options.versionId())) {
            // The literal "null" names the null version, which where
            // versioning was never enabled is the object itself: S3 reads
            // it, as removeBlob here removes it.
            throw new UnsupportedOperationException(
                    "versioning not supported");
        }
        return readBlob(container, key, path, versionId, options, openStream);
    }

    /**
     * Reads the object of {@code key} that {@code path} holds, for a caller
     * that has settled which file that is: the key's natural path, or the
     * one an enumeration of its versions returned.
     */
    @Nullable
    private Blob readBlob(String container, String key, Path path,
            @Nullable String versionId, GetObjectRequest options,
            boolean openStream) {
        logger.debug("Getting blob at: {}", path);

        try {
            // Everything below the payload -- the ETag, the user metadata, the
            // Content-* headers, the storage class, Last-Modified -- is read
            // through the path, which resolves anew on each call.  putBlob
            // publishes by renaming a new file over the key, so a put landing
            // between two of these reads, or between them and the open that
            // follows, leaves the answer describing more than one version of
            // the object: an ETag naming bytes other than the ones sent, or
            // user metadata belonging to a write the payload does not.  The
            // payload's length is exempt, being taken from the descriptor that
            // serves it; nothing else can be.
            //
            // Reading it all through that one descriptor is what fstat(2) and
            // fgetxattr(2) are for, and NIO offers neither.  Attributes reach
            // only through a Path: Files.readAttributes and
            // Files.getFileAttributeView have no overload taking a
            // FileChannel, a SeekableByteChannel or a FileDescriptor, and
            // FileChannel exposes size() alone -- no modification time, no
            // user-defined attributes.  Nor is the descriptor itself reachable
            // to name through /proc/self/fd on Linux, since FileChannel does
            // not hand it out and FileDescriptor keeps its integer private.
            //
            // Closing this means keeping the metadata where the bytes are, so
            // that one read of one open file answers for both.  See #490.
            // Until then publishLock, which the caller holds, keeps a put
            // made through this process from landing in between.
            var attr = Files.readAttributes(path, BasicFileAttributes.class);
            var isDirectory = attr.isDirectory();
            var xattrs = safeGetXattrs(path);
            var view = xattrs.view();
            var attributes = xattrs.attributes();
            String cacheControl = null;
            String contentDisposition = null;
            String contentEncoding = null;
            String contentLanguage = null;
            String contentType = isDirectory ? "application/x-directory" : null;
            Instant expires = null;
            HashCode hashCode = null;
            String eTag = null;
            var storageClass = StorageClass.STANDARD;
            var userMetadata = ImmutableMap.<String, String>builder();
            var lastModifiedTime =
                    Instant.ofEpochMilli(attr.lastModifiedTime().toMillis());

            if (view != null) {
                cacheControl = readStringAttributeIfPresent(view, attributes, XATTR_CACHE_CONTROL);
                contentDisposition = readStringAttributeIfPresent(view, attributes, XATTR_CONTENT_DISPOSITION);
                contentEncoding = readStringAttributeIfPresent(view, attributes, XATTR_CONTENT_ENCODING);
                contentLanguage = readStringAttributeIfPresent(view, attributes, XATTR_CONTENT_LANGUAGE);
                if (!isDirectory) {
                    contentType = readStringAttributeIfPresent(view, attributes, XATTR_CONTENT_TYPE);
                }
            }
            if (contentType == null && !isDirectory) {
                // A file written around S3Proxy carries no type of ours, so
                // guess from its name and fall back to what S3 answers for an
                // object stored without one.  An object S3Proxy stored
                // carries the ETag attribute; its key is the uploader's to
                // choose and must not choose the type, so it is not guessed
                // at even if it was stored without one.
                if (!attributes.contains(XATTR_CONTENT_MD5)) {
                    contentType = Files.probeContentType(path);
                }
                if (contentType == null) {
                    contentType = ContentMetadata.DEFAULT_CONTENT_TYPE;
                }
            }

            if (isDirectory) {
                if (!key.endsWith("/") ||
                        !attributes.contains(XATTR_CONTENT_MD5)) {
                    // Implicit directory, or caller asked for a non-slash
                    // variant that POSIX path normalization conflated with
                    // a directory-marker key.
                    return null;
                }
            } else if (key.endsWith("/")) {
                // The same conflation the other way about: "key/" resolves
                // to the file that is the object "key", which is another
                // object and not this one.
                return null;
            }
            // A marker has the ETag it was written with, as any object does;
            // without it the conditions below had nothing to judge.
            if (view != null &&
                    attributes.contains(XATTR_CONTENT_MD5)) {
                var etagBytes = readAttribute(view, XATTR_CONTENT_MD5);
                if (etagBytes.length == 16) {
                    // regular object
                    hashCode = HashCode.fromBytes(etagBytes);
                    eTag = "\"" + hashCode + "\"";
                } else {
                    // multi-part object
                    eTag = new String(etagBytes, StandardCharsets.US_ASCII);
                }
            } else {
                eTag = "\"" + fileETag(attr) + "\"";
            }
            if (view != null && attributes.contains(XATTR_EXPIRES)) {
                byte[] expiresBytes = readAttribute(view, XATTR_EXPIRES);
                int xattrSize = expiresBytes.length;
                if (xattrSize == Longs.BYTES) {
                    expires = Instant.ofEpochMilli(
                            Longs.fromByteArray(expiresBytes));
                } else {
                    logger.warn("ignoring malformed {} xattr ({} bytes) on {}", XATTR_EXPIRES, xattrSize, path);
                }
            }
            if (view != null) {
                var tierString = readStringAttributeIfPresent(view, attributes, XATTR_STORAGE_TIER);
                if (tierString != null) {
                    storageClass = parseStorageClass(tierString);
                }
                for (String attribute : attributes) {
                    if (!attribute.startsWith(XATTR_USER_METADATA_PREFIX)) {
                        continue;
                    }
                    var value = requireNonNull(readStringAttributeIfPresent(view, attributes, attribute));
                    userMetadata.put(attribute.substring(XATTR_USER_METADATA_PREFIX.length()), value);
                }
            }

            // A read made for a caller the object's ACL must admit is judged
            // here rather than by whoever asked getBlobAccess beforehand:
            // that answered for the file the key named then, and this is
            // the file about to be read.  Before the conditions below,
            // which would answer with its ETag.
            if (SdkRequests.onlyIfPublicRead(options) &&
                    blobAccess(path) != ObjectCannedACL.PUBLIC_READ) {
                throw returnResponseException(403);
            }

            // Evaluate conditional headers and range bounds before opening
            // the file so that failing preconditions do not leak the
            // InputStream.  What refuses one describes the object -- the
            // ETag a 304 or a 412 echoes, the time the dates were compared
            // with, the size a 416 says the range lies beyond -- so each
            // refusal judges the read's customer key first.
            var encryption = readEncryption(view, attributes);
            String ifMatch = options.ifMatch();
            String ifNoneMatch = options.ifNoneMatch();
            if (eTag != null) {
                eTag = maybeQuoteETag(eTag);
            }
            // The wildcard "*" matches any existing object rather than a
            // literal ETag.  The object exists here, so If-Match: * passes and
            // If-None-Match: * yields 304 Not Modified.
            if ("*".equals(ifMatch)) {
                ifMatch = null;
            }
            if ("*".equals(ifNoneMatch)) {
                throw conditionFailed(304, eTag, encryption, options);
            }
            if (eTag != null) {
                if (ifMatch != null) {
                    if (!eTag.equals(maybeQuoteETag(ifMatch))) {
                        throw conditionFailed(412, eTag, encryption, options);
                    }
                }
                if (ifNoneMatch != null) {
                    if (eTag.equals(maybeQuoteETag(ifNoneMatch))) {
                        throw conditionFailed(304, eTag, encryption, options);
                    }
                }
            }
            // A conditional date carries whole seconds, as the Last-Modified
            // a caller echoes back in one does, so the file's finer time is
            // compared at that grain: an object is not newer than its own
            // Last-Modified.
            var modifiedSecond = lastModifiedTime.truncatedTo(
                    ChronoUnit.SECONDS);
            if (options.ifModifiedSince() != null) {
                var modifiedSince = options.ifModifiedSince();
                if (modifiedSecond.compareTo(modifiedSince) <= 0) {
                    throw conditionFailed(304, eTag, encryption, options);
                }

            }
            // Only when If-Match is absent.  S3 answers a request carrying
            // both with 200 when the If-Match holds and the
            // If-Unmodified-Since does not, the stronger condition settling
            // it.  Asked of the request rather than the local, which the
            // wildcard above has already cleared.
            if (options.ifUnmodifiedSince() != null &&
                    options.ifMatch() == null) {
                var unmodifiedSince = options.ifUnmodifiedSince();
                if (modifiedSecond.isAfter(unmodifiedSince)) {
                    throw conditionFailed(412, eTag, encryption, options);
                }
            }

            // Handle range and open stream.
            String contentRange = null;
            InputStream inputStream;
            long size;
            if (isDirectory || !openStream) {
                inputStream = ByteSource.empty().openStream();
                size = isDirectory ? 0 : attr.size();
            } else {
                // Length the response promises comes from the descriptor that
                // will serve it, not from the stat above.  putBlob publishes
                // by renaming a new file over the key, so the path can name a
                // different inode by the time it is opened, and a length taken
                // from the earlier stat describes a version other than the one
                // being sent: too long truncates the response, too short
                // overruns it.  A descriptor, once open, refers to one file for
                // as long as it is held, whatever the name goes on to mean.
                var channel = FileChannel.open(path, StandardOpenOption.READ);
                boolean giveAway = false;
                try {
                    size = channel.size();
                    long offset = 0;
                    long last = size;
                    var range = SdkRequests.parseRange(options.range());
                    if (range != null && range.wholeOfEmpty(size)) {
                        range = null;
                    }
                    boolean hasRange = range != null;
                    if (range != null) {
                        // HTTP uses a closed interval while Java array indexing uses a
                        // half-open interval.
                        if (range.first() == null) {
                            offset = last - requireNonNull(range.last());
                            if (offset < 0) {
                                offset = 0;
                            }
                        } else if (range.last() == null) {
                            offset = range.first();
                        } else {
                            offset = range.first();
                            last = range.last();
                        }

                        if (offset >= size || offset > last) {
                            enforceCustomerKey(encryption, options);
                            throw S3Exceptions.fromStatusCode(416);
                        }
                        if (last + 1 > size) {
                            last = size - 1;
                        }
                        contentRange = "bytes " + offset + "-" + last + "/" + channel.size();
                        size = last - offset + 1;
                    }

                    if (hasRange) {
                        // Seek rather than read and discard: the stream
                        // Channels wraps a channel in skips the default way,
                        // by reading the prefix it means to throw away.
                        channel.position(offset);
                    }
                    inputStream = Channels.newInputStream(channel);
                    if (hasRange) {
                        inputStream = ByteStreams.limit(inputStream, size);
                    }
                    // The stream owns the channel from here; closing it closes
                    // the channel.
                    giveAway = true;
                } finally {
                    // A range this file cannot satisfy, or a seek that fails,
                    // leaves without a stream to carry the channel out.
                    if (!giveAway) {
                        try {
                            channel.close();
                        } catch (IOException ioe) {
                            logger.debug("failed to close {}", path, ioe);
                        }
                    }
                }
            }

            HashCode finalHashCode = hashCode;
            Blob.Builder builder = Blob.builder(key)
                    .userMetadata(userMetadata.build())
                    .payload(inputStream)
                    .cacheControl(cacheControl)
                    .contentDisposition(contentDisposition)
                    .contentEncoding(contentEncoding)
                    .contentLanguage(contentLanguage)
                    .contentLength(size)
                    // Content-MD5 covers the full object; omit it for
                    // ranged responses so it does not mismatch the partial
                    // body the client receives, and for an object under a
                    // customer key, whose ETag is no digest of it.
                    .contentMD5(contentRange == null && (encryption == null ||
                            encryption.customerKeyMD5() == null) ?
                            hashCode : null)
                    .contentType(contentType)
                    .eTag(eTag)
                    .expires(expires)
                    .storageClass(storageClass)
                    .container(container)
                    .versionId(versionId)
                    .encryption(encryption)
                    .lastModified(lastModifiedTime);
            if (contentRange != null) {
                builder.contentRange(contentRange);
            }
            if (finalHashCode != null) {
                builder.eTag(HexFormat.of().formatHex(finalHashCode.asBytes()));
            }
            return builder.build();
        } catch (NoSuchFileException nsfe) {
            return null;
        } catch (IOException ioe) {
            if (Files.notExists(path)) {
                // SFTP sometimes reports the missing object as a generic
                // error rather than NoSuchFileException.
                return null;
            }
            throw new RuntimeException(ioe);
        }
    }

    /**
     * Every condition, on every write, judged against the key's own
     * metadata.  If-None-Match: * is held to atomically, by publishing the
     * object only if no file holds the key; the named forms are a read
     * followed by the write, bounded by this process.
     */
    @Override
    public void checkWriteConditions(ConditionalWrite write,
            @Nullable String ifMatch, @Nullable String ifNoneMatch) {
    }

    /**
     * Holds a write to its conditions as S3 does, against what the key
     * holds now.  An If-Match naming a key that does not exist is a 404
     * rather than a 412, If-Match: * included, since there is nothing to
     * have matched.
     */
    private void checkWriteConditions(String container, String key,
            @Nullable String ifMatch, @Nullable String ifNoneMatch) {
        var current = blobMetadataIfPresent(container, key);
        if (ifMatch != null) {
            if (current == null) {
                throw S3Exceptions.noSuchKey(container, key,
                        "The specified key does not exist.");
            }
            if (!ifMatch.equals("*") && (current.eTag() == null ||
                    !maybeQuoteETag(ifMatch).equals(
                            maybeQuoteETag(current.eTag())))) {
                throw returnResponseException(412);
            }
        }
        if (ifNoneMatch != null && current != null &&
                (ifNoneMatch.equals("*") || (current.eTag() != null &&
                        maybeQuoteETag(ifNoneMatch).equals(
                                maybeQuoteETag(current.eTag()))))) {
            throw returnResponseException(412);
        }
    }

    @Override
    public final PutObjectResponse putBlob(PutObjectRequest request,
            InputStream payload) {
        checkNotReserved(request.key());
        var encryption = requestEncryption(request.bucket(),
                request.serverSideEncryptionAsString(), request.ssekmsKeyId(),
                request.ssekmsEncryptionContext(), request.bucketKeyEnabled(),
                request.sseCustomerAlgorithm(), request.sseCustomerKey(),
                request.sseCustomerKeyMD5());
        var result = putBlob(request.bucket(),
                toBlobBuilder(request).encryption(encryption).payload(payload)
                        .build(),
                SdkRequests.aclOrPrivate(request.acl()),
                request.ifMatch(), request.ifNoneMatch(),
                /*parts=*/ null, /*partOf=*/ null);
        return PutObjectResponse.builder()
                .eTag(result.eTag())
                .versionId(result.reportedVersionId())
                .serverSideEncryption(encryption == null ? null :
                        encryption.algorithm())
                .ssekmsKeyId(encryption == null ? null : encryption.kmsKeyId())
                .ssekmsEncryptionContext(encryption == null ? null :
                        encryption.kmsContext())
                .bucketKeyEnabled(encryption == null ? null :
                        encryption.bucketKeyEnabled())
                .sseCustomerAlgorithm(encryption == null ? null :
                        encryption.customerAlgorithm())
                .sseCustomerKeyMD5(encryption == null ? null :
                        encryption.customerKeyMD5())
                .build();
    }

    /**
     * Stores a blob, optionally assembling it from part files already in the
     * store rather than from the payload stream.  Naming the parts lets the
     * kernel join them: FileChannel.transferTo becomes copy_file_range, which
     * a copy-on-write filesystem serves by sharing extents rather than
     * copying bytes, and which a network filesystem can serve on the server.
     * Reading the payload instead would cost a full read and write of an
     * object that has already been written once as parts.  A blob that is
     * itself the part of an upload names it as {@code partOf}.
     */
    private PutResult putBlob(String container, Blob blob,
            ObjectCannedACL access, @Nullable String ifMatch,
            @Nullable String ifNoneMatch, @Nullable List<Path> parts,
            @Nullable MultipartUpload partOf) {
        var containerPath = requireContainerPath(container);
        // The filesystem offers no compare-and-swap, so an If-Match is a
        // read followed by the write, as a named If-None-Match is below.
        if (ifMatch != null) {
            checkWriteConditions(container, blob.getMetadata().name(),
                    ifMatch, /*ifNoneMatch=*/ null);
        }
        var path = resolveBlobPath(containerPath, blob.getMetadata().name());
        logger.debug("Creating blob at: {}", path);

        if (blob.getMetadata().name().endsWith("/")) {
            // The marker is the directory, which has nowhere to keep
            // content.  It was accepted and dropped: a PUT with a body, or
            // a multipart upload, answered 200 for an object that then read
            // back empty.
            try {
                if (directoryMarkerHasContent(blob, parts)) {
                    throw S3Exceptions.invalidArgument("The key names a" +
                            " directory, which this filesystem cannot" +
                            " store content in.");
                }
            } catch (IOException ioe) {
                throw new RuntimeException(ioe);
            }
            // A directory is a marker by an attribute it carries, so where
            // the store keeps none -- SFTP, or a filesystem without user
            // attributes -- there is no telling one from a directory that
            // only holds keys.  The marker was answered 200 and the
            // directory made, which no read then reported: the object did
            // not exist, and yet kept "key" from being written and the
            // bucket, listing empty, from being deleted.
            if (!supportsUserAttributes(containerPath)) {
                throw S3Exceptions.invalidArgument("The key names a" +
                        " directory, which this store cannot record as an" +
                        " object.");
            }
            // Looked at, made and written under the lock that publishing
            // holds, because all of it goes through the path: the object
            // "key" published once the directory was made or found would
            // otherwise be given this marker's ETag, metadata and customer
            // key.
            versionLock.lock();
            try {
                // the conditions a write to any other key is held to
                if (ifNoneMatch != null && Files.isDirectory(path) &&
                        safeGetXattrs(path).attributes().contains(
                                XATTR_CONTENT_MD5) &&
                        (ifNoneMatch.equals("*") || maybeQuoteETag(ifNoneMatch)
                                .equals(maybeQuoteETag(HexFormat.of().formatHex(
                                        DIRECTORY_MD5))))) {
                    throw returnResponseException(412);
                }
                try {
                    logger.debug("Creating directory blob: {}", path);
                    Files.createDirectories(path);
                } catch (IOException ioe) {
                    // A file in the way is the client's to correct, as it is
                    // for a write of an object, however the filesystem words
                    // it.  A file above the directory is "Not a directory"
                    // on Linux and NoSuchFileException on the transient
                    // store's in-memory filesystem, and either answered 500;
                    // only the key's own path being a file is
                    // FileAlreadyExistsException.
                    if (hasFileAncestor(requireNonNull(path.getParent()))) {
                        throw S3Exceptions.invalidArgument("The key lies" +
                                " beneath the name of an object that already" +
                                " exists, which this filesystem cannot" +
                                " store.");
                    }
                    if (!Files.isDirectory(path)) {
                        if (!(ioe instanceof FileAlreadyExistsException)) {
                            throw new RuntimeException(ioe);
                        }
                        // "key/" resolves to the file that is the object
                        // "key".  Carrying on would write this marker's ETag
                        // and metadata onto that object.
                        throw S3Exceptions.invalidArgument("The key names a" +
                                " directory where an object already has that" +
                                " name without the trailing slash, which this" +
                                " filesystem cannot store.");
                    }
                    logger.debug("Parent directories already exist: {}", path.getParent());
                }

                // The directory is the object and its mode is the object's ACL,
                // as a file's is.  Nothing chose the mode it was made with, now
                // or earlier to hold a key below it, and that mode usually lets
                // others read, so set it before the marker makes it an object.
                setBlobAccessHelper(path, access);

                var view = getXattrView(path);
                if (view != null) {
                    try {
                        // A marker written again replaces its metadata and
                        // its encryption; the directory is the same one, so
                        // what the last write left has to be taken off it
                        // first.
                        removeMarkerAttributes(view);
                        writeCommonMetadataAttr(view, blob);
                        view.write(XATTR_CONTENT_MD5, ByteBuffer.wrap(DIRECTORY_MD5));
                    } catch (IOException | UnsupportedOperationException e) {
                        try {
                            attributeWriteFailed(path, e);
                        } catch (IOException ioe) {
                            throw new RuntimeException(ioe);
                        }
                    }
                }
            } finally {
                versionLock.unlock();
            }

            // A directory marker is the directory itself, which the versions
            // of the keys below it live in; it is not versioned.
            return new PutResult(HexFormat.of().formatHex(DIRECTORY_MD5),
                    /*versionId=*/ null);
        }

        // A filesystem holds either the object "a" or objects under "a/",
        // never both.  The write that would need both is the client's to
        // correct, so it is refused by name: carried on, it failed in the
        // move as a 500, or as a 412 for a condition that had in fact held.
        if (Files.isDirectory(path)) {
            throw S3Exceptions.invalidArgument("The key names an object" +
                    " where other keys already lie beneath that name," +
                    " which this filesystem cannot store.");
        }

        // Create parent directories.
        try {
            createParentDirectories(requireNonNull(path.getParent()));
        } catch (IOException ioe) {
            // however the filesystem words it: already exists, not a
            // directory, no such file
            if (hasFileAncestor(requireNonNull(path.getParent()))) {
                throw S3Exceptions.invalidArgument("The key lies beneath" +
                        " the name of an object that already exists, which" +
                        " this filesystem cannot store.");
            }
            throw new RuntimeException(ioe);
        }

        Path tmpPath;
        try {
            tmpPath = createTemporaryFile(containerPath);
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }

        var metadata = blob.getMetadata().contentMetadata();
        boolean published = false;
        try {
            // Null when the parts were joined by the kernel: nothing reads the
            // MD5 of an assembled multipart object, whose ETag is the digest
            // of the part digests that the caller already computed.
            HashCode eTagHashCode = null;
            long holes = 0;
            // Close the streams before doing xattr writes, setBlobAccess,
            // and Files.move: Windows refuses to atomically move a file
            // that still has an open OutputStream.
            if (parts != null) {
                concatenate(parts, tmpPath);
            } else {
                var digest = MD5.newDigest();
                try (var is = new DigestInputStream(
                        requireNonNull(blob.getPayload()), digest)) {
                    holes = writePayload(is, tmpPath);
                }
                var actualHashCode = HashCode.fromBytes(digest.digest());
                var expectedHashCode = metadata.contentMD5();
                if (expectedHashCode != null &&
                        !actualHashCode.equals(expectedHashCode)) {
                    throw S3Exceptions.badDigest(/*cause=*/ null);
                }
                // The ETag of an object under a customer key is no MD5 of
                // its data, as on S3.  Listings of objects, versions and
                // parts show the ETag to callers who present no key, and a
                // digest of the plaintext would let them confirm any guess
                // at it, so such an object gets random bytes in its place.
                var encryption = blob.getMetadata().encryption();
                if (encryption != null &&
                        encryption.customerKeyMD5() != null) {
                    var opaque = new byte[MD5.LENGTH];
                    SECURE_RANDOM.nextBytes(opaque);
                    eTagHashCode = HashCode.fromBytes(opaque);
                } else {
                    eTagHashCode = actualHashCode;
                }
            }
            // What this reports back: the payload's MD5 for a regular put,
            // or what stands in for it under a customer key, and for an
            // assembled multipart the ETag the caller preset, since no
            // digest of the whole object was taken.
            String storedETag = eTagHashCode != null ?
                    eTagHashCode.toString() :
                    requireNonNull(blob.getMetadata().eTag());

            var view = getXattrView(tmpPath);
            boolean attributesStored = false;
            if (view != null) {
                try {
                    // A multipart-completion blob carries the S3 multipart
                    // ETag ("<md5>-<n>"), which is not the MD5 of the assembled
                    // payload; persist it verbatim (as ASCII) so a later
                    // GET/HEAD reports the same ETag that
                    // completeMultipartUpload returned.  A regular put has no
                    // preset ETag, so store the computed MD5 as 16 raw bytes.
                    var providedETag = blob.getMetadata().eTag();
                    var eTag = providedETag != null ?
                            providedETag.getBytes(StandardCharsets.US_ASCII) :
                            requireNonNull(eTagHashCode).asBytes();
                    view.write(XATTR_CONTENT_MD5, ByteBuffer.wrap(eTag));
                    writeStringAttributeIfPresent(view, XATTR_CACHE_CONTROL, metadata.cacheControl());
                    writeStringAttributeIfPresent(view, XATTR_CONTENT_DISPOSITION, metadata.contentDisposition());
                    writeStringAttributeIfPresent(view, XATTR_CONTENT_ENCODING, metadata.contentEncoding());
                    writeStringAttributeIfPresent(view, XATTR_CONTENT_LANGUAGE, metadata.contentLanguage());
                    writeStringAttributeIfPresent(view, XATTR_CONTENT_TYPE, metadata.contentType());
                    var expires = metadata.expires();
                    if (expires != null) {
                        ByteBuffer buf = ByteBuffer.allocate(Longs.BYTES).putLong(expires.toEpochMilli());
                        buf.flip();
                        view.write(XATTR_EXPIRES, buf);
                    }
                    writeStringAttributeIfPresent(view, XATTR_STORAGE_TIER, blob.getMetadata().storageClass().toString());
                    for (var entry : blob.getMetadata().userMetadata().entrySet()) {
                        writeStringAttributeIfPresent(view, XATTR_USER_METADATA_PREFIX + entry.getKey(), entry.getValue());
                    }
                    writeEncryptionAttr(view, blob);
                    if (holes > 0 &&
                            isMultipartName(blob.getMetadata().name())) {
                        view.write(XATTR_SPARSE,
                                ByteBuffer.wrap(new byte[] {1}));
                    }
                    attributesStored = true;
                } catch (IOException | UnsupportedOperationException e) {
                    attributeWriteFailed(tmpPath, e);
                }
            }

            setBlobAccessHelper(tmpPath, access);

            // The id this write carries, minted before publishing so that the
            // file is never briefly current without one.  A store that does
            // not version, or a container never enabled, mints nothing and
            // leaves every path below exactly as it was.  Nor is this store's
            // own multipart bookkeeping versioned: a re-uploaded part would
            // leave its predecessor archived behind a name no client can see
            // to delete, and completing the upload removes the parts outright
            // rather than through anything that understands versions.
            String versionId = null;
            if (supportsVersioning() &&
                    !isMultipartName(blob.getMetadata().name())) {
                var status = readContainerStatus(containerPath);
                if (status != null) {
                    versionId = mintVersionId(status);
                    writeVersionAttributes(tmpPath, blob.getMetadata().name(),
                            versionId, /*deleteMarker=*/ false);
                    Files.setLastModifiedTime(tmpPath,
                            FileTime.from(mintTime()));
                }
            }

            // With nowhere to keep the ETag, report the one every later read
            // will derive from the file, so that this write and a HEAD after
            // it agree.  Renaming keeps the inode and modification time.
            if (!attributesStored) {
                storedETag = fileETag(Files.readAttributes(tmpPath,
                        BasicFileAttributes.class));
            }

            if ("*".equals(ifNoneMatch)) {
                // Claiming a key: publish by linking rather than renaming, so
                // that two writers racing cannot both believe they created the
                // object.  This is why If-None-Match: * exists, so it must not
                // reduce to a check followed by an unconditional write.
                //
                // It has to be a link: ATOMIC_MOVE is rename(2) on a POSIX
                // filesystem, which replaces the target even without
                // REPLACE_EXISTING, whereas link(2) fails if it exists.  The
                // link shares the inode, so the xattrs and permissions
                // already written to tmpPath carry over.
                //
                // versionLock before publishLock, the order publish() takes
                // them in.
                versionLock.lock();
                try {
                    publishLock.writeLock().lock();
                    try {
                        intoParent(tmpPath, path,
                                () -> Files.createLink(path, tmpPath));
                    } catch (FileAlreadyExistsException faee) {
                        throw returnResponseException(412);
                    } catch (UnsupportedOperationException uoe) {
                        // a filesystem without hard links leaves only a
                        // check followed by a write, which cannot be made
                        // atomic
                        if (Files.exists(path)) {
                            throw returnResponseException(412);
                        }
                        intoParent(tmpPath, path, () -> Files.move(tmpPath,
                                path, StandardCopyOption.ATOMIC_MOVE));
                    } finally {
                        publishLock.writeLock().unlock();
                    }
                } finally {
                    versionLock.unlock();
                }
                // Nothing current was displaced: the condition held only
                // because the key had none.  It may still have a null
                // version set aside -- the marker a delete leaves while
                // versioning is suspended -- and a write minting the null
                // id replaces that one, as every other write here does.
                if (NULL_VERSION_ID.equals(versionId)) {
                    versionLock.lock();
                    try {
                        for (var version : archivedVersions(containerPath,
                                blob.getMetadata().name())) {
                            if (NULL_VERSION_ID.equals(version.versionId())) {
                                Files.deleteIfExists(version.path());
                                // a key left without versions keeps no
                                // directory, which deleteBucket would
                                // count as one
                                removeEmptyParentDirectories(containerPath,
                                        version.path().getParent());
                            }
                        }
                    } finally {
                        versionLock.unlock();
                    }
                }
                published = true;
                return new PutResult(storedETag, versionId);
            }
            if (ifMatch != null || ifNoneMatch != null) {
                // The filesystem offers no compare-and-swap, so a condition
                // on an ETag is a read followed by the write -- but one
                // made under the lock that every publish and conditional
                // delete of this store takes, and after the body has
                // arrived.  Judged only before the body, as If-Match was,
                // the condition was held to what the key had been then:
                // of two writers that both named the ETag they read, the
                // second to finish replaced what the first had written.
                // Another process writing the same directory is still
                // not held off.
                versionLock.lock();
                try {
                    checkWriteConditions(container,
                            blob.getMetadata().name(), ifMatch, ifNoneMatch);
                    publishUnderConditions(containerPath, tmpPath, path,
                            blob.getMetadata().name(), versionId);
                } finally {
                    versionLock.unlock();
                }
                published = true;
                return new PutResult(storedETag, versionId);
            }

            if (versionId != null) {
                versionLock.lock();
                try {
                    Path linked = archiveCurrentVersion(containerPath, path,
                            blob.getMetadata().name(), versionId,
                            /*replacing=*/ true);
                    try {
                        intoParent(tmpPath, path, () -> publish(tmpPath, path,
                                StandardCopyOption.ATOMIC_MOVE,
                                StandardCopyOption.REPLACE_EXISTING));
                    } catch (IOException | RuntimeException e) {
                        // The version is still current, so its second name
                        // would list it twice.
                        if (linked != null) {
                            Files.deleteIfExists(linked);
                            removeEmptyParentDirectories(containerPath,
                                    linked.getParent());
                        }
                        throw e;
                    }
                } finally {
                    versionLock.unlock();
                }
                published = true;
                return new PutResult(storedETag, versionId);
            }
            if (partOf != null) {
                // A part waits out a completion of its upload, which has
                // judged the parts it is about to assemble.  One that ended
                // the upload has removed its parts and its stub, and a part
                // published after that would stay behind where nothing
                // removes it.
                Lock partLock = partLock(partOf.id());
                partLock.lock();
                try {
                    Path stubPath = resolveBlobPath(containerPath,
                            multipartStubName(partOf.id(),
                                    partOf.blobName()));
                    if (!Files.exists(stubPath)) {
                        throw S3Exceptions.noSuchUpload(partOf.id());
                    }
                    intoParent(tmpPath, path, () -> publish(tmpPath, path,
                            StandardCopyOption.ATOMIC_MOVE,
                            StandardCopyOption.REPLACE_EXISTING));
                    // An abort removes the stub and then the parts it
                    // lists, without the lock: one that removed the stub
                    // while this part was landing may have listed the parts
                    // before it, and this one is the part's to remove.
                    if (!Files.exists(stubPath)) {
                        Files.deleteIfExists(path);
                        throw S3Exceptions.noSuchUpload(partOf.id());
                    }
                } finally {
                    partLock.unlock();
                }
                published = true;
                return new PutResult(storedETag, versionId);
            }
            intoParent(tmpPath, path, () -> publish(tmpPath, path,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING));

            published = true;
            return new PutResult(storedETag, versionId);
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        } finally {
            // No-op on the success path because Files.move has already
            // consumed tmpPath; on any earlier failure this removes the
            // partial file so it does not accumulate on disk.
            try {
                Files.deleteIfExists(tmpPath);
            } catch (IOException ioe) {
                logger.debug("unable to delete temp file {}", tmpPath, ioe);
            }
            // The directory is kept only while a write needs it, so that a
            // container at rest holds its objects and nothing else.  One
            // another write is still using is not empty and stays.
            try {
                Files.deleteIfExists(requireNonNull(tmpPath.getParent()));
            } catch (IOException ioe) {
                logger.debug("leaving temp directory of {}", tmpPath, ioe);
            }
            // Nor may a write that stored nothing leave behind the
            // directories made to hold it: they would list as common
            // prefixes over no keys and keep the bucket from being deleted.
            if (!published) {
                try {
                    versionLock.lock();
                    try {
                        removeEmptyParentDirectories(containerPath,
                                path.getParent());
                    } finally {
                        versionLock.unlock();
                    }
                } catch (IOException ioe) {
                    logger.debug("unable to remove parents of {}", path, ioe);
                }
            }
        }
    }

    /**
     * Whether a write to a directory marker carries any bytes.  The payload
     * is read to its end to find out, which also runs whatever checks the
     * frontend hung on it.
     */
    private static boolean directoryMarkerHasContent(Blob blob,
            @Nullable List<Path> parts) throws IOException {
        if (parts != null) {
            for (Path part : parts) {
                if (Files.size(part) > 0) {
                    return true;
                }
            }
            return false;
        }
        try (var is = requireNonNull(blob.getPayload())) {
            return is.transferTo(OutputStream.nullOutputStream()) > 0;
        }
    }

    /** A filesystem step that may fail. */
    private interface IoAction {
        void run() throws IOException;
    }

    /**
     * Publishes a file into its parent directory, making the directory
     * again if it has gone.  A delete removes the directories it leaves
     * empty, and one that empties this parent between the write making it
     * and the write moving its file in takes it away: the move then fails
     * for want of a directory, which was answered 500.
     */
    private static void intoParent(Path source, Path path, IoAction publish)
            throws IOException {
        var parent = requireNonNull(path.getParent());
        for (int attempt = 0; ; ++attempt) {
            try {
                publish.run();
                return;
            } catch (NoSuchFileException nsfe) {
                // Bounded: each turn loses to another delete, which a
                // writer cannot do forever.  Without the source it is the
                // file being published that is missing, not its directory.
                if (attempt == PUBLISH_ATTEMPTS || Files.notExists(source)) {
                    throw nsfe;
                }
                createParentDirectories(parent);
            }
        }
    }

    /**
     * Makes a key's parent directories.  The same cleanup can take one of
     * them away while the next is being made beneath it, which
     * createDirectories reports rather than starting over.
     */
    private static void createParentDirectories(Path parent)
            throws IOException {
        for (int attempt = 0; ; ++attempt) {
            try {
                Files.createDirectories(parent);
                return;
            } catch (NoSuchFileException | FileAlreadyExistsException e) {
                // Either a directory that the cleanup took away -- there
                // when making it failed, gone again when that was looked
                // into -- or an object where a directory is wanted, which
                // no retry will change.
                if (attempt == PUBLISH_ATTEMPTS || hasFileAncestor(parent)) {
                    throw e;
                }
            }
        }
    }

    /** Whether the path or anything above it is a file. */
    private static boolean hasFileAncestor(Path parent) {
        for (Path path = parent; path != null; path = path.getParent()) {
            if (Files.isRegularFile(path)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Moves a file to the path of the key it becomes the object of, while
     * no read is between looking at that path and opening it.
     */
    private void publish(Path source, Path target, CopyOption... options)
            throws IOException {
        // versionLock first, as the versioned publish takes it: no read
        // holding the shared side of publishLock ever waits on versionLock
        versionLock.lock();
        try {
            publishLock.writeLock().lock();
            try {
                Files.move(source, target, options);
            } finally {
                publishLock.writeLock().unlock();
            }
        } finally {
            versionLock.unlock();
        }
    }

    /**
     * Publishes a write whose conditions the caller has just judged, under
     * versionLock, which it still holds.
     */
    private void publishUnderConditions(Path containerPath, Path tmpPath,
            Path path, String key, @Nullable String versionId)
            throws IOException {
        Path linked = versionId == null ? null : archiveCurrentVersion(
                containerPath, path, key, versionId, /*replacing=*/ true);
        try {
            intoParent(tmpPath, path, () -> publish(tmpPath, path,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING));
        } catch (IOException | RuntimeException e) {
            // The version is still current, so its second name would list
            // it twice.
            if (linked != null) {
                Files.deleteIfExists(linked);
                removeEmptyParentDirectories(containerPath,
                        linked.getParent());
            }
            throw e;
        }
    }

    /**
     * Creates the empty file a write is assembled in, along with the
     * directory that holds it.  Each write removes that directory on its
     * way out if it can, so one finishing between this making sure of the
     * directory and creating a file in it takes the directory away again;
     * the answer is to make it again.  Only the directory is ever made:
     * the container must already exist, and a write does not bring a
     * deleted one back.
     *
     * <p>The file starts out private.  Others-read is how this store
     * records public-read, and the process's umask usually grants it, so a
     * file left as created would be a public object for as long as its body
     * took to arrive, whatever access the write asked for.  The write
     * applies its own access once the file is whole; the file is still
     * empty here, so nothing is readable in between.
     */
    private static Path createTemporaryFile(Path containerPath)
            throws IOException {
        var dir = containerPath.resolve(TEMPORARY_DIR);
        while (true) {
            try {
                Files.createDirectory(dir);
            } catch (FileAlreadyExistsException faee) {
                // another write's, or one left by a write that died
            }
            try {
                var file = Files.createFile(
                        dir.resolve(UUID.randomUUID().toString()));
                setBlobAccessHelper(file, ObjectCannedACL.PRIVATE);
                return file;
            } catch (NoSuchFileException nsfe) {
                if (!Files.isDirectory(containerPath)) {
                    throw nsfe;
                }
            }
        }
    }

    /** What a write reports back: its ETag, and its version where kept. */
    private record PutResult(String eTag, @Nullable String versionId) {
        /**
         * The version a write announces.  A suspended container mints the
         * "null" id, which S3 keeps addressable but does not name in the
         * response -- there is no version to point a caller at.
         */
        @Nullable String reportedVersionId() {
            return NULL_VERSION_ID.equals(versionId) ? null : versionId;
        }
    }

    /** The request's metadata as this store's internal write carrier. */
    private static Blob.Builder toBlobBuilder(PutObjectRequest request) {
        var builder = Blob.builder(request.key())
                .cacheControl(request.cacheControl())
                .contentDisposition(request.contentDisposition())
                .contentEncoding(request.contentEncoding())
                .contentLanguage(request.contentLanguage())
                .userMetadata(request.metadata());
        // Only a type the request names replaces the builder's default: an
        // upload that names none is stored as binary/octet-stream, as on S3,
        // so that a read does not take the object for a file written around
        // S3Proxy and guess a type from its key.
        String contentType = request.contentType();
        if (contentType != null) {
            builder.contentType(contentType);
        }
        Long contentLength = request.contentLength();
        if (contentLength != null) {
            builder.contentLength(contentLength);
        }
        String contentMD5 = request.contentMD5();
        if (contentMD5 != null) {
            builder.contentMD5(HashCode.fromBytes(
                    Base64.getDecoder().decode(contentMD5)));
        }
        if (request.expires() != null) {
            builder.expires(request.expires());
        }
        if (request.storageClass() != null) {
            builder.storageClass(request.storageClass());
        }
        return builder;
    }

    @Override
    public final CopyObjectResponse copyBlob(CopyObjectRequest request) {
        if (request.sourceVersionId() != null &&
                !NULL_VERSION_ID.equals(request.sourceVersionId()) &&
                !supportsVersioning()) {
            throw new UnsupportedOperationException(
                    "versioning not supported");
        }
        String fromContainer = request.sourceBucket();
        String fromName = request.sourceKey();
        String toContainer = request.destinationBucket();
        String toName = request.destinationKey();
        checkNotReserved(toName);
        boolean replace =
                request.metadataDirective() == MetadataDirective.REPLACE;
        var blob = getBlobInternal(fromContainer, fromName,
                GetObjectRequest.builder()
                        .bucket(fromContainer)
                        .key(fromName)
                        .versionId(request.sourceVersionId())
                        .build(),
                /*openStream=*/ true);
        if (blob == null) {
            throw S3Exceptions.noSuchKey(fromContainer, fromName, "while copying");
        }
        // The version read, which the response reports even when the copy
        // named no version: restoring an old version is a copy of it onto
        // itself, and the caller checks this to see which one it got.
        String sourceVersionId = blob.getMetadata().versionId();

        // Evaluate preconditions inside the try-with-resources so that a
        // failing check still closes the file InputStream returned by
        // getBlob.
        try (var is = requireNonNull(blob.getPayload())) {
            // Reading the source is a read like any other: it answers only
            // to the key it rests under, presented in the copy-source
            // variants of the customer-key headers.
            var sourceEncryption = blob.getMetadata().encryption();
            CustomerKeys.enforce(sourceEncryption == null ? null :
                            sourceEncryption.customerKeyMD5(),
                    request.copySourceSSECustomerAlgorithm(),
                    request.copySourceSSECustomerKey(),
                    request.copySourceSSECustomerKeyMD5());
            var eTag = blob.getMetadata().eTag();
            String ifMatch = request.copySourceIfMatch();
            String ifNoneMatch = request.copySourceIfNoneMatch();
            if (eTag != null) {
                eTag = maybeQuoteETag(eTag);
                if (ifMatch != null && !maybeQuoteETag(ifMatch).equals(eTag)) {
                    throw returnResponseException(412);
                }
                if (ifNoneMatch != null && maybeQuoteETag(ifNoneMatch).equals(eTag)) {
                    throw returnResponseException(412);
                }
            }

            var lastModified = blob.getMetadata().lastModified();
            if (lastModified != null) {
                // at the grain of an HTTP date, as in getBlobInternal
                lastModified = lastModified.truncatedTo(ChronoUnit.SECONDS);
                var ifModifiedSince = request.copySourceIfModifiedSince();
                var ifUnmodifiedSince = request.copySourceIfUnmodifiedSince();
                if (ifModifiedSince != null && lastModified.compareTo(ifModifiedSince) <= 0) {
                    throw returnResponseException(412);
                }
                // Only when the if-match is absent: S3 copies the data when
                // the if-match holds and the if-unmodified-since does not.
                if (ifUnmodifiedSince != null && ifMatch == null &&
                        lastModified.compareTo(ifUnmodifiedSince) > 0) {
                    throw returnResponseException(412);
                }
            }

            var metadata = blob.getMetadata().contentMetadata();
            var builder = Blob.builder(toName).payload(is);
            Long contentLength = metadata.contentLength();
            if (contentLength != null) {
                builder.contentLength(contentLength);
            }

            if (replace) {
                String cacheControl = request.cacheControl();
                if (cacheControl != null) {
                    builder.cacheControl(cacheControl);
                }
                String contentDisposition = request.contentDisposition();
                if (contentDisposition != null) {
                    builder.contentDisposition(contentDisposition);
                }
                String contentEncoding = request.contentEncoding();
                if (contentEncoding != null) {
                    builder.contentEncoding(contentEncoding);
                }
                String contentLanguage = request.contentLanguage();
                if (contentLanguage != null) {
                    builder.contentLanguage(contentLanguage);
                }
                String contentType = request.contentType();
                if (contentType != null) {
                    builder.contentType(contentType);
                }
                if (request.expires() != null) {
                    builder.expires(request.expires());
                }
            } else {
                builder.cacheControl(metadata.cacheControl())
                        .contentDisposition(metadata.contentDisposition())
                        .contentEncoding(metadata.contentEncoding())
                        .contentLanguage(metadata.contentLanguage())
                        .contentType(metadata.contentType())
                        .expires(metadata.expires());
            }
            // The storage class is the copy's own under either directive:
            // S3 stores a copy as STANDARD unless the request says
            // otherwise, whatever class the source rests in.
            if (request.storageClass() != null) {
                builder.storageClass(request.storageClass());
            }

            if (replace) {
                builder.userMetadata(FlexChecksum.withChecksumsOf(
                        blob.getMetadata().userMetadata(),
                        request.metadata()));
            } else {
                builder.userMetadata(blob.getMetadata().userMetadata());
            }
            // The copy rests under what it asked for rather than under what
            // the source rested under, the way S3 encrypts a copy: the
            // destination is a new object, and only its own request says how.
            var encryption = requestEncryption(toContainer,
                    request.serverSideEncryptionAsString(),
                    request.ssekmsKeyId(), request.ssekmsEncryptionContext(),
                    request.bucketKeyEnabled(),
                    request.sseCustomerAlgorithm(),
                    request.sseCustomerKey(),
                    request.sseCustomerKeyMD5());
            var result = putBlob(toContainer,
                    builder.encryption(encryption).build(),
                    SdkRequests.aclOrPrivate(request.acl()),
                    request.ifMatch(), request.ifNoneMatch(),
                    /*parts=*/ null, /*partOf=*/ null);
            return CopyObjectResponse.builder()
                    .copyObjectResult(CopyObjectResult.builder()
                            .eTag(result.eTag())
                            .build())
                    .versionId(result.reportedVersionId())
                    .copySourceVersionId(NULL_VERSION_ID.equals(
                            sourceVersionId) ? null : sourceVersionId)
                    .serverSideEncryption(encryption == null ? null :
                            encryption.algorithm())
                    .ssekmsKeyId(encryption == null ? null :
                            encryption.kmsKeyId())
                    .ssekmsEncryptionContext(encryption == null ? null :
                            encryption.kmsContext())
                    .bucketKeyEnabled(encryption == null ? null :
                            encryption.bucketKeyEnabled())
                    .sseCustomerAlgorithm(encryption == null ? null :
                            encryption.customerAlgorithm())
                    .sseCustomerKeyMD5(encryption == null ? null :
                            encryption.customerKeyMD5())
                    .build();
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
    }

    /**
     * Every condition is judged against the object's own metadata, with
     * the locks a write publishes under held from the read to the delete,
     * so no write in this process lands between them.  Like this store's
     * conditional put it binds this process alone.
     */
    @Override
    public void checkDeleteConditions(@Nullable String ifMatch,
            @Nullable Long ifMatchSize, @Nullable Instant ifMatchTime) {
    }

    @Override
    public final DeleteObjectResponse removeBlob(DeleteObjectRequest request) {
        if (DeleteConditions.any(request)) {
            checkDeleteConditions(request.ifMatch(), request.ifMatchSize(),
                    request.ifMatchLastModifiedTime());
            // versionLock before publishLock, the order publish() takes
            // them in
            versionLock.lock();
            try {
                publishLock.writeLock().lock();
                try {
                    return DeleteConditions.judgeAndDelete(this, request);
                } finally {
                    publishLock.writeLock().unlock();
                }
            } finally {
                versionLock.unlock();
            }
        }
        String container = request.bucket();
        String key = request.key();
        String versionId = request.versionId();
        checkNotReserved(key);
        // Before anything else: a store that does not version returns just
        // below, and deleting a key that is absent succeeds, so without
        // this a delete in a bucket that does not exist would too.
        var containerPath = requireContainerPath(container);
        checkVersionId(versionId);
        if (!supportsVersioning()) {
            // The literal "null" names the null version, which on an
            // unversioned namespace is the object itself.
            if (versionId != null && !versionId.equals("null")) {
                throw new UnsupportedOperationException(
                        "versioning not supported");
            }
            removeBlobInternal(container, key);
            return DeleteObjectResponse.builder().build();
        }
        var status = readContainerStatus(containerPath);
        var path = resolveBlobPath(containerPath, key);

        if (versionId != null) {
            return removeVersion(container, containerPath, path, key,
                    versionId);
        }
        // A key whose storage is a directory -- a directory marker, or a
        // prefix other keys live under -- is not versioned, so a delete of
        // one is the ordinary delete, which knows to keep the directory for
        // the objects inside it.
        if (status == null || key.endsWith("/")) {
            removeBlobInternal(container, key);
            return DeleteObjectResponse.builder().build();
        }

        // Versioned: the data stays and a marker goes on top of it.
        var markerId = mintVersionId(status);
        try {
            versionLock.lock();
            try {
                if (Files.isDirectory(path)) {
                    // Without the slash the directory is no object, and
                    // there is nothing to delete.  Looked at under the lock:
                    // the ordinary delete looks again, and would remove the
                    // version published there since.
                    return DeleteObjectResponse.builder().build();
                }
                archiveCurrentVersion(containerPath, path, key, markerId,
                        /*replacing=*/ false);
                Files.deleteIfExists(path);
                removeEmptyParentDirectories(containerPath, path.getParent());
                var marker = newVersionPath(containerPath, key);
                Files.createDirectories(requireNonNull(marker.getParent()));
                Files.createFile(marker);
                // It is the store's own file, not an object with an ACL,
                // and as created it would read as a public one: see
                // createTemporaryFile.
                setBlobAccessHelper(marker, ObjectCannedACL.PRIVATE);
                writeVersionAttributes(marker, key, markerId,
                        /*deleteMarker=*/ true);
                Files.setLastModifiedTime(marker,
                        FileTime.from(mintTime()));
            } finally {
                versionLock.unlock();
            }
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        return DeleteObjectResponse.builder()
                .versionId(markerId)
                .deleteMarker(true)
                .build();
    }

    /**
     * Deletes the one version named, which unlike an ordinary delete removes
     * data.  Deleting the current version promotes whatever it was hiding.
     */
    private DeleteObjectResponse removeVersion(String container,
            Path containerPath, Path path, String key, String versionId) {
        try {
            versionLock.lock();
            try {
                if (hasCurrentVersion(path, key) &&
                        currentVersionId(path).equals(versionId)) {
                    // Removing an object at its natural path is what the
                    // ordinary delete does, directory-marker keys included.
                    removeBlobInternal(container, key);
                    if (Files.notExists(path)) {
                        promoteNewestVersion(containerPath, path, key);
                    }
                    if (Files.notExists(path)) {
                        removeEmptyParentDirectories(containerPath,
                                path.getParent());
                    }
                    return DeleteObjectResponse.builder()
                            .versionId(versionId)
                            .build();
                }
                var versions = archivedVersions(containerPath, key);
                for (int i = 0; i < versions.size(); i++) {
                    var version = versions.get(i);
                    if (!version.versionId().equals(versionId)) {
                        continue;
                    }
                    // Removing the delete marker on top of a version makes
                    // that version current, which takes the key's path.
                    // Where other keys leave no room for it there, the
                    // marker stays: without it the key would have versions,
                    // none of them current, and nothing to say it is deleted.
                    if (i == 0 && version.deleteMarker() &&
                            versions.size() > 1 &&
                            !versions.get(1).deleteMarker() &&
                            isPathTaken(containerPath, path)) {
                        throw S3Exceptions.invalidArgument("Removing this" +
                                " delete marker restores the version below" +
                                " it, which this filesystem cannot store" +
                                " while other keys hold the path of this" +
                                " one.");
                    }
                    Files.delete(version.path());
                    removeEmptyParentDirectories(containerPath,
                            version.path().getParent());
                    // The version removed may have been the one standing for
                    // the key -- a delete marker on top of older versions --
                    // in which case the next one down becomes current.
                    if (Files.notExists(path)) {
                        promoteNewestVersion(containerPath, path, key);
                    }
                    if (Files.notExists(path)) {
                        // The last of a key like "dir/blob" leaves "dir"
                        // behind, which nothing lists and which would keep
                        // the bucket from ever being deleted.
                        removeEmptyParentDirectories(containerPath,
                                path.getParent());
                    }
                    return DeleteObjectResponse.builder()
                            .versionId(versionId)
                            .deleteMarker(version.deleteMarker() ? true : null)
                            .build();
                }
            } finally {
                versionLock.unlock();
            }
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        // A version that is not there is already deleted, which is what the
        // request asked for: S3 answers 204 and echoes the version id, so
        // that a delete can be retried.  Reads of it are NoSuchVersion.
        return DeleteObjectResponse.builder()
                .versionId(versionId)
                .build();
    }

    /**
     * Deletes without the reserved-name check, for the multipart bookkeeping
     * this store both writes and cleans up.
     */
    private void removeBlobInternal(String container, String key) {
        var containerPath = resolveContainer(container);
        var path = resolveBlobPath(containerPath, key);
        // The path is looked at and then deleted, and "key" and "key/" share
        // it: under the lock that publishing holds, so that the one is not
        // published between the two and deleted for the other.
        versionLock.lock();
        try {
            if (!key.endsWith("/") && Files.isDirectory(path)) {
                // POSIX path normalization conflates "key" with "key/";
                // a non-slash key must not match a directory marker.
                return;
            }
            if (key.endsWith("/") && Files.isRegularFile(path)) {
                // Nor a slash key the object of the same name without it,
                // which deleting "key/" used to remove.
                return;
            }
            try {
                logger.debug("Deleting blob at: {}", path);
                Files.delete(path);
                removeEmptyParentDirectories(containerPath, path.getParent());
            } catch (NoSuchFileException nsfe) {
                return;
            } catch (DirectoryNotEmptyException dnee) {
                clearDirectoryMarker(path);
            } catch (IOException ioe) {
                if (key.endsWith("/") && Files.isDirectory(path)) {
                    // An SFTP server reports the non-empty directory as a
                    // generic failure (SSH_FX_DIR_NOT_EMPTY) that the provider
                    // does not map to DirectoryNotEmptyException.
                    clearDirectoryMarker(path);
                    return;
                }
                if (hasFileAncestor(requireNonNull(path.getParent()))) {
                    // Nothing can lie beneath an object, so the key is
                    // absent, which Linux and macOS word as "Not a
                    // directory" rather than as NoSuchFileException.
                    return;
                }
                throw new RuntimeException(ioe);
            }
        } finally {
            versionLock.unlock();
        }
    }

    /**
     * Handles deleting a directory-marker key ("dir/") whose directory still
     * holds objects: the directory must stay for those objects, so drop only
     * the marker attribute rather than failing with 500.  A later GET of the
     * marker then correctly reports it absent.  The rest of what the marker
     * carried goes too, so that nothing of a deleted object lingers on the
     * store; the ETag goes first, so that a marker cleared only in part
     * reads as absent.  Callers hold versionLock, as every marker write
     * does, so no write is putting attributes back meanwhile.
     */
    private void clearDirectoryMarker(Path path) {
        var view = getXattrView(path);
        if (view != null) {
            try {
                if (view.list().contains(XATTR_CONTENT_MD5)) {
                    view.delete(XATTR_CONTENT_MD5);
                }
                removeMarkerAttributes(view);
            } catch (IOException | UnsupportedOperationException e) {
                try {
                    attributeWriteFailed(path, e);
                } catch (IOException ioe) {
                    throw new RuntimeException(ioe);
                }
            }
        }
    }

    /**
     * Removes what a write left on a directory marker besides its ETag: the
     * response headers, the user metadata -- recorded checksums among it --
     * and the encryption.
     */
    private static void removeMarkerAttributes(
            UserDefinedFileAttributeView view) throws IOException {
        for (String name : view.list()) {
            if (MARKER_ATTRIBUTES.contains(name) ||
                    name.startsWith(XATTR_USER_METADATA_PREFIX)) {
                view.delete(name);
            }
        }
    }

    @Override
    public final HeadObjectResponse blobMetadata(HeadObjectRequest request) {
        String container = request.bucket();
        String key = request.key();
        Blob blob = getBlobInternal(container, key,
                GetObjectRequest.builder().bucket(container).key(key)
                        .versionId(request.versionId())
                        // what SdkRequests.ONLY_IF_PUBLIC_READ rides on
                        .overrideConfiguration(
                                request.overrideConfiguration().orElse(null))
                        .build(),
                /*openStream=*/ false);
        if (blob == null) {
            throw S3Exceptions.noSuchKey(container, key, "no such object");
        }
        var in = blob.getMetadata();
        var lowerCaseUserMetadata = new HashMap<String, String>();
        for (var entry : in.userMetadata().entrySet()) {
            lowerCaseUserMetadata.put(entry.getKey().toLowerCase(),
                    entry.getValue());
        }
        return SdkResponses.toHead(SdkResponses.toGetResponse(
                in.toBuilder().userMetadata(lowerCaseUserMetadata).build(),
                /*contentRange=*/ null));
    }

    @Override
    public final GetBucketVersioningResponse getBucketVersioning(
            GetBucketVersioningRequest request) {
        if (!supportsVersioning()) {
            throw new UnsupportedOperationException(
                    "versioning not supported");
        }
        return GetBucketVersioningResponse.builder()
                .status(readContainerStatus(
                        requireContainerPath(request.bucket())))
                .build();
    }

    @Override
    public final PutBucketVersioningResponse putBucketVersioning(
            PutBucketVersioningRequest request) {
        if (!supportsVersioning()) {
            throw new UnsupportedOperationException(
                    "versioning not supported");
        }
        var configuration = request.versioningConfiguration();
        BucketVersioningStatus status = configuration == null ? null :
                configuration.status();
        if (status == null) {
            throw S3Exceptions.invalidArgument(
                    "The versioning configuration must name a status.");
        }
        var containerPath = requireContainerPath(request.bucket());
        var view = getXattrView(containerPath);
        if (view == null) {
            throw new UnsupportedOperationException(
                    "versioning needs user attributes");
        }
        try {
            writeStringAttributeIfPresent(view, XATTR_VERSIONING,
                    status.toString());
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        return PutBucketVersioningResponse.builder().build();
    }

    @Override
    public final GetBucketEncryptionResponse getBucketEncryption(
            GetBucketEncryptionRequest request) {
        if (!supportsBucketEncryption()) {
            throw new UnsupportedOperationException(
                    "bucket encryption not supported");
        }
        String container = request.bucket();
        var encryption = readContainerEncryption(
                requireContainerPath(container));
        if (encryption == null) {
            throw S3Exceptions.serverSideEncryptionConfigurationNotFound(
                    container);
        }
        var byDefault = ServerSideEncryptionByDefault.builder()
                .sseAlgorithm(encryption.algorithm());
        if (encryption.kmsKeyId() != null) {
            byDefault.kmsMasterKeyID(encryption.kmsKeyId());
        }
        return GetBucketEncryptionResponse.builder()
                .serverSideEncryptionConfiguration(
                        ServerSideEncryptionConfiguration.builder()
                                .rules(ServerSideEncryptionRule.builder()
                                        .applyServerSideEncryptionByDefault(
                                                byDefault.build())
                                        .bucketKeyEnabled(
                                                encryption.bucketKeyEnabled())
                                        .build())
                                .build())
                .build();
    }

    @Override
    public final PutBucketEncryptionResponse putBucketEncryption(
            PutBucketEncryptionRequest request) {
        if (!supportsBucketEncryption()) {
            throw new UnsupportedOperationException(
                    "bucket encryption not supported");
        }
        var configuration = request.serverSideEncryptionConfiguration();
        if (configuration == null || configuration.rules().size() != 1) {
            throw S3Exceptions.invalidArgument(
                    "Exactly one encryption rule is expected.");
        }
        var rule = configuration.rules().get(0);
        var byDefault = rule.applyServerSideEncryptionByDefault();
        String algorithm = byDefault == null ? null :
                byDefault.sseAlgorithmAsString();
        String kmsKeyId = byDefault == null ? null :
                byDefault.kmsMasterKeyID();
        // Judge the configuration as the write requests it will default
        // are judged: nothing may enter it that requestEncryption would
        // refuse, or unadorned writes would start failing after the fact.
        if (Encryption.KMS_ALGORITHM.equals(algorithm)) {
            if (kmsKeyId == null) {
                throw S3Exceptions.invalidArgument("Server side encryption" +
                        " with aws:kms requires a KMSMasterKeyID.");
            }
        } else {
            if (algorithm == null ||
                    !Encryption.DEFAULT_ALGORITHM.equals(algorithm)) {
                throw S3Exceptions.invalidArgument("The encryption" +
                        " algorithm specified is not valid.");
            }
            if (kmsKeyId != null) {
                throw S3Exceptions.invalidArgument("a KMSMasterKeyID is not" +
                        " applicable if the default sse algorithm is not" +
                        " aws:kms");
            }
        }
        var containerPath = requireContainerPath(request.bucket());
        var view = getXattrView(containerPath);
        if (view == null) {
            throw new UnsupportedOperationException(
                    "bucket encryption needs user attributes");
        }
        try {
            writeStringAttributeIfPresent(view,
                    XATTR_BUCKET_ENCRYPTION_ALGORITHM, algorithm);
            // Rewrite the optional fields outright: this configuration
            // replaces the last one, absences included.
            writeOrDeleteAttribute(view,
                    XATTR_BUCKET_ENCRYPTION_KMS_KEY_ID, kmsKeyId);
            writeOrDeleteAttribute(view,
                    XATTR_BUCKET_ENCRYPTION_BUCKET_KEY,
                    rule.bucketKeyEnabled() == null ? null :
                            rule.bucketKeyEnabled().toString());
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        return PutBucketEncryptionResponse.builder().build();
    }

    @Override
    public final DeleteBucketEncryptionResponse deleteBucketEncryption(
            DeleteBucketEncryptionRequest request) {
        if (!supportsBucketEncryption()) {
            throw new UnsupportedOperationException(
                    "bucket encryption not supported");
        }
        var containerPath = requireContainerPath(request.bucket());
        var view = getXattrView(containerPath);
        if (view == null) {
            // Nothing could have been stored, so nothing needs removing.
            return DeleteBucketEncryptionResponse.builder().build();
        }
        try {
            writeOrDeleteAttribute(view,
                    XATTR_BUCKET_ENCRYPTION_ALGORITHM, null);
            writeOrDeleteAttribute(view,
                    XATTR_BUCKET_ENCRYPTION_KMS_KEY_ID, null);
            writeOrDeleteAttribute(view,
                    XATTR_BUCKET_ENCRYPTION_BUCKET_KEY, null);
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        return DeleteBucketEncryptionResponse.builder().build();
    }

    /** The container's default encryption, or null when none was put. */
    @Nullable
    private Encryption readContainerEncryption(Path containerPath) {
        var xattrs = safeGetXattrs(containerPath);
        var view = xattrs.view();
        if (view == null) {
            return null;
        }
        try {
            var algorithm = readStringAttributeIfPresent(view,
                    xattrs.attributes(), XATTR_BUCKET_ENCRYPTION_ALGORITHM);
            if (algorithm == null) {
                return null;
            }
            var bucketKey = readStringAttributeIfPresent(view,
                    xattrs.attributes(), XATTR_BUCKET_ENCRYPTION_BUCKET_KEY);
            return new Encryption(algorithm,
                    readStringAttributeIfPresent(view, xattrs.attributes(),
                            XATTR_BUCKET_ENCRYPTION_KMS_KEY_ID),
                    /*kmsContext=*/ null,
                    bucketKey == null ? null : Boolean.valueOf(bucketKey),
                    /*customerAlgorithm=*/ null, /*customerKeyMD5=*/ null);
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
    }

    @Override
    public final ListObjectVersionsResponse listVersions(
            ListObjectVersionsRequest request) {
        if (!supportsVersioning()) {
            throw new UnsupportedOperationException(
                    "versioning not supported");
        }
        String container = request.bucket();
        var containerPath = requireContainerPath(container);
        String prefix = request.prefix() == null ? "" : request.prefix();
        String delimiter = request.delimiter();
        int maxKeys = request.maxKeys() == null ? 1000 : request.maxKeys();

        // Order every version of every key as S3 does -- keys ascending,
        // newest first -- and keep the rows one page can need.  The current
        // versions come from the walk of the ordinary listing, since that is
        // where they live; the rest come from the sidecar.
        String keyMarker = request.keyMarker();
        var versionPage = new VersionPage(keyMarker, maxKeys + 1);
        walk(ListObjectsV2Request.builder()
                .bucket(container)
                .prefix(prefix.isEmpty() ? null : prefix)
                .build(), /*includeMultipart=*/ false, new ListSink() {
                    @Override
                    public boolean wants(String name) {
                        return versionPage.wantsKey(
                                rollUp(name, prefix, delimiter));
                    }

                    @Override
                    public void add(ListEntry entry) {
                        var object = entry.object();
                        if (object == null) {
                            return;
                        }
                        String key = object.key();
                        String rolled = rollUp(key, prefix, delimiter);
                        if (!rolled.equals(key)) {
                            versionPage.add(VersionRow.commonPrefix(rolled));
                            return;
                        }
                        if (!versionPage.wants(key, object.lastModified())) {
                            return;
                        }
                        versionPage.add(new VersionRow(key,
                                currentVersionId(resolveBlobPath(
                                        containerPath, key)),
                                /*latest=*/ true, /*deleteMarker=*/ false,
                                object.eTag(), object.lastModified(),
                                object.size(), versionPage.nextSequence()));
                    }
                });
        // A key whose newest version is a delete marker has nothing current,
        // so the marker is what is latest.
        var latestArchived = new TreeMap<String, String>();
        var archived = archivedVersions(containerPath, /*key=*/ null);
        for (var version : archived) {
            if (!version.key().startsWith(prefix)) {
                continue;
            }
            latestArchived.putIfAbsent(version.key(), version.versionId());
        }
        for (var version : archived) {
            String key = version.key();
            if (!key.startsWith(prefix)) {
                continue;
            }
            String rolled = rollUp(key, prefix, delimiter);
            if (!rolled.equals(key)) {
                versionPage.add(VersionRow.commonPrefix(rolled));
                continue;
            }
            // nor is a version read that cannot make the page
            if (!versionPage.wants(key, version.lastModified())) {
                continue;
            }
            boolean latest = !hasCurrentVersion(
                    resolveBlobPath(containerPath, key), key) &&
                    version.versionId().equals(latestArchived.get(key));
            Long size = null;
            String eTag = null;
            if (!version.deleteMarker()) {
                var head = readVersionMetadata(container, key, version);
                if (head == null) {
                    // Deleted since the enumeration named it: a version the
                    // listing no longer has anything to say about.
                    continue;
                }
                size = head.contentLength();
                eTag = head.eTag();
            }
            versionPage.add(new VersionRow(key, version.versionId(), latest,
                    version.deleteMarker(), eTag, version.lastModified(),
                    size, versionPage.nextSequence()));
        }
        var rows = versionPage.rows();

        int start = 0;
        if (keyMarker != null) {
            String versionIdMarker = request.versionIdMarker();
            // whether the marker's own row is still there to resume after
            boolean found = false;
            for (int i = 0; i < rows.size(); i++) {
                var candidate = rows.get(i);
                if (versionIdMarker == null) {
                    if (KeyOrder.UTF_8.compare(candidate.key(),
                            keyMarker) > 0) {
                        start = i;
                        break;
                    }
                } else if (candidate.key().equals(keyMarker) &&
                        candidate.versionId().equals(versionIdMarker)) {
                    start = i + 1;
                    found = true;
                    break;
                } else if (isPastMarker(candidate, keyMarker,
                        versionIdMarker)) {
                    // The marker's own row is gone, deleted since the page
                    // that named it -- how a versioned bucket is emptied --
                    // and its place is before this one.  The null versions
                    // just ahead of it cannot be placed either side of the
                    // marker, so they are listed below.
                    start = i;
                    break;
                }
                start = i + 1;
            }
            // The marker's own row is gone, deleted since the page that
            // named it -- how a versioned bucket is emptied -- and its place
            // is where the rows past it begin, or the end.  The null versions
            // just ahead of it cannot be placed either side of the marker, so
            // they are listed, perhaps a second time, rather than risk never
            // listing them: the last key's too, which ran off the end.
            if (versionIdMarker != null && !found) {
                while (start > 0 && rows.get(start - 1).key().equals(
                        keyMarker) && rows.get(start - 1).versionId()
                        .equals(NULL_VERSION_ID)) {
                    --start;
                }
            }
        }
        int end = Math.min(rows.size(), start + maxKeys);
        var page = rows.subList(start, end);
        String nextKeyMarker = null;
        String nextVersionIdMarker = null;
        if (end < rows.size() && !page.isEmpty()) {
            var last = page.get(page.size() - 1);
            nextKeyMarker = last.key();
            // A page ending on a common prefix resumes after it by key
            // alone: every key under it sorts after it and is folded back
            // into the prefix, which sorts at the marker and is passed.
            nextVersionIdMarker = last.versionId().equals(
                    COMMON_PREFIX_ROW) ? null : last.versionId();
        }

        var versions = new ArrayList<ObjectVersion>();
        var markers = new ArrayList<DeleteMarkerEntry>();
        var pagePrefixes = new ArrayList<String>();
        for (var row : page) {
            if (row.versionId().equals(COMMON_PREFIX_ROW)) {
                pagePrefixes.add(row.key());
            } else if (row.deleteMarker()) {
                markers.add(DeleteMarkerEntry.builder()
                        .key(row.key())
                        .versionId(row.versionId())
                        .isLatest(row.latest())
                        .lastModified(row.lastModified())
                        .build());
            } else {
                versions.add(ObjectVersion.builder()
                        .key(row.key())
                        .versionId(row.versionId())
                        .isLatest(row.latest())
                        .eTag(row.eTag())
                        .lastModified(row.lastModified())
                        .size(row.size())
                        .storageClass(ObjectVersionStorageClass.STANDARD)
                        .build());
            }
        }
        return ListObjectVersionsResponse.builder()
                .versions(versions)
                .deleteMarkers(markers)
                .commonPrefixes(pagePrefixes.stream()
                        .map(value -> CommonPrefix.builder().prefix(value)
                                .build())
                        .toList())
                .nextKeyMarker(nextKeyMarker)
                .nextVersionIdMarker(nextVersionIdMarker)
                .isTruncated(nextKeyMarker != null)
                .build();
    }

    /**
     * One row of the flattened versions listing.  {@code sequence} orders
     * rows of one key and one time as they were found, the current version
     * first; every common prefix has 0, so that a second one of the same
     * name is the same row.
     */
    private record VersionRow(String key, String versionId, boolean latest,
            boolean deleteMarker, @Nullable String eTag, Instant lastModified,
            @Nullable Long size, long sequence) {
        static final Comparator<VersionRow> ORDER =
                Comparator.comparing(VersionRow::key, KeyOrder.UTF_8)
                        .thenComparing(VersionRow::lastModified,
                                Comparator.reverseOrder())
                        .thenComparingLong(VersionRow::sequence);

        /**
         * A common prefix is a row like any other: it takes its place in
         * key order, counts once against max-keys, and can be where a page
         * ends.  Kept apart from the rows, every prefix was sent again on
         * each page and none was counted.
         */
        static VersionRow commonPrefix(String prefix) {
            return new VersionRow(prefix, COMMON_PREFIX_ROW,
                    /*latest=*/ false, /*deleteMarker=*/ false,
                    /*eTag=*/ null, Instant.EPOCH, /*size=*/ null,
                    /*sequence=*/ 0);
        }
    }

    /**
     * The rows one page of a versions listing can need, gathered as they
     * are found rather than all of them sorted at the end: every row of the
     * marker's key, which the marker is placed among, and after it the
     * first {@code limit} in order.
     */
    private static final class VersionPage {
        @Nullable private final String keyMarker;
        private final int limit;
        private final TreeSet<VersionRow> atMarker =
                new TreeSet<>(VersionRow.ORDER);
        private final TreeSet<VersionRow> after =
                new TreeSet<>(VersionRow.ORDER);
        private long sequence = 1;

        VersionPage(@Nullable String keyMarker, int limit) {
            this.keyMarker = keyMarker;
            this.limit = limit;
        }

        long nextSequence() {
            return sequence++;
        }

        /** Whether a row of this key could be kept, whatever its time. */
        boolean wantsKey(String key) {
            int order = keyMarker == null ? 1 :
                    KeyOrder.UTF_8.compare(key, keyMarker);
            if (order <= 0) {
                return order == 0;
            }
            return after.size() < limit ||
                    KeyOrder.UTF_8.compare(key, after.last().key()) <= 0;
        }

        /** Whether the next row of this key and time could be kept. */
        boolean wants(String key, Instant lastModified) {
            if (!wantsKey(key)) {
                return false;
            }
            if (keyMarker != null && key.equals(keyMarker)) {
                return true;
            }
            return after.size() < limit || VersionRow.ORDER.compare(
                    new VersionRow(key, "", false, false, null, lastModified,
                            null, sequence), after.last()) < 0;
        }

        void add(VersionRow row) {
            int order = keyMarker == null ? 1 :
                    KeyOrder.UTF_8.compare(row.key(), keyMarker);
            if (order < 0) {
                return;
            }
            if (order == 0) {
                atMarker.add(row);
                return;
            }
            after.add(row);
            if (after.size() > limit) {
                after.pollLast();
            }
        }

        List<VersionRow> rows() {
            var rows = new ArrayList<VersionRow>(atMarker);
            rows.addAll(after);
            return rows;
        }
    }

    /**
     * The common prefix a key rolls up into under the delimiter, or the key
     * itself when it rolls up into none.
     */
    private static String rollUp(String key, String prefix,
            @Nullable String delimiter) {
        if (delimiter == null || delimiter.isEmpty()) {
            return key;
        }
        int index = key.indexOf(delimiter, prefix.length());
        return index == -1 ? key :
                key.substring(0, index + delimiter.length());
    }

    /**
     * The size and ETag a non-current version reports to a listing, or null
     * when the version was deleted between the enumeration that named it
     * and this read of its size: it has nothing left to report and the
     * listing leaves it out.
     */
    @Nullable
    private HeadObjectResponse readVersionMetadata(String container,
            String key, StoredVersion version) {
        // Read through the path the enumeration returned.  Asking for the
        // version by its id instead enumerates the whole versions directory
        // again to find that path, once for every version listed.
        Blob blob = readBlob(container, key, version.path(),
                version.versionId(),
                GetObjectRequest.builder().bucket(container).key(key)
                        .versionId(version.versionId()).build(),
                /*openStream=*/ false);
        if (blob == null) {
            return null;
        }
        return SdkResponses.toHead(SdkResponses.toGetResponse(
                blob.getMetadata(), /*contentRange=*/ null));
    }

    @Override
    public final DeleteBucketResponse deleteBucket(
            DeleteBucketRequest request) {
        String container = request.bucket();
        var containerPath = resolveContainer(container);
        try {
            // Versions and delete markers keep a bucket alive, as on S3 --
            // they are the directory's remaining entries.  The directory
            // itself, once emptied of them, is bookkeeping and not a reason
            // to refuse.
            try {
                Files.deleteIfExists(versionsDir(containerPath));
            } catch (DirectoryNotEmptyException dnee) {
                throw S3Exceptions.bucketNotEmpty(container);
            }
            // What is left in the temporary directory is no object either:
            // a write that never finished, which nothing can list or
            // delete.  It goes with the bucket, but only once nothing else
            // is keeping the bucket, so that a refused delete leaves a
            // write in flight alone.
            var temporaryDir = containerPath.resolve(TEMPORARY_DIR);
            try (var stream = openDirectoryStreamIfPresent(containerPath)) {
                if (stream != null) {
                    for (var child : stream) {
                        if (!child.equals(temporaryDir)) {
                            throw S3Exceptions.bucketNotEmpty(container);
                        }
                    }
                }
            }
            deleteRecursively(temporaryDir);
            Files.deleteIfExists(containerPath);
        } catch (DirectoryNotEmptyException dnee) {
            throw S3Exceptions.bucketNotEmpty(container);
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        return SdkResponses.deletedBucket();
    }

    /**
     * Delete the container and everything under it, s3proxy's own bookkeeping
     * included.  The default implementation clears what list() reports and
     * then removes the directory, but list() hides the multipart parts and
     * stubs, so a container left holding only those -- an upload that was
     * never completed or aborted -- was never emptied, and its deleteBucket
     * would refuse what the caller cannot see.
     */
    @Override
    public final void deleteContainer(String container) {
        var path = resolveContainer(container);
        if (!Files.isDirectory(path)) {
            return;
        }
        try {
            deleteRecursively(path);
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
    }

    /**
     * Deletes depth-first, so a directory is emptied before it is removed,
     * tolerating entries that vanish concurrently -- Files.walk fails its
     * whole traversal when a visited entry disappears before it is statted,
     * where skipping it is exactly what deletion wants.
     */
    private static void deleteRecursively(Path path) throws IOException {
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            try (var stream = openDirectoryStreamIfPresent(path)) {
                if (stream != null) {
                    try {
                        for (var child : stream) {
                            deleteRecursively(child);
                        }
                    } catch (DirectoryIteratorException die) {
                        // The directory vanished mid-iteration: its
                        // remaining entries went with it.
                        var cause = requireNonNull(die.getCause());
                        if (!vanished(cause, path)) {
                            throw cause;
                        }
                    }
                }
            }
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ioe) {
            if (!vanished(ioe, path)) {
                throw ioe;
            }
        }
    }

    @Override
    public final BucketCannedACL getContainerAccess(String container) {
        var path = requireContainerPath(container);
        Set<PosixFilePermission> permissions;
        try {
            permissions = Files.getPosixFilePermissions(path);
        } catch (UnsupportedOperationException uoe) {
            // Windows/SMB/other non-POSIX: default to PRIVATE
            return BucketCannedACL.PRIVATE;
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        if (permissions.contains(PosixFilePermission.OTHERS_READ) &&
                permissions.contains(PosixFilePermission.OTHERS_WRITE)) {
            return BucketCannedACL.PUBLIC_READ_WRITE;
        }
        return permissions.contains(PosixFilePermission.OTHERS_READ) ?
                BucketCannedACL.PUBLIC_READ : BucketCannedACL.PRIVATE;
    }

    @Override
    public final void setContainerAccess(String container, BucketCannedACL access) {
        var path = requireContainerPath(container);
        Set<PosixFilePermission> permissions;
        try {
            permissions = new HashSet<>(Files.getPosixFilePermissions(path));
            if (access == BucketCannedACL.PUBLIC_READ_WRITE) {
                permissions.add(PosixFilePermission.OTHERS_READ);
                permissions.add(PosixFilePermission.OTHERS_WRITE);
            } else if (access == BucketCannedACL.PUBLIC_READ) {
                permissions.add(PosixFilePermission.OTHERS_READ);
                permissions.remove(PosixFilePermission.OTHERS_WRITE);
            } else {
                permissions.remove(PosixFilePermission.OTHERS_READ);
                permissions.remove(PosixFilePermission.OTHERS_WRITE);
            }
            Files.setPosixFilePermissions(path, permissions);
        } catch (UnsupportedOperationException uoe) {
            // Windows/SMB/other non-POSIX: ignore, cannot set permissions
            return;
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
    }

    @Override
    public final ObjectCannedACL getBlobAccess(String container, String key) {
        return getBlobAccess(container, key, /*versionId=*/ null);
    }

    @Override
    public final ObjectCannedACL getBlobAccess(String container, String key,
            @Nullable String versionId) {
        var containerPath = requireContainerPath(container);
        if (versionId == null) {
            return currentBlobAccess(container, containerPath, key,
                    /*versionId=*/ null);
        }
        // As setBlobAccess: the answer is for the version that was asked
        // after, not for one published over it since.
        versionLock.lock();
        try {
            return currentBlobAccess(container, containerPath, key,
                    versionId);
        } finally {
            versionLock.unlock();
        }
    }

    /** The access of the file the key or the version names now. */
    private ObjectCannedACL currentBlobAccess(String container,
            Path containerPath, String key, @Nullable String versionId) {
        Path path;
        NoSuchKeyException missing = null;
        try {
            path = aclPath(container, containerPath, key, versionId);
        } catch (NoSuchKeyException nske) {
            // A missing key has no permissions to read, and reading them is
            // a round trip over SFTP: skipping it answered for a missing key
            // that much sooner than for a private one, which told an
            // anonymous reader refused either way which keys are there.  So
            // read the container's in their place before saying so.
            path = containerPath;
            missing = nske;
        }
        ObjectCannedACL access;
        try {
            access = blobAccess(path);
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        if (missing != null) {
            throw missing;
        }
        return access;
    }

    /** The access a file's permissions spell. */
    private static ObjectCannedACL blobAccess(Path path) throws IOException {
        Set<PosixFilePermission> permissions;
        try {
            permissions = Files.getPosixFilePermissions(path);
        } catch (UnsupportedOperationException uoe) {
            // Windows/SMB/other non-POSIX: default to PRIVATE
            return ObjectCannedACL.PRIVATE;
        }
        return permissions.contains(PosixFilePermission.OTHERS_READ) ?
                ObjectCannedACL.PUBLIC_READ : ObjectCannedACL.PRIVATE;
    }

    @Override
    public final void setBlobAccess(String container, String key, ObjectCannedACL access) {
        setBlobAccess(container, key, access, /*versionId=*/ null);
    }

    @Override
    public final void setBlobAccess(String container, String key,
            ObjectCannedACL access, @Nullable String versionId) {
        checkNotReserved(key);
        var containerPath = requireContainerPath(container);
        if (versionId == null) {
            // Whatever lies at the key's path is the current version, which
            // is the one such a request means.
            setBlobAccessHelper(aclPath(container, containerPath, key,
                    /*versionId=*/ null), access);
            return;
        }
        // A version named while it is current resolves to the key's path
        // too, and that path names its successor as soon as a write
        // publishes one.  Held from finding the version to changing its
        // file, versionLock keeps the two the same file; without it the
        // access asked for one version lands on the next, and public-read on
        // a version stored private.
        versionLock.lock();
        try {
            setBlobAccessHelper(
                    aclPath(container, containerPath, key, versionId), access);
        } finally {
            versionLock.unlock();
        }
    }

    /**
     * The file an ACL request applies to: the version named, or the current
     * one.  A key with no current object has no access to read or set, which
     * is a missing key as far as the caller is concerned -- and where the
     * current version is a delete marker, resolveVersion says so in the
     * terms S3 uses rather than letting it read as an ordinary absence.
     */
    private Path aclPath(String container, Path containerPath, String key,
            @Nullable String versionId) {
        checkVersionId(versionId);
        var path = resolveBlobPath(containerPath, key);
        if (!supportsVersioning() ||
                readContainerStatus(containerPath) == null) {
            if (versionId != null && !NULL_VERSION_ID.equals(versionId)) {
                throw new UnsupportedOperationException(
                        "versioning not supported");
            }
            if (!blobExists(container, key)) {
                throw S3Exceptions.noSuchKey(container, key, "");
            }
            return path;
        }
        var resolved = resolveVersion(container, containerPath, path, key,
                versionId);
        if (resolved == null) {
            throw S3Exceptions.noSuchKey(container, key, "");
        }
        // resolveVersion takes whatever is at the key's path for its current
        // version.  A directory is an object only where a marker was stored
        // under the key with the slash; one that merely holds other keys has
        // no ACL, and its mode is not one that anybody set.
        if (Files.isDirectory(resolved.path()) &&
                !blobExists(container, key)) {
            throw S3Exceptions.noSuchKey(container, key, "");
        }
        return resolved.path();
    }

    /**
     * User metadata lives in its own extended attribute here, so a checksum
     * that arrived too late for the write can be attached afterwards without
     * rewriting the object.  The ETag guards against labelling whatever a
     * concurrent write left under the key instead of the object just
     * written.
     */
    @Override
    public final boolean recordChecksumMetadata(String container, String name,
            String eTag, String metadataKey, String value) {
        checkNotReserved(name);
        // Every write that publishes a file under a key holds versionLock,
        // so holding it from the ETag check to the attribute write keeps
        // them on one object.  Without it a write landing in between was
        // labelled with this checksum, for bytes it does not describe.
        versionLock.lock();
        try {
            var containerPath = requireContainerPath(container);
            Path path;
            try {
                path = aclPath(container, containerPath, name, /*versionId=*/ null);
            } catch (S3Exception se) {
                return false;
            }
            var current = blobMetadataIfPresent(container, name);
            if (current == null || current.eTag() == null ||
                    !maybeQuoteETag(eTag).equals(
                            maybeQuoteETag(current.eTag()))) {
                return false;
            }
            var view = getXattrView(path);
            if (view == null) {
                return false;
            }
            try {
                writeStringAttributeIfPresent(view,
                        XATTR_USER_METADATA_PREFIX + metadataKey, value);
                return true;
            } catch (IOException | UnsupportedOperationException e) {
                logger.debug("xattrs not supported on {}", path);
                return false;
            }
        } finally {
            versionLock.unlock();
        }
    }

    /**
     * Name of the hidden blob storing one uploaded part's content.  Not for
     * use outside this store: a wrapper may have renamed the upload's key on
     * the way here, so only the upload this store is handed says where the
     * part is.  {@link #getMultipartPart} reads one back.
     */
    private String multipartPartName(String uploadId, String blobName,
            int partNumber) {
        return multipartPrefix(uploadId, blobName) + partNumber;
    }

    /** Name of the hidden blob recording that an upload is open. */
    private String multipartStubName(String uploadId,
            String blobName) {
        return multipartPrefix(uploadId, blobName) + "stub";
    }

    /**
     * What the names of an upload's stub and parts begin with: the upload
     * ID and the key.  That lengthens the key's first segment by the ID
     * and its last by the suffix, so a key that PutObject stored could be
     * refused an upload for a segment too long that it does not have.
     * Where the names would not fit, a digest of the key stands for it
     * instead, behind a "+" where the key follows a "-": the ID's fixed
     * length says which it is.  The stub of such an upload records the key.
     */
    private String multipartPrefix(String uploadId, String blobName) {
        String prefix = MULTIPART_DIR + "/" + uploadId + "-" + blobName + "-";
        // the longest suffix is that of the highest part number
        for (String segment : (prefix + "10000").split("/", -1)) {
            if (nameLength(segment) > maxNameLength()) {
                return MULTIPART_DIR + "/" + uploadId +
                        MULTIPART_DIGEST_SEPARATOR + Hashing.sha256()
                                .hashString(blobName, StandardCharsets.UTF_8) +
                        "-";
            }
        }
        return prefix;
    }

    /** The length of a name as the filesystem under this store counts it. */
    private int nameLength(String name) {
        return "/".equals(nativeSeparator()) ?
                name.getBytes(StandardCharsets.UTF_8).length : name.length();
    }

    /** Whether a blob's name is one of this store's multipart records. */
    private static boolean isMultipartName(String name) {
        return name.startsWith(MULTIPART_DIR + "/") ||
                name.startsWith(MULTIPART_PREFIX);
    }

    @Override
    public final Closeable holdMultipartParts(String uploadId) {
        Lock partLock = partLock(uploadId);
        partLock.lock();
        return partLock::unlock;
    }

    private Lock partLock(String uploadId) {
        return partLocks.computeIfAbsent(uploadId, id -> new ReentrantLock());
    }

    @Override
    public final MultipartUpload initiateMultipartUpload(
            CreateMultipartUploadRequest request) {
        // Completing this upload writes an object under the requested key,
        // which is the same write putBlob refuses above.
        checkNotReserved(request.key());
        // Resolved for its checks, which the name of the stub passes on to
        // the key only when it holds the key itself: an upload of a key
        // that cannot be stored is refused here, not once it is complete.
        resolveBlobPath(requireContainerPath(request.bucket()),
                request.key());
        var uploadId = UUID.randomUUID().toString();
        // The carriers built for this upload's later requests name only the
        // bucket and key, so the encryption it was created under has to
        // outlive the create; the stub is where the upload keeps it.
        var encryption = requestEncryption(request.bucket(),
                request.serverSideEncryptionAsString(), request.ssekmsKeyId(),
                request.ssekmsEncryptionContext(), request.bucketKeyEnabled(),
                request.sseCustomerAlgorithm(), request.sseCustomerKey(),
                request.sseCustomerKeyMD5());
        // The stub is the upload's record: that it is open, and what the
        // object it publishes is to be.  The headers and user metadata are
        // the stub's own, as an object's are; see UploadRecord for the rest.
        var stub = Blob.builder(multipartStubName(uploadId, request.key()))
                .payload(ByteSource.wrap(UploadRecord.encode(
                        request.key(),
                        SdkRequests.aclOrPrivate(request.acl()),
                        request.checksumAlgorithm() == null ? null :
                                FlexChecksum.fromAlgorithmName(
                                        request.checksumAlgorithmAsString()),
                        request.checksumType())))
                .userMetadata(request.metadata())
                .cacheControl(request.cacheControl())
                .contentDisposition(request.contentDisposition())
                .contentEncoding(request.contentEncoding())
                .contentLanguage(request.contentLanguage())
                .contentType(request.contentType())
                .expires(request.expires())
                .encryption(encryption);
        if (request.storageClass() != null) {
            stub.storageClass(request.storageClass());
        }
        putBlob(request.bucket(), stub.build(), ObjectCannedACL.PRIVATE,
                /*ifMatch=*/ null, /*ifNoneMatch=*/ null, /*parts=*/ null,
                /*partOf=*/ null);
        return new MultipartUpload(uploadId, request,
                encryption == null ? null :
                        CreateMultipartUploadResponse.builder()
                                .bucket(request.bucket())
                                .key(request.key())
                                .uploadId(uploadId)
                                .serverSideEncryption(encryption.algorithm())
                                .ssekmsKeyId(encryption.kmsKeyId())
                                .ssekmsEncryptionContext(
                                        encryption.kmsContext())
                                .bucketKeyEnabled(encryption.bucketKeyEnabled())
                                .sseCustomerAlgorithm(
                                        encryption.customerAlgorithm())
                                .sseCustomerKeyMD5(
                                        encryption.customerKeyMD5())
                                .build());
    }

    /**
     * What an upload's stub records beyond its headers and user metadata:
     * the access the finished object takes and the checksum algorithm and
     * type the upload named.  They are this store's bookkeeping rather than the stub's own,
     * so they ride in its payload.  The stub itself stays private, since its
     * name can be read like any other key, and its user metadata is the
     * client's to choose; SFTP, which keeps no attributes, keeps the payload.
     */
    private record UploadRecord(BlobMetadata stub, @Nullable String key,
            ObjectCannedACL acl,
            @Nullable FlexChecksum checksumAlgorithm,
            @Nullable ChecksumType checksumType) {
        /** In base64, since a key may hold a newline. */
        private static final String KEY = "key=";
        private static final String ACL = "acl=";
        private static final String CHECKSUM_ALGORITHM = "checksum-algorithm=";
        private static final String CHECKSUM_TYPE = "checksum-type=";

        static byte[] encode(String key, ObjectCannedACL acl,
                @Nullable FlexChecksum checksumAlgorithm,
                @Nullable ChecksumType checksumType) {
            var record = new StringBuilder(ACL).append(acl).append('\n');
            record.append(KEY).append(Base64.getEncoder().encodeToString(
                    key.getBytes(StandardCharsets.UTF_8))).append('\n');
            if (checksumAlgorithm != null) {
                record.append(CHECKSUM_ALGORITHM)
                        .append(checksumAlgorithm.name()).append('\n');
            }
            if (checksumType != null) {
                record.append(CHECKSUM_TYPE).append(checksumType)
                        .append('\n');
            }
            return record.toString().getBytes(StandardCharsets.UTF_8);
        }

        /**
         * The record of a stub, private and of no checksum where the
         * payload says nothing: one written before uploads kept a record.
         */
        static UploadRecord decode(BlobMetadata stub, byte[] payload) {
            var acl = ObjectCannedACL.PRIVATE;
            String key = null;
            FlexChecksum checksumAlgorithm = null;
            ChecksumType checksumType = null;
            for (String line : Splitter.on('\n').split(
                    new String(payload, StandardCharsets.UTF_8))) {
                if (line.startsWith(KEY)) {
                    try {
                        key = new String(Base64.getDecoder().decode(
                                line.substring(KEY.length())),
                                StandardCharsets.UTF_8);
                    } catch (IllegalArgumentException iae) {
                        // not a record this store wrote; no key, then
                        key = null;
                    }
                } else if (line.startsWith(ACL)) {
                    acl = ObjectCannedACL.fromValue(
                            line.substring(ACL.length()));
                } else if (line.startsWith(CHECKSUM_ALGORITHM)) {
                    checksumAlgorithm = FlexChecksum.fromAlgorithmName(
                            line.substring(CHECKSUM_ALGORITHM.length()));
                } else if (line.startsWith(CHECKSUM_TYPE)) {
                    checksumType = ChecksumType.fromValue(
                            line.substring(CHECKSUM_TYPE.length()));
                }
            }
            return new UploadRecord(stub, key, acl, checksumAlgorithm,
                    checksumType);
        }
    }

    private static <T> @Nullable T firstNonNull(@Nullable T first,
            @Nullable T second) {
        return first != null ? first : second;
    }

    /**
     * Whether an upload ID is spelled as initiateMultipartUpload spells one.
     * The names of an upload's records run the ID and the key together, so
     * the upload U of the key "a-b" would answer to the ID "U-a" and the
     * key "b" as well: only the ID's fixed form says where it ends.
     */
    private static boolean isUploadId(String uploadId) {
        try {
            return UUID.fromString(uploadId).toString().equals(uploadId);
        } catch (IllegalArgumentException iae) {
            return false;
        }
    }

    /** Whether the upload is open: its stub is there. */
    private boolean isOpenUpload(MultipartUpload mpu) {
        return isUploadId(mpu.id()) && Files.exists(resolveBlobPath(
                requireContainerPath(mpu.containerName()),
                multipartStubName(mpu.id(), mpu.blobName())));
    }

    /**
     * The record of an open upload.  An upload ID names the key it was
     * created for, and so does its stub: one paired with another key, like
     * one never issued or since completed or aborted, is no upload.
     */
    private UploadRecord openUpload(MultipartUpload mpu) {
        if (!isUploadId(mpu.id())) {
            throw S3Exceptions.noSuchUpload(mpu.id());
        }
        // The domain metadata rather than a HEAD response, which has no
        // field for the KMS context the upload may have named.
        String stubName = multipartStubName(mpu.id(), mpu.blobName());
        var stub = getBlobInternal(mpu.containerName(), stubName,
                GetObjectRequest.builder()
                        .bucket(mpu.containerName())
                        .key(stubName)
                        .build(),
                /*openStream=*/ true);
        if (stub == null) {
            throw S3Exceptions.noSuchUpload(mpu.id());
        }
        byte[] payload;
        try (InputStream is = stub.getPayload()) {
            payload = is == null ? new byte[0] : is.readAllBytes();
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        return UploadRecord.decode(stub.getMetadata(), payload);
    }

    /** The encryption an upload was created under, kept on its stub. */
    @Nullable
    private Encryption uploadEncryption(UploadRecord upload) {
        return supportsServerSideEncryption() ?
                upload.stub().encryption() : null;
    }

    @Override
    public final @Nullable FlexChecksum multipartChecksumAlgorithm(
            MultipartUpload mpu) {
        return isOpenUpload(mpu) ? openUpload(mpu).checksumAlgorithm() : null;
    }

    @Override
    public final @Nullable ChecksumType multipartChecksumType(
            MultipartUpload mpu) {
        return isOpenUpload(mpu) ? openUpload(mpu).checksumType() : null;
    }

    @Override
    public final AbortMultipartUploadResponse abortMultipartUpload(
            MultipartUpload mpu, AbortMultipartUploadRequest request) {
        // The stub goes first.  A part racing the abort either lands before
        // the parts are listed below, and is removed with them, or finds
        // the stub gone once it has landed and removes itself; see publish.
        // Not under the lock a part takes: a completion holds that one for
        // as long as it runs, and a wrapper may abort from inside it.
        if (!isOpenUpload(mpu)) {
            throw S3Exceptions.noSuchUpload(mpu.id());
        }
        removeBlobInternal(mpu.containerName(),
                multipartStubName(mpu.id(), mpu.blobName()));
        for (var part : uploadedParts(mpu)) {
            removeBlobInternal(mpu.containerName(), multipartPartName(mpu.id(), mpu.blobName(), part.partNumber()));
        }
        return SdkResponses.aborted();
    }

    @Override
    public final CompleteMultipartUploadResponse completeMultipartUpload(
            MultipartUpload mpu, CompleteMultipartUploadRequest request) {
        // The write under the upload's key happens here, so refuse the key
        // here, as putBlob does, and before anything is published.
        checkNotReserved(mpu.blobName());
        var upload = openUpload(mpu);
        // A condition already failed refuses the completion before the
        // parts are read and assembled; putBlob judges it again as the
        // object is published, against whatever was written in between.
        if (request.ifMatch() != null || request.ifNoneMatch() != null) {
            checkWriteConditions(mpu.containerName(), mpu.blobName(),
                    request.ifMatch(), request.ifNoneMatch());
        }
        List<CompletedPart> parts = request.multipartUpload() == null ?
                List.of() : request.multipartUpload().parts();
        var partNames = ImmutableList.<String>builder();
        long contentLength = 0;
        var md5Hasher = MD5.newDigest();

        for (var part : parts) {
            var partName = multipartPartName(mpu.id(), mpu.blobName(),
                    part.partNumber());
            var meta = blobMetadataIfPresent(mpu.containerName(), partName);
            if (meta == null) {
                // S3 returns InvalidPart (400) when the manifest references
                // a part that was never uploaded.
                throw S3Exceptions.invalidPart(part.partNumber());
            }
            contentLength += requireNonNull(meta.contentLength());
            partNames.add(partName);
            // A part stored without attributes reports an ETag derived from
            // its file, which is no MD5 to fold in; the object assembled
            // from it will report one of its own the same way.
            if (meta.eTag() != null && !meta.eTag().contains("-")) {
                var eTag = meta.eTag();
                if (eTag.startsWith("\"") && eTag.endsWith("\"") &&
                       eTag.length() >= 2) {
                    eTag = eTag.substring(1, eTag.length() - 1);
                }
                md5Hasher.update(HexFormat.of().parseHex(eTag));
            }
        }
        var mpuETag = "\"" + HexFormat.of().formatHex(md5Hasher.digest()) +
                "-" + parts.size() + "\"";
        var blobBuilder = Blob.builder(mpu.blobName())
                .payload(new MultiBlobInputStream(this, mpu.containerName(),
                        partNames.build()))
                .contentLength(contentLength)
                .eTag(mpuETag);
        // The object takes what the upload was created with, which its
        // stub has kept since: the carrier of a later request names only
        // the bucket and key.  What a carrier does state prevails -- the
        // metadata it adds most of all, such as a checksum the caller
        // computed of the parts -- and states the same as the record when
        // it is the upload initiateMultipartUpload answered.
        var mpuRequest = mpu.request();
        var recorded = upload.stub();
        var recordedContent = recorded.contentMetadata();
        var userMetadata = new LinkedHashMap<>(recorded.userMetadata());
        userMetadata.putAll(mpuRequest.metadata());
        blobBuilder.userMetadata(userMetadata);
        blobBuilder.cacheControl(firstNonNull(
                mpuRequest.cacheControl(), recordedContent.cacheControl()));
        blobBuilder.contentDisposition(firstNonNull(
                mpuRequest.contentDisposition(),
                recordedContent.contentDisposition()));
        blobBuilder.contentEncoding(firstNonNull(
                mpuRequest.contentEncoding(),
                recordedContent.contentEncoding()));
        blobBuilder.contentLanguage(firstNonNull(
                mpuRequest.contentLanguage(),
                recordedContent.contentLanguage()));
        // intentionally not copying MD5
        blobBuilder.contentType(firstNonNull(mpuRequest.contentType(),
                recordedContent.contentType()));
        blobBuilder.expires(firstNonNull(mpuRequest.expires(),
                recordedContent.expires()));
        blobBuilder.storageClass(mpuRequest.storageClass() != null ?
                mpuRequest.storageClass() : recorded.storageClass());
        // The assembled object rests under what the upload was created
        // under, which the stub has carried since.  The completion must
        // present the create-time customer key again, as every part did.
        var encryption = uploadEncryption(upload);
        enforceUploadCustomerKey(encryption, request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        blobBuilder.encryption(encryption);

        // Publishing the assembled object is the write the condition applies
        // to, so hand it to putBlob rather than checking it beforehand.  A
        // refused completion throws from here, leaving the parts in place for
        // the client to retry or abort.  Only If-None-Match: the caller
        // resolves If-Match, which needs a compare-and-swap this store has
        // no way to perform.

        // Name the part files so the assembly is a kernel copy rather than a
        // read of every byte back through this process.  The payload built
        // above stays on the blob as the fallback for a store whose parts are
        // not files of its own.
        var containerPath = requireContainerPath(mpu.containerName());
        var partPaths = ImmutableList.<Path>builder();
        for (var part : parts) {
            partPaths.add(resolveBlobPath(containerPath, multipartPartName(
                    mpu.id(), mpu.blobName(), part.partNumber())));
        }
        // The upload's access goes on with the object, as for any other
        // write.  Set by key afterwards it would land on whatever another
        // write had published there since.
        var result = putBlob(mpu.containerName(), blobBuilder.build(),
                mpuRequest.acl() != null ? mpuRequest.acl() : upload.acl(),
                request.ifMatch(), request.ifNoneMatch(), partPaths.build(),
                /*partOf=*/ null);

        // Remove every uploaded part, not just the ones referenced by the
        // manifest, so parts excluded from the final object do not leak.
        for (var part : uploadedParts(mpu)) {
            removeBlobInternal(mpu.containerName(), multipartPartName(mpu.id(), mpu.blobName(), part.partNumber()));
        }
        removeBlobInternal(mpu.containerName(),
                multipartStubName(mpu.id(), mpu.blobName()));

        return CompleteMultipartUploadResponse.builder()
                .eTag(result.eTag())
                .versionId(result.reportedVersionId())
                .serverSideEncryption(encryption == null ? null :
                        encryption.algorithm())
                .ssekmsKeyId(encryption == null ? null : encryption.kmsKeyId())
                .bucketKeyEnabled(encryption == null ? null :
                        encryption.bucketKeyEnabled())
                .build();
    }

    @Override
    public final UploadPartResponse uploadMultipartPart(MultipartUpload mpu, UploadPartRequest request, InputStream is) {
        // Judge the part's key against the upload's before taking the
        // bytes, the way the create-time request was judged; and refuse an
        // upload that is not open before taking them at all.  publish judges
        // that again as the part lands, against a completion or an abort
        // that ends the upload in between.
        var upload = openUpload(mpu);
        var encryption = uploadEncryption(upload);
        enforceUploadCustomerKey(encryption, request.sseCustomerAlgorithm(),
                request.sseCustomerKey(), request.sseCustomerKeyMD5());
        var partName = multipartPartName(mpu.id(), mpu.blobName(), request.partNumber());
        // The part's checksum under the upload's algorithm, which ListParts
        // reports as S3 does, rides on the part as user metadata.  One sent
        // as a header is known now; one sent as a trailer once the part has
        // been read, and is attached to it then.
        FlexChecksum algorithm = upload.checksumAlgorithm();
        String headerChecksum = algorithm == null ? null :
                algorithm.value(request);
        // The part rests under the upload's encryption as the stub and the
        // assembled object do.  Its name can be read like any other key, and
        // a read is judged against the customer key the blob records; under
        // a customer key that also keeps its ETag, which ListParts shows and
        // the assembled object's ETag digests, from being the MD5 of its
        // data.
        var blob = Blob.builder(partName)
                .payload(is)
                .contentLength(requireNonNull(request.contentLength()))
                .contentMD5(SdkRequests.contentMD5(request))
                .encryption(encryption)
                .userMetadata(headerChecksum == null ? Map.of() :
                        Map.of(requireNonNull(algorithm).metadataKey(),
                                headerChecksum))
                .build();
        var partETag = putBlob(mpu.containerName(), blob,
                ObjectCannedACL.PRIVATE, /*ifMatch=*/ null,
                /*ifNoneMatch=*/ null, /*parts=*/ null, mpu)
                .eTag();
        if (headerChecksum == null && algorithm != null &&
                is instanceof TrailingChecksum trailing &&
                trailing.trailingAlgorithm() == algorithm) {
            String value = trailing.trailingValue();
            if (value != null) {
                labelPart(mpu.containerName(), partName, partETag,
                        algorithm.metadataKey(), value);
            }
        }
        if (encryption == null) {
            return SdkResponses.uploadedPart(partETag);
        }
        return UploadPartResponse.builder()
                .eTag(partETag)
                .serverSideEncryption(encryption.algorithm())
                .ssekmsKeyId(encryption.kmsKeyId())
                .bucketKeyEnabled(encryption.bucketKeyEnabled())
                .sseCustomerAlgorithm(encryption.customerAlgorithm())
                .sseCustomerKeyMD5(encryption.customerKeyMD5())
                .build();
    }

    @Override
    public final List<Part> listMultipartUpload(MultipartUpload mpu) {
        if (!isOpenUpload(mpu)) {
            throw S3Exceptions.noSuchUpload(mpu.id());
        }
        return withPartChecksums(mpu, openUpload(mpu), uploadedParts(mpu));
    }

    /**
     * A page of the parts, each with its checksum, and the algorithm and
     * type the upload was created with, as S3 lists them.
     */
    @Override
    public final ListPartsResponse listParts(MultipartUpload mpu,
            ListPartsRequest request) {
        if (!isOpenUpload(mpu)) {
            throw S3Exceptions.noSuchUpload(mpu.id());
        }
        var upload = openUpload(mpu);
        var page = UploadListings.partsPage(
                withPartChecksums(mpu, upload, uploadedParts(mpu)), request)
                .toBuilder();
        FlexChecksum algorithm = upload.checksumAlgorithm();
        if (algorithm != null) {
            page.checksumAlgorithm(algorithm.name())
                    .checksumType(upload.checksumType());
        }
        return page.build();
    }

    /**
     * The parts with the checksum each was uploaded with under the
     * upload's algorithm, which rides on the part as user metadata.  An
     * upload created with none lists none, as on S3.
     */
    private List<Part> withPartChecksums(MultipartUpload mpu,
            UploadRecord upload, List<Part> parts) {
        FlexChecksum algorithm = upload.checksumAlgorithm();
        if (algorithm == null) {
            return parts;
        }
        var containerPath = requireContainerPath(mpu.containerName());
        String attribute = XATTR_USER_METADATA_PREFIX + algorithm.metadataKey();
        var result = new ArrayList<Part>(parts.size());
        for (Part part : parts) {
            String value = null;
            var view = getXattrView(resolveBlobPath(containerPath,
                    multipartPartName(mpu.id(), mpu.blobName(),
                            part.partNumber())));
            if (view != null) {
                try {
                    value = readStringAttributeIfPresent(view,
                            Set.copyOf(view.list()), attribute);
                } catch (IOException | UnsupportedOperationException e) {
                    // a part replaced or removed meanwhile, or a filesystem
                    // that keeps no attributes: no checksum to list
                    logger.debug("no checksum for part {}: {}",
                            part.partNumber(), e.toString());
                }
            }
            result.add(value == null ? part :
                    algorithm.setOn(part.toBuilder(), value).build());
        }
        return result;
    }

    /**
     * Attach a part's checksum that arrived after it, as an aws-chunked
     * trailer, to the part just written, unless another upload of the part
     * has replaced it since: the ETag tells them apart, and publishing a
     * part holds versionLock, as every write does.
     */
    private void labelPart(String container, String partName, String eTag,
            String metadataKey, String value) {
        versionLock.lock();
        try {
            var current = blobMetadataIfPresent(container, partName);
            if (current == null || current.eTag() == null ||
                    !maybeQuoteETag(eTag).equals(
                            maybeQuoteETag(current.eTag()))) {
                return;
            }
            var view = getXattrView(resolveBlobPath(
                    requireContainerPath(container), partName));
            if (view == null) {
                return;
            }
            try {
                writeStringAttributeIfPresent(view,
                        XATTR_USER_METADATA_PREFIX + metadataKey, value);
            } catch (IOException | UnsupportedOperationException e) {
                logger.debug("cannot record the checksum of {}: {}",
                        partName, e.toString());
            }
        } finally {
            versionLock.unlock();
        }
    }

    /** The parts an upload has, open or not. */
    private List<Part> uploadedParts(MultipartUpload mpu) {
        var parts = ImmutableList.<Part>builder();
        var partPrefix = multipartPrefix(mpu.id(), mpu.blobName());
        var options = ListObjectsV2Request.builder()
                .bucket(mpu.containerName())
                .prefix(partPrefix).build();
        while (true) {
            var pageSet = list(options, /*includeMultipart=*/ true);
            for (var sm : pageSet.contents()) {
                if (sm.key().endsWith("-stub")) {
                    continue;
                }
                int partNumber;
                try {
                    partNumber = Integer.parseInt(sm.key().substring(partPrefix.length()));
                } catch (NumberFormatException nfe) {
                    logger.warn("ignoring multipart entry with non-numeric suffix: {}", sm.key());
                    continue;
                }
                long partSize = requireNonNull(sm.size());
                parts.add(SdkResponses.part(partNumber, partSize,
                        sm.eTag(), sm.lastModified()));
            }
            if (pageSet.contents().isEmpty() ||
                    pageSet.nextContinuationToken() == null) {
                break;
            }
            options = options.toBuilder()
                    .continuationToken(pageSet.nextContinuationToken())
                    .build();
        }
        // the listing above is ordered by key, which puts part 10 ahead of
        // part 2
        return ImmutableList.sortedCopyOf(
                Comparator.comparingInt(Part::partNumber), parts.build());
    }

    @Override
    public final boolean readsMultipartParts() {
        return true;
    }

    @Override
    public final ResponseInputStream<GetObjectResponse> getMultipartPart(
            MultipartUpload mpu, int partNumber) {
        return getBlob(mpu.containerName(), multipartPartName(mpu.id(),
                mpu.blobName(), partNumber));
    }

    @Override
    public final List<software.amazon.awssdk.services.s3.model.MultipartUpload>
            listMultipartUploads(String container) {
        var mpus = ImmutableList.<software.amazon.awssdk.services.s3
                .model.MultipartUpload>builder();
        // An upload is its stub; its parts lie beside it under the same
        // prefix, and listing every one of them held an entry per part in
        // the bucket, on a request a public-read bucket answers unsigned.
        // Only the stubs are kept, and a part's attributes are not read.
        var stubs = new TreeMap<String, S3Object>();
        walk(ListObjectsV2Request.builder()
                .bucket(container)
                .prefix(MULTIPART_DIR + "/").build(),
                /*includeMultipart=*/ true, new ListSink() {
                    @Override
                    public boolean wants(String name) {
                        return name.endsWith("-stub");
                    }

                    @Override
                    public void add(ListEntry entry) {
                        var object = entry.object();
                        if (object != null && wants(object.key())) {
                            stubs.putIfAbsent(object.key(), object);
                        }
                    }
                });
        for (S3Object sm : stubs.values()) {
            // A name this store did not write -- one left in the
            // container by hand, or by a client back when the namespace
            // was writable -- must not decide whether the bucket's real
            // uploads can be listed at all, which is what letting the
            // arithmetic below run off the end of it did.
            int start = MULTIPART_DIR.length() + 1;
            if (sm.key().length() <= start + UUID_STRING_LENGTH) {
                logger.warn("ignoring multipart stub too short to name an" +
                        " upload: {}", sm.key());
                continue;
            }
            var uploadId = sm.key().substring(start,
                    start + UUID_STRING_LENGTH);
            String blobName;
            if (sm.key().charAt(start + UUID_STRING_LENGTH) ==
                    MULTIPART_DIGEST_SEPARATOR) {
                // named by a digest of its key, which the stub records
                blobName = recordedUploadKey(container, sm.key());
                if (blobName == null) {
                    logger.warn("ignoring multipart stub that records no" +
                            " key: {}", sm.key());
                    continue;
                }
            } else {
                blobName = sm.key().substring(
                        start + UUID_STRING_LENGTH + 1);
                int index = blobName.lastIndexOf('-');
                if (index < 0) {
                    logger.warn("ignoring multipart stub without a blob" +
                            " name: {}", sm.key());
                    continue;
                }
                blobName = blobName.substring(0, index);
            }

            // The stub is written when the upload is created and never
            // again, so its time is the upload's.
            mpus.add(SdkResponses.upload(blobName, uploadId,
                    sm.lastModified()));
        }

        return mpus.build();
    }

    /** The key a stub records, null if it has gone or records none. */
    @Nullable
    private String recordedUploadKey(String container, String stubName) {
        var stub = getBlobInternal(container, stubName,
                GetObjectRequest.builder().bucket(container).key(stubName)
                        .build(),
                /*openStream=*/ true);
        if (stub == null) {
            return null;
        }
        try (InputStream is = stub.getPayload()) {
            return UploadRecord.decode(stub.getMetadata(),
                    is == null ? new byte[0] : is.readAllBytes()).key();
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
    }

    @Override
    public final long getMinimumMultipartPartSize() {
        return 1;
    }

   /**
    * Read the String representation of a filesystem attribute, or return null
    * if not present.
    */
    @Nullable
    private static String readStringAttributeIfPresent(
            UserDefinedFileAttributeView view, Set<String> attr, String name)
            throws IOException {
        if (!attr.contains(name)) {
            return null;
        }
        return new String(readAttribute(view, name), StandardCharsets.UTF_8);
    }

    /**
     * An attribute that was listed and then could not be read.  The list
     * and the read each resolve the path anew, and a write publishes by
     * renaming a new file over the key, so a write landing between the two
     * leaves the names of the old file being read from the new one.
     */
    private static final class AttributesChangedException
            extends IOException {
        private static final long serialVersionUID = 1L;

        AttributesChangedException(String name, @Nullable Throwable cause) {
            super("attribute " + name + " changed while it was read", cause);
        }
    }

    /** Reads an attribute that the file was just seen to carry. */
    private static byte[] readAttribute(UserDefinedFileAttributeView view,
            String name) throws IOException {
        try {
            ByteBuffer buf = ByteBuffer.allocate(view.size(name));
            view.read(name, buf);
            if (buf.hasRemaining()) {
                // the new file's value is shorter than the old one's
                throw new AttributesChangedException(name, null);
            }
            return buf.array();
        } catch (NoSuchFileException nsfe) {
            // the file itself is gone, which callers answer for already
            throw nsfe;
        } catch (IOException | IllegalArgumentException |
                BufferOverflowException e) {
            // The in-memory filesystem reports a missing attribute as an
            // IllegalArgumentException, which the frontend answered 400,
            // and one grown since its size was asked for by overflowing.
            throw new AttributesChangedException(name, e);
        }
    }

    /**
     * Reads the stored ETag for an object from its XATTR_CONTENT_MD5 xattr, or
     * null when the object carries no such xattr (e.g. an implicit directory).
     * A 16-byte value is the MD5 of a single-part object; anything else is a
     * multipart ETag stored verbatim.
     */
    @Nullable
    private static String readETagXattr(XattrState xattrs) throws IOException {
        var view = xattrs.view();
        if (view == null || !xattrs.attributes().contains(XATTR_CONTENT_MD5)) {
            return null;
        }
        var etagBytes = readAttribute(view, XATTR_CONTENT_MD5);
        if (etagBytes.length == 16) {
            // regular object
            return HashCode.fromBytes(etagBytes).toString();
        }
        // multi-part object
        return new String(etagBytes, StandardCharsets.US_ASCII);
    }

    /**
     * Parses a storage-class name previously written to {@link
     * #XATTR_STORAGE_TIER}, tolerating values that are not valid {@link
     * StorageClass} constants -- such as the jclouds {@code Tier} names
     * {@code INFREQUENT} and {@code ARCHIVE} written by older S3Proxy
     * versions -- by falling back to {@link StorageClass#STANDARD}.
     */
    private static StorageClass parseStorageClass(String value) {
        try {
            return StorageClass.valueOf(value);
        } catch (IllegalArgumentException iae) {
            logger.debug("ignoring unrecognized {} value: {}",
                    XATTR_STORAGE_TIER, value);
            return StorageClass.STANDARD;
        }
    }

    /** Write the String representation of a filesystem attribute. */
    private static void writeStringAttributeIfPresent(
            UserDefinedFileAttributeView view, String name,
            @Nullable String value)
            throws IOException {
        if (value != null) {
            view.write(name, ByteBuffer.wrap(value.getBytes(StandardCharsets.UTF_8)));
        }
    }

    /**
     * Writes the attribute, or removes any existing one when the value is
     * null -- for fields where an absent value must not leave the old one
     * behind.
     */
    private static void writeOrDeleteAttribute(
            UserDefinedFileAttributeView view, String name,
            @Nullable String value) throws IOException {
        if (value != null) {
            writeStringAttributeIfPresent(view, name, value);
        } else if (view.list().contains(name)) {
            view.delete(name);
        }
    }

    private static final class MultiBlobInputStream extends InputStream {
        private final BlobStore blobStore;
        private final String container;
        private final Iterator<String> metas;
        @Nullable private InputStream current;

        MultiBlobInputStream(BlobStore blobStore, String container,
                List<String> metas) {
            this.blobStore = blobStore;
            this.container = container;
            this.metas = metas.iterator();
        }

        @Override
        public int read() throws IOException {
            while (true) {
                if (current == null) {
                    if (!metas.hasNext()) {
                        return -1;
                    }
                    current = openPartStream(metas.next());
                }
                int result = current.read();
                if (result == -1) {
                    current.close();
                    current = null;
                    continue;
                }
                return result & 0x000000FF;
            }
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            // Per InputStream's contract, return 0 for a zero-length read
            // regardless of whether EOF has been reached.
            if (len == 0) {
                return 0;
            }
            while (true) {
                if (current == null) {
                    if (!metas.hasNext()) {
                        return -1;
                    }
                    current = openPartStream(metas.next());
                }
                int result = current.read(b, off, len);
                if (result == -1) {
                    current.close();
                    current = null;
                    continue;
                }
                return result;
            }
        }

        private InputStream openPartStream(String name) throws IOException {
            try {
                return blobStore.getBlob(container, name);
            } catch (NoSuchKeyException nske) {
                throw new IOException("Part disappeared: " +
                        container + "/" + name, nske);
            }
        }

        @Override
        public void close() throws IOException {
            if (current != null) {
                current.close();
                current = null;
            }
        }
    }

    private static S3Exception returnResponseException(int code) {
        return S3Exceptions.fromStatusCode(code);
    }

    // A failed conditional read: 304 or 412 carrying the ETag the response
    // must echo per RFC 7232, once the read has been judged against the
    // customer key of the object that ETag describes.
    private static S3Exception conditionFailed(int code,
            @Nullable String eTag, @Nullable Encryption encryption,
            GetObjectRequest read) {
        enforceCustomerKey(encryption, read);
        return S3Exceptions.fromStatusCode(code, eTag, Map.of(),
                /*cause=*/ null);
    }

    /**
     * Judges a read this store is about to refuse -- on a condition, on a
     * range -- against the customer key the object rests under.  A read
     * that is answered the frontend judges, from the object returned, since
     * only it can tell a caller's read from its own bookkeeping.  A read
     * that is refused returns no object to judge from, and the refusal
     * says of the object what the key was to keep: so it is judged here,
     * as copyBlob judges its source ahead of the source's conditions, and
     * a read without the key is told only that.
     */
    private static void enforceCustomerKey(@Nullable Encryption encryption,
            GetObjectRequest read) {
        CustomerKeys.enforce(encryption == null ? null :
                        encryption.customerKeyMD5(),
                read.sseCustomerAlgorithm(), read.sseCustomerKey(),
                read.sseCustomerKeyMD5());
    }

    private static String maybeQuoteETag(String eTag) {
        if (!eTag.startsWith("\"") && !eTag.endsWith("\"")) {
            eTag = "\"" + eTag + "\"";
        }
        return eTag;
    }

    /**
     * AbstractNio2BlobStore implicitly creates directories when creating a key /a/b/c.
     * When removing /a/b/c, it must clean up /a and /a/b, unless a client explicitly created a subdirectory which has file attributes.
     * The caller holds versionLock: /a/b is also where the key a/b is stored,
     * and published between the look and the delete it is the object that
     * would be deleted.
     */
    private static void removeEmptyParentDirectories(Path containerPath, @Nullable Path path) throws IOException {
        logger.debug("removing empty parents: {}", path);
        while (path != null && !path.equals(containerPath)) {
            // Only a directory is a parent to clean up.  Anything else here
            // is an object -- the "key" of a write to "key/name" that failed
            // -- and where the filesystem keeps no attributes, or the file
            // was not written through this store, no ETag marks it as one.
            // A parent that is gone is passed over, as the delete below
            // would pass over it.
            if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS) &&
                    !Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) {
                break;
            }
            if (safeGetXattrs(path).attributes().contains(XATTR_CONTENT_MD5)) {
                break;
            }
            try {
                logger.debug("deleting: {}", path);
                Files.deleteIfExists(path);
            } catch (DirectoryNotEmptyException dnee) {
                break;
            } catch (IOException ioe) {
                // An SFTP server reports the non-empty directory as a
                // generic failure (SSH_FX_DIR_NOT_EMPTY) that the provider
                // does not map to DirectoryNotEmptyException.  A directory
                // that is still there is where the cleanup ends.
                if (Files.isDirectory(path)) {
                    logger.debug("leaving directory {}", path, ioe);
                    break;
                }
                // Another delete's cleanup already removed this parent.
                if (!vanished(ioe, path)) {
                    throw ioe;
                }
            }
            path = path.getParent();
        }
    }

    /**
     * What a write request's encryption fields come to rest as, or null
     * where this store does not encrypt -- there the frontend has refused
     * anything naming them, so the request carries none to record.  A
     * request naming a customer key is vetted here, since this store is
     * the backend that judges it.  A request naming nothing at all rests
     * under the container's default configuration when one has been put,
     * the way S3 applies bucket default encryption.
     */
    @Nullable
    private Encryption requestEncryption(String container,
            @Nullable String algorithm,
            @Nullable String kmsKeyId, @Nullable String kmsContext,
            @Nullable Boolean bucketKeyEnabled,
            @Nullable String customerAlgorithm, @Nullable String customerKey,
            @Nullable String customerKeyMD5) {
        if (!supportsServerSideEncryption()) {
            return null;
        }
        if (supportsBucketEncryption() && algorithm == null &&
                kmsKeyId == null && kmsContext == null &&
                bucketKeyEnabled == null && customerAlgorithm == null &&
                customerKey == null && customerKeyMD5 == null) {
            var containerDefault = readContainerEncryption(
                    requireContainerPath(container));
            if (containerDefault != null) {
                return containerDefault;
            }
        }
        if (customerAlgorithm != null || customerKey != null ||
                customerKeyMD5 != null) {
            if (algorithm != null) {
                throw S3Exceptions.invalidArgument("Server side encryption" +
                        " specified with both SSE-C and SSE-S3 headers.");
            }
            return CustomerKeys.vet(customerAlgorithm, customerKey,
                    customerKeyMD5);
        }
        // Judge the SSE-S3/KMS fields against each other the way S3 does:
        // a KMS key makes sense only under aws:kms, and aws:kms names a
        // key or nothing at all.
        if (Encryption.KMS_ALGORITHM.equals(algorithm)) {
            if (kmsKeyId == null) {
                throw S3Exceptions.invalidArgument("Server side encryption" +
                        " with aws:kms requires" +
                        " x-amz-server-side-encryption-aws-kms-key-id.");
            }
        } else {
            if (algorithm != null &&
                    !Encryption.DEFAULT_ALGORITHM.equals(algorithm)) {
                throw S3Exceptions.invalidArgument("The encryption" +
                        " algorithm specified is not valid.");
            }
            if (kmsKeyId != null || kmsContext != null) {
                throw S3Exceptions.invalidArgument("A KMS key or context" +
                        " requires x-amz-server-side-encryption: aws:kms.");
            }
        }
        return Encryption.forRequest(algorithm, kmsKeyId, kmsContext,
                bucketKeyEnabled);
    }

    /**
     * Judges an upload's later requests -- each part, and the completion
     * -- against the key the upload was created under.  S3 requires the
     * create-time key presented again on every one and answers 400 to
     * anything else.
     */
    private static void enforceUploadCustomerKey(
            @Nullable Encryption uploadEncryption,
            @Nullable String customerAlgorithm, @Nullable String customerKey,
            @Nullable String customerKeyMD5) {
        String storedKeyMD5 = uploadEncryption == null ? null :
                uploadEncryption.customerKeyMD5();
        if (storedKeyMD5 == null) {
            if (customerAlgorithm != null || customerKey != null ||
                    customerKeyMD5 != null) {
                throw S3Exceptions.invalidRequest("The encryption" +
                        " parameters are not applicable to this upload.");
            }
            return;
        }
        if (customerAlgorithm == null && customerKey == null &&
                customerKeyMD5 == null) {
            throw S3Exceptions.invalidRequest("The multipart upload was" +
                    " created using a form of Server Side Encryption.  The" +
                    " correct parameters must be provided.");
        }
        var presented = CustomerKeys.vet(customerAlgorithm, customerKey,
                customerKeyMD5);
        if (!CustomerKeys.matches(storedKeyMD5,
                presented.customerKeyMD5())) {
            throw S3Exceptions.invalidArgument("The provided customer key" +
                    " does not match the key the multipart upload was" +
                    " created with.");
        }
    }

    /**
     * The encryption an object rests under, or null where the store does not
     * encrypt -- there the frontend has already refused every request naming
     * any of it, so reporting one would answer a question nobody asked.  An
     * object written without an algorithm attribute rests under the default,
     * the way S3 encrypts what nobody asked it to.
     */
    @Nullable
    private Encryption readEncryption(
            @Nullable UserDefinedFileAttributeView view,
            Set<String> attributes) throws IOException {
        if (!supportsServerSideEncryption()) {
            return null;
        }
        if (view == null) {
            return Encryption.forRequest(null, null, null, null);
        }
        var customerKeyMD5 = readStringAttributeIfPresent(view, attributes,
                XATTR_SSE_C_KEY_MD5);
        if (customerKeyMD5 != null) {
            var customerAlgorithm = readStringAttributeIfPresent(view,
                    attributes, XATTR_SSE_C_ALGORITHM);
            return Encryption.forCustomerKey(customerAlgorithm == null ?
                    Encryption.DEFAULT_ALGORITHM : customerAlgorithm,
                    customerKeyMD5);
        }
        var bucketKey = readStringAttributeIfPresent(view, attributes,
                XATTR_SSE_BUCKET_KEY);
        var algorithm = readStringAttributeIfPresent(view, attributes,
                XATTR_SSE_ALGORITHM);
        return new Encryption(
                algorithm == null ? Encryption.DEFAULT_ALGORITHM : algorithm,
                readStringAttributeIfPresent(view, attributes,
                        XATTR_SSE_KMS_KEY_ID),
                readStringAttributeIfPresent(view, attributes,
                        XATTR_SSE_KMS_CONTEXT),
                bucketKey == null ? null : Boolean.valueOf(bucketKey),
                /*customerAlgorithm=*/ null, /*customerKeyMD5=*/ null);
    }

    /**
     * Records an object's encryption, writing nothing for the default that
     * an absent algorithm already reads back as.
     */
    private static void writeEncryptionAttr(
            UserDefinedFileAttributeView view, Blob blob) throws IOException {
        var encryption = blob.getMetadata().encryption();
        if (encryption == null || encryption.isDefault()) {
            return;
        }
        writeStringAttributeIfPresent(view, XATTR_SSE_ALGORITHM,
                encryption.algorithm());
        writeStringAttributeIfPresent(view, XATTR_SSE_KMS_KEY_ID,
                encryption.kmsKeyId());
        writeStringAttributeIfPresent(view, XATTR_SSE_KMS_CONTEXT,
                encryption.kmsContext());
        writeStringAttributeIfPresent(view, XATTR_SSE_BUCKET_KEY,
                encryption.bucketKeyEnabled() == null ? null :
                        encryption.bucketKeyEnabled().toString());
        writeStringAttributeIfPresent(view, XATTR_SSE_C_ALGORITHM,
                encryption.customerAlgorithm());
        writeStringAttributeIfPresent(view, XATTR_SSE_C_KEY_MD5,
                encryption.customerKeyMD5());
    }

    // TODO: call in other places
    private static void writeCommonMetadataAttr(UserDefinedFileAttributeView view, Blob blob) throws IOException {
        var metadata = blob.getMetadata().contentMetadata();
        writeStringAttributeIfPresent(view, XATTR_CACHE_CONTROL, metadata.cacheControl());
        writeStringAttributeIfPresent(view, XATTR_CONTENT_DISPOSITION, metadata.contentDisposition());
        writeStringAttributeIfPresent(view, XATTR_CONTENT_ENCODING, metadata.contentEncoding());
        writeStringAttributeIfPresent(view, XATTR_CONTENT_LANGUAGE, metadata.contentLanguage());
        writeStringAttributeIfPresent(view, XATTR_CONTENT_TYPE, metadata.contentType());
        var expires = metadata.expires();
        if (expires != null) {
            var buf = ByteBuffer.allocate(Longs.BYTES).putLong(expires.toEpochMilli());
            buf.flip();
            view.write(XATTR_EXPIRES, buf);
        }
        writeStringAttributeIfPresent(view, XATTR_STORAGE_TIER, blob.getMetadata().storageClass().toString());
        for (var entry : blob.getMetadata().userMetadata().entrySet()) {
            writeStringAttributeIfPresent(view, XATTR_USER_METADATA_PREFIX + entry.getKey(), entry.getValue());
        }
        writeEncryptionAttr(view, blob);
    }

    private record XattrState(@Nullable UserDefinedFileAttributeView view,
            Set<String> attributes) {
        static final XattrState EMPTY = new XattrState(null, NO_ATTRIBUTES);
    }

    /**
     * Whether an I/O failure on path means it was concurrently removed.
     * SFTP sometimes reports a vanished entry as a generic error rather
     * than NoSuchFileException, so settle it with a second look.
     */
    private static boolean vanished(IOException ioe, Path path) {
        return ioe instanceof NoSuchFileException || Files.notExists(path);
    }

    /**
     * Opens a directory stream, or returns null when the directory was
     * concurrently removed or replaced by a file.
     */
    // Both callers take the returned stream into a try-with-resources, which
    // the check cannot see from the factory method that hands it over.
    @Nullable
    @SuppressWarnings("StreamResourceLeak")
    private static DirectoryStream<Path> openDirectoryStreamIfPresent(
            Path path) throws IOException {
        try {
            return Files.newDirectoryStream(path);
        } catch (NoSuchFileException | NotDirectoryException e) {
            return null;
        } catch (IOException ioe) {
            if (Files.notExists(path)) {
                return null;
            }
            throw ioe;
        }
    }

    /**
     * Safely read extended attributes for a path. Returns a view and attribute
     * set, or EMPTY if the filesystem does not support extended attributes
     * (e.g., Docker Desktop bind mounts via VirtioFS, some NFS/NAS mounts).
     */
    private static XattrState safeGetXattrs(Path path) {
        var view = getXattrView(path);
        if (view == null) {
            return XattrState.EMPTY;
        }
        try {
            return new XattrState(view, Set.copyOf(view.list()));
        } catch (IOException | UnsupportedOperationException e) {
            logger.debug("xattrs not supported on {}", path);
            return XattrState.EMPTY;
        }
    }

    private static String relativeName(Path containerPath, Path path) {
        var sep = path.getFileSystem().getSeparator();
        var name = containerPath.relativize(path).toString();
        return sep.equals("/") ? name : name.replace(sep, "/");
    }

    /**
     * The ETag of a file carrying none of ours: one written around S3Proxy,
     * or stored where the filesystem keeps no user attributes (#1210).  It is
     * derived from what the filesystem itself keeps -- size, modification
     * time and identity, which on POSIX is the inode -- so it holds while the
     * file does and changes when S3Proxy replaces it, which renames a new
     * file over the old.  Reading the payload for its MD5 instead would cost
     * a full read on every HEAD and listing.
     *
     * <p>It is shaped as the ETag of an object assembled from one part,
     * because it is no MD5 of the payload and clients check a bare 32-digit
     * ETag against one, while a suffixed one they take as opaque.
     */
    private static String fileETag(BasicFileAttributes attr) {
        var digest = MD5.newDigest();
        digest.update(Longs.toByteArray(attr.size()));
        digest.update(Longs.toByteArray(
                attr.lastModifiedTime().to(TimeUnit.NANOSECONDS)));
        Object fileKey = attr.fileKey();
        if (fileKey != null) {
            digest.update(fileKey.toString().getBytes(StandardCharsets.UTF_8));
        }
        return HexFormat.of().formatHex(digest.digest()) + "-1";
    }

    /**
     * Whether the filesystem holding {@code path} keeps user extended
     * attributes.  The JDK answers from the mount's options where they say,
     * and otherwise by asking the mount point for one, which a filesystem
     * without them refuses as unsupported.
     */
    static boolean supportsUserAttributes(Path path) {
        try {
            return Files.getFileStore(path).supportsFileAttributeView(
                    UserDefinedFileAttributeView.class);
        } catch (IOException ioe) {
            return false;
        }
    }

    /**
     * Decides what a failed write of user attributes means.  Where the
     * filesystem keeps none, the object goes without them as it always has,
     * and the store warned of that when it was built.  Anywhere else the
     * failure is real -- an I/O error, or more than the filesystem holds for
     * one file -- and the writes before it may already have landed, so
     * answering success would report metadata as stored when some or all of
     * it was dropped.  The write fails instead.
     */
    private static void attributeWriteFailed(Path path, Exception e)
            throws IOException {
        if (e instanceof IOException ioe && supportsUserAttributes(path)) {
            throw ioe;
        }
        logger.debug("xattrs not supported on {}", path);
    }

    @Nullable
    private static UserDefinedFileAttributeView getXattrView(Path path) {
        try {
            var view = Files.getFileAttributeView(path,
                    UserDefinedFileAttributeView.class);
            return view == null ? null : new LegacyNamesView(view);
        } catch (UnsupportedOperationException uoe) {
            logger.debug("xattrs not supported on {}", path);
            return null;
        }
    }

    /**
     * A file's user attributes under the names this store gives them,
     * whichever release wrote them.  An attribute is written under its
     * plain name and read from there first, then from the name carrying
     * LEGACY_XATTR_PREFIX; a listing reports both as the plain name, and
     * deleting removes both, so that an attribute taken off a file does
     * not come back as its older copy.
     */
    private record LegacyNamesView(UserDefinedFileAttributeView delegate)
            implements UserDefinedFileAttributeView {
        @Override
        public String name() {
            return delegate.name();
        }

        @Override
        public List<String> list() throws IOException {
            var names = new LinkedHashSet<String>();
            for (String name : delegate.list()) {
                names.add(name.startsWith(LEGACY_XATTR_PREFIX) ?
                        name.substring(LEGACY_XATTR_PREFIX.length()) : name);
            }
            return List.copyOf(names);
        }

        @Override
        public int size(String name) throws IOException {
            try {
                return delegate.size(name);
            } catch (IOException | IllegalArgumentException e) {
                int size = legacy(() -> delegate.size(
                        LEGACY_XATTR_PREFIX + name));
                if (size < 0) {
                    throw e;
                }
                return size;
            }
        }

        @Override
        public int read(String name, ByteBuffer dst) throws IOException {
            try {
                return delegate.read(name, dst);
            } catch (IOException | IllegalArgumentException e) {
                int read = legacy(() -> delegate.read(
                        LEGACY_XATTR_PREFIX + name, dst));
                if (read < 0) {
                    throw e;
                }
                return read;
            }
        }

        @Override
        public int write(String name, ByteBuffer src) throws IOException {
            return delegate.write(name, src);
        }

        @Override
        public void delete(String name) throws IOException {
            IOException failure = null;
            try {
                delegate.delete(name);
            } catch (IOException ioe) {
                failure = ioe;
            }
            try {
                delegate.delete(LEGACY_XATTR_PREFIX + name);
            } catch (IOException ioe) {
                // Neither name was there to remove, or neither could be.
                if (failure != null) {
                    throw failure;
                }
            }
        }

        private interface LegacyRead {
            int read() throws IOException;
        }

        /**
         * Answers from the older name after the plain one failed, or -1
         * where that has nothing either and the first failure stands.  A
         * missing attribute is an IOException on a real filesystem and an
         * IllegalArgumentException on the in-memory one.
         */
        private static int legacy(LegacyRead read) {
            try {
                return read.read();
            } catch (IOException | IllegalArgumentException e) {
                return -1;
            }
        }
    }

    /**
     * Refuse a name that resolves outside the directory it belongs in.  The
     * answer is S3's 400 InvalidArgument, and names neither path: the
     * message reaches the client, and the store's directories are no
     * business of it.  Thrown as an IllegalArgumentException, it reached
     * the client as the servlet container's error page, paths and all.
     */
    private static void checkValidPath(Path container, Path path) {
        if (!path.normalize().startsWith(container)) {
            logger.debug("refusing {}, outside {}", path, container);
            throw S3Exceptions.invalidArgument(
                    "The name leads outside the directory it belongs in.");
        }
    }

    /**
     * Writes a payload into a file, sparsely, and reads it to its end even
     * when the file cannot take all of it, e.g. because the store is full.
     * That is found out in the middle of a body, and failing there closes
     * the connection on a client that is still sending, which then sees a
     * reset instead of the answer.  So what was written is given back at
     * once, the remainder is read and dropped, as all of a body with the
     * wrong digest is, and the failure is reported after it.  A failure to
     * read the payload -- the client gone, a digest that does not match --
     * is reported as it comes.
     *
     * @return the number of bytes left as holes
     */
    private static long writePayload(InputStream is, Path path)
            throws IOException {
        var reads = new ReadFailures(is);
        IOException refused;
        try (var dst = Files.newByteChannel(path, StandardOpenOption.WRITE)) {
            return writeSparse(reads, dst);
        } catch (IOException ioe) {
            if (reads.failed) {
                throw ioe;
            }
            refused = ioe;
        }
        Files.deleteIfExists(path);
        is.transferTo(OutputStream.nullOutputStream());
        throw refused;
    }

    /** A payload that says whether a read of it failed. */
    private static final class ReadFailures extends FilterInputStream {
        private boolean failed;

        ReadFailures(InputStream in) {
            super(in);
        }

        @Override
        public int read() throws IOException {
            try {
                return super.read();
            } catch (IOException | RuntimeException e) {
                failed = true;
                throw e;
            }
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            try {
                return super.read(b, off, len);
            } catch (IOException | RuntimeException e) {
                failed = true;
                throw e;
            }
        }
    }

    /**
     * Joins part files into one, asking the kernel to do the copying.
     * FileChannel.transferTo is copy_file_range on Linux, which btrfs and XFS
     * serve by sharing extents when the destination offset is block aligned --
     * every part but the last is, at the part sizes clients actually use -- and
     * which NFS and SMB can serve on the server rather than over the wire.
     * Where none of that holds the kernel still copies without the bytes
     * crossing into this process.
     *
     * <p>A part written with holes is the exception.  Sharing extents keeps
     * them but the kernel's plain copy writes them out as zeros, and nothing
     * here can tell which it got, so such a part is copied through this
     * process, which skips its zeros again and has little else to copy.
     */
    private static void concatenate(List<Path> parts, Path tmpPath)
            throws IOException {
        try (var dst = FileChannel.open(tmpPath, StandardOpenOption.WRITE)) {
            long position = 0;
            for (var part : parts) {
                try (var src = FileChannel.open(part, StandardOpenOption.READ)) {
                    long size = src.size();
                    long transferred = 0;
                    if (safeGetXattrs(part).attributes()
                            .contains(XATTR_SPARSE)) {
                        writeSparse(Channels.newInputStream(src), dst);
                        transferred = size;
                    }
                    while (transferred < size) {
                        long count = src.transferTo(transferred,
                                size - transferred, dst);
                        if (count <= 0) {
                            // transferTo declines rather than fails on some
                            // filesystems; fall back for the remainder.
                            copyRemainder(src, transferred, dst);
                            transferred = size;
                            break;
                        }
                        transferred += count;
                    }
                    position += size;
                }
            }
            if (dst.size() != position) {
                throw new IOException("assembled " + dst.size() +
                        " bytes from parts totalling " + position);
            }
        }
    }

    /**
     * Writes a stream at the end of a file, seeking over the blocks that hold
     * nothing but zeros rather than writing them.  A filesystem that keeps
     * sparse files allocates nothing for what was skipped, so an object of
     * zeros costs its length in neither disk nor write time; one that does
     * not, Jimfs among them, fills the gap with the zeros it was spared and
     * the file reads the same either way.  Issue #538.
     *
     * @return the number of bytes left as holes
     */
    static long writeSparse(InputStream is, SeekableByteChannel dst)
            throws IOException {
        var buffer = new byte[SPARSE_BUFFER_SIZE];
        long position = dst.position();
        // where the file ends so far: the end of the last bytes written
        long written = position;
        long holes = 0;
        while (true) {
            // Filled to the brim so that every block but the stream's last
            // begins on a block boundary of the file.
            int length = is.readNBytes(buffer, 0, buffer.length);
            if (length == 0) {
                break;
            }
            int offset = 0;
            while (offset < length) {
                // the run of blocks that are, or are not, all zeros
                boolean zeros = isZeros(buffer, offset, length);
                int end = offset;
                do {
                    end = Math.min(end + SPARSE_BLOCK_SIZE, length);
                } while (end < length && isZeros(buffer, end, length) == zeros);
                if (!zeros) {
                    dst.position(position + offset);
                    var run = ByteBuffer.wrap(buffer, offset, end - offset);
                    while (run.hasRemaining()) {
                        dst.write(run);
                    }
                    written = position + end;
                } else {
                    holes += end - offset;
                }
                offset = end;
            }
            position += length;
            if (length < buffer.length) {
                break;
            }
        }
        if (written < position) {
            // The file ends in a hole, which only a write beyond it makes
            // part of the file.
            dst.position(position - 1);
            dst.write(ByteBuffer.wrap(new byte[1]));
        }
        return holes;
    }

    /** Whether the block starting at offset, cut short at limit, is zeros. */
    private static boolean isZeros(byte[] buffer, int offset, int limit) {
        int end = Math.min(offset + SPARSE_BLOCK_SIZE, limit);
        return Arrays.mismatch(buffer, offset, end,
                SPARSE_ZEROS, 0, end - offset) < 0;
    }

    /**
     * Copies the rest of a part through this process.  The stream over the
     * destination is deliberately left open: closing it closes the channel
     * beneath it, which the parts still to come are written to and whose
     * size is checked at the end.  It was closed, so a multipart upload
     * whose join fell back here mid-way failed to complete.
     */
    static void copyRemainder(FileChannel src, long from, FileChannel dst)
            throws IOException {
        var os = Channels.newOutputStream(dst);
        try (var is = Channels.newInputStream(src.position(from))) {
            is.transferTo(os);
        }
    }

    /**
     * Resolve an S3 object key to its filesystem path within a container.
     *
     * <p>The key "/" is special: {@code containerPath.resolve("/")} yields the
     * absolute filesystem root, which {@link #checkValidPath} rejects. Real S3
     * treats "/" as a legitimate, distinct object, so it is redirected to a
     * reserved child ({@link #SLASH_BLOB_NAME}). Because "/" ends in a slash it
     * flows through the existing directory-marker code as an ordinary 0-byte
     * marker, but backed by its own inode -- so DELETE/PUT/ACL of "/" never
     * touch the container directory (which represents the bucket).
     *
     * <p>To keep that reserved namespace private, any other key that would
     * resolve to the slash blob or a descendant of it is rejected with 400,
     * in whatever spelling the filesystem might take for that name.  So is
     * one that would resolve into {@link #TEMPORARY_DIR}: what lies there is
     * a write still being assembled, which is not an object under any key,
     * and the store itself never reaches it through one.
     *
     * <p>A key holding a "." or ".." segment is refused before it is
     * resolved; see {@link #checkNoDotSegment}.  So is one holding a segment
     * longer than a file name can be; see {@link #checkSegmentLength}.
     */
    private Path resolveBlobPath(Path containerPath, String key) {
        var slashBlob = containerPath.resolve(SLASH_BLOB_NAME);
        Path path;
        if (key.equals("/")) {
            checkNoNativeSeparator(key, "key");
            path = slashBlob;
        } else {
            checkNoDotSegment(key);
            checkSegmentLength(containerPath, key);
            path = resolveName(containerPath, key, "key").normalize();
            String name = ReservedNames.fold(key);
            if (path.startsWith(slashBlob) ||
                    name.equals(SLASH_BLOB_NAME) ||
                    name.startsWith(SLASH_BLOB_NAME + "/")) {
                throw S3Exceptions.invalidArgument("The key " +
                        SLASH_BLOB_NAME + " is reserved for the key \"/\".");
            }
            if (path.startsWith(containerPath.resolve(TEMPORARY_DIR)) ||
                    name.equals(TEMPORARY_DIR) ||
                    name.startsWith(TEMPORARY_DIR + "/")) {
                throw S3Exceptions.invalidArgument("The key " +
                        TEMPORARY_DIR + " is reserved for writes in" +
                        " progress.");
            }
        }
        checkValidPath(containerPath, path);
        return path;
    }

    // Versioning.  The current version of a key is the ordinary file at its
    // natural path, carrying its version id in an xattr; every other version
    // and every delete marker is a file under VERSIONS_DIR named
    // "<hash of key>/<sequence>", carrying the key it belongs to in an xattr
    // of its own.  Keeping the current version where it always was is what
    // lets reads, listings, multipart assembly and the ACL paths stay
    // oblivious to versioning; the sidecar keeps a version file from ever
    // colliding with an object whose key happens to look like one.  Each
    // key has a directory of its own there because a read of a key that has
    // no current object looks for that key's versions, before the caller is
    // even authorized, and must not enumerate every other key's to do so.
    //
    // The invariant the rest of this relies on: when the natural path holds
    // the key's object that is the newest version, and when it does not,
    // either the key has no versions at all or the newest one is a delete
    // marker.  The path existing is not enough to tell: the keys below a
    // deleted key make a directory of it, which hasCurrentVersion sees past.

    @Nullable
    private BucketVersioningStatus readContainerStatus(Path containerPath) {
        var xattrs = safeGetXattrs(containerPath);
        var view = xattrs.view();
        if (view == null) {
            return null;
        }
        try {
            var value = readStringAttributeIfPresent(view, xattrs.attributes(),
                    XATTR_VERSIONING);
            return value == null ? null :
                    BucketVersioningStatus.fromValue(value);
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
    }

    /**
     * Whether a row of a version listing comes after the (key, version id)
     * marker in listing order: a later key, or an older version of the
     * same one.  Version ids are minted in sequence and compare as they
     * were minted; the null version carries no place in that sequence and
     * is never judged past a marker by its id.
     */
    private static boolean isPastMarker(VersionRow row, String keyMarker,
            String versionIdMarker) {
        int order = KeyOrder.UTF_8.compare(row.key(), keyMarker);
        if (order != 0) {
            return order > 0;
        }
        return !row.versionId().equals(NULL_VERSION_ID) &&
                !versionIdMarker.equals(NULL_VERSION_ID) &&
                row.versionId().compareTo(versionIdMarker) < 0;
    }

    /**
     * A fresh version id on an enabled container, or the "null" id every
     * write mints while versioning is off or suspended.
     */
    private static String mintVersionId(
            @Nullable BucketVersioningStatus status) {
        return status == BucketVersioningStatus.ENABLED ?
                "v%016d".formatted(VERSION_SEQUENCE.incrementAndGet()) :
                NULL_VERSION_ID;
    }

    /**
     * Refuses a version id this store could never have minted, as S3 does
     * one it never issued: InvalidArgument, whether or not the key or the
     * bucket's versioning exists, where a well-formed id that names nothing
     * is NoSuchVersion to read and already deleted to delete.  Without this,
     * a delete answered any string at all as a version deleted and echoed it
     * in x-amz-version-id, control characters included.  A store that does
     * not version refuses every id but "null" as not implemented instead.
     */
    private void checkVersionId(@Nullable String versionId) {
        if (versionId != null && supportsVersioning() &&
                !versionId.equals(NULL_VERSION_ID) &&
                !MINTED_VERSION_ID.matcher(versionId).matches()) {
            throw S3Exceptions.invalidArgument("Invalid version id specified");
        }
    }

    private static Instant mintTime() {
        return Instant.ofEpochMilli(LAST_MILLIS.updateAndGet(
                last -> Math.max(last + 1, System.currentTimeMillis())));
    }

    private static Path versionsDir(Path containerPath) {
        return containerPath.resolve(VERSIONS_DIR);
    }

    /**
     * Groups a key's versions under one directory without letting the
     * key's own characters -- slashes above all -- shape the layout.
     */
    private static String keyHash(String key) {
        return Hashing.sha256().hashString(key, StandardCharsets.UTF_8)
                .toString().substring(0, 32);
    }

    /** One version of one key, held outside its natural path. */
    private record StoredVersion(Path path, String key, String versionId,
            boolean deleteMarker, Instant lastModified) {
    }

    /** Which file a read of a version resolves to, and the id it carries. */
    private record ResolvedVersion(Path path, String versionId) {
    }

    /**
     * The file a read names, or null when the key holds nothing to read.
     * Throws the way S3 answers a read whose current version is a delete
     * marker (404 naming the marker), one that names a delete marker
     * outright (405), and one that names a version that does not exist.
     */
    @Nullable
    private ResolvedVersion resolveVersion(String container,
            Path containerPath, Path path, String key,
            @Nullable String versionId) {
        if (versionId == null) {
            if (hasCurrentVersion(path, key)) {
                return new ResolvedVersion(path, currentVersionId(path));
            }
            // Only the newest version says whether the key is gone or
            // behind a delete marker, and this is asked before a read is
            // authorized: reading every version of a key written thousands
            // of times was the cost of an anonymous GET answered 403.
            var newest = newestArchivedVersion(containerPath, key);
            if (newest != null && newest.deleteMarker()) {
                throw S3Exceptions.noSuchKeyDeleteMarker(container, key,
                        newest.versionId(),
                        "current version is a delete marker");
            }
            return null;
        }
        if (hasCurrentVersion(path, key) &&
                currentVersionId(path).equals(versionId)) {
            return new ResolvedVersion(path, versionId);
        }
        for (var version : archivedVersions(containerPath, key)) {
            if (version.versionId().equals(versionId)) {
                if (version.deleteMarker()) {
                    // As on S3: a delete marker has no content to read, and
                    // saying so is not the same as saying the key is gone.
                    throw S3Exceptions.fromStatusCode(405, /*eTag=*/ null,
                            Map.of("x-amz-delete-marker", "true",
                                    "x-amz-version-id", version.versionId()),
                            /*cause=*/ null);
                }
                return new ResolvedVersion(version.path(), versionId);
            }
        }
        throw S3Exceptions.noSuchVersion(container, key, versionId,
                "no such version");
    }

    @Nullable
    private static String readVersionId(Path path) {
        var xattrs = safeGetXattrs(path);
        var view = xattrs.view();
        if (view == null) {
            return null;
        }
        try {
            return readStringAttributeIfPresent(view, xattrs.attributes(),
                    XATTR_VERSION_ID);
        } catch (IOException ioe) {
            // The object was deleted between listing its attributes and
            // reading one, so it carries no version any more.
            if (vanished(ioe, path)) {
                return null;
            }
            throw new RuntimeException(ioe);
        }
    }

    /**
     * Whether the natural path of {@code key} holds its current version,
     * which the path's existing does not settle: a directory there is the
     * object of a directory-marker key alone, and to any other key merely
     * where the keys below it live, while that key's own versions are all
     * in the sidecar.  These are getBlobInternal's terms.
     */
    private static boolean hasCurrentVersion(Path path, String key) {
        if (Files.isDirectory(path)) {
            return key.endsWith("/") && safeGetXattrs(path).attributes()
                    .contains(XATTR_CONTENT_MD5);
        }
        return !key.endsWith("/") && Files.exists(path);
    }

    /**
     * Whether other keys leave no room for a file at {@code path}: it is the
     * directory the keys below it live in, or lies below a file, which is
     * another key's object and cannot also be a directory.
     */
    private static boolean isPathTaken(Path containerPath, Path path) {
        if (Files.isDirectory(path)) {
            return true;
        }
        for (var parent = path.getParent();
                parent != null && !parent.equals(containerPath);
                parent = parent.getParent()) {
            if (Files.exists(parent)) {
                return !Files.isDirectory(parent);
            }
        }
        return false;
    }

    /** The version id of the object at its natural path. */
    private static String currentVersionId(Path path) {
        var versionId = readVersionId(path);
        return versionId == null ? NULL_VERSION_ID : versionId;
    }

    /**
     * The versions of {@code key} kept outside its natural path, newest
     * first.  A null key reads every key's, for listVersions.
     */
    private List<StoredVersion> archivedVersions(Path containerPath,
            @Nullable String key) {
        var dir = versionsDir(containerPath);
        var versions = new ArrayList<StoredVersion>();
        try {
            if (key != null) {
                addArchivedVersions(dir.resolve(keyHash(key)), key, versions);
            } else {
                try (var stream = openDirectoryStreamIfPresent(dir)) {
                    if (stream != null) {
                        for (var keyDir : stream) {
                            addArchivedVersions(keyDir, /*key=*/ null,
                                    versions);
                        }
                    }
                } catch (DirectoryIteratorException die) {
                    // The directory vanished mid-iteration: its remaining
                    // entries went with it.
                    var cause = requireNonNull(die.getCause());
                    if (!vanished(cause, dir)) {
                        throw cause;
                    }
                }
            }
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
        // The sequence in the name orders them; it is monotonic where the
        // version id and the timestamp are not.
        versions.sort(Comparator.comparing(
                (StoredVersion version) ->
                        requireNonNull(version.path().getFileName()).toString()).reversed());
        return versions;
    }

    /**
     * The newest version of {@code key} kept outside its natural path, or
     * null.  The sequence a version's file is named by orders them, so the
     * newest is found from the names alone and only its file is read; where
     * that file is gone by then, or belongs to another key sharing the
     * directory's hash, every version of the key is read instead.
     */
    @Nullable
    private StoredVersion newestArchivedVersion(Path containerPath,
            String key) {
        var dir = versionsDir(containerPath).resolve(keyHash(key));
        Path newest = null;
        try (var stream = openDirectoryStreamIfPresent(dir)) {
            if (stream == null) {
                return null;
            }
            for (var path : stream) {
                if (newest == null || requireNonNull(path.getFileName())
                        .toString().compareTo(requireNonNull(
                                newest.getFileName()).toString()) > 0) {
                    newest = path;
                }
            }
        } catch (IOException | DirectoryIteratorException e) {
            newest = null;
        }
        if (newest != null) {
            try {
                var version = storedVersion(newest, key);
                if (version != null) {
                    return version;
                }
            } catch (IOException ioe) {
                if (!vanished(ioe, newest)) {
                    throw new RuntimeException(ioe);
                }
            }
        }
        var versions = archivedVersions(containerPath, key);
        return versions.isEmpty() ? null : versions.get(0);
    }

    /** Adds the versions held in the directory of one key. */
    private static void addArchivedVersions(Path dir, @Nullable String key,
            List<StoredVersion> versions) throws IOException {
        try (var stream = openDirectoryStreamIfPresent(dir)) {
            if (stream == null) {
                return;
            }
            try {
                for (var path : stream) {
                    try {
                        var version = storedVersion(path, key);
                        if (version != null) {
                            versions.add(version);
                        }
                    } catch (IOException ioe) {
                        // A version deleted while being enumerated simply
                        // does not appear.
                        if (vanished(ioe, path)) {
                            continue;
                        }
                        throw ioe;
                    }
                }
            } catch (DirectoryIteratorException die) {
                // The directory vanished mid-iteration: its remaining
                // entries went with it.
                var cause = requireNonNull(die.getCause());
                if (!vanished(cause, dir)) {
                    throw cause;
                }
            }
        }
    }

    /**
     * The version {@code path} holds, or null where it holds none of ours or
     * none for {@code key}.  Throws where the file vanished under it, which
     * the enumeration above settles.
     */
    @Nullable
    private static StoredVersion storedVersion(Path path, @Nullable String key)
            throws IOException {
        var xattrs = safeGetXattrs(path);
        var view = xattrs.view();
        if (view == null) {
            return null;
        }
        var versionKey = readStringAttributeIfPresent(view,
                xattrs.attributes(), XATTR_VERSION_KEY);
        var versionId = readStringAttributeIfPresent(view,
                xattrs.attributes(), XATTR_VERSION_ID);
        if (versionKey == null || versionId == null ||
                (key != null && !versionKey.equals(key))) {
            // Not one of ours, or one whose key the hash only appeared to
            // match.
            return null;
        }
        var attr = Files.readAttributes(path, BasicFileAttributes.class);
        return new StoredVersion(path, versionKey, versionId,
                xattrs.attributes().contains(XATTR_DELETE_MARKER),
                Instant.ofEpochMilli(attr.lastModifiedTime().toMillis()));
    }

    /**
     * Where the next version of {@code key} goes.  Whatever takes a version
     * away again removes its key's directory along with the last of them,
     * since deleteBucket takes anything VERSIONS_DIR still holds for a
     * version that keeps the bucket.
     */
    private static Path newVersionPath(Path containerPath, String key) {
        return versionsDir(containerPath).resolve(keyHash(key)).resolve(
                "%016d".formatted(VERSION_SEQUENCE.incrementAndGet()));
    }

    private static void writeVersionAttributes(Path path, String key,
            String versionId, boolean deleteMarker) throws IOException {
        var view = getXattrView(path);
        if (view == null) {
            throw new IOException("versioning needs user attributes: " + path);
        }
        writeStringAttributeIfPresent(view, XATTR_VERSION_KEY, key);
        writeStringAttributeIfPresent(view, XATTR_VERSION_ID, versionId);
        if (deleteMarker) {
            writeStringAttributeIfPresent(view, XATTR_DELETE_MARKER, "true");
        }
    }

    /**
     * Makes room for a new version of {@code key}: the current version, if
     * any, becomes non-current.  A write minting the "null" id instead
     * replaces whatever null version the key has, since S3 keeps only one.
     *
     * <p>A caller that is {@code replacing} the current version goes on to
     * rename the new one over {@code path}.  For it the current version is
     * given its archived name as a second link and left where it is, so
     * that the key always has something to read: readers do not wait, and
     * moving the file aside first answered them 404 until the new one
     * arrived.  The link is returned for the caller to remove should that
     * rename fail; null says nothing was linked, either because there was
     * nothing to archive or because it was moved.
     */
    @Nullable
    private Path archiveCurrentVersion(Path containerPath, Path path,
            String key, String newVersionId, boolean replacing)
            throws IOException {
        boolean mintingNull = NULL_VERSION_ID.equals(newVersionId);
        if (mintingNull) {
            for (var version : archivedVersions(containerPath, key)) {
                if (NULL_VERSION_ID.equals(version.versionId())) {
                    Files.deleteIfExists(version.path());
                    removeEmptyParentDirectories(containerPath,
                            version.path().getParent());
                }
            }
        }
        if (!Files.exists(path)) {
            return null;
        }
        if (Files.isDirectory(path)) {
            // A directory-marker key's "file" is the directory the keys
            // below it live in, and moving it aside would take them with it.
            // Such a key is not versioned at all, which is also why putBlob
            // gives one no version id.
            return null;
        }
        // Read before the move, which is what makes the file unreadable
        // under its old name.
        var currentId = currentVersionId(path);
        if (mintingNull && NULL_VERSION_ID.equals(currentId)) {
            // The write that follows replaces it where it lies.
            return null;
        }
        var archived = newVersionPath(containerPath, key);
        Files.createDirectories(requireNonNull(archived.getParent()));
        Path linked = null;
        if (replacing) {
            try {
                Files.createLink(archived, path);
                linked = archived;
            } catch (UnsupportedOperationException uoe) {
                // a filesystem without hard links can only move it
            }
        }
        if (linked == null) {
            Files.move(path, archived, StandardCopyOption.ATOMIC_MOVE);
        }
        // A version written before its container was enabled carries no id
        // or key of its own, and could not be found again without them.
        writeVersionAttributes(archived, key, currentId,
                /*deleteMarker=*/ false);
        return linked;
    }

    /**
     * Restores the invariant after the current version is deleted: the
     * newest remaining version moves back to the natural path, unless it is
     * a delete marker, which is current precisely by that path's absence.
     */
    private void promoteNewestVersion(Path containerPath, Path path,
            String key) throws IOException {
        var newest = newestArchivedVersion(containerPath, key);
        if (newest == null || newest.deleteMarker()) {
            return;
        }
        Files.createDirectories(requireNonNull(path.getParent()));
        publish(newest.path(), path, StandardCopyOption.ATOMIC_MOVE);
        removeEmptyParentDirectories(containerPath,
                newest.path().getParent());
    }

    /**
     * Refuse a key holding a "." or ".." path segment.  A filesystem resolves
     * those away, so the key would name some other path than the one it
     * spells: {@code ./} is the container directory itself, which a DELETE
     * would remove as though it were an object, taking the bucket with it;
     * {@code ./.mpus-...} is a multipart part, reached without beginning
     * with the prefix {@link #checkNotReserved} looks for; and {@code a/./b}
     * is the object {@code a/b}, two S3 keys collapsed onto one.  S3 keeps
     * such a key as written and this store cannot, so it says so.
     */
    private static void checkNoDotSegment(String key) {
        String[] segments = key.split("/", -1);
        for (int i = 0; i < segments.length; ++i) {
            String segment = segments[i];
            if (segment.equals(".") || segment.equals("..")) {
                throw S3Exceptions.invalidArgument("The key holds a \"" +
                        segment + "\" path segment, which this filesystem" +
                        " cannot store as a name.");
            }
            // An empty segment resolves away the same way: "a//b" is the
            // file "a/b", two keys on one object, each overwriting and
            // deleting the other.  An empty first segment, a leading slash,
            // makes the path absolute, and that can lead back into the
            // bucket; see resolveName.  The last segment is exempt, being
            // empty for every key that ends in a slash, and the key "/" has
            // a name of its own.
            if (segment.isEmpty() && i != segments.length - 1 &&
                    !key.equals("/")) {
                throw S3Exceptions.invalidArgument("The key holds an empty" +
                        " path segment, a leading or doubled slash, which" +
                        " this filesystem cannot store as a name.");
            }
        }
    }

    /**
     * Refuse a key holding a path segment longer than a file name can be.
     * S3 bounds a key as a whole; a filesystem bounds each name along the
     * path, and reports one that is too long only once it has found every
     * directory above it -- where one of those is missing, the key is just
     * absent.  Left to the filesystem, reading such a key therefore failed
     * under a prefix that holds objects and answered NoSuchKey under one
     * that does not, which told a caller who may not list the bucket which
     * prefixes are in use: the anonymous read of a private bucket answers
     * AccessDenied for an absent key and had no such answer for the failure.
     * No object can have this key, so it is refused before the filesystem is
     * asked, with the same answer whatever the bucket holds -- and a write
     * earns a 400 in place of the 500 it used to.
     *
     * <p>Windows counts a name in UTF-16 code units and every other host in
     * bytes, counted here as UTF-8.
     */
    private void checkSegmentLength(Path containerPath, String key) {
        int limit = maxNameLength();
        boolean bytes = "/".equals(
                containerPath.getFileSystem().getSeparator());
        for (String segment : key.split("/", -1)) {
            int length = bytes ?
                    segment.getBytes(StandardCharsets.UTF_8).length :
                    segment.length();
            if (length > limit) {
                throw S3Exceptions.invalidArgument("The key holds a path" +
                        " segment longer than the " + limit + (bytes ?
                        " bytes" : " characters") + " this filesystem can" +
                        " store as a name.");
            }
        }
    }

    /**
     * Refuse a client key naming the store's private multipart bookkeeping.
     * Writing one lets a client replace a part of an upload it does not own,
     * or leave behind an object that list() hides from the bucket's owner.
     * The store reaches those names through its own internal overloads,
     * which do not call this; nothing arriving as an S3 key gets past it.
     *
     * <p>The key is compared as the filesystem might match it rather than
     * as it is spelled: where names are found in any case,
     * {@code .S3PROXY-TMP/x} is the file {@code .s3proxy-tmp/x}.  See
     * {@link ReservedNames#fold}.
     *
     * <p>Reads are deliberately not refused: CompleteMultipartUpload hashes
     * each part by reading it back through {@link #getBlob}, and there is no
     * separate way in to say so.  A part therefore rests under its upload's
     * encryption, so that a client reading one by name must present the
     * customer key the upload was created with.
     */
    private static void checkNotReserved(String key) {
        checkNoDotSegment(key);
        String name = ReservedNames.fold(key);
        if (name.startsWith(MULTIPART_PREFIX)) {
            throw S3Exceptions.invalidArgument("The key " + MULTIPART_PREFIX +
                    "... is reserved for multipart uploads.");
        }
        if (name.equals(MULTIPART_DIR) ||
                name.startsWith(MULTIPART_DIR + "/")) {
            throw S3Exceptions.invalidArgument("The key " + MULTIPART_DIR +
                    " is reserved for multipart uploads.");
        }
        if (name.equals(VERSIONS_DIR) ||
                name.startsWith(VERSIONS_DIR + "/")) {
            throw S3Exceptions.invalidArgument("The key " + VERSIONS_DIR +
                    " is reserved for object versions.");
        }
        if (name.equals(TEMPORARY_DIR) ||
                name.startsWith(TEMPORARY_DIR + "/")) {
            throw S3Exceptions.invalidArgument("The key " + TEMPORARY_DIR +
                    " is reserved for writes in progress.");
        }
    }

    /**
     * Refuse a key or prefix holding the character this filesystem reads as
     * a path separator, where that character is not "/".
     *
     * <p>Windows reads a backslash as one, so the key {@code back\slash.txt}
     * would resolve to the file slash.txt inside a directory named back.  It
     * would then list under {@code back/slash.txt}, a key its writer never
     * used, and answer for a caller who did write that key -- two S3 keys
     * collapsed onto one object.  No Windows file name can hold a backslash,
     * so there is nowhere to put the key as written: S3 accepts it and this
     * store says plainly that it cannot.  A prefix is refused for the same
     * reason, since matching one would answer with keys that do not begin
     * with it.
     *
     * <p>Where the separator is already "/" -- every filesystem S3Proxy runs
     * on but Windows -- a key holding a backslash is an ordinary name and
     * nothing here touches it.  See issue #282.
     *
     * <p>The separator is the one {@link #nativeSeparator} answers with and
     * not simply the Path's, which is how this side spells a path and need
     * not be how the host keeping the files reads one.  Every other check
     * takes {@code ..\other-bucket\key} for a single name, and a host that
     * reads the backslash as a separator after them resolves it out of the
     * container.  A bucket name is held to the same rule: {@code
     * bucket\..\other} normalizes to a child of the base directory like any
     * bucket, only not the one the caller was authorized for.
     */
    private void checkNoNativeSeparator(String value, String noun) {
        var separator = nativeSeparator();
        if (!"/".equals(separator) && value.contains(separator)) {
            throw S3Exceptions.invalidArgument("The " + noun +
                    " must not contain " + separator +
                    ", which this filesystem reads as a path separator.");
        }
    }

    /**
     * Resolve a client-supplied key or prefix against a container, refusing
     * one this filesystem cannot spell.
     *
     * <p>What it cannot spell is its own business and differs by host:
     * Windows forbids {@code : * ? < > | "} in a name along with a trailing
     * space or dot, and every filesystem forbids a NUL.  S3 takes all of
     * them, so Path.resolve raises InvalidPathException on a request that is
     * perfectly good S3 -- and an unchecked exception leaves the caller a
     * 500, which says the fault is S3Proxy's and invites a retry that can
     * never succeed.  The refusal is the caller's answer instead, in the
     * same 400 a key holding the separator earns.  See issue #818.
     *
     * <p>The NUL is refused here and not left to Path.resolve, since not
     * every filesystem refuses it there: the SFTP filesystem takes any
     * character into a path and sends it to the server, which is the one
     * that cannot store it.  OpenSSH's sftp-server exits on a path holding a
     * NUL, and with it goes the one channel that carries the requests of
     * every client.
     *
     * <p>An absolute name is refused as well, wherever it leads.  Resolving
     * one ignores the container, and where it spells the container's own path
     * the result lies inside it, so {@link #checkValidPath} has nothing to
     * refuse: {@code /bucket/} on the transient store, whose root is "/",
     * was the bucket's own directory, which a DELETE of that key removed, and
     * {@code /bucket/.s3proxy-mpus/...} a part of another client's upload.
     * Windows has more spellings of one than a leading slash, {@code C:/x}
     * and {@code C:x} among them, so the path is asked for its root.
     */
    private Path resolveName(Path containerPath, String value,
            String noun) {
        checkNoNativeSeparator(value, noun);
        if (value.indexOf('\0') != -1) {
            throw S3Exceptions.invalidArgument("The " + noun +
                    " names something this filesystem cannot store: a NUL" +
                    " character.");
        }
        Path name;
        try {
            name = containerPath.getFileSystem().getPath(value);
        } catch (InvalidPathException ipe) {
            throw S3Exceptions.invalidArgument("The " + noun +
                    " names something this filesystem cannot store: " +
                    ipe.getReason() + ".");
        }
        if (name.getRoot() != null) {
            throw S3Exceptions.invalidArgument("The " + noun +
                    " is an absolute path, which this filesystem cannot" +
                    " store as a name.");
        }
        return containerPath.resolve(name);
    }

    /** Resolves a container name relative to root and rejects names that
     *  normalize to a path outside root (e.g. "..", "../foo", "/abs").
     *  A name that normalizes to root itself (e.g. "", ".") is no container
     *  either: root is where the containers are, so that as one of them it
     *  would hold every other's objects under the key "container/key".  A
     *  name holding a NUL is no bucket's, and is answered so before it
     *  becomes a path; see {@link #resolveName}. */
    private Path resolveContainer(String container) {
        if (container.indexOf('\0') != -1) {
            throw S3Exceptions.noSuchBucket(container, "");
        }
        checkNoNativeSeparator(container, "bucket");
        var path = root.resolve(container);
        checkValidPath(root, path);
        if (path.normalize().equals(root.normalize())) {
            throw S3Exceptions.noSuchBucket(container, "");
        }
        return path;
    }

    /** Resolves a container name and throws NoSuchBucket if the resolved
     *  path is not an existing directory. */
    private Path requireContainerPath(String container) {
        var path = resolveContainer(container);
        if (!Files.isDirectory(path)) {
            throw S3Exceptions.noSuchBucket(container, "");
        }
        return path;
    }

    private static void setBlobAccessHelper(Path path, ObjectCannedACL access) {
        try {
            var permissions = new HashSet<>(Files.getPosixFilePermissions(path));
            if (access == ObjectCannedACL.PRIVATE) {
                permissions.remove(PosixFilePermission.OTHERS_READ);
            } else if (access == ObjectCannedACL.PUBLIC_READ) {
                permissions.add(PosixFilePermission.OTHERS_READ);
            }
            Files.setPosixFilePermissions(path, permissions);
        } catch (UnsupportedOperationException uoe) {
            // Windows/SMB/other non-POSIX: ignore, cannot set permissions
            return;
        } catch (IOException ioe) {
            throw new RuntimeException(ioe);
        }
    }
}
