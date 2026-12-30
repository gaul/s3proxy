# S3Proxy

[![Github All Releases](https://img.shields.io/github/downloads/gaul/s3proxy/total.svg)](https://github.com/gaul/s3proxy/releases/)
[![Docker Pulls](https://img.shields.io/docker/pulls/andrewgaul/s3proxy.svg)](https://hub.docker.com/r/andrewgaul/s3proxy/)
[![Maven Central](https://img.shields.io/maven-central/v/org.gaul/s3proxy.svg)](https://search.maven.org/#search%7Cga%7C1%7Ca%3A%22s3proxy%22)

S3Proxy implements the
[S3 API](https://en.wikipedia.org/wiki/Amazon_S3#S3_API_and_competing_services)
and *proxies* requests, enabling several use cases:

* translation from S3 to Google Cloud, Microsoft Azure, OpenStack Swift, and SFTP
* testing without Amazon by using the local filesystem
* extension via middlewares
* embedding into Java applications

## Usage with Docker

[Docker Hub](https://hub.docker.com/r/andrewgaul/s3proxy/) hosts a Docker image.
Configure it with the same properties file as
[without Docker](#usage-without-docker), mounted at
`/etc/s3proxy/s3proxy.properties`:

```
docker run --publish 8080:80 \
    --volume "$PWD/s3proxy.conf:/etc/s3proxy/s3proxy.properties:ro" \
    andrewgaul/s3proxy
```

* The file must set `s3proxy.endpoint` to an address the container listens
  on, e.g., `http://0.0.0.0:80`.
* With a mounted file the image does not read its `S3PROXY_*` and `JCLOUDS_*`
  variables; `LOG_LEVEL` and `S3PROXY_JAVA_OPTS` still apply.
* Without a mounted file the image builds its configuration from the
  environment variables in the [Dockerfile](Dockerfile), which cover only
  some properties.

## Usage with Kubernetes

[Reference manifests](examples/kubernetes/) show how to wire the Docker image
into Kubernetes, including health probes, graceful shutdown, and Secret-based
credentials.  Helm users may prefer the third-party
[s3proxy-chart](https://github.com/comet-ml/s3proxy-chart).

## Usage without Docker

Users can [download releases](https://github.com/gaul/s3proxy/releases)
from GitHub.  Developers can build the project by running `mvn package` which
produces a binary at `target/s3proxy`.  S3Proxy requires Java 21 or newer to
run.

Configure S3Proxy via a properties file.  An example using the local
file system as the storage backend:

```
s3proxy.authorization=aws-v4
s3proxy.identity=local-identity
s3proxy.credential=local-credential
s3proxy.endpoint=http://127.0.0.1:8080
jclouds.provider=filesystem
jclouds.filesystem.basedir=/tmp/s3proxy
```

Clients sign their requests with `s3proxy.identity` and `s3proxy.credential`
as the access key and secret key.  Settings for the storage backend start
with `jclouds.`, a prefix kept from when S3Proxy was built on Apache jclouds.

First create the filesystem basedir:

```
mkdir /tmp/s3proxy
```

Next run S3Proxy.  Linux and macOS users can run the executable jar:

```
chmod +x s3proxy
./s3proxy --properties s3proxy.conf
```

Windows users must explicitly invoke java:

```
java -jar s3proxy --properties s3proxy.conf
```

Finally test by creating a bucket then listing all the buckets:

```
$ curl --aws-sigv4 aws:amz:us-east-1:s3 --user local-identity:local-credential \
    --request PUT http://localhost:8080/testbucket

$ curl --aws-sigv4 aws:amz:us-east-1:s3 --user local-identity:local-credential \
    http://localhost:8080/
<?xml version='1.0' encoding='UTF-8'?><ListAllMyBucketsResult ...><Buckets><Bucket><Name>testbucket</Name>...</Bucket></Buckets></ListAllMyBucketsResult>
```

## Usage with Java

Maven Central hosts S3Proxy artifacts and the wiki has
[instructions on Java use](https://github.com/gaul/s3proxy/wiki/Using-S3Proxy-in-Java-projects).

## Supported storage backends

* aws-s3
* azureblob
* filesystem (on-disk storage)
* google-cloud-storage
* openstack-swift (Keystone v3 only)
* sftp ([SFTP storage](docs/SFTP.md) via Apache MINA SSHD)
* transient (in-memory storage)

See the wiki for [examples of configurations](https://github.com/gaul/s3proxy/wiki/Storage-backend-examples).

## Backend credentials

`jclouds.identity` and `jclouds.credential` name a backend credential, and
`jclouds.session-token` the part of one that expires: an AWS session token, an
Azure shared access signature, a Google OAuth 2.0 access token, or a Keystone
token.  Naming no credentials at all defers to the chain each backend's own
tools read, e.g., environment, profile, and instance role for `aws-s3`.

[docs/Credentials.md](docs/Credentials.md) covers rotating credentials when
embedding S3Proxy, the `azureblob` endpoint, and `s3proxy.azureblob.auth`.

## Backend settings

A few settings change how a backend answers:

| setting | effect |
| --- | --- |
| `s3proxy.aws-s3.conditional-writes=emulated` | emulate conditional writes for an S3-compatible endpoint that does not implement them |
| `s3proxy.azureblob.versioning=true` | turn on S3 versioning, for a storage account whose blob versioning is enabled out of band |
| `s3proxy.azureblob.etag=native` | report Azure's bare ETag, as releases before 4.0.0 did, instead of one that S3 clients accept |
| `s3proxy.google-cloud-storage.etag=native` | report GCS's bare ETag, as releases before 4.3.0 did, instead of the object's MD5 |

## Assigning buckets to backends

One S3Proxy can serve several backends, such as two Azure storage accounts or
a filesystem beside a cloud store.  Give `--properties` once per backend:

```
s3proxy --properties one.conf --properties two.conf
```

The access key a client signs with selects its backend, or, when the files
share credentials, the bucket name does via `s3proxy.bucket-locator`.
[docs/MultipleBackends.md](docs/MultipleBackends.md) has the rules, an
example, and the limits.

## Middlewares

S3Proxy can modify its behavior based on middlewares:

* [bucket aliasing](https://github.com/gaul/s3proxy/wiki/Middleware-alias-blobstore)
* [bucket locator](docs/MultipleBackends.md)
* [bucket prefix scoping](https://github.com/gaul/s3proxy/wiki/Middleware-prefix-blobstore)
* [encryption](https://github.com/gaul/s3proxy/wiki/Middleware-encryption)
* [eventual consistency modeling](https://github.com/gaul/s3proxy/wiki/Middleware---eventual-consistency)
* [large object mocking](https://github.com/gaul/s3proxy/wiki/Middleware-large-object-mocking)
* [latency](https://github.com/gaul/s3proxy/wiki/Middleware-latency)
* [no cache override](https://github.com/gaul/s3proxy/wiki/Middleware-no-cache)
* [read-only](https://github.com/gaul/s3proxy/wiki/Middleware-read-only)
* [regex rename blobs](https://github.com/gaul/s3proxy/wiki/Middleware-regex)
* [sharded backend containers](https://github.com/gaul/s3proxy/wiki/Middleware-sharded-backend)
* [storage class override](https://github.com/gaul/s3proxy/wiki/Middleware-storage-class-override)
* [user metadata replacer](https://github.com/gaul/s3proxy/wiki/Middleware-user-metadata-replacer)

## Temporary credentials

S3Proxy can issue scoped-down temporary credentials through the STS
`GetFederationToken` action; see [docs/STS.md](docs/STS.md).

## SSL Support

S3Proxy can listen on HTTPS by setting `s3proxy.secure-endpoint` and a
keystore.  The [wiki](https://github.com/gaul/s3proxy/wiki/SSL-support)
explains how to create the keystore and configure HTTPS with Docker,
Kubernetes, or plain Java.

## Access log

Set `s3proxy.access-log=true`, or `S3PROXY_ACCESS_LOG=true` for the Docker
image, to log one line for each request once it completes.
[docs/Logging.md](docs/Logging.md) describes the format and the other logging
settings.

## Metrics

S3Proxy can expose Prometheus metrics at `/metrics`: request counts and
durations and the bytes received and sent, by S3 operation, bucket, and
status.  Set `s3proxy.metrics.enabled=true`; the wiki has
[details](https://github.com/gaul/s3proxy/wiki/Metrics).

## CORS

S3Proxy has basic CORS preflight and actual request/response handling,
configured in the properties file rather than per bucket:

```
s3proxy.cors-allow-origins=https://example\.com https://.+\.example\.com
s3proxy.cors-allow-methods=GET PUT
s3proxy.cors-allow-headers=Accept Content-Type
s3proxy.cors-allow-credential=true
```

[docs/CORS.md](docs/CORS.md) explains these settings and
`s3proxy.allowed-hosts`, which names the `Host` headers that a proxy accepts
as a guard against DNS rebinding.

## Limitations

S3Proxy has broad compatibility with the S3 API, however, it does not support:

* ACLs other than private, public-read, and, on buckets only, public-read-write, including the `x-amz-grant-*` headers and any grant naming a specific grantee
* BitTorrent hosting
* bucket inventory, analytics, and metrics configuration
* bucket lifecycle configuration
* bucket logging
* bucket notification configuration
* bucket policies and policy status
* bucket replication
* [CORS bucket operations](https://docs.aws.amazon.com/AmazonS3/latest/dev/cors.html#how-do-i-enable-cors) like getting or setting the CORS configuration for a bucket. S3Proxy only supports a static configuration, see [CORS](#cors).
* hosting static websites
* object and bucket tagging, except on the aws-s3 backend; elsewhere reading tags answers that there are none
* paginating ListParts with `part-number-marker`
* reading a single part of a multipart object with `partNumber`, unless the object has only one part
* requester pays buckets
* restoring archived objects
* [select object content](https://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectSELECTContent.html)
* transfer acceleration
* `x-amz-expected-bucket-owner`

S3Proxy emulates the following operations:

* multi-part upload on the `filesystem`, `sftp`, and `transient` backends, which store a stub object to carry the metadata
* object and bucket owners, which are always the same synthetic user

Some limitations depend on the storage backend:

| limitation | backends |
| --- | --- |
| no per-object ACLs, including public-read | `azureblob`, `openstack-swift` |
| refuses a key that holds a backslash or a path segment ending in a dot, `..` included, since Azure would store it under another name | `azureblob` |
| no public-read-write buckets | `azureblob`, `openstack-swift` |
| ETag is not the object MD5 | `azureblob`; `google-cloud-storage` for a composed object, such as one completed from a multipart upload |
| on a filesystem without user extended attributes, such as NFSv3: Content-Type and user metadata are not kept, and the ETag is derived from the file rather than the MD5, see [#1210](https://github.com/gaul/s3proxy/issues/1210) | `filesystem` |
| `Cache-Control` not preserved | `google-cloud-storage`, `openstack-swift` |
| `Content-Encoding` not preserved | `google-cloud-storage` |
| `Content-Language` not preserved | `openstack-swift` |
| `Expires` not preserved | `azureblob`, `google-cloud-storage` |
| no object metadata kept: Content-Type, the other content headers, user metadata, and storage class read back as defaults, and the ETag is derived from the file rather than the MD5 | `sftp` |
| `UploadPartCopy` streams the data through S3Proxy instead of copying it on the backend | `filesystem`, `transient`, `openstack-swift`, `sftp` |
| conditional PUT refuses `If-Match`, honoring only `If-None-Match: *` | `openstack-swift`, `sftp` |
| object versioning is opt-in and needs the account versioned out of band; delete markers are emulated as tagged blobs; no per-bucket suspend, see [#1137](https://github.com/gaul/s3proxy/issues/1137) | `azureblob` |
| no object ownership controls or public access block, which `aws-s3` passes through to the service | all except `aws-s3` |
| no object lock, legal hold or retention; `aws-s3` passes them through to the service, which enforces them, except on a browser `POST` upload | all except `aws-s3` |
| no object versioning: `filesystem` see [#1138](https://github.com/gaul/s3proxy/issues/1138), the others for want of a service analog | `filesystem`, `openstack-swift`, `sftp` |
| no server-side encryption: `google-cloud-storage` see [#1134](https://github.com/gaul/s3proxy/issues/1134), the others by design or for want of a service analog | `filesystem`, `google-cloud-storage`, `openstack-swift`, `sftp` |
| SSE-S3 only: AES256 relayed from Azure's own at-rest encryption; SSE-C ([#1135](https://github.com/gaul/s3proxy/issues/1135)) and SSE-KMS refused | `azureblob` |

The wiki explains
[how each backend behaves](https://github.com/gaul/s3proxy/wiki/Storage-backend-compatibility)
in more depth: versioning, server-side encryption, ETags, conditional writes
and deletes, and the `filesystem` backend on Windows.

## Support

* [GitHub issues](https://github.com/gaul/s3proxy/issues)
* [Stack Overflow](https://stackoverflow.com/questions/tagged/s3proxy)
* [commercial support](mailto:andrew@gaul.org)

## References

* [Ceph s3-tests](https://github.com/ceph/ceph/tree/main/src/test/rgw/s3-tests) help maintain and improve compatibility with the S3 API
* [gofakes3](https://github.com/johannesboyne/gofakes3), [minio](https://github.com/minio/minio), and [S3 ninja](https://github.com/scireum/s3ninja) provide functionality similar to S3Proxy when using the filesystem backend
* [s3mock](https://github.com/adobe/S3Mock) - Adobe's s3 mock implementation
* [Zenko](https://www.zenko.io/) provide similar multi-cloud functionality

## License

Copyright (C) 2014-2026 Andrew Gaul

Licensed under the Apache License, Version 2.0
