# Backend credentials

`jclouds.identity` and `jclouds.credential` name the enduring half of a backend
credential.  Credentials that expire carry a third part, which
`jclouds.session-token` names: an AWS session token, an Azure shared access
signature, a Google OAuth 2.0 access token, or a Keystone token.

```
jclouds.provider=aws-s3
jclouds.identity=ASIAIOSFODNN7EXAMPLE
jclouds.credential=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
jclouds.session-token=IQoJb3JpZ2luX2VjEExample
```

A token written into the properties file serves no longer than the token
itself does.  A deployment that rotates them embeds S3Proxy and hands
`BlobStores.create` a `Supplier<Credentials>` instead: a store asks it again
for every request it signs rather than keeping the first answer, so an
assumed role, a reissued signature, or a refreshed access token takes effect
without the store being rebuilt.

Naming no credentials at all defers to the chain each backend's own tools
read -- environment, profile, container, and instance role for `aws-s3`,
`DefaultAzureCredential` for `azureblob`, and application default credentials
for `google-cloud-storage` -- every one of which renews what it finds.

`azureblob` reads its endpoint from `jclouds.endpoint`.  Left unset, it uses
`https://ACCOUNT.blob.core.windows.net` for the storage account that
`jclouds.identity` names, and refuses to start when the identity names none.

`s3proxy.azureblob.auth` says how `azureblob` authenticates: `sas`, `key`,
`default` for `DefaultAzureCredential`, or `bearer` for a Microsoft Entra
access token the application supplies in `jclouds.session-token`.  When it is
not set, the store uses `sas` if there is a session token, `key` if there are
an identity and a credential, and `default` otherwise.  The wiki covers
[Azure authentication](https://github.com/gaul/s3proxy/wiki/Azure-authentication)
in more depth, including what a bearer token needs and how to move from
S3Proxy 3.x's `jclouds.azureblob.auth=azureAd`.

An Azure account key does not expire, but it is rotated, so `azureblob`
reads it from the supplier for every request too; the account itself stays
the one the store was built for.  Two credentials are read only when the
store is built, because nothing about them expires: a Google service account
key, which mints and renews access tokens of its own, and the `sftp`
password, presented once when the connection opens.  `openstack-swift`
re-reads the supplier whenever the Keystone token it holds nears its expiry.
