S3Proxy

# Encryption 

## Motivation 
The motivation behind this implementation is to provide a fully transparent and secure encryption to the s3 client while having the ability to write into different clouds.

## Cipher mode
The chosen cipher is ```AES/CFB/NoPadding``` because it provides the ability to read from an offset like in the middle of a ```Blob```.
While reading from an offset the decryption process needs to consider the previous 16 bytes of the AES block.

### Key generation
The encryption uses a 128-bit key that will be derived from a given password and salt in combination with random initialization vector that will be stored in each part padding.

## How a blob is encrypted 
Every uploaded part get a padding of 64 bytes that includes the necessary information for decryption. The input stream from a s3 client is passed through ```CipherInputStream``` and piped to append the 64 byte part padding at the end the encrypted stream. The encrypted input stream is then processed by the ```BlobStore``` to save the ```Blob```.

| Name      | Byte size | Description                                                    |
|-----------|-----------|----------------------------------------------------------------|
| Delimiter | 8 byte    | The delimiter is used to detect if the ```Blob``` is encrypted |
| IV        | 16 byte   | AES initialization vector                                      |
| Part      | 4 byte    | The part number                                                |
| Size      | 8 byte    | The unencrypted size of the ```Blob```                         |
| Version   | 2 byte    | Version can be used in the future if changes are necessary     |
| Reserved  | 26 byte   | Reserved for future use                                        |

### Multipart handling 
A single ```Blob``` can be uploaded by the client into multiple parts. After the completion all parts are concatenated into a single ```Blob```.
This procedure will result in multiple parts and paddings being held by a single ```Blob```.

### Single blob example
```
-------------------------------------
| ENCRYPTED BYTES         | PADDING |
-------------------------------------
```

### Multipart blob example
```
-------------------------------------------------------------------------------------
| ENCRYPTED BYTES | PADDING | ENCRYPTED BYTES | PADDING | ENCRYPTED BYTES | PADDING |
-------------------------------------------------------------------------------------
```

## How a blob is decrypted
The decryption is way more complex than the encryption. Decryption process needs to take care of the following circumstances:
- decryption of the entire ```Blob```
- decryption from a specific offset by skipping initial bytes 
- decryption of bytes by reading from the end (tail)
- decryption of a specific byte range like middle of the ```Blob```
- decryption of all previous situation by considering a underlying multipart ```Blob```

### Single blob decryption 
First the ```BlobMetadata``` is requested to get the encrypted ```Blob``` size. The last 64 bytes of ```PartPadding``` are fetched and inspected to detect if a decryption is necessary.
The cipher is than initialized with the IV and the key.

### Multipart blob decryption 
The process is similar to the single ```Blob``` decryption but with the difference that a list of parts is computed by fetching all ```PartPadding``` from end to the beginning.

## Blob suffix
Each stored ```Blob``` will get a suffix named ```.s3enc``` this helps to determine if a ```Blob``` is encrypted. For the s3 client the ```.s3enc``` suffix is not visible and the ```Blob``` size will always show the unencrypted size.  

Exactly one suffix is added to a key on the way in and exactly one is removed on the way out, so the two invert for every key. A key that itself ends in ```.s3enc``` is an ordinary key and is stored with two of them: ```report``` is stored as ```report.s3enc``` and ```report.s3enc``` as ```report.s3enc.s3enc```, and the two name different objects. Uploads returned by ```CreateMultipartUpload``` and ```ListMultipartUploads``` likewise carry the key the client named, not the name the parts are stored beneath.

Listings are in the order of the keys, which is not that of the stored names: ```a-b.s3enc``` sorts before ```a.s3enc```. When a listing continues past a page, the proxy asks the backend about the few keys that belong on that page and are stored after it. Continuation tokens are the proxy's own, so one from an earlier release is refused and the listing has to be started again.

A ```Blob``` written before encryption was turned on has no suffix and is read as it is. A copy of one is a write like any other: the proxy reads the source and stores the copy encrypted under the suffixed name, where a ```Blob``` that is already encrypted is copied by the backend.

## Tested storage backends
- S3
    - Minio
    - OBS from OpenTelekomCloud
- AWS S3
- Azure
- GCP
- Local

## Limitation 
- All blobs are encrypted with the same key that is derived from a given password 
- No support for re-encryption
- Returned eTag always differs therefore clients should not verify it
- Decryption of a ```Blob``` will always result in multiple calls against the backend for instance a GET will result in a HEAD + GET because the size of the blob needs to be determined 
- Server-side encryption with customer-provided keys (SSE-C) is refused with 501 Not Implemented: the proxy reads its own objects without a key to present, so it could not list, read or delete one; SSE-S3 and SSE-KMS pass through to the backend
