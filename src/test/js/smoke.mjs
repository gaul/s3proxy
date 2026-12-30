// The everyday calls of the AWS SDK for JavaScript v3 against S3Proxy, with
// the SDK's defaults: since 3.729 it sends CRC32 checksums on every upload,
// in a trailer when it streams the body, and puts the CRC32 of an empty body
// in every PutObject URL it presigns.  Run by run-js-sdk-tests.sh, which
// starts S3Proxy and sets S3_ENDPOINT and the AWS_* credentials.

import { createHash, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { Readable } from "node:stream";

import {
    CopyObjectCommand,
    CreateBucketCommand,
    DeleteBucketCommand,
    DeleteObjectsCommand,
    GetObjectCommand,
    HeadObjectCommand,
    ListObjectsV2Command,
    PutObjectCommand,
    S3Client,
    paginateListObjectsV2,
} from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

const require = createRequire(import.meta.url);
console.log("@aws-sdk/client-s3 " +
    require("@aws-sdk/client-s3/package.json").version);

const client = new S3Client({
    endpoint: process.env.S3_ENDPOINT,
    region: "us-east-1",
    forcePathStyle: true,
});
// Random, so that a shared backend never sees a name it already holds.
const bucket = "js-sdk-" + randomBytes(6).toString("hex");
const small = randomBytes(1024);
// Over lib-storage's 5 MiB part size, so that Upload goes multipart.
const large = randomBytes(12 * 1024 * 1024);

let failures = 0;
async function check(what, fn) {
    try {
        await fn();
        console.log("ok      " + what);
    } catch (e) {
        console.log("FAILED  " + what + ": " + (e.stack ?? e));
        failures++;
    }
}
function assert(condition, message) {
    if (!condition) {
        throw new Error(message);
    }
}
function sha256(bytes) {
    return createHash("sha256").update(bytes).digest("hex");
}
async function read(key) {
    const response = await client.send(new GetObjectCommand(
        { Bucket: bucket, Key: key, ChecksumMode: "ENABLED" }));
    return Buffer.from(await response.Body.transformToByteArray());
}
async function sameContent(key, expected) {
    const actual = await read(key);
    assert(sha256(actual) === sha256(expected),
        `${key}: ${actual.length} bytes read back, not the ` +
        `${expected.length} written`);
}
async function fetchOk(url, init) {
    const response = await fetch(url, init);
    const body = Buffer.from(await response.arrayBuffer());
    assert(response.ok, `${init?.method ?? "GET"} ${response.status}: ` +
        body.toString());
    return body;
}

await check("CreateBucket", () =>
    client.send(new CreateBucketCommand({ Bucket: bucket })));
try {
    await check("PutObject", () => client.send(new PutObjectCommand(
        { Bucket: bucket, Key: "small", Body: small })));
    await check("GetObject", () => sameContent("small", small));
    await check("HeadObject", async () => {
        const head = await client.send(new HeadObjectCommand(
            { Bucket: bucket, Key: "small", ChecksumMode: "ENABLED" }));
        assert(head.ContentLength === small.length,
            "ContentLength " + head.ContentLength);
    });
    // A stream of known length, which the SDK sends aws-chunked with its
    // checksum in a trailer.
    await check("PutObject streaming", () => client.send(new PutObjectCommand(
        { Bucket: bucket, Key: "stream", Body: Readable.from([small]),
            ContentLength: small.length })));
    await check("PutObject streaming content", () =>
        sameContent("stream", small));
    await check("Upload multipart", () => new Upload({ client,
        params: { Bucket: bucket, Key: "large", Body: large } }).done());
    await check("Upload multipart content", () =>
        sameContent("large", large));
    await check("CopyObject", () => client.send(new CopyObjectCommand(
        { Bucket: bucket, Key: "copy", CopySource: `${bucket}/small` })));
    await check("CopyObject content", () => sameContent("copy", small));

    // The URL carries x-amz-checksum-crc32 of an empty body, which S3
    // leaves unread; see PR #1292.
    await check("presigned PutObject", async () => {
        const url = await getSignedUrl(client, new PutObjectCommand(
            { Bucket: bucket, Key: "presigned" }), { expiresIn: 300 });
        await fetchOk(url, { method: "PUT", body: small });
    });
    await check("presigned PutObject content", () =>
        sameContent("presigned", small));
    await check("presigned PutObject keeps no query checksum", async () => {
        const head = await client.send(new HeadObjectCommand(
            { Bucket: bucket, Key: "presigned", ChecksumMode: "ENABLED" }));
        assert(head.ChecksumCRC32 !== "AAAAAA==",
            "the empty body's CRC32 was kept");
    });
    await check("presigned GetObject", async () => {
        const url = await getSignedUrl(client, new GetObjectCommand(
            { Bucket: bucket, Key: "small" }), { expiresIn: 300 });
        const body = await fetchOk(url);
        assert(sha256(body) === sha256(small), "wrong body");
    });

    await check("ListObjectsV2", async () => {
        const list = await client.send(new ListObjectsV2Command(
            { Bucket: bucket }));
        const keys = (list.Contents ?? []).map(object => object.Key);
        assert(keys.join() === "copy,large,presigned,small,stream",
            "keys " + keys.join());
    });
} finally {
    // A backend outlives this script, so leave nothing in it.
    await check("DeleteObjects", async () => {
        for await (const page of paginateListObjectsV2({ client },
                { Bucket: bucket })) {
            const objects = (page.Contents ?? [])
                .map(object => ({ Key: object.Key }));
            if (objects.length > 0) {
                await client.send(new DeleteObjectsCommand(
                    { Bucket: bucket, Delete: { Objects: objects } }));
            }
        }
    });
    await check("DeleteBucket", () =>
        client.send(new DeleteBucketCommand({ Bucket: bucket })));
}

if (failures > 0) {
    console.log(`${failures} check(s) failed`);
    process.exit(1);
}
console.log("all checks passed");
