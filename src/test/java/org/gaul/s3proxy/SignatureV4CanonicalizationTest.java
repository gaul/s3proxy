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

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.TreeMap;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Requests signed with a V4 signature by hand, for what the SDKs never send
 * and S3 accepts.
 */
public final class SignatureV4CanonicalizationTest {
    private static final String IDENTITY = "identity";
    private static final String CREDENTIAL = "credential";
    private static final DateTimeFormatter ISO8601 =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'")
                    .withZone(ZoneOffset.UTC);

    private S3Proxy s3Proxy;
    private BlobStore blobStore;
    private String authority;
    private final HttpClient httpClient = HttpClient.newHttpClient();

    @BeforeEach
    public void setUp() throws Exception {
        blobStore = TestUtils.createTransientBlobStore();
        blobStore.createContainer("bucket");
        s3Proxy = S3Proxy.builder()
                .stopTimeout(0)
                .blobStore(blobStore)
                .awsAuthentication(AuthenticationType.AWS_V4, IDENTITY,
                        CREDENTIAL)
                .endpoint(URI.create("http://127.0.0.1:0"))
                .build();
        s3Proxy.start();
        while (!s3Proxy.getState().equals("STARTED")) {
            Thread.sleep(10);
        }
        authority = "127.0.0.1:" + s3Proxy.getPort();
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
    }

    /** S3 stores the lines of a repeated x-amz-meta- header as one value. */
    @Test
    public void testRepeatedUserMetadata() throws Exception {
        Instant now = Instant.now();
        String timestamp = ISO8601.format(now);
        assertThat(put(timestamp, now, "x-amz-date", timestamp,
                "x-amz-meta-name", "one", "x-amz-meta-name", "two")
                .statusCode()).isEqualTo(200);
        assertThat(blobStore.blobMetadata("bucket", "key").metadata())
                .containsEntry("name", "one,two");

        assertThat(put(timestamp, now, "x-amz-date", timestamp,
                "x-amz-copy-source", "bucket/key",
                "x-amz-metadata-directive", "REPLACE",
                "x-amz-meta-name", "three", "x-amz-meta-name", "four")
                .statusCode()).isEqualTo(200);
        assertThat(blobStore.blobMetadata("bucket", "key").metadata())
                .containsEntry("name", "three,four");
    }

    /** Any other repeated x-amz- header is still ambiguous. */
    @Test
    public void testRepeatedAmzHeaderIsRefused() throws Exception {
        Instant now = Instant.now();
        String timestamp = ISO8601.format(now);
        var response = put(timestamp, now, "x-amz-date", timestamp,
                "x-amz-storage-class", "STANDARD",
                "x-amz-storage-class", "GLACIER");
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("AccessDenied");
    }

    /**
     * The time may be given by Date alone, which signs as it was sent, in
     * the format of an HTTP date or of x-amz-date.
     */
    @Test
    public void testDateAlone() throws Exception {
        Instant now = Instant.now();
        String httpDate = DateTimeFormatter.RFC_1123_DATE_TIME.format(
                now.atZone(ZoneOffset.UTC));
        for (String date : new String[] {httpDate, ISO8601.format(now)}) {
            assertThat(put(date, now, "Date", date).statusCode())
                    .as(date).isEqualTo(200);
        }
        assertThat(put(ISO8601.format(now), now, "Date", httpDate)
                .statusCode()).isEqualTo(403);
    }

    /** Signs a PUT of an empty object as sent at the given time. */
    private HttpResponse<String> put(String timestamp, Instant now,
            String... headers) throws Exception {
        String payloadHash = "UNSIGNED-PAYLOAD";
        var signed = new TreeMap<String, String>();
        signed.put("host", authority);
        signed.put("x-amz-content-sha256", payloadHash);
        for (int i = 0; i < headers.length; i += 2) {
            signed.merge(headers[i].toLowerCase(), headers[i + 1],
                    (first, second) -> first + "," + second);
        }
        String names = String.join(";", signed.keySet());
        var canonical = new StringBuilder("PUT\n/bucket/key\n\n");
        signed.forEach((name, value) -> canonical.append(name).append(':')
                .append(value).append('\n'));
        canonical.append('\n').append(names).append('\n').append(payloadHash);
        String day = ISO8601.format(now).substring(0, 8);
        String scope = day + "/us-east-1/s3/aws4_request";
        String stringToSign = "AWS4-HMAC-SHA256\n" + timestamp + "\n" +
                scope + "\n" + HexFormat.of().formatHex(
                        MessageDigest.getInstance("SHA-256").digest(
                                canonical.toString().getBytes(
                                        StandardCharsets.UTF_8)));
        byte[] key = ("AWS4" + CREDENTIAL).getBytes(StandardCharsets.UTF_8);
        for (String part : new String[] {day, "us-east-1", "s3",
            "aws4_request", stringToSign}) {
            key = hmac(key, part);
        }
        return httpClient.send(HttpRequest.newBuilder(
                URI.create("http://" + authority + "/bucket/key"))
                .headers(headers)
                .header("x-amz-content-sha256", payloadHash)
                .header("Authorization", "AWS4-HMAC-SHA256 Credential=" +
                        IDENTITY + "/" + scope + ", SignedHeaders=" + names +
                        ", Signature=" + HexFormat.of().formatHex(key))
                .PUT(HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static byte[] hmac(byte[] key, String data) throws Exception {
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }
}
