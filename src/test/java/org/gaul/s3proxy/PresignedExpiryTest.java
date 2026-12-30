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
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.gaul.s3proxy.auth.AuthenticationType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The lifetime of a presigned URL rides in the query string and is parsed
 * before any signature is checked, so a caller who knows only an access key
 * id -- not a secret -- reaches it.  Malformed values must be denied, not
 * escape as a 500.
 */
public final class PresignedExpiryTest {
    private static final String IDENTITY = "identity";
    private static final String CREDENTIAL = "credential";

    private S3Proxy s3Proxy;
    private String baseUri;

    @BeforeEach
    public void setUp() throws Exception {
        s3Proxy = S3Proxy.builder()
                .stopTimeout(0)
                .blobStore(TestUtils.createTransientBlobStore())
                .awsAuthentication(AuthenticationType.AWS_V2_OR_V4, IDENTITY,
                        CREDENTIAL)
                .endpoint(URI.create("http://127.0.0.1:0"))
                .build();
        s3Proxy.start();
        while (!s3Proxy.getState().equals("STARTED")) {
            Thread.sleep(10);
        }
        baseUri = "http://127.0.0.1:" + s3Proxy.getPort();
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
    }

    @Test
    public void testUnparseableV2Expires() throws Exception {
        assertThat(statusOf("/container/blob?AWSAccessKeyId=" + IDENTITY +
                "&Signature=abc&Expires=not-a-number")).isEqualTo(403);
    }

    /**
     * A v2 request signed in the Authorization header over x-amz-date has an
     * empty Date line in its string to sign, as a query signature without
     * Expires would.  Moving its signature into the query string must not
     * turn it into a URL that never expires.
     */
    @Test
    public void testV2HeaderSignatureAsQueryWithoutExpires() throws Exception {
        String date = DateTimeFormatter.ofPattern(
                "EEE, dd MMM yyyy HH:mm:ss 'GMT'", Locale.ENGLISH).format(
                ZonedDateTime.now(ZoneOffset.UTC).minusDays(30));
        String stringToSign = "GET\n\n\n\nx-amz-date:" + date +
                "\n/container/blob";
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(CREDENTIAL.getBytes(
                StandardCharsets.UTF_8), "HmacSHA1"));
        String signature = Base64.getEncoder().encodeToString(mac.doFinal(
                stringToSign.getBytes(StandardCharsets.UTF_8)));

        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(baseUri +
                        "/container/blob?AWSAccessKeyId=" + IDENTITY +
                        "&Signature=" + URLEncoder.encode(signature,
                                StandardCharsets.UTF_8)))
                        .header("x-amz-date", date)
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("AccessDenied");
        assertThat(response.body()).contains("Expires");
    }

    /**
     * A v4 signature in the Authorization header whose date arrives as a
     * query parameter was compared against no clock: no header gave a time
     * to check, and no X-Amz-Expires bounded it, so the request stayed good
     * for as long as its credential did.
     */
    @Test
    public void testV4HeaderSignatureWithDateInQuery() throws Exception {
        String date = "20200101T000000Z";
        String scope = "20200101/us-east-1/s3/aws4_request";
        String host = "127.0.0.1:" + s3Proxy.getPort();
        String canonicalRequest = "GET\n/container/blob\nX-Amz-Date=" + date +
                "\nhost:" + host +
                "\nx-amz-content-sha256:UNSIGNED-PAYLOAD\n\n" +
                "host;x-amz-content-sha256\nUNSIGNED-PAYLOAD";
        String stringToSign = "AWS4-HMAC-SHA256\n" + date + "\n" + scope +
                "\n" + HexFormat.of().formatHex(MessageDigest.getInstance(
                        "SHA-256").digest(canonicalRequest.getBytes(
                                StandardCharsets.UTF_8)));
        byte[] key = ("AWS4" + CREDENTIAL).getBytes(StandardCharsets.UTF_8);
        for (String part : List.of("20200101", "us-east-1", "s3",
                "aws4_request")) {
            key = hmacSha256(key, part);
        }
        String signature = HexFormat.of().formatHex(
                hmacSha256(key, stringToSign));

        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(baseUri +
                        "/container/blob?X-Amz-Date=" + date))
                        .header("Authorization", "AWS4-HMAC-SHA256" +
                                " Credential=" + IDENTITY + "/" + scope +
                                ", SignedHeaders=host;x-amz-content-sha256" +
                                ", Signature=" + signature)
                        .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("AccessDenied");
        assertThat(response.body()).contains("x-amz-date header");
    }

    /** Nor does an Expires parameter stand in for the date of one. */
    @Test
    public void testV4HeaderSignatureWithExpiresInQuery() throws Exception {
        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(baseUri +
                        "/container/blob?Expires=" +
                        (System.currentTimeMillis() / 1000 + 60)))
                        .header("Authorization", "AWS4-HMAC-SHA256" +
                                " Credential=" + IDENTITY +
                                "/20200101/us-east-1/s3/aws4_request" +
                                ", SignedHeaders=host, Signature=abc")
                        .header("x-amz-content-sha256",
                                "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(response.body()).contains("x-amz-date header");
    }

    private static byte[] hmacSha256(byte[] key, String data)
            throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    public void testUnparseableV4Expires() throws Exception {
        assertThat(statusOf("/container/blob?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
                "&X-Amz-Credential=" + IDENTITY +
                "%2F20260101%2Fus-east-1%2Fs3%2Faws4_request" +
                "&X-Amz-SignedHeaders=host&X-Amz-Signature=abc" +
                "&X-Amz-Date=20260101T000000Z&X-Amz-Expires=not-a-number"))
                .isEqualTo(403);
    }

    @Test
    public void testUnparseableV4Date() throws Exception {
        assertThat(statusOf("/container/blob?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
                "&X-Amz-Credential=" + IDENTITY +
                "%2F20260101%2Fus-east-1%2Fs3%2Faws4_request" +
                "&X-Amz-SignedHeaders=host&X-Amz-Signature=abc" +
                "&X-Amz-Date=not-a-date&X-Amz-Expires=900")).isEqualTo(403);
    }

    private int statusOf(String pathAndQuery) throws Exception {
        HttpResponse<String> response = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create(baseUri + pathAndQuery))
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());
        return response.statusCode();
    }
}
