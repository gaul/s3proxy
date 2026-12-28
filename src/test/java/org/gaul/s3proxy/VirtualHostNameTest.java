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

import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;

import com.google.common.io.ByteSource;

import org.gaul.s3proxy.auth.AuthenticationType;
import org.gaul.s3proxy.blobstore.BlobStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * s3proxy.virtual-host is documented with a port, localhost:8080, and the
 * Host of a request is compared with it once its own port is taken off, so
 * a setting with one matched no request: each was served as though for a
 * bucket named after the host.  Nor did a Host in another case than the
 * setting match, though host names have none.  These go through a raw
 * socket, since an HTTP client sends the Host it connects to.
 */
public final class VirtualHostNameTest {
    private static final String BUCKET = "bucket";
    private static final String KEY = "key";

    private S3Proxy s3Proxy;

    @BeforeEach
    public void setUp() throws Exception {
        BlobStore blobStore = TestUtils.createTransientBlobStore();
        blobStore.createContainer(BUCKET);
        TestUtils.putBlob(blobStore, BUCKET, KEY, ByteSource.wrap(
                "content".getBytes(StandardCharsets.UTF_8)));
        s3Proxy = S3Proxy.builder()
                .stopTimeout(0)
                .blobStore(blobStore)
                .awsAuthentication(AuthenticationType.NONE, null, null)
                .virtualHost("S3.Test:8080")
                .endpoint(URI.create("http://127.0.0.1:0"))
                .build();
        s3Proxy.start();
        while (!s3Proxy.getState().equals("STARTED")) {
            Thread.sleep(10);
        }
    }

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
    }

    @Test
    public void testPathStyle() throws Exception {
        for (String host : List.of("s3.test", "s3.test:8080",
                "s3.test:9090", "S3.TEST")) {
            assertThat(get("/" + BUCKET + "/" + KEY, host)).as(host)
                    .startsWith("HTTP/1.1 200 ");
        }
    }

    @Test
    public void testBucketInHost() throws Exception {
        for (String host : List.of(BUCKET + ".s3.test",
                BUCKET + ".s3.test:8080", BUCKET + ".S3.Test:8080")) {
            assertThat(get("/" + KEY, host)).as(host)
                    .startsWith("HTTP/1.1 200 ");
        }
        assertThat(get("/" + KEY, "other.s3.test:8080"))
                .startsWith("HTTP/1.1 404 ");
    }

    private String get(String path, String host) throws Exception {
        try (var socket = new Socket(InetAddress.getLoopbackAddress(),
                s3Proxy.getPort())) {
            socket.getOutputStream().write(("GET " + path + " HTTP/1.1\r\n" +
                    "Host: " + host + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            return new String(socket.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
        }
    }
}
