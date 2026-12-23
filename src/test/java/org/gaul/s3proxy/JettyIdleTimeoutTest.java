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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.util.Properties;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

public final class JettyIdleTimeoutTest {
    private S3Proxy s3Proxy;

    @AfterEach
    public void tearDown() throws Exception {
        if (s3Proxy != null) {
            s3Proxy.stop();
        }
    }

    private void start(String idleTimeout) throws Exception {
        var properties = new Properties();
        properties.setProperty(S3ProxyConstants.PROPERTY_ENDPOINT,
                "http://127.0.0.1:0");
        properties.setProperty(S3ProxyConstants.PROPERTY_AUTHORIZATION,
                "none");
        properties.setProperty(S3ProxyConstants.PROPERTY_JETTY_IDLE_TIMEOUT,
                idleTimeout);
        s3Proxy = S3Proxy.Builder.fromProperties(properties)
                .endpoint(URI.create("http://127.0.0.1:0"))
                .stopTimeout(0)
                .blobStore(TestUtils.createTransientBlobStore())
                .build();
        s3Proxy.start();
        while (!s3Proxy.getState().equals("STARTED")) {
            Thread.sleep(10);
        }
    }

    private Socket connect(int readTimeout) throws Exception {
        var socket = new Socket(InetAddress.getLoopbackAddress(),
                s3Proxy.getPort());
        socket.setSoTimeout(readTimeout);
        return socket;
    }

    @Test
    public void testIdleConnectionIsClosedAfterTimeout() throws Exception {
        start("200");
        // well below the 30 seconds that Jetty waits by default
        try (var socket = connect(10_000)) {
            assertThat(socket.getInputStream().read()).isEqualTo(-1);
        }
    }

    @Test
    public void testZeroDisablesTimeout() throws Exception {
        start("0");
        try (var socket = connect(1_000)) {
            assertThatThrownBy(() -> socket.getInputStream().read())
                    .isInstanceOf(SocketTimeoutException.class);
        }
    }

    @Test
    public void testNegativeTimeoutIsRefused() {
        assertThatThrownBy(() -> S3Proxy.builder().jettyIdleTimeout(-1))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
