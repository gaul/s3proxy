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

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.io.EofException;
import org.eclipse.jetty.io.ManagedSelector;
import org.eclipse.jetty.io.SocketChannelEndPoint;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

public final class StoppableServerConnectorTest {
    @Test
    @Timeout(60)
    public void testStopDuringFailedSend() throws Exception {
        stopDuringFailedSends(1);
    }

    /** Each connection that is stuck holds up those after it. */
    @Test
    @Timeout(60)
    public void testStopDuringSeveralFailedSends() throws Exception {
        stopDuringFailedSends(3);
    }

    /**
     * Stop a server while the sends of its responses have failed but not
     * returned, which Jetty 12.1.16 alone never gets to the end of.
     */
    private static void stopDuringFailedSends(int connections)
            throws Exception {
        var failed = new CountDownLatch(connections);
        var server = new Server();
        var connector = new StoppableServerConnector(server,
                /*acceptors=*/ 1, /*selectors=*/ 1,
                new HttpConnectionFactory()) {
            @Override
            protected SocketChannelEndPoint newEndPoint(SocketChannel channel,
                    ManagedSelector selector, SelectionKey key) {
                return new SocketChannelEndPoint(channel, selector, key,
                        getScheduler()) {
                    private final CountDownLatch cancelled =
                            new CountDownLatch(1);

                    @Override
                    public boolean flush(ByteBuffer... buffers)
                            throws IOException {
                        throw new EofException("client has gone");
                    }

                    @Override
                    public void write(Callback callback,
                            ByteBuffer... buffers) {
                        // fails the callback
                        super.write(callback, buffers);
                        failed.countDown();
                        try {
                            cancelled.await();
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }

                    @Override
                    public Callback cancelWrite(Throwable cause) {
                        cancelled.countDown();
                        return super.cancelWrite(cause);
                    }
                };
            }
        };
        server.addConnector(connector);
        server.setHandler(new Handler.Abstract() {
            @Override
            public boolean handle(Request request, Response response,
                    Callback callback) {
                Content.Sink.write(response, true, "body", callback);
                return true;
            }
        });
        server.start();
        var sockets = new ArrayList<Socket>();
        try {
            for (int i = 0; i < connections; ++i) {
                var socket = new Socket(
                        InetAddress.getLoopbackAddress(),
                        connector.getLocalPort());
                sockets.add(socket);
                socket.getOutputStream().write(
                        "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
            }
            assertThat(failed.await(10, TimeUnit.SECONDS)).isTrue();

            // On a thread of its own, since one that hangs ignores interrupts
            // to the test.
            var stopped = new CompletableFuture<Void>();
            var stopper = new Thread(() -> {
                try {
                    server.stop();
                    stopped.complete(null);
                } catch (Exception e) {
                    stopped.completeExceptionally(e);
                }
            });
            stopper.setDaemon(true);
            stopper.start();
            stopped.get(30, TimeUnit.SECONDS);
            assertThat(server.isStopped()).isTrue();
        } finally {
            for (var socket : sockets) {
                socket.close();
            }
        }
    }
}
