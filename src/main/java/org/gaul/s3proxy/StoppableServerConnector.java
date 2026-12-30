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

import java.io.Closeable;
import java.util.concurrent.Executor;

import org.eclipse.jetty.io.ManagedSelector;
import org.eclipse.jetty.io.SelectorManager;
import org.eclipse.jetty.server.ConnectionFactory;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.util.ssl.SslContextFactory;
import org.eclipse.jetty.util.thread.Scheduler;
import org.jspecify.annotations.Nullable;

/**
 * A connector whose stop always ends.
 *
 * <p>Jetty closes the open connections on a selector's thread, and closing
 * one cancels the response it is sending and waits for that to finish.  When
 * the send has just failed, its client having gone, but has not yet returned,
 * Jetty 12.1.16 loses the signal that it finished: IteratingCallback.abort
 * keeps the first failure in place of the cancellation, and
 * HttpConnection.SendCallback.onAborted looks only for the cancellation.  The
 * selector then waits forever, and Server.stop, which has no timeout there,
 * with it.  Interrupt a selector that stays at it, which has Jetty close that
 * connection and go on to the next.
 */
class StoppableServerConnector extends ServerConnector {
    /** Closing connections does not wait on a client, so takes far less. */
    private static final long CLOSE_TIMEOUT_MS = 1_000;

    StoppableServerConnector(Server server, ConnectionFactory... factories) {
        super(server, factories);
    }

    StoppableServerConnector(Server server, int acceptors, int selectors,
            ConnectionFactory... factories) {
        super(server, acceptors, selectors, factories);
    }

    StoppableServerConnector(Server server,
            SslContextFactory.Server sslContextFactory,
            ConnectionFactory... factories) {
        super(server, sslContextFactory, factories);
    }

    @Override
    protected final SelectorManager newSelectorManager(Executor executor,
            Scheduler scheduler, int selectors) {
        return new ServerConnectorManager(executor, scheduler, selectors) {
            @Override
            protected ManagedSelector newSelector(int id) {
                return new StoppableSelector(this, id);
            }
        };
    }

    private static final class StoppableSelector extends ManagedSelector {
        private final Object lock = new Object();
        private volatile boolean stopping;
        /** The thread closing connections, while one is. */
        @Nullable private Thread closing;

        StoppableSelector(SelectorManager selectorManager, int id) {
            super(selectorManager, id);
        }

        @Override
        public void submit(SelectorUpdate update) {
            // Jetty closes an update it cannot run, if it is one to close.
            super.submit(stopping && !(update instanceof Closeable) ?
                    interruptible(update) : update);
        }

        @Override
        protected void doStop() throws Exception {
            stopping = true;
            var watchdog = new Thread(this::interruptClosing,
                    "S3Proxy-Jetty-stop");
            watchdog.setDaemon(true);
            watchdog.start();
            try {
                super.doStop();
            } finally {
                stopping = false;
                watchdog.interrupt();
            }
        }

        private SelectorUpdate interruptible(SelectorUpdate update) {
            return selector -> {
                synchronized (lock) {
                    closing = Thread.currentThread();
                }
                try {
                    update.update(selector);
                } finally {
                    synchronized (lock) {
                        closing = null;
                        // One that came too late is not for what this
                        // thread does next.
                        Thread.interrupted();
                    }
                }
            };
        }

        /** Each connection that is stuck takes an interrupt of its own. */
        private void interruptClosing() {
            try {
                while (true) {
                    Thread.sleep(CLOSE_TIMEOUT_MS);
                    synchronized (lock) {
                        if (closing != null) {
                            closing.interrupt();
                        }
                    }
                }
            } catch (InterruptedException ie) {
                // stopped
            }
        }
    }
}
