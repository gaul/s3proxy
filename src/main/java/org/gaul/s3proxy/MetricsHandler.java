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

import java.io.IOException;
import java.util.Locale;
import java.util.concurrent.Semaphore;

import com.google.common.net.HostAndPort;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.jspecify.annotations.Nullable;

/** Servlet that serves Prometheus metrics at /metrics endpoint. */
public final class MetricsHandler extends HttpServlet {
    /**
     * How many scrapes may be in progress at once.  Each holds its own
     * snapshot of every series until its client has read all of it, and
     * /metrics asks for no credentials, so without a bound clients that stop
     * reading could fill the heap with as many snapshots as there are request
     * threads.
     */
    static final int MAX_CONCURRENT_SCRAPES = 8;

    private final S3ProxyMetrics metrics;
    private final Semaphore scrapes = new Semaphore(MAX_CONCURRENT_SCRAPES);
    @Nullable private final HttpServlet s3;
    @Nullable private final String virtualHostSuffix;

    /** Serve metrics on a port of their own. */
    public MetricsHandler(S3ProxyMetrics metrics) {
        this.metrics = metrics;
        this.s3 = null;
        this.virtualHostSuffix = null;
    }

    /**
     * Serve metrics on the port that serves S3, where /metrics is also the
     * bucket of that name and, with a virtual host, the key of that name in
     * any bucket.  Every request for the path was answered with the metrics
     * and 200, whatever it asked: a PUT of that key stored nothing and
     * reported success.  Only a GET of the bare path is a scrape; the rest
     * goes to {@code s3}.
     */
    MetricsHandler(S3ProxyMetrics metrics, HttpServlet s3,
            @Nullable String virtualHost) {
        this.metrics = metrics;
        this.s3 = s3;
        this.virtualHostSuffix = virtualHost == null ? null :
                "." + virtualHost;
    }

    /** Whether a request for a path the proxy answers itself is one. */
    static boolean isOwnRequest(HttpServletRequest request,
            @Nullable String virtualHostSuffix) {
        if (!"GET".equals(request.getMethod()) ||
                request.getQueryString() != null) {
            return false;
        }
        String host = request.getHeader("Host");
        if (virtualHostSuffix == null || host == null) {
            return true;
        }
        try {
            // a bucket's subdomain, where the path is a key
            return !HostAndPort.fromString(host).getHost()
                    .toLowerCase(Locale.ROOT).endsWith(virtualHostSuffix);
        } catch (IllegalArgumentException iae) {
            return true;
        }
    }

    @Override
    protected void service(HttpServletRequest request,
            HttpServletResponse response) throws IOException {
        if (s3 != null && !isOwnRequest(request, virtualHostSuffix)) {
            try {
                s3.service(request, response);
            } catch (ServletException se) {
                throw new IOException(se);
            }
            return;
        }
        if (!scrapes.tryAcquire()) {
            response.sendError(HttpServletResponse.SC_SERVICE_UNAVAILABLE,
                    "Too many concurrent scrapes");
            return;
        }
        try {
            response.setContentType(
                    "text/plain; version=0.0.4; charset=utf-8");
            response.setStatus(HttpServletResponse.SC_OK);
            // Rendered into the response rather than into a string, which
            // would be held whole, beside the snapshot, until it is read.
            metrics.scrape(response.getOutputStream());
        } finally {
            scrapes.release();
        }
    }
}
