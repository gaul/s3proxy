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

package com.google.api.client.http;

import java.io.IOException;
import java.net.URI;

import org.gaul.s3proxy.backendrequests.BackendRequests;

/**
 * Records each request a GCS client sends, then has another transport send
 * it.  It lives in google-http-client's package, the only place from which
 * it may call the protected buildRequest of the transport it wraps; the
 * transport GCS uses by default is final.
 */
public final class CountingHttpTransport extends HttpTransport {
    private final HttpTransport delegate;

    public CountingHttpTransport(HttpTransport delegate) {
        this.delegate = delegate;
    }

    @Override
    protected LowLevelHttpRequest buildRequest(String method, String url)
            throws IOException {
        BackendRequests.record(method, URI.create(url));
        return delegate.buildRequest(method, url);
    }

    @Override
    public boolean supportsMethod(String method) throws IOException {
        return delegate.supportsMethod(method);
    }

    @Override
    public boolean isMtls() {
        return delegate.isMtls();
    }

    @Override
    public void shutdown() throws IOException {
        delegate.shutdown();
    }

    @Override
    public boolean isShutdown() {
        return delegate.isShutdown();
    }
}
