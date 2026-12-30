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
import java.io.InputStream;

import jakarta.servlet.http.HttpServletRequest;

import org.jspecify.annotations.Nullable;

/**
 * A request's body, opened only when something first reads it, and counted.
 *
 * <p>Jetty answers Expect: 100-continue with a 100 as soon as the servlet
 * asks for the request's input stream, whether or not anything then reads
 * it.  Asked for up front, the 100 went out on every request before it was
 * authenticated, and a client that waits for it before sending its body --
 * as the SDKs do for uploads precisely so that a refusal costs no body --
 * sent the body anyway, into a connection the refusal was closing.
 * Opening the stream lazily leaves the 100 unsent until an operation reads
 * the body, so a refusal is the client's only answer.
 *
 * <p>The count tells the drain after an early response how much of the
 * body the operation read; see S3ProxyHandler.drainUnreadBody.
 */
final class RequestBodyInputStream extends InputStream {
    private final HttpServletRequest request;
    private @Nullable InputStream delegate;
    private long count;

    RequestBodyInputStream(HttpServletRequest request) {
        this.request = request;
    }

    /** Whether anything has asked for the body, sending a 100 if expected. */
    boolean isOpened() {
        return delegate != null;
    }

    long getCount() {
        return count;
    }

    private InputStream open() throws IOException {
        InputStream is = delegate;
        if (is == null) {
            is = request.getInputStream();
            delegate = is;
        }
        return is;
    }

    @Override
    public int read() throws IOException {
        int b = open().read();
        if (b != -1) {
            count++;
        }
        return b;
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        int n = open().read(b, off, len);
        if (n > 0) {
            count += n;
        }
        return n;
    }

    @Override
    public long skip(long n) throws IOException {
        long skipped = open().skip(n);
        count += skipped;
        return skipped;
    }

    @Override
    public int available() throws IOException {
        return open().available();
    }

    @Override
    public void close() throws IOException {
        // Closing a body nothing asked for would ask for it.
        InputStream is = delegate;
        if (is != null) {
            is.close();
        }
    }
}
