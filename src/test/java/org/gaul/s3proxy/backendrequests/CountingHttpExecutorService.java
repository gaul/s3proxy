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

package org.gaul.s3proxy.backendrequests;

import java.net.URI;

import org.openstack4j.connectors.okhttp.HttpExecutorServiceImpl;
import org.openstack4j.core.transport.HttpExecutorService;
import org.openstack4j.core.transport.HttpRequest;
import org.openstack4j.core.transport.HttpResponse;

/**
 * Records each request openstack4j sends, then has the OkHttp connector
 * send it.  openstack4j takes the first connector its ServiceLoader finds,
 * and the test classes come first on the classpath.  A request the
 * connector sends again after authenticating anew is recorded once.
 */
public final class CountingHttpExecutorService
        implements HttpExecutorService {
    private final HttpExecutorService delegate =
            new HttpExecutorServiceImpl();

    @Override
    public <R> HttpResponse execute(HttpRequest<R> request) {
        BackendRequests.record(request.getMethod().name(),
                URI.create(request.getUrl()));
        return delegate.execute(request);
    }

    @Override
    public String getExecutorDisplayName() {
        return "Counting " + delegate.getExecutorDisplayName();
    }
}
