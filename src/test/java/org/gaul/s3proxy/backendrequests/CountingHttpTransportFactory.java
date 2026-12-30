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

import com.google.api.client.http.CountingHttpTransport;
import com.google.api.client.http.HttpTransport;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.auth.http.HttpTransportFactory;

/**
 * Gives GCS a transport that records each request.  GCS asks its
 * ServiceLoader for this factory when a store sets none of its own.
 */
public final class CountingHttpTransportFactory
        implements HttpTransportFactory {
    @Override
    public HttpTransport create() {
        return new CountingHttpTransport(new NetHttpTransport());
    }
}
