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

package org.gaul.s3proxy.openstackswift;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.TreeMap;

import com.google.common.net.HttpHeaders;

import org.jspecify.annotations.Nullable;
import org.openstack4j.api.types.ServiceType;
import org.openstack4j.core.transport.ClientConstants;
import org.openstack4j.core.transport.HttpEntityHandler;
import org.openstack4j.core.transport.HttpMethod;
import org.openstack4j.core.transport.HttpRequest;
import org.openstack4j.core.transport.HttpResponse;
import org.openstack4j.core.transport.internal.HttpExecutor;
import org.openstack4j.model.common.Payloads;
import org.openstack4j.openstack.internal.OSClientSession.OSClientSessionV3;

/**
 * What Swift answered to one request, its status included.  openstack4j's
 * object-storage calls drop the status of most of them: a HEAD of a container
 * answers a map of headers, empty for a 404 and a 503 alike, a PUT or a copy
 * an ETag, null for any refusal, and a HEAD of an object an object unless it
 * was a 404; a listing refused with an empty body is a parse failure.
 */
final class SwiftResponse implements AutoCloseable {
    /** Most of a refusal's body to report; Swift explains one in a line. */
    private static final int MAX_FAULT_BYTES = 1024;

    private final HttpResponse response;
    private final Map<String, String> headers =
            new TreeMap<>(String.CASE_INSENSITIVE_ORDER);

    private SwiftResponse(HttpResponse response) {
        this.response = response;
        this.headers.putAll(response.headers());
    }

    /**
     * Sends one request and answers whatever came back.
     *
     * @param path beneath the account, its object name percent-encoded
     */
    static SwiftResponse send(OSClientSessionV3 session, HttpMethod method,
            String path, Map<String, String> headers,
            Map<String, String> query, @Nullable InputStream body) {
        var builder = HttpRequest.builder(Void.class)
                .endpointTokenProvider(session)
                .serviceType(ServiceType.OBJECT_STORAGE)
                .config(session.getConfig())
                .method(method)
                .path(path)
                .headers(session.getHeaders())
                .headers(headers);
        query.forEach(builder::queryParam);
        if (body != null) {
            builder.entity(Payloads.create(body))
                    .contentType(ClientConstants.CONTENT_TYPE_OCTECT_STREAM)
                    .contentType(headers.get(HttpHeaders.CONTENT_TYPE));
        }
        return new SwiftResponse(HttpExecutor.create().execute(
                builder.build()));
    }

    int status() {
        return response.getStatus();
    }

    boolean isSuccess() {
        return status() >= 200 && status() < 300;
    }

    /** The headers, whose names compare without regard to case. */
    Map<String, String> headers() {
        return headers;
    }

    @Nullable String header(String name) {
        return headers.get(name);
    }

    /** The body, whose reader must close it. */
    InputStream body() {
        return response.getInputStream();
    }

    /** The body, read as JSON. */
    <T> T read(Class<T> type) {
        return response.readEntity(type);
    }

    /** A refusal as an exception, for the cause of the one a client gets. */
    RuntimeException fault() {
        String detail;
        try {
            detail = new String(body().readNBytes(MAX_FAULT_BYTES),
                    StandardCharsets.UTF_8);
        } catch (IOException ioe) {
            detail = "";
        }
        return new RuntimeException("Swift answered " + status() + " " +
                detail);
    }

    @Override
    public void close() {
        HttpEntityHandler.closeQuietly(response);
    }
}
