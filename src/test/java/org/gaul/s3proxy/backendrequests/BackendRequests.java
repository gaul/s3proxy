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
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentLinkedQueue;

import com.google.common.base.Splitter;

/**
 * The HTTP requests the storage SDKs send, recorded by a hook that each SDK
 * loads from the test classpath by itself: an AWS execution interceptor, an
 * Azure pipeline policy, a GCS transport and an openstack4j executor.  Every
 * attempt is recorded, a retry included.  A request keeps its method, where
 * it went, its path and the names of its query parameters, but no value of
 * one, so a signature or a token is never kept.  Nothing is kept except
 * between start and stop, which the one test that reads the requests calls
 * while it runs alone.
 */
public final class BackendRequests {
    private static final Queue<Request> REQUESTS =
            new ConcurrentLinkedQueue<>();
    private static volatile boolean recording;

    private BackendRequests() {
        throw new AssertionError("intentionally unimplemented");
    }

    /** One request as it was sent. */
    public record Request(String method, String host, int port, String path,
            SortedSet<String> parameters) {
        @Override
        public String toString() {
            return method + " " + path + (parameters.isEmpty() ? "" :
                    "?" + String.join("&", parameters));
        }
    }

    /** Starts recording; the requests sent before were never kept. */
    public static void start() {
        REQUESTS.clear();
        recording = true;
    }

    /** Stops recording and forgets what was recorded. */
    public static void stop() {
        recording = false;
        REQUESTS.clear();
    }

    public static void record(String method, URI uri) {
        if (!recording) {
            return;
        }
        var parameters = new TreeSet<String>();
        String query = uri.getRawQuery();
        if (query != null && !query.isEmpty()) {
            for (String parameter : Splitter.on('&').omitEmptyStrings()
                    .split(query)) {
                int equals = parameter.indexOf('=');
                parameters.add(equals == -1 ? parameter :
                        parameter.substring(0, equals));
            }
        }
        int port = uri.getPort();
        if (port == -1) {
            port = "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
        }
        REQUESTS.add(new Request(method, String.valueOf(uri.getHost()), port,
                String.valueOf(uri.getRawPath()), parameters));
    }

    /** Returns the requests recorded since the last call and forgets them. */
    public static List<Request> drain() {
        var drained = new ArrayList<Request>();
        Request request;
        while ((request = REQUESTS.poll()) != null) {
            drained.add(request);
        }
        return drained;
    }
}
