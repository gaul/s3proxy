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

package org.gaul.s3proxy.gcloudsdk;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

import com.sun.net.httpserver.HttpExchange;

/**
 * What the fake GCS servers of these tests make of an upload sent whole in
 * one request: a multipart/related body of the object's JSON metadata and
 * then its bytes.
 */
final class FakeGcsDirectUpload {
    private static final Pattern NAME =
            Pattern.compile("\"name\"\\s*:\\s*\"([^\"]*)\"");
    private static final byte[] CRLF = {'\r', '\n'};
    private static final byte[] HEADERS_END = {'\r', '\n', '\r', '\n'};

    /** The object an upload names and the bytes it carries. */
    static final class Upload {
        private final String name;
        private final byte[] media;

        Upload(String name, byte[] media) {
            this.name = name;
            this.media = media;
        }

        String name() {
            return name;
        }

        byte[] media() {
            return media;
        }
    }

    private FakeGcsDirectUpload() {
    }

    static boolean isDirectUpload(HttpExchange exchange) {
        String query = exchange.getRequestURI().getQuery();
        return exchange.getRequestMethod().equals("POST") &&
                query != null && query.contains("uploadType=multipart");
    }

    static Upload parse(HttpExchange exchange, byte[] body)
            throws IOException {
        if ("gzip".equals(exchange.getRequestHeaders().getFirst(
                "Content-Encoding"))) {
            try (var in = new GZIPInputStream(
                    new ByteArrayInputStream(body))) {
                body = in.readAllBytes();
            }
        }
        String contentType =
                exchange.getRequestHeaders().getFirst("Content-Type");
        String boundary = contentType.replaceFirst(".*boundary=", "")
                .replaceFirst(";.*", "").replace("\"", "");
        byte[] delimiter = ("--" + boundary)
                .getBytes(StandardCharsets.US_ASCII);
        List<byte[]> parts = new ArrayList<>();
        int start = indexOf(body, delimiter, 0);
        while (start >= 0) {
            int from = start + delimiter.length;
            int next = indexOf(body, delimiter, from);
            if (next < 0) {
                break;
            }
            // each part runs from the CRLF after one delimiter to the CRLF
            // before the next, and its content from the blank line on
            int content = indexOf(body, HEADERS_END, from) +
                    HEADERS_END.length;
            parts.add(Arrays.copyOfRange(body, content,
                    next - CRLF.length));
            start = next;
        }
        if (parts.size() != 2) {
            throw new IllegalArgumentException(
                    "expected metadata and media, got " + parts.size());
        }
        var matcher = NAME.matcher(
                new String(parts.get(0), StandardCharsets.UTF_8));
        if (!matcher.find()) {
            throw new IllegalArgumentException("metadata names no object");
        }
        return new Upload(matcher.group(1), parts.get(1));
    }

    private static int indexOf(byte[] haystack, byte[] needle, int from) {
        outer:
        for (int i = from; i <= haystack.length - needle.length; ++i) {
            for (int j = 0; j < needle.length; ++j) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
