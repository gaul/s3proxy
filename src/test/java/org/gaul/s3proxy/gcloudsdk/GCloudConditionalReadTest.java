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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;

/**
 * Which of a read's conditions failed decides between 412 and 304, so the
 * store that judges them says which.  It said 412 for all four and the
 * frontend took a 412 beside an If-Match or If-Unmodified-Since for theirs,
 * where S3 answers 304 once those hold and the If-None-Match matches
 * (measured on S3, 2026-12-28).
 */
public final class GCloudConditionalReadTest {
    private static final String ETAG = "\"0123456789abcdef\"";
    private static final Instant MODIFIED =
            Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant LATER = MODIFIED.plusSeconds(3600);

    private static int status(GetObjectRequest.Builder request) {
        try {
            GCloudBlobStore.enforceConditionalGet(request.build(), ETAG,
                    MODIFIED);
        } catch (S3Exception e) {
            assertThat(e.awsErrorDetails().sdkHttpResponse()
                    .firstMatchingHeader("ETag")).contains(ETAG);
            return e.statusCode();
        }
        return 200;
    }

    @Test
    public void testIfNoneMatchBesideAConditionThatHolds() {
        assertThat(status(GetObjectRequest.builder().ifMatch(ETAG)
                .ifNoneMatch(ETAG))).isEqualTo(304);
        assertThat(status(GetObjectRequest.builder().ifMatch("*")
                .ifNoneMatch("*"))).isEqualTo(304);
        assertThat(status(GetObjectRequest.builder()
                .ifUnmodifiedSince(LATER).ifNoneMatch(ETAG))).isEqualTo(304);
        assertThat(status(GetObjectRequest.builder().ifMatch(ETAG)
                .ifModifiedSince(LATER))).isEqualTo(304);
    }

    @Test
    public void testEachConditionAlone() {
        assertThat(status(GetObjectRequest.builder().ifMatch("\"other\"")))
                .isEqualTo(412);
        assertThat(status(GetObjectRequest.builder()
                .ifUnmodifiedSince(MODIFIED.minusSeconds(1)))).isEqualTo(412);
        assertThat(status(GetObjectRequest.builder().ifNoneMatch(ETAG)))
                .isEqualTo(304);
        assertThat(status(GetObjectRequest.builder()
                .ifModifiedSince(MODIFIED))).isEqualTo(304);
        // a failed If-Match is 412 whatever else matches
        assertThat(status(GetObjectRequest.builder().ifMatch("\"other\"")
                .ifNoneMatch(ETAG))).isEqualTo(412);
    }

    @Test
    public void testConditionsThatHold() {
        assertThat(status(GetObjectRequest.builder().ifMatch(ETAG)
                .ifNoneMatch("\"other\"")
                .ifModifiedSince(MODIFIED.minusSeconds(1))
                .ifUnmodifiedSince(LATER))).isEqualTo(200);
        assertThatThrownBy(() -> GCloudBlobStore.enforceConditionalGet(
                GetObjectRequest.builder().ifNoneMatch("*").build(),
                /*eTag=*/ null, MODIFIED))
                .isInstanceOfSatisfying(S3Exception.class, e ->
                        assertThat(e.statusCode()).isEqualTo(304));
    }
}
