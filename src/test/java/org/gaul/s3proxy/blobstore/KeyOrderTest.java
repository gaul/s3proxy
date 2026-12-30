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

package org.gaul.s3proxy.blobstore;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

/** Keys compare as the bytes they are encoded in do. */
public final class KeyOrderTest {
    /** On either side of the surrogates, and spelled with them. */
    private static final List<String> KEYS = List.of("", "a", "ab", "b",
            "\u00e9", "\ud7ff", "\ue000", "\uff01", "\uffff",
            "\ud800\udc00", "\ud83d\ude00", "\ud83d\ude00a",
            "\ud83d\ude01", "\udbff\udfff", "a\uff01", "a\ud83d\ude00",
            "\uff01\ud83d\ude00", "\ud83d\ude00\uff01");

    @Test
    public void testOrderIsThatOfTheEncodedBytes() {
        for (String left : KEYS) {
            for (String right : KEYS) {
                assertThat(Integer.signum(KeyOrder.UTF_8.compare(left,
                        right))).as("%s, %s", left, right)
                        .isEqualTo(Integer.signum(Arrays.compareUnsigned(
                                left.getBytes(StandardCharsets.UTF_8),
                                right.getBytes(StandardCharsets.UTF_8))));
            }
        }
    }
}
