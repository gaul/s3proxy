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

import java.util.Comparator;

/** The order S3 lists keys in. */
public final class KeyOrder {
    /**
     * By the bytes of their UTF-8 encoding, which is by code point.
     * String.compareTo goes by UTF-16 code unit, and differs in one place:
     * a character past U+FFFF, such as an emoji, is spelled there with
     * surrogates, which sort before U+E000 to U+FFFF where the character
     * itself sorts after them.  A page of a backend's listing cut by the
     * one order and resumed by the other skips the keys in between.
     */
    public static final Comparator<String> UTF_8 = KeyOrder::compareUtf8;

    private KeyOrder() {
        throw new AssertionError("intentionally unimplemented");
    }

    private static int compareUtf8(String left, String right) {
        int length = Math.min(left.length(), right.length());
        for (int i = 0; i < length; ++i) {
            char l = left.charAt(i);
            char r = right.charAt(i);
            if (l == r) {
                continue;
            }
            boolean surrogate = Character.isSurrogate(l);
            if (surrogate != Character.isSurrogate(r)) {
                // only a character past U+FFFF is spelled with one, and it
                // sorts after every other
                return surrogate ? 1 : -1;
            }
            return Character.compare(l, r);
        }
        return Integer.compare(left.length(), right.length());
    }
}
