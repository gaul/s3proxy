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

import software.amazon.awssdk.core.interceptor.Context;
import software.amazon.awssdk.core.interceptor.ExecutionAttributes;
import software.amazon.awssdk.core.interceptor.ExecutionInterceptor;

/**
 * Records each request an AWS SDK client sends.  The SDK finds it through
 * software/amazon/awssdk/global/handlers/execution.interceptors, so it sees
 * every client in the JVM, the tests' own S3 clients too.
 */
public final class CountingExecutionInterceptor
        implements ExecutionInterceptor {
    @Override
    public void beforeTransmission(Context.BeforeTransmission context,
            ExecutionAttributes executionAttributes) {
        var request = context.httpRequest();
        BackendRequests.record(request.method().name(), request.getUri());
    }
}
