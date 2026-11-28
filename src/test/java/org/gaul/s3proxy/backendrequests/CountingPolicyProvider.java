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

import java.net.URISyntaxException;

import com.azure.core.http.HttpPipelineCallContext;
import com.azure.core.http.policy.AfterRetryPolicyProvider;
import com.azure.core.http.policy.HttpPipelinePolicy;
import com.azure.core.http.policy.HttpPipelineSyncPolicy;

/**
 * Records each request an Azure client sends.  Azure adds the policy this
 * provider makes to every pipeline it builds, after the retry policy, so it
 * sees each attempt.
 */
public final class CountingPolicyProvider
        implements AfterRetryPolicyProvider {
    /** What BlobBatch keeps with each operation it signs but never sends. */
    private static final String BATCH_OPERATION = "Batch-Operation-Info";

    @Override
    public HttpPipelinePolicy create() {
        return new HttpPipelineSyncPolicy() {
            @Override
            protected void beforeSendingRequest(
                    HttpPipelineCallContext context) {
                // A batch passes each of its operations through a pipeline
                // like this one to sign it, and sends them in its own
                // request.
                if (context.getData(BATCH_OPERATION).isPresent()) {
                    return;
                }
                var request = context.getHttpRequest();
                try {
                    BackendRequests.record(request.getHttpMethod().name(),
                            request.getUrl().toURI());
                } catch (URISyntaxException e) {
                    throw new IllegalStateException(e);
                }
            }
        };
    }
}
