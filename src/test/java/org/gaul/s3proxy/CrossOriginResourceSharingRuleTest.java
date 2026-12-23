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

package org.gaul.s3proxy;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.StringReader;
import java.util.List;
import java.util.Properties;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

public final class CrossOriginResourceSharingRuleTest {
    private CrossOriginResourceSharing corsAll;
    private CrossOriginResourceSharing corsCfg;
    private CrossOriginResourceSharing corsOff;

    @BeforeEach
    public void setUp() throws Exception {
        // CORS Allow All
        corsAll = new CrossOriginResourceSharing();
        // CORS Configured
        corsCfg = new CrossOriginResourceSharing(
                List.of("https://example\\.com",
                        "https://.+\\.example\\.com",
                        "https://example\\.cloud"),
                List.of("GET", "PUT"),
                List.of("Accept", "Content-Type"),
                List.of(),
                "true");
        // CORS disabled
        corsOff = new CrossOriginResourceSharing(null, null, null, null, null);
    }

    @Test
    public void testCorsOffOrigin() throws Exception {
        String probe = "";
        assertThat(corsOff.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isFalse();
        probe = "https://example.com";
        assertThat(corsOff.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isFalse();
    }

    @Test
    public void testCorsOffMethod() throws Exception {
        String probe = "";
        assertThat(corsOff.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isFalse();
        probe = "GET";
        assertThat(corsOff.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isFalse();
    }

    @Test
    public void testCorsOffHeader() throws Exception {
        String probe = "";
        assertThat(corsOff.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isFalse();
        probe = "Accept";
        assertThat(corsOff.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isFalse();
        probe = "Accept, Content-Type";
        assertThat(corsOff.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isFalse();
    }

    @Test
    public void testCorsAllOrigin() throws Exception {
        String probe = "";
        assertThat(corsAll.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isFalse();
        probe = "https://example.com";
        assertThat(corsAll.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isTrue();
        probe = "https://sub.example.com";
        assertThat(corsAll.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isTrue();
    }

    @Test
    public void testCorsAllMethod() throws Exception {
        String probe = "";
        assertThat(corsAll.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isFalse();
        probe = "PATCH";
        assertThat(corsAll.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isFalse();
        probe = "GET";
        assertThat(corsAll.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isTrue();
        probe = "PUT";
        assertThat(corsAll.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isTrue();
        probe = "POST";
        assertThat(corsAll.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isTrue();
        probe = "HEAD";
        assertThat(corsAll.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isTrue();
        probe = "DELETE";
        assertThat(corsAll.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isTrue();
    }

    @Test
    public void testCorsAllHeader() throws Exception {
        String probe = "";
        assertThat(corsAll.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isFalse();
        probe = "Accept";
        assertThat(corsAll.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isTrue();
        probe = "Accept, Content-Type";
        assertThat(corsAll.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isTrue();
    }

    @Test
    public void testCorsCfgOrigin() throws Exception {
        String probe = "";
        assertThat(corsCfg.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isFalse();
        probe = "https://example.org";
        assertThat(corsCfg.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isFalse();
        probe = "https://example.com";
        assertThat(corsCfg.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isTrue();
        probe = "https://sub.example.com";
        assertThat(corsCfg.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isTrue();
        probe = "https://example.cloud";
        assertThat(corsCfg.isOriginAllowed(probe))
                .as("check '%s' as origin", probe).isTrue();
    }

    @Test
    public void testCorsCfgMethod() throws Exception {
        String probe = "";
        assertThat(corsCfg.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isFalse();
        probe = "PATCH";
        assertThat(corsCfg.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isFalse();
        probe = "GET";
        assertThat(corsCfg.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isTrue();
        probe = "PUT";
        assertThat(corsCfg.isMethodAllowed(probe))
                .as("check '%s' as method", probe).isTrue();
    }

    @Test
    public void testCorsCfgHeader() throws Exception {
        String probe = "";
        assertThat(corsCfg.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isFalse();
        probe = "Accept-Language";
        assertThat(corsCfg.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isFalse();
        probe = "Accept, Accept-Encoding";
        assertThat(corsCfg.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isFalse();
        probe = "Accept";
        assertThat(corsCfg.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isTrue();
        probe = "Accept, Content-Type";
        assertThat(corsCfg.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isTrue();
        // Header names are case-insensitive; browsers send them lowercased.
        probe = "content-type";
        assertThat(corsCfg.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isTrue();
        probe = "ACCEPT";
        assertThat(corsCfg.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isTrue();
        // Browsers separate with a bare comma, not ", ".
        probe = "accept,content-type";
        assertThat(corsCfg.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isTrue();
        // A disallowed header is still rejected regardless of case.
        probe = "accept,x-not-allowed";
        assertThat(corsCfg.isEveryHeaderAllowed(probe))
                .as("check '%s' as header", probe).isFalse();
    }

    @Test
    public void testAllowCredentials() {
        assertThat(corsOff.isAllowCredentials()).isFalse();
        assertThat(corsCfg.isAllowCredentials()).isTrue();
    }

    @Test
    public void testEqualWhenBuiltFromTheSameSettings() {
        // Each --properties file builds its own instance; Main requires them
        // to compare equal, or a multi-backend S3Proxy with CORS exits.
        CrossOriginResourceSharing same = new CrossOriginResourceSharing(
                List.of("https://example\\.cloud",
                        "https://example\\.com",
                        "https://.+\\.example\\.com"),
                List.of("GET", "PUT"),
                List.of("Accept", "Content-Type"),
                List.of(),
                "true");
        assertThat(same).isEqualTo(corsCfg);
        assertThat(same.hashCode()).isEqualTo(corsCfg.hashCode());
        assertThat(new CrossOriginResourceSharing()).isEqualTo(corsAll);
        assertThat(new CrossOriginResourceSharing(null, null, null, null,
                null)).isEqualTo(corsOff);
        // null and "" both mean no credentials.
        assertThat(CrossOriginResourceSharing.disabled()).isEqualTo(corsOff);
        assertThat(CrossOriginResourceSharing.disabled().hashCode())
                .isEqualTo(corsOff.hashCode());
    }

    @Test
    public void testNotEqualWhenSettingsDiffer() {
        List<String> origins = List.of("https://example\\.com",
                "https://.+\\.example\\.com", "https://example\\.cloud");
        List<String> methods = List.of("GET", "PUT");
        List<String> headers = List.of("Accept", "Content-Type");
        assertThat(new CrossOriginResourceSharing(
                List.of("https://example\\.com"), methods, headers,
                List.of(), "true")).isNotEqualTo(corsCfg);
        assertThat(new CrossOriginResourceSharing(origins, List.of("GET"),
                headers, List.of(), "true")).isNotEqualTo(corsCfg);
        assertThat(new CrossOriginResourceSharing(origins, methods,
                headers, List.of("ETag"), "true")).isNotEqualTo(corsCfg);
        assertThat(new CrossOriginResourceSharing(origins, methods,
                List.of("Accept"), List.of(), "true")).isNotEqualTo(corsCfg);
        assertThat(new CrossOriginResourceSharing(origins, methods,
                headers, List.of(), "")).isNotEqualTo(corsCfg);
        // "*" leaves no origin patterns, so only anyOriginAllowed differs.
        var noOrigins = new CrossOriginResourceSharing(List.of(), methods,
                headers, List.of(), "");
        assertThat(new CrossOriginResourceSharing(List.of("*"), methods,
                headers, List.of(), "")).isNotEqualTo(noOrigins);
    }

    @Test
    public void testBuildersFromSeparatePropertiesAreEqual()
            throws Exception {
        // What Main checks before starting with several --properties files:
        // backends differ only in their keys, which equals ignores.
        S3Proxy.Builder first = S3Proxy.Builder.fromProperties(
                backendProperties("first-identity", "first-credential"));
        S3Proxy.Builder second = S3Proxy.Builder.fromProperties(
                backendProperties("second-identity", "second-credential"));
        assertThat(second).isEqualTo(first);
        assertThat(second.hashCode()).isEqualTo(first.hashCode());

        Properties otherOrigin = backendProperties("second-identity",
                "second-credential");
        otherOrigin.setProperty(
                S3ProxyConstants.PROPERTY_CORS_ALLOW_ORIGINS,
                "https://example\\.com");
        S3Proxy.Builder otherCorsBuilder =
                S3Proxy.Builder.fromProperties(otherOrigin);
        assertThat(otherCorsBuilder)
                .isNotEqualTo(first);
        assertThat(first.differingProperties(otherCorsBuilder))
                .contains("s3proxy.cors-*");
    }

    @Test
    public void testBuildersFromSeparatePropertiesMustMatchGlobalSettings()
            throws Exception {
        S3Proxy.Builder first = S3Proxy.Builder.fromProperties(
                backendProperties("first-identity", "first-credential"));
        String[][] differingProperties = {
            {S3ProxyConstants.PROPERTY_AUTHORIZATION, "aws-v4"},
            {S3ProxyConstants.PROPERTY_MAXIMUM_TIME_SKEW, "60"},
            {S3ProxyConstants.PROPERTY_JETTY_MAX_THREADS, "201"},
            {S3ProxyConstants.PROPERTY_JETTY_IDLE_TIMEOUT, "60000"},
            {S3ProxyConstants.PROPERTY_METRICS_ENABLED, "true"},
            {S3ProxyConstants.PROPERTY_METRICS_PORT, "8081"},
            {S3ProxyConstants.PROPERTY_METRICS_HOST, "127.0.0.1"}
        };

        for (String[] differingProperty : differingProperties) {
            Properties properties = backendProperties("second-identity",
                    "second-credential");
            properties.setProperty(differingProperty[0], differingProperty[1]);
            S3Proxy.Builder second = S3Proxy.Builder.fromProperties(properties);
            assertThat(second)
                    .as("builders differing in %s",
                            differingProperty[0])
                    .isNotEqualTo(first);
            assertThat(first.differingProperties(second))
                    .contains(differingProperty[0]);
            assertThat(second.differingProperties(first))
                    .contains(differingProperty[0]);
        }

        Properties properties = backendProperties("second-identity",
                "second-credential");
        properties.setProperty(S3ProxyConstants.PROPERTY_AUTHORIZATION,
                "aws-v4");
        properties.setProperty(S3ProxyConstants.PROPERTY_METRICS_ENABLED,
                "true");
        List<String> differenceNames = first.differingProperties(
                S3Proxy.Builder.fromProperties(properties));
        assertThat(differenceNames)
                .containsExactly(S3ProxyConstants.PROPERTY_AUTHORIZATION,
                        S3ProxyConstants.PROPERTY_METRICS_ENABLED);
        assertThat(Main.multipleConfigurationsError(differenceNames))
                .contains(S3ProxyConstants.PROPERTY_AUTHORIZATION,
                        S3ProxyConstants.PROPERTY_METRICS_ENABLED);
    }

    /**
     * Properties.load drops the backslash of "\.", so the origins of a
     * properties file arrive with bare dots.  Those must still match only a
     * dot, while quantified dots and quotations keep their meaning.
     */
    @Test
    public void testBuilderEscapesBareDotsInOrigins() throws Exception {
        Properties properties = backendProperties("identity", "credential");
        properties.load(new StringReader(
                "s3proxy.cors-allow-origins=https://example\\.com" +
                " https://.+\\.example\\.com https://app.{2}.example.net" +
                " \\\\Qhttps://quoted.example.org\\\\E\n"));
        assertThat(properties.getProperty(
                S3ProxyConstants.PROPERTY_CORS_ALLOW_ORIGINS))
                .startsWith("https://example.com https://.+.example.com ");

        S3Proxy.Builder expected = S3Proxy.Builder.fromProperties(
                backendProperties("identity", "credential"))
                .corsRules(new CrossOriginResourceSharing(
                        List.of("https://example\\.com",
                                "https://.+\\.example\\.com",
                                "https://app.{2}\\.example\\.net",
                                Pattern.quote("https://quoted.example.org")),
                        List.of("GET", "HEAD", "PUT", "POST"), List.of("*"),
                        List.of("ETag"), ""));
        assertThat(S3Proxy.Builder.fromProperties(properties))
                .isEqualTo(expected);
    }

    private static Properties backendProperties(String identity,
            String credential) {
        var properties = new Properties();
        properties.setProperty(S3ProxyConstants.PROPERTY_ENDPOINT,
                "http://127.0.0.1:0");
        properties.setProperty(S3ProxyConstants.PROPERTY_AUTHORIZATION,
                "aws-v2-or-v4");
        properties.setProperty(S3ProxyConstants.PROPERTY_IDENTITY, identity);
        properties.setProperty(S3ProxyConstants.PROPERTY_CREDENTIAL,
                credential);
        properties.setProperty(S3ProxyConstants.PROPERTY_CORS_ALLOW_ORIGINS,
                "https://example\\.com https://.+\\.example\\.com");
        properties.setProperty(S3ProxyConstants.PROPERTY_CORS_ALLOW_METHODS,
                "GET HEAD PUT POST");
        properties.setProperty(S3ProxyConstants.PROPERTY_CORS_ALLOW_HEADERS,
                "*");
        properties.setProperty(S3ProxyConstants.PROPERTY_CORS_EXPOSED_HEADERS,
                "ETag");
        return properties;
    }
}
