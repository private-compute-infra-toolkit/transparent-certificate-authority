/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.google.tca.server;

import static com.google.common.truth.Truth.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.google.mbs.domain.AttestationToken;
import com.google.mbs.domain.SelfSignedBundle;
import com.google.mbs.domain.SelfSignedBundleWithEpoch;
import com.google.mbs.domain.TrustPackage;
import com.google.mbs.domain.TrustPackageProvider;
import com.linecorp.armeria.client.WebClient;
import com.linecorp.armeria.common.AggregatedHttpResponse;
import com.linecorp.armeria.common.HttpHeaderNames;
import com.linecorp.armeria.common.HttpHeaders;
import com.linecorp.armeria.common.HttpStatus;
import io.grpc.ServerServiceDefinition;
import io.micrometer.prometheusmetrics.PrometheusConfig;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class TcaServerTest {

  private TransparentCertificateAuthorityGrpcHandler service;
  private TrustedCertificateAuthorityGrpcHandler legacyService;
  private AuthInterceptor authInterceptor;
  private PrometheusMeterRegistry meterRegistry;
  private TrustPackageProvider certificateProvider;
  private SelfSignedBundle mockBundle;
  private TcaServer tcaServer;

  @Before
  public void setUp() {
    service = mock(TransparentCertificateAuthorityGrpcHandler.class);
    when(service.bindService()).thenReturn(ServerServiceDefinition.builder("tca.service").build());

    legacyService = mock(TrustedCertificateAuthorityGrpcHandler.class);
    when(legacyService.bindService())
        .thenReturn(ServerServiceDefinition.builder("legacy.service").build());

    authInterceptor = mock(AuthInterceptor.class);
    meterRegistry = new PrometheusMeterRegistry(PrometheusConfig.DEFAULT);
    certificateProvider = mock(TrustPackageProvider.class);
    mockBundle =
        new SelfSignedBundle(
            mock(X509Certificate.class),
            mock(PrivateKey.class),
            AttestationToken.fromBytes(new byte[0]));
  }

  @After
  public void tearDown() {
    if (tcaServer != null) {
      tcaServer.stop().join();
    }
  }

  @Test
  public void healthCheck_returnsOkWhenServingAndCertificateAvailable() {
    when(certificateProvider.getActiveTrustPackage())
        .thenReturn(
            new TrustPackage(List.of(new SelfSignedBundleWithEpoch(0, mockBundle)), List.of()));

    tcaServer =
        new TcaServer(
            0, service, legacyService, authInterceptor, meterRegistry, certificateProvider);
    tcaServer.start().join();

    assertThat(tcaServer.isHealthy()).isTrue();

    WebClient client = WebClient.of("http://127.0.0.1:" + tcaServer.port());
    AggregatedHttpResponse response = client.get("/healthz").aggregate().join();
    assertThat(response.status()).isEqualTo(HttpStatus.OK);
  }

  @Test
  public void healthCheck_returnsServiceUnavailableWhenSelfSignedBundlesEmpty() {
    when(certificateProvider.getActiveTrustPackage())
        .thenReturn(new TrustPackage(List.of(), List.of()));

    tcaServer =
        new TcaServer(
            0, service, legacyService, authInterceptor, meterRegistry, certificateProvider);
    tcaServer.start().join();

    assertThat(tcaServer.isHealthy()).isFalse();

    WebClient client = WebClient.of("http://127.0.0.1:" + tcaServer.port());
    AggregatedHttpResponse response = client.get("/healthz").aggregate().join();
    assertThat(response.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
  }

  @Test
  public void healthCheck_returnsServiceUnavailableWhenCertificateThrowsIllegalStateException() {
    when(certificateProvider.getActiveTrustPackage())
        .thenThrow(
            new IllegalStateException(
                "Measurement-bound certificate has not been initialized yet"));

    tcaServer =
        new TcaServer(
            0, service, legacyService, authInterceptor, meterRegistry, certificateProvider);
    tcaServer.start().join();

    assertThat(tcaServer.isHealthy()).isFalse();

    WebClient client = WebClient.of("http://127.0.0.1:" + tcaServer.port());
    AggregatedHttpResponse response = client.get("/healthz").aggregate().join();
    assertThat(response.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
  }

  @Test
  public void healthCheck_returnsServiceUnavailableWhenServerStopped() {
    when(certificateProvider.getActiveTrustPackage())
        .thenReturn(
            new TrustPackage(List.of(new SelfSignedBundleWithEpoch(0, mockBundle)), List.of()));

    tcaServer =
        new TcaServer(
            0, service, legacyService, authInterceptor, meterRegistry, certificateProvider);
    tcaServer.start().join();
    tcaServer.stop().join();

    assertThat(tcaServer.isHealthy()).isFalse();
  }

  @Test
  public void server_configuresIdleTimeoutGreaterThanAlbIdleTimeout() {
    tcaServer =
        new TcaServer(
            0, service, legacyService, authInterceptor, meterRegistry, certificateProvider);

    // Verify Armeria idle timeout is configured to 65 seconds (65000 ms) to exceed ALB's 60s idle
    // timeout.
    assertThat(tcaServer.getServer().config().idleTimeoutMillis()).isEqualTo(65000L);
  }

  @Test
  public void sanitizeRequestHeaders_redactsAuthorizationAndPreservesOtherHeaders() {
    HttpHeaders input =
        HttpHeaders.builder()
            .add(HttpHeaderNames.AUTHORIZATION, "AWS-STS-GetCallerIdentity secret-proof")
            .add("x-request-id", "req-123")
            .build();

    HttpHeaders sanitized = TcaServer.sanitizeRequestHeaders(input);

    assertThat(sanitized.get(HttpHeaderNames.AUTHORIZATION)).isEqualTo("[REDACTED]");
    assertThat(sanitized.get("x-request-id")).isEqualTo("req-123");
  }

  @Test
  public void sanitizeRequestHeaders_withoutAuthorization_returnsUnchangedHeaders() {
    HttpHeaders input = HttpHeaders.of("x-request-id", "req-123");

    assertThat(TcaServer.sanitizeRequestHeaders(input)).isSameInstanceAs(input);
  }
}
