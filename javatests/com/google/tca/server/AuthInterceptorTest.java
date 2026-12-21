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
import static com.google.tca.domain.metric.Status.FAILURE;
import static com.google.tca.domain.metric.Status.SUCCESS;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.tca.adapters.oidc.OidcJwtAuthenticator;
import com.google.tca.adapters.sts.AwsStsAuthenticator;
import com.google.tca.domain.TimeProvider;
import com.google.tca.domain.metric.Metrics;
import io.grpc.Context;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.Status;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;
import org.mockito.ArgumentCaptor;

@RunWith(JUnit4.class)
public final class AuthInterceptorTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final String REGION = "us-east-1";
  private static final String ACCOUNT = "123456789012";
  private static final String AUDIENCE =
      "https://tca.local.test/v1/certificates:issue?pubkey_sha256=" + "a".repeat(64);
  private static final String EXPECTED_SIGNED_HEADERS =
      "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-tca-audience";

  private MockWebServer mockStsServer;
  private KeyPair jwtKeyPair;
  private Metrics metrics;
  private AuthInterceptor interceptor;

  @Before
  public void setUp() throws Exception {
    mockStsServer = new MockWebServer();
    mockStsServer.start();
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
    jwtKeyPair = kpg.generateKeyPair();
    metrics = mock(Metrics.class);
    AwsInstanceMetadata metadata =
        AwsInstanceMetadata.builder()
            .setRegion(REGION)
            .setAccountId(ACCOUNT)
            .setEnvironment("dev")
            .setDomain("pcit.goog")
            .setInstanceId("i-tca")
            .build();
    OidcJwtAuthenticator oidcAuthenticator =
        new OidcJwtAuthenticator(header -> jwtKeyPair.getPublic(), metrics);
    Instant fixedNow = Instant.parse("2026-12-10T12:00:00Z");
    TimeProvider timeProvider =
        new TimeProvider() {
          @Override
          public long currentTimeMillis() {
            return fixedNow.toEpochMilli();
          }

          @Override
          public Instant now() {
            return fixedNow;
          }
        };
    AwsStsAuthenticator stsAuthenticator =
        new AwsStsAuthenticator(
            metadata,
            HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(),
            mockStsServer.url("/").uri(),
            timeProvider,
            metrics,
            AwsStsAuthenticator.DEFAULT_MAX_CONCURRENT_REQUESTS);
    interceptor =
        new AuthInterceptor(
            Map.of(
                OidcJwtAuthenticator.AUTH_SCHEME, oidcAuthenticator,
                AwsStsAuthenticator.AUTH_SCHEME, stsAuthenticator),
            metrics);
  }

  @After
  public void tearDown() throws Exception {
    mockStsServer.shutdown();
  }

  @Test
  public void interceptCall_missingOrUnsupportedHeader_closesUnauthenticated() {
    assertRejectedWithCode(new Metadata(), Status.Code.UNAUTHENTICATED);

    Metadata unsupported = new Metadata();
    unsupported.put(AuthInterceptor.AUTHORIZATION_METADATA_KEY, "Basic dXNlcjpwYXNz");
    assertRejectedWithCode(unsupported, Status.Code.UNAUTHENTICATED);

    verify(metrics, times(2)).incrementAuthenticationCounter(FAILURE);
  }

  @Test
  public void interceptCall_duplicateAuthorizationHeaders_closesUnauthenticated() {
    Metadata headers = new Metadata();
    String validBearer = "Bearer " + RequestUtils.createJwtToken(jwtKeyPair.getPrivate(), AUDIENCE);
    headers.put(AuthInterceptor.AUTHORIZATION_METADATA_KEY, validBearer);
    headers.put(AuthInterceptor.AUTHORIZATION_METADATA_KEY, validBearer);

    assertRejectedWithCode(headers, Status.Code.UNAUTHENTICATED);
    verify(metrics).incrementAuthenticationCounter(FAILURE);
  }

  @Test
  public void interceptCall_validBearerJwt_populatesContextAndRecordsSuccess() {
    Metadata headers = new Metadata();
    headers.put(
        AuthInterceptor.AUTHORIZATION_METADATA_KEY,
        "Bearer " + RequestUtils.createJwtToken(jwtKeyPair.getPrivate(), AUDIENCE));
    AtomicReference<Context> captured = new AtomicReference<>();

    interceptor.interceptCall(mockCall(), headers, capturingHandler(captured));

    Context ctx = captured.get();
    assertThat(ctx).isNotNull();
    assertThat(AuthInterceptor.ISSUER_CONTEXT_KEY.get(ctx))
        .isEqualTo("https://accounts.google.com");
    assertThat(AuthInterceptor.SUBJECT_CONTEXT_KEY.get(ctx)).isEqualTo("jwt-token-test-sub");
    assertThat(AuthInterceptor.AUDIENCE_CONTEXT_KEY.get(ctx)).containsExactly(AUDIENCE);
    verify(metrics).incrementAuthenticationCounter(SUCCESS);
    verify(metrics).recordOidcAuthenticationTime(any(Duration.class));
  }

  @Test
  public void interceptCall_invalidBearerJwt_closesUnauthenticated() {
    Metadata headers = new Metadata();
    headers.put(AuthInterceptor.AUTHORIZATION_METADATA_KEY, "Bearer not.a.valid.jwt");

    assertRejectedWithCode(headers, Status.Code.UNAUTHENTICATED);
    verify(metrics).incrementAuthenticationCounter(FAILURE);
    verify(metrics).recordOidcAuthenticationTime(any(Duration.class));
  }

  @Test
  public void interceptCall_validAwsStsProof_populatesAwsContextAndRecordsSuccess()
      throws Exception {
    String assumedRoleArn =
        "arn:aws:sts::" + ACCOUNT + ":assumed-role/krs-ec2-role-us-east-1/i-0123456789abcdef0";
    mockStsServer.enqueue(
        new MockResponse()
            .setResponseCode(200)
            .addHeader("Content-Type", "application/json")
            .setBody(
                String.format(
                    "{\"GetCallerIdentityResponse\":{\"GetCallerIdentityResult\":"
                        + "{\"Account\":\"%s\",\"Arn\":\"%s\",\"UserId\":\"AROA123:i-123\"}}}",
                    ACCOUNT, assumedRoleArn)));
    Metadata headers = new Metadata();
    headers.put(AuthInterceptor.AUTHORIZATION_METADATA_KEY, buildValidStsHeader());
    AtomicReference<Context> captured = new AtomicReference<>();

    interceptor.interceptCall(mockCall(), headers, capturingHandler(captured));

    Context ctx = captured.get();
    assertThat(ctx).isNotNull();
    assertThat(AuthInterceptor.ISSUER_CONTEXT_KEY.get(ctx))
        .isEqualTo(AwsStsAuthenticator.AWS_STS_ISSUER);
    assertThat(AuthInterceptor.SUBJECT_CONTEXT_KEY.get(ctx))
        .isEqualTo("arn:aws:iam::" + ACCOUNT + ":role/krs-ec2-role-us-east-1");
    assertThat(AuthInterceptor.AUDIENCE_CONTEXT_KEY.get(ctx)).containsExactly(AUDIENCE);
    verify(metrics).incrementStsAuthenticationCounter(SUCCESS);
    verify(metrics).recordStsAuthenticationTime(any(Duration.class));
  }

  @Test
  public void interceptCall_awsStsErrors_mapToUnauthenticatedAndUnavailable() throws Exception {
    mockStsServer.enqueue(new MockResponse().setResponseCode(403).setBody("Forbidden"));
    Metadata headers = new Metadata();
    headers.put(AuthInterceptor.AUTHORIZATION_METADATA_KEY, buildValidStsHeader());
    assertRejectedWithCode(headers, Status.Code.UNAUTHENTICATED);

    mockStsServer.enqueue(new MockResponse().setResponseCode(503).setBody("Unavailable"));
    assertRejectedWithCode(headers, Status.Code.UNAVAILABLE);

    verify(metrics, times(2)).incrementStsAuthenticationCounter(FAILURE);
    verify(metrics, times(2)).recordStsAuthenticationTime(any(Duration.class));
  }

  private void assertRejectedWithCode(Metadata headers, Status.Code expectedCode) {
    ServerCall<Object, Object> call = mockCall();
    @SuppressWarnings("unchecked")
    ServerCallHandler<Object, Object> next = mock(ServerCallHandler.class);

    interceptor.interceptCall(call, headers, next);

    ArgumentCaptor<Status> statusCaptor = ArgumentCaptor.forClass(Status.class);
    verify(call).close(statusCaptor.capture(), any(Metadata.class));
    assertThat(statusCaptor.getValue().getCode()).isEqualTo(expectedCode);
    verify(next, never()).startCall(any(), any());
  }

  @SuppressWarnings("unchecked")
  private static ServerCall<Object, Object> mockCall() {
    return mock(ServerCall.class);
  }

  private static ServerCallHandler<Object, Object> capturingHandler(
      AtomicReference<Context> captured) {
    return (call, headers) -> {
      captured.set(Context.current());
      return new ServerCall.Listener<>() {};
    };
  }

  private static String buildValidStsHeader() throws Exception {
    String sigV4Auth =
        "AWS4-HMAC-SHA256 Credential=ASIA1234567890/20261210/"
            + REGION
            + "/sts/aws4_request, SignedHeaders="
            + EXPECTED_SIGNED_HEADERS
            + ", Signature="
            + "b".repeat(64);
    Map<String, String> proof = new LinkedHashMap<>();
    proof.put("authorization", sigV4Auth);
    proof.put("x-amz-date", "20261210T120000Z");
    proof.put("x-amz-security-token", "session-token-123");
    proof.put("x-tca-audience", AUDIENCE);
    String encoded =
        Base64.getEncoder()
            .encodeToString(MAPPER.writeValueAsString(proof).getBytes(StandardCharsets.UTF_8));
    return AwsStsAuthenticator.AUTH_SCHEME_PREFIX + encoded;
  }
}
