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

package com.google.tca.adapters.sts;

import static com.google.common.truth.Truth.assertThat;
import static com.google.tca.domain.metric.Status.FAILURE;
import static com.google.tca.domain.metric.Status.SUCCESS;
import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.tca.domain.AuthenticationException;
import com.google.tca.domain.AuthenticationException.Reason;
import com.google.tca.domain.CallerIdentity;
import com.google.tca.domain.TimeProvider;
import com.google.tca.domain.metric.Metrics;
import com.google.tca.server.AwsInstanceMetadata;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class AwsStsAuthenticatorTest {

  private static final ObjectMapper MAPPER = new ObjectMapper();
  private static final String REGION = "us-east-1";
  private static final Instant NOW = Instant.parse("2026-12-10T12:00:00Z");
  private static final String AMZ_DATE = "20261210T120000Z";
  private static final String VALID_AUDIENCE =
      "https://tca.local.test/v1/certificates:issue?pubkey_sha256=" + "a".repeat(64);
  private static final String VALID_ACCOUNT = "123456789012";
  private static final String ASSUMED_ROLE_ARN =
      "arn:aws:sts::" + VALID_ACCOUNT + ":assumed-role/krs-ec2-role-us-east-1/i-0123456789abcdef0";
  private static final String NORMALIZED_ROLE_ARN =
      "arn:aws:iam::" + VALID_ACCOUNT + ":role/krs-ec2-role-us-east-1";

  private MockWebServer mockStsServer;
  private AwsInstanceMetadata metadata;
  private Metrics metrics;
  private AwsStsAuthenticator authenticator;

  @Before
  public void setUp() throws Exception {
    mockStsServer = new MockWebServer();
    mockStsServer.start();
    metrics = mock(Metrics.class);
    metadata =
        AwsInstanceMetadata.builder()
            .setRegion(REGION)
            .setAccountId(VALID_ACCOUNT)
            .setEnvironment("dev")
            .setDomain("pcit.goog")
            .setInstanceId("i-tca")
            .build();
    authenticator =
        new AwsStsAuthenticator(
            metadata,
            HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(),
            mockStsServer.url("/").uri(),
            fixedTime(NOW),
            metrics,
            AwsStsAuthenticator.DEFAULT_MAX_CONCURRENT_REQUESTS);
  }

  @After
  public void tearDown() throws Exception {
    mockStsServer.shutdown();
  }

  @Test
  public void constructor_rejectsRedirectingHttpClient() {
    HttpClient redirecting =
        HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();

    assertThrows(
        IllegalArgumentException.class,
        () ->
            new AwsStsAuthenticator(
                metadata,
                redirecting,
                mockStsServer.url("/").uri(),
                fixedTime(NOW),
                metrics,
                AwsStsAuthenticator.DEFAULT_MAX_CONCURRENT_REQUESTS));
  }

  @Test
  public void constructor_rejectsNonPositiveMaxConcurrentRequests() {
    HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    assertThrows(
        IllegalArgumentException.class,
        () ->
            new AwsStsAuthenticator(
                metadata, client, mockStsServer.url("/").uri(), fixedTime(NOW), metrics, 0));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            new AwsStsAuthenticator(
                metadata, client, mockStsServer.url("/").uri(), fixedTime(NOW), metrics, -1));
  }

  @Test
  public void authenticate_validProof_forwardsToStsAndNormalizesRoleArn() throws Exception {
    mockStsServer.enqueue(stsOkResponse(VALID_ACCOUNT, ASSUMED_ROLE_ARN));

    CallerIdentity identity = authenticator.authenticate(buildValidAuthHeader());

    assertThat(identity.issuer()).isEqualTo(AwsStsAuthenticator.AWS_STS_ISSUER);
    assertThat(identity.subject()).isEqualTo(NORMALIZED_ROLE_ARN);
    assertThat(identity.audiences()).containsExactly(VALID_AUDIENCE);
    assertThat(identity.getClientId())
        .isEqualTo(
            "https_003a_002f_002fsts.amazonaws.com/"
                + "arn_003aaws_003aiam_003a_003a123456789012_003arole_002fkrs-ec2-role-us-east-1");

    RecordedRequest recorded = mockStsServer.takeRequest(1, TimeUnit.SECONDS);
    assertThat(recorded).isNotNull();
    assertThat(recorded.getMethod()).isEqualTo("POST");
    assertThat(recorded.getBody().readUtf8()).isEqualTo(AwsStsAuthenticator.STS_BODY);
    assertThat(recorded.getHeader("Content-Type")).isEqualTo("application/x-www-form-urlencoded");
    assertThat(recorded.getHeader("Accept")).isEqualTo("application/json");
    assertThat(recorded.getHeader("X-Amz-Content-Sha256"))
        .isEqualTo(AwsStsAuthenticator.STS_BODY_SHA256);
    assertThat(recorded.getHeader("X-Amz-Security-Token")).isEqualTo("session-token-123");
    assertThat(recorded.getHeader("x-tca-audience")).isEqualTo(VALID_AUDIENCE);
    verify(metrics).incrementStsAuthenticationCounter(SUCCESS);
    verify(metrics).recordStsAuthenticationTime(any(Duration.class));
  }

  @Test
  public void authenticate_rejectsWrongSchemePrefixBeforeCallingSts() {
    assertUnauthenticated("Bearer some-jwt");
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsEmptyOrOversizedTokenBeforeCallingSts() {
    assertUnauthenticated(AwsStsAuthenticator.AUTH_SCHEME_PREFIX + "   ");
    assertUnauthenticated(AwsStsAuthenticator.AUTH_SCHEME_PREFIX + "a".repeat(16_385));
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsInvalidBase64AndMalformedJsonBeforeCallingSts() {
    assertUnauthenticated(AwsStsAuthenticator.AUTH_SCHEME_PREFIX + "not!base64!");
    String badJson =
        Base64.getEncoder().encodeToString("{not-json".getBytes(StandardCharsets.UTF_8));
    assertUnauthenticated(AwsStsAuthenticator.AUTH_SCHEME_PREFIX + badJson);
    String nullJson = Base64.getEncoder().encodeToString("null".getBytes(StandardCharsets.UTF_8));
    assertUnauthenticated(AwsStsAuthenticator.AUTH_SCHEME_PREFIX + nullJson);
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsMissingOrBlankProofFieldBeforeCallingSts() throws Exception {
    Map<String, String> blankField = new LinkedHashMap<>();
    blankField.put("authorization", sigV4Header(REGION));
    blankField.put("x-amz-date", AMZ_DATE);
    blankField.put("x-amz-security-token", "   ");
    blankField.put("x-tca-audience", VALID_AUDIENCE);
    assertUnauthenticated(encodeMap(blankField));

    Map<String, String> missingField = new LinkedHashMap<>();
    missingField.put("authorization", sigV4Header(REGION));
    missingField.put("x-amz-date", AMZ_DATE);
    missingField.put("x-tca-audience", VALID_AUDIENCE);
    assertUnauthenticated(encodeMap(missingField));
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsExtraJsonFieldBeforeCallingSts() throws Exception {
    Map<String, String> extra = new LinkedHashMap<>();
    extra.put("authorization", sigV4Header(REGION));
    extra.put("x-amz-date", AMZ_DATE);
    extra.put("x-amz-security-token", "tok");
    extra.put("x-tca-audience", VALID_AUDIENCE);
    extra.put("extra", "nope");

    assertUnauthenticated(encodeMap(extra));
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsDuplicateJsonKeyBeforeCallingSts() {
    String dupJson =
        "{\"authorization\":\""
            + sigV4Header(REGION)
            + "\",\"authorization\":\"dup\",\"x-amz-date\":\""
            + AMZ_DATE
            + "\",\"x-amz-security-token\":\"tok\",\"x-tca-audience\":\""
            + VALID_AUDIENCE
            + "\"}";

    assertUnauthenticated(
        AwsStsAuthenticator.AUTH_SCHEME_PREFIX
            + Base64.getEncoder().encodeToString(dupJson.getBytes(StandardCharsets.UTF_8)));
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsNonStringScalarProofFieldsBeforeCallingSts() {
    String numericDateJson =
        "{\"authorization\":\""
            + sigV4Header(REGION)
            + "\",\"x-amz-date\":20261210,\"x-amz-security-token\":\"tok\",\"x-tca-audience\":\""
            + VALID_AUDIENCE
            + "\"}";
    assertUnauthenticated(
        AwsStsAuthenticator.AUTH_SCHEME_PREFIX
            + Base64.getEncoder().encodeToString(numericDateJson.getBytes(StandardCharsets.UTF_8)));

    String booleanAudienceJson =
        "{\"authorization\":\""
            + sigV4Header(REGION)
            + "\",\"x-amz-date\":\""
            + AMZ_DATE
            + "\",\"x-amz-security-token\":\"tok\",\"x-tca-audience\":true}";
    assertUnauthenticated(
        AwsStsAuthenticator.AUTH_SCHEME_PREFIX
            + Base64.getEncoder()
                .encodeToString(booleanAudienceJson.getBytes(StandardCharsets.UTF_8)));
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsWrongCredentialRegionBeforeCallingSts() throws Exception {
    assertUnauthenticated(encodeProof(sigV4Header("us-west-1")));
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsUnexpectedOrDuplicateSignedHeadersBeforeCallingSts()
      throws Exception {
    String missingAudienceHeader =
        "AWS4-HMAC-SHA256 Credential=ASIA123/20261210/us-east-1/sts/aws4_request, "
            + "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"
            + " Signature="
            + "b".repeat(64);
    assertUnauthenticated(encodeProof(missingAudienceHeader));

    String fiveHeaderAuth =
        "AWS4-HMAC-SHA256 Credential=ASIA123/20261210/us-east-1/sts/aws4_request, "
            + "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-tca-audience, "
            + "Signature="
            + "b".repeat(64);
    assertUnauthenticated(encodeProof(fiveHeaderAuth));

    String duplicateSignedHeaders =
        "AWS4-HMAC-SHA256 Credential=ASIA123/20261210/us-east-1/sts/aws4_request, SignedHeaders="
            + AwsStsAuthenticator.EXPECTED_SIGNED_HEADERS
            + ", SignedHeaders=host, Signature="
            + "b".repeat(64);
    assertUnauthenticated(encodeProof(duplicateSignedHeaders));
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsInvalidOrSkewedAmzDateBeforeCallingSts() throws Exception {
    for (String badDate :
        new String[] {
          "not-a-date", "20260230T120000Z", "20261210T115459Z", "20261210T120501Z",
        }) {
      Map<String, String> proof = new LinkedHashMap<>();
      proof.put("authorization", sigV4Header(REGION));
      proof.put("x-amz-date", badDate);
      proof.put("x-amz-security-token", "session-token-123");
      proof.put("x-tca-audience", VALID_AUDIENCE);
      assertUnauthenticated(encodeMap(proof));
    }
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_rejectsMalformedAudienceBeforeCallingSts() throws Exception {
    for (String badAudience :
        new String[] {
          "http://tca.local.test/v1/certificates:issue?pubkey_sha256=" + "a".repeat(64),
          "https://tca.local.test/v1/other?pubkey_sha256=" + "a".repeat(64),
          "https://tca.local.test/v1/certificates:issue?pubkey_sha256=not-hex",
          "https://tca.local.test/v1/certificates:issue?pubkey_sha256=" + "A".repeat(64),
        }) {
      Map<String, String> proof = new LinkedHashMap<>();
      proof.put("authorization", sigV4Header(REGION));
      proof.put("x-amz-date", AMZ_DATE);
      proof.put("x-amz-security-token", "session-token-123");
      proof.put("x-tca-audience", badAudience);
      assertUnauthenticated(encodeMap(proof));
    }
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_exceedingMaxConcurrentRequests_throwsUnavailableAndReleasesPermit()
      throws Exception {
    CountDownLatch firstRequestEntered = new CountDownLatch(1);
    CountDownLatch releaseFirstRequest = new CountDownLatch(1);
    mockStsServer.setDispatcher(
        new Dispatcher() {
          @Override
          public MockResponse dispatch(RecordedRequest request) throws InterruptedException {
            firstRequestEntered.countDown();
            releaseFirstRequest.await(5, TimeUnit.SECONDS);
            return stsOkResponse(VALID_ACCOUNT, ASSUMED_ROLE_ARN);
          }
        });
    AwsStsAuthenticator singleFlightAuth =
        new AwsStsAuthenticator(
            metadata,
            HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(),
            mockStsServer.url("/").uri(),
            fixedTime(NOW),
            metrics,
            1);
    String header = buildValidAuthHeader();

    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      Future<CallerIdentity> first = executor.submit(() -> singleFlightAuth.authenticate(header));
      assertThat(firstRequestEntered.await(5, TimeUnit.SECONDS)).isTrue();

      AuthenticationException overloaded =
          assertThrows(AuthenticationException.class, () -> singleFlightAuth.authenticate(header));
      assertThat(overloaded.reason()).isEqualTo(Reason.UNAVAILABLE);

      releaseFirstRequest.countDown();
      assertThat(first.get(5, TimeUnit.SECONDS).subject()).isEqualTo(NORMALIZED_ROLE_ARN);

      // Permit is released after the first request finishes.
      assertThat(singleFlightAuth.authenticate(header).subject()).isEqualTo(NORMALIZED_ROLE_ARN);
    } finally {
      releaseFirstRequest.countDown();
      executor.shutdownNow();
    }
  }

  @Test
  public void authenticate_rejectsInvalidHttpHeaderCharactersBeforeCallingSts() throws Exception {
    Map<String, String> proof = new LinkedHashMap<>();
    proof.put("authorization", sigV4Header(REGION));
    proof.put("x-amz-date", AMZ_DATE);
    proof.put("x-amz-security-token", "tok\r\nX-Injected: bad");
    proof.put("x-tca-audience", VALID_AUDIENCE);

    assertUnauthenticated(encodeMap(proof));
    assertThat(mockStsServer.getRequestCount()).isEqualTo(0);
  }

  @Test
  public void authenticate_mapsSts403ToUnauthenticated() throws Exception {
    mockStsServer.enqueue(new MockResponse().setResponseCode(403).setBody("Forbidden"));

    assertUnauthenticated(buildValidAuthHeader());
    verify(metrics).incrementStsAuthenticationCounter(FAILURE);
    verify(metrics).recordStsAuthenticationTime(any(Duration.class));
  }

  @Test
  public void authenticate_mapsSts503ToUnavailable() throws Exception {
    mockStsServer.enqueue(new MockResponse().setResponseCode(503).setBody("Unavailable"));

    assertUnavailable(buildValidAuthHeader());
  }

  @Test
  public void authenticate_mapsSts400ThrottlingToUnavailable() throws Exception {
    mockStsServer.enqueue(
        new MockResponse()
            .setResponseCode(400)
            .setBody("{\"Error\":{\"Code\":\"Throttling\",\"Message\":\"Rate exceeded\"}}"));

    assertUnavailable(buildValidAuthHeader());
  }

  @Test
  public void authenticate_mapsSts400NonThrottlingToUnauthenticated() throws Exception {
    mockStsServer.enqueue(
        new MockResponse()
            .setResponseCode(400)
            .setBody("{\"Error\":{\"Code\":\"InvalidClientTokenId\"}}"));
    assertUnauthenticated(buildValidAuthHeader());

    mockStsServer.enqueue(new MockResponse().setResponseCode(400).setBody("not-json"));
    assertUnauthenticated(buildValidAuthHeader());
  }

  @Test
  public void authenticate_mapsIoFailureToUnavailable() throws Exception {
    mockStsServer.shutdown();

    assertUnavailable(buildValidAuthHeader());
  }

  @Test
  public void authenticate_rejectsNonAssumedRoleArn() throws Exception {
    mockStsServer.enqueue(
        stsOkResponse(VALID_ACCOUNT, "arn:aws:iam::" + VALID_ACCOUNT + ":user/alice"));
    assertUnauthenticated(buildValidAuthHeader());

    mockStsServer.enqueue(stsOkResponse(VALID_ACCOUNT, "arn:aws:iam::" + VALID_ACCOUNT + ":root"));
    assertUnauthenticated(buildValidAuthHeader());
  }

  @Test
  public void authenticate_rejectsStsAccountArnMismatch() throws Exception {
    mockStsServer.enqueue(
        stsOkResponse(
            "111122223333", "arn:aws:sts::" + VALID_ACCOUNT + ":assumed-role/krs-ec2-role/i-123"));

    assertUnauthenticated(buildValidAuthHeader());
  }

  private void assertUnauthenticated(String authHeader) {
    AuthenticationException ex =
        assertThrows(AuthenticationException.class, () -> authenticator.authenticate(authHeader));
    assertThat(ex.reason()).isEqualTo(Reason.UNAUTHENTICATED);
  }

  private void assertUnavailable(String authHeader) {
    AuthenticationException ex =
        assertThrows(AuthenticationException.class, () -> authenticator.authenticate(authHeader));
    assertThat(ex.reason()).isEqualTo(Reason.UNAVAILABLE);
  }

  private static MockResponse stsOkResponse(String account, String arn) {
    String json =
        String.format(
            "{\"GetCallerIdentityResponse\":{\"GetCallerIdentityResult\":"
                + "{\"Account\":\"%s\",\"Arn\":\"%s\",\"UserId\":\"AROA123:i-123\"}}}",
            account, arn);
    return new MockResponse()
        .setResponseCode(200)
        .addHeader("Content-Type", "application/json")
        .setBody(json);
  }

  private static String sigV4Header(String region) {
    return "AWS4-HMAC-SHA256 Credential=ASIA1234567890/20261210/"
        + region
        + "/sts/aws4_request, SignedHeaders="
        + AwsStsAuthenticator.EXPECTED_SIGNED_HEADERS
        + ", Signature="
        + "b".repeat(64);
  }

  private static String buildValidAuthHeader() throws Exception {
    return encodeProof(sigV4Header(REGION));
  }

  private static String encodeProof(String authorization) throws Exception {
    Map<String, String> proof = new LinkedHashMap<>();
    proof.put("authorization", authorization);
    proof.put("x-amz-date", AMZ_DATE);
    proof.put("x-amz-security-token", "session-token-123");
    proof.put("x-tca-audience", VALID_AUDIENCE);
    return encodeMap(proof);
  }

  private static TimeProvider fixedTime(Instant instant) {
    return new TimeProvider() {
      @Override
      public long currentTimeMillis() {
        return instant.toEpochMilli();
      }

      @Override
      public Instant now() {
        return instant;
      }
    };
  }

  private static String encodeMap(Map<String, String> proof) throws Exception {
    String encoded =
        Base64.getEncoder()
            .encodeToString(MAPPER.writeValueAsString(proof).getBytes(StandardCharsets.UTF_8));
    return AwsStsAuthenticator.AUTH_SCHEME_PREFIX + encoded;
  }
}
