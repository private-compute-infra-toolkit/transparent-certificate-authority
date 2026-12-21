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

import static com.google.tca.domain.AuthenticationException.Reason.UNAUTHENTICATED;
import static com.google.tca.domain.AuthenticationException.Reason.UNAVAILABLE;
import static com.google.tca.domain.metric.Status.FAILURE;
import static com.google.tca.domain.metric.Status.SUCCESS;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.google.common.flogger.FluentLogger;
import com.google.tca.domain.AuthenticationException;
import com.google.tca.domain.Authenticator;
import com.google.tca.domain.CallerIdentity;
import com.google.tca.domain.TimeProvider;
import com.google.tca.domain.metric.Metrics;
import com.google.tca.server.AwsInstanceMetadata;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.Base64;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Verifies AWS SigV4 {@code STS Identity Proof} headers ({@code Authorization:
 * AWS-STS-GetCallerIdentity <base64_json>}) produced by {@code tca-sdk}, forwards a reconstructed
 * {@code GetCallerIdentity} request to TCA's regional AWS STS endpoint, and normalizes the returned
 * {@code assumed-role} ARN into a {@link CallerIdentity}.
 *
 * <p>AWS STS verifies the SigV4 signature and timestamp skew; this class enforces the invariants
 * STS does not check ({@code SignedHeaders} covering {@code x-tca-audience}, same-region credential
 * scope, fixed regional STS endpoint/body, and {@code assumed-role} ARN normalization).
 * Audience-to-CSR binding is enforced downstream by {@link
 * com.google.tca.domain.AudienceBindingValidator}.
 */
public final class AwsStsAuthenticator implements Authenticator {
  private static final FluentLogger logger = FluentLogger.forEnclosingClass();

  public static final String AUTH_SCHEME = "AWS-STS-GetCallerIdentity";
  public static final String AUTH_SCHEME_PREFIX = AUTH_SCHEME + " ";
  public static final String AWS_STS_ISSUER = "https://sts.amazonaws.com";

  public static final int DEFAULT_MAX_CONCURRENT_REQUESTS = 20;

  static final String STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15";
  static final String STS_BODY_SHA256 =
      "ab821ae955788b0e33ebd34c208442ccfc2d406e2edc5e7a39bd6458fbb4f843";
  static final String EXPECTED_SIGNED_HEADERS =
      "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-tca-audience";

  private static final int MAX_ENCODED_TOKEN_LENGTH = 16_384;
  private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);
  private static final Duration MAX_CLOCK_SKEW = Duration.ofMinutes(5);
  private static final DateTimeFormatter AMZ_DATE_FORMATTER =
      DateTimeFormatter.ofPattern("uuuuMMdd'T'HHmmss'Z'")
          .withResolverStyle(ResolverStyle.STRICT)
          .withZone(ZoneOffset.UTC);
  private static final Set<String> THROTTLING_CODES =
      Set.of("Throttling", "ThrottlingException", "RequestLimitExceeded");

  private static final Pattern SIGV4_AUTH_PATTERN =
      Pattern.compile(
          "^AWS4-HMAC-SHA256 Credential=[^/,\\s]+/[0-9]{8}/(?<region>[^/,\\s]+)/sts/aws4_request,"
              + "\\s*SignedHeaders=(?<signedHeaders>[^,\\s]+),\\s*Signature=[0-9a-fA-F]{64}$");
  private static final Pattern AUDIENCE_PATTERN =
      Pattern.compile("^https://([^/]+)/v1/certificates:issue\\?pubkey_sha256=([a-f0-9]{64})$");
  private static final Pattern ASSUMED_ROLE_ARN_PATTERN =
      Pattern.compile("^arn:aws:sts::(?<account>[^:]+):assumed-role/(?<roleName>[^/]+)/[^/]+$");
  private static final ObjectMapper STRICT_MAPPER =
      JsonMapper.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();

  private final AwsInstanceMetadata metadata;
  private final HttpClient httpClient;
  private final URI stsEndpoint;
  private final TimeProvider timeProvider;
  private final Metrics metrics;
  private final Semaphore inFlightRequests;

  public AwsStsAuthenticator(
      AwsInstanceMetadata metadata,
      HttpClient httpClient,
      URI stsEndpoint,
      TimeProvider timeProvider,
      Metrics metrics,
      int maxConcurrentRequests) {
    this.metadata = Objects.requireNonNull(metadata, "metadata");
    this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
    if (httpClient.followRedirects() != HttpClient.Redirect.NEVER) {
      throw new IllegalArgumentException("STS HttpClient must be configured with Redirect.NEVER");
    }
    this.stsEndpoint = Objects.requireNonNull(stsEndpoint, "stsEndpoint");
    this.timeProvider = Objects.requireNonNull(timeProvider, "timeProvider");
    this.metrics = Objects.requireNonNull(metrics, "metrics");
    if (maxConcurrentRequests <= 0) {
      throw new IllegalArgumentException("maxConcurrentRequests must be positive");
    }
    this.inFlightRequests = new Semaphore(maxConcurrentRequests);
  }

  /** Authenticates a raw {@code Authorization: AWS-STS-GetCallerIdentity ...} header. */
  @Override
  public CallerIdentity authenticate(String authorizationHeader) {
    long startNano = System.nanoTime();
    try {
      ProofHeaders proof = parseProof(authorizationHeader);
      validateProof(proof, metadata.region(), timeProvider.now());
      HttpRequest stsRequest = buildStsRequest(proof);
      JsonNode result = sendStsRequest(stsRequest);
      String account = result.path("Account").asText("");
      String normalizedRoleArn = normalizeAssumedRoleArn(account, result.path("Arn").asText(""));

      logger.atInfo().log(
          "Authenticated AWS STS caller role=%s account=%s region=%s",
          normalizedRoleArn, account, metadata.region());
      metrics.incrementStsAuthenticationCounter(SUCCESS);
      metrics.recordStsAuthenticationTime(Duration.ofNanos(System.nanoTime() - startNano));
      return new CallerIdentity(AWS_STS_ISSUER, normalizedRoleArn, Set.of(proof.tcaAudience()));
    } catch (AuthenticationException e) {
      logger.atWarning().withCause(e).log("AWS STS authentication failed (%s)", e.reason());
      metrics.incrementStsAuthenticationCounter(FAILURE);
      metrics.recordStsAuthenticationTime(Duration.ofNanos(System.nanoTime() - startNano));
      throw e;
    }
  }

  private record ProofHeaders(
      String authorization, String amzDate, String securityToken, String tcaAudience) {}

  private static ProofHeaders parseProof(String authorizationHeader) {
    if (!authorizationHeader.startsWith(AUTH_SCHEME_PREFIX)) {
      throw new AuthenticationException(UNAUTHENTICATED, "Invalid AWS STS Authorization scheme");
    }
    String encodedToken = authorizationHeader.substring(AUTH_SCHEME_PREFIX.length()).trim();
    if (encodedToken.isEmpty() || encodedToken.length() > MAX_ENCODED_TOKEN_LENGTH) {
      throw new AuthenticationException(UNAUTHENTICATED, "Invalid AWS STS proof token length");
    }
    JsonNode node;
    try {
      node = STRICT_MAPPER.readTree(Base64.getDecoder().decode(encodedToken));
    } catch (IllegalArgumentException | IOException e) {
      throw new AuthenticationException(UNAUTHENTICATED, "AWS STS proof is not valid Base64 JSON");
    }
    if (node == null || !node.isObject() || node.size() != 4) {
      throw new AuthenticationException(
          UNAUTHENTICATED, "AWS STS proof must contain 4 non-empty string header fields");
    }
    return new ProofHeaders(
        requireNonBlankStringField(node, "authorization"),
        requireNonBlankStringField(node, "x-amz-date"),
        requireNonBlankStringField(node, "x-amz-security-token"),
        requireNonBlankStringField(node, "x-tca-audience"));
  }

  private static String requireNonBlankStringField(JsonNode node, String fieldName) {
    JsonNode field = node.get(fieldName);
    if (field == null || !field.isTextual() || field.asText().isBlank()) {
      throw new AuthenticationException(
          UNAUTHENTICATED, "AWS STS proof must contain 4 non-empty string header fields");
    }
    return field.asText();
  }

  private static void validateProof(ProofHeaders proof, String expectedRegion, Instant now) {
    Matcher authMatcher = SIGV4_AUTH_PATTERN.matcher(proof.authorization());
    if (!authMatcher.matches()) {
      throw new AuthenticationException(
          UNAUTHENTICATED, "AWS STS proof Authorization header has invalid SigV4 format");
    }
    if (!expectedRegion.equals(authMatcher.group("region"))) {
      throw new AuthenticationException(
          UNAUTHENTICATED, "AWS STS proof credential region does not match TCA region");
    }
    if (!EXPECTED_SIGNED_HEADERS.equals(authMatcher.group("signedHeaders"))) {
      throw new AuthenticationException(
          UNAUTHENTICATED, "AWS STS proof SignedHeaders does not match expected headers");
    }
    Instant amzDate;
    try {
      amzDate = Instant.from(AMZ_DATE_FORMATTER.parse(proof.amzDate()));
    } catch (DateTimeParseException e) {
      throw new AuthenticationException(
          UNAUTHENTICATED, "AWS STS proof x-amz-date has invalid format");
    }
    if (Duration.between(amzDate, now).abs().compareTo(MAX_CLOCK_SKEW) > 0) {
      throw new AuthenticationException(
          UNAUTHENTICATED, "AWS STS proof x-amz-date is outside allowed clock skew");
    }
    if (!AUDIENCE_PATTERN.matcher(proof.tcaAudience()).matches()) {
      throw new AuthenticationException(
          UNAUTHENTICATED, "AWS STS proof x-tca-audience has invalid format");
    }
  }

  private HttpRequest buildStsRequest(ProofHeaders proof) {
    try {
      return HttpRequest.newBuilder(stsEndpoint)
          .timeout(REQUEST_TIMEOUT)
          .header("Content-Type", "application/x-www-form-urlencoded")
          .header("Accept", "application/json")
          .header("X-Amz-Content-Sha256", STS_BODY_SHA256)
          .header("Authorization", proof.authorization())
          .header("X-Amz-Date", proof.amzDate())
          .header("X-Amz-Security-Token", proof.securityToken())
          .header("x-tca-audience", proof.tcaAudience())
          .POST(HttpRequest.BodyPublishers.ofString(STS_BODY, StandardCharsets.UTF_8))
          .build();
    } catch (IllegalArgumentException e) {
      throw new AuthenticationException(UNAUTHENTICATED, "Invalid HTTP header in AWS STS proof");
    }
  }

  private JsonNode sendStsRequest(HttpRequest request) {
    if (!inFlightRequests.tryAcquire()) {
      throw new AuthenticationException(
          UNAVAILABLE, "Too many concurrent AWS STS authentication requests");
    }
    try {
      HttpResponse<String> response =
          httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
      int status = response.statusCode();
      if (status != 200) {
        AuthenticationException.Reason reason = classifyErrorStatus(status, response.body());
        throw new AuthenticationException(reason, "AWS STS returned HTTP " + status);
      }
      return STRICT_MAPPER
          .readTree(response.body())
          .path("GetCallerIdentityResponse")
          .path("GetCallerIdentityResult");
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new AuthenticationException(UNAVAILABLE, "Interrupted calling AWS STS", e);
    } catch (IOException e) {
      throw new AuthenticationException(UNAVAILABLE, "AWS STS request failed", e);
    } finally {
      inFlightRequests.release();
    }
  }

  private static AuthenticationException.Reason classifyErrorStatus(int status, String body) {
    if (status == 401 || status == 403) {
      return UNAUTHENTICATED;
    }
    if (status == 400) {
      return isThrottlingError(body) ? UNAVAILABLE : UNAUTHENTICATED;
    }
    return UNAVAILABLE;
  }

  private static boolean isThrottlingError(String body) {
    try {
      String code = STRICT_MAPPER.readTree(body).path("Error").path("Code").asText("");
      return THROTTLING_CODES.contains(code);
    } catch (IOException e) {
      return false;
    }
  }

  static String normalizeAssumedRoleArn(String account, String arn) {
    Matcher matcher = ASSUMED_ROLE_ARN_PATTERN.matcher(arn);
    if (!matcher.matches() || !account.equals(matcher.group("account"))) {
      throw new AuthenticationException(
          UNAUTHENTICATED, "AWS STS response must contain matching Account and assumed-role ARN");
    }
    return "arn:aws:iam::" + account + ":role/" + matcher.group("roleName");
  }
}
