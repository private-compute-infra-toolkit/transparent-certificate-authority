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

package com.google.tca.adapters.oidc;

import static com.google.tca.domain.AuthenticationException.Reason.UNAUTHENTICATED;
import static com.google.tca.domain.metric.Status.FAILURE;
import static com.google.tca.domain.metric.Status.SUCCESS;

import com.google.common.flogger.FluentLogger;
import com.google.tca.domain.AuthenticationException;
import com.google.tca.domain.Authenticator;
import com.google.tca.domain.CallerIdentity;
import com.google.tca.domain.metric.Metrics;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.Locator;
import java.security.Key;
import java.time.Duration;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/** Authenticates {@code Authorization: Bearer <jwt>} OIDC tokens into a {@link CallerIdentity}. */
public final class OidcJwtAuthenticator implements Authenticator {
  private static final FluentLogger logger = FluentLogger.forEnclosingClass();

  public static final String AUTH_SCHEME = "Bearer";
  public static final String AUTH_SCHEME_PREFIX = AUTH_SCHEME + " ";

  private final JwtParser jwtParser;
  private final Metrics metrics;

  public OidcJwtAuthenticator(Locator<Key> keyLocator, Metrics metrics) {
    this.jwtParser =
        Jwts.parser().keyLocator(Objects.requireNonNull(keyLocator, "keyLocator")).build();
    this.metrics = Objects.requireNonNull(metrics, "metrics");
  }

  @Override
  public CallerIdentity authenticate(String authorizationHeader) {
    long startNano = System.nanoTime();
    if (!authorizationHeader.startsWith(AUTH_SCHEME_PREFIX)) {
      logger.atWarning().log("Invalid Bearer Authorization header scheme");
      metrics.incrementAuthenticationCounter(FAILURE);
      metrics.recordOidcAuthenticationTime(Duration.ofNanos(System.nanoTime() - startNano));
      throw new AuthenticationException(UNAUTHENTICATED, "Missing or invalid Authorization header");
    }

    String token = authorizationHeader.substring(AUTH_SCHEME_PREFIX.length());
    if (token.isBlank()) {
      logger.atWarning().log("Empty Bearer token in Authorization header");
      metrics.incrementAuthenticationCounter(FAILURE);
      metrics.recordOidcAuthenticationTime(Duration.ofNanos(System.nanoTime() - startNano));
      throw new AuthenticationException(UNAUTHENTICATED, "Missing or invalid Authorization header");
    }

    try {
      Claims claims = jwtParser.parseClaimsJws(token).getBody();
      String issuer = claims.getIssuer();
      String subject = claims.getSubject();
      if (issuer == null || issuer.isBlank() || subject == null || subject.isBlank()) {
        throw new JwtException("JWT is missing required issuer or subject claim");
      }
      Set<String> audiences =
          Optional.ofNullable(claims.getAudience())
              .map(OidcJwtAuthenticator::extractAudiences)
              .orElse(Collections.emptySet());
      logger.atInfo().log(
          "Extracted issuer from JWT: %s, subject: %s, audiences: %s", issuer, subject, audiences);

      metrics.incrementAuthenticationCounter(SUCCESS);
      metrics.recordOidcAuthenticationTime(Duration.ofNanos(System.nanoTime() - startNano));
      return new CallerIdentity(issuer, subject, audiences);
    } catch (JwtException e) {
      logger.atWarning().withCause(e).log("Failed to parse JWT token");
      metrics.incrementAuthenticationCounter(FAILURE);
      metrics.recordOidcAuthenticationTime(Duration.ofNanos(System.nanoTime() - startNano));
      throw new AuthenticationException(UNAUTHENTICATED, "Failed to parse JWT token", e);
    }
  }

  private static Set<String> extractAudiences(Object aud) {
    if (aud instanceof String) {
      return Collections.singleton((String) aud);
    }
    if (aud instanceof Collection) {
      Set<String> audiences = new HashSet<>();
      for (Object item : (Collection<?>) aud) {
        if (item instanceof String) {
          audiences.add((String) item);
        }
      }
      return Collections.unmodifiableSet(audiences);
    }
    return Collections.emptySet();
  }
}
