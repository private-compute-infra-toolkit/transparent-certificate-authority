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

import static com.google.common.truth.Truth.assertThat;
import static com.google.tca.domain.AuthenticationException.Reason.UNAUTHENTICATED;
import static com.google.tca.domain.metric.Status.FAILURE;
import static com.google.tca.domain.metric.Status.SUCCESS;
import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import com.google.tca.domain.AuthenticationException;
import com.google.tca.domain.CallerIdentity;
import com.google.tca.domain.metric.Metrics;
import io.jsonwebtoken.Jwts;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public final class OidcJwtAuthenticatorTest {

  private static final String ISSUER = "https://accounts.google.com";
  private static final String SUBJECT = "1234567890";
  private static final String AUDIENCE = "https://tca.pcit.goog/v1/certificates:issue";

  private KeyPair keyPair;
  private Metrics metrics;
  private OidcJwtAuthenticator authenticator;

  @Before
  public void setUp() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
    keyPair = kpg.generateKeyPair();
    metrics = mock(Metrics.class);
    authenticator = new OidcJwtAuthenticator(header -> keyPair.getPublic(), metrics);
  }

  @Test
  public void authenticate_validBearerJwt_returnsCallerIdentityAndRecordsSuccess() {
    String jwt =
        Jwts.builder()
            .setIssuer(ISSUER)
            .setSubject(SUBJECT)
            .setAudience(AUDIENCE)
            .setExpiration(Date.from(Instant.now().plus(Duration.ofHours(1))))
            .signWith(keyPair.getPrivate())
            .compact();

    CallerIdentity identity = authenticator.authenticate("Bearer " + jwt);

    assertThat(identity.issuer()).isEqualTo(ISSUER);
    assertThat(identity.subject()).isEqualTo(SUBJECT);
    assertThat(identity.audiences()).containsExactly(AUDIENCE);
    verify(metrics).incrementAuthenticationCounter(SUCCESS);
    verify(metrics).recordOidcAuthenticationTime(any(Duration.class));
  }

  @Test
  public void authenticate_multiAudienceJwt_extractsAllAudiences() {
    String jwt =
        Jwts.builder()
            .setIssuer(ISSUER)
            .setSubject(SUBJECT)
            .claim("aud", List.of(AUDIENCE, "https://other.example"))
            .setExpiration(Date.from(Instant.now().plus(Duration.ofHours(1))))
            .signWith(keyPair.getPrivate())
            .compact();

    CallerIdentity identity = authenticator.authenticate("Bearer " + jwt);

    assertThat(identity.audiences()).containsExactly(AUDIENCE, "https://other.example");
  }

  @Test
  public void authenticate_wrongSchemePrefix_throwsUnauthenticated() {
    AuthenticationException ex =
        assertThrows(
            AuthenticationException.class, () -> authenticator.authenticate("Basic dXNlcjpwYXNz"));

    assertThat(ex.reason()).isEqualTo(UNAUTHENTICATED);
    verify(metrics).incrementAuthenticationCounter(FAILURE);
    verify(metrics).recordOidcAuthenticationTime(any(Duration.class));
  }

  @Test
  public void authenticate_blankBearerToken_throwsUnauthenticated() {
    AuthenticationException emptyEx =
        assertThrows(AuthenticationException.class, () -> authenticator.authenticate("Bearer "));
    AuthenticationException spacesEx =
        assertThrows(AuthenticationException.class, () -> authenticator.authenticate("Bearer   "));

    assertThat(emptyEx.reason()).isEqualTo(UNAUTHENTICATED);
    assertThat(spacesEx.reason()).isEqualTo(UNAUTHENTICATED);
    verify(metrics, times(2)).incrementAuthenticationCounter(FAILURE);
    verify(metrics, times(2)).recordOidcAuthenticationTime(any(Duration.class));
  }

  @Test
  public void authenticate_invalidJwt_throwsUnauthenticated() {
    AuthenticationException ex =
        assertThrows(
            AuthenticationException.class,
            () -> authenticator.authenticate("Bearer not.a.valid.jwt"));

    assertThat(ex.reason()).isEqualTo(UNAUTHENTICATED);
    verify(metrics).incrementAuthenticationCounter(FAILURE);
    verify(metrics).recordOidcAuthenticationTime(any(Duration.class));
  }

  @Test
  public void authenticate_missingSubjectClaim_throwsUnauthenticated() {
    String jwt =
        Jwts.builder()
            .setIssuer(ISSUER)
            .setAudience(AUDIENCE)
            .setExpiration(Date.from(Instant.now().plus(Duration.ofHours(1))))
            .signWith(keyPair.getPrivate())
            .compact();

    AuthenticationException ex =
        assertThrows(
            AuthenticationException.class, () -> authenticator.authenticate("Bearer " + jwt));

    assertThat(ex.reason()).isEqualTo(UNAUTHENTICATED);
    verify(metrics).incrementAuthenticationCounter(FAILURE);
  }
}
