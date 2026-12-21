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

import static com.google.tca.domain.metric.Status.FAILURE;

import com.google.common.flogger.FluentLogger;
import com.google.tca.domain.AuthenticationException;
import com.google.tca.domain.Authenticator;
import com.google.tca.domain.CallerIdentity;
import com.google.tca.domain.metric.Metrics;
import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;
import jakarta.inject.Inject;
import java.util.Collections;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * gRPC authentication interceptor that selects an {@link Authenticator} strategy based on the
 * scheme in the {@code Authorization} header (e.g. {@code Bearer} or {@code
 * AWS-STS-GetCallerIdentity}).
 */
public final class AuthInterceptor implements ServerInterceptor {
  private static final FluentLogger logger = FluentLogger.forEnclosingClass();

  public static final Metadata.Key<String> AUTHORIZATION_METADATA_KEY =
      Metadata.Key.of("Authorization", Metadata.ASCII_STRING_MARSHALLER);

  public static final Context.Key<String> ISSUER_CONTEXT_KEY = Context.key("issuer");
  public static final Context.Key<String> SUBJECT_CONTEXT_KEY = Context.key("subject");
  public static final Context.Key<Set<String>> AUDIENCE_CONTEXT_KEY = Context.key("audience");

  private final Map<String, Authenticator> authenticators;
  private final Metrics metrics;

  @Inject
  public AuthInterceptor(Map<String, Authenticator> authenticators, Metrics metrics) {
    this.authenticators = Map.copyOf(authenticators);
    this.metrics = Objects.requireNonNull(metrics, "metrics");
  }

  @Override
  public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
      ServerCall<ReqT, RespT> call, Metadata headers, ServerCallHandler<ReqT, RespT> next) {
    try {
      String authHeader = getSingleAuthHeaderOrThrow(headers);
      Authenticator authenticator = getAuthenticatorOrThrow(authHeader);
      CallerIdentity identity = authenticator.authenticate(authHeader);
      Context context =
          Context.current()
              .withValue(ISSUER_CONTEXT_KEY, identity.issuer())
              .withValue(SUBJECT_CONTEXT_KEY, identity.subject())
              .withValue(AUDIENCE_CONTEXT_KEY, identity.audiences());
      return Contexts.interceptCall(context, call, headers, next);
    } catch (AuthenticationException e) {
      Status status =
          e.reason() == AuthenticationException.Reason.UNAVAILABLE
              ? Status.UNAVAILABLE
              : Status.UNAUTHENTICATED;
      call.close(status.withDescription(e.getMessage()), new Metadata());
      return new ServerCall.Listener<ReqT>() {};
    }
  }

  private String getSingleAuthHeaderOrThrow(Metadata headers) {
    Iterable<String> values = headers.getAll(AUTHORIZATION_METADATA_KEY);
    Iterator<String> iterator = values != null ? values.iterator() : Collections.emptyIterator();
    if (!iterator.hasNext()) {
      logger.atWarning().log("Missing Authorization header");
      metrics.incrementAuthenticationCounter(FAILURE);
      throw new AuthenticationException(
          AuthenticationException.Reason.UNAUTHENTICATED,
          "Missing or invalid Authorization header");
    }
    String authHeader = iterator.next();
    if (iterator.hasNext()) {
      logger.atWarning().log("Multiple Authorization headers");
      metrics.incrementAuthenticationCounter(FAILURE);
      throw new AuthenticationException(
          AuthenticationException.Reason.UNAUTHENTICATED,
          "Multiple Authorization headers are not allowed");
    }
    return authHeader;
  }

  private Authenticator getAuthenticatorOrThrow(String authHeader) {
    int spaceIndex = authHeader.indexOf(' ');
    if (spaceIndex > 0) {
      Authenticator authenticator = authenticators.get(authHeader.substring(0, spaceIndex));
      if (authenticator != null) {
        return authenticator;
      }
    }
    logger.atWarning().log("Unsupported Authorization header scheme");
    metrics.incrementAuthenticationCounter(FAILURE);
    throw new AuthenticationException(
        AuthenticationException.Reason.UNAUTHENTICATED, "Missing or invalid Authorization header");
  }
}
