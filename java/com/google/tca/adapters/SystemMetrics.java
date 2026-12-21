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

package com.google.tca.adapters;

import com.google.common.annotations.VisibleForTesting;
import com.google.common.flogger.FluentLogger;
import com.google.mbs.domain.CrossSignedCertificateId;
import com.google.mbs.domain.Metrics.ConfigEvent;
import com.google.mbs.domain.Metrics.GenerationEvent;
import com.google.mbs.domain.Metrics.LoadEvent;
import com.google.mbs.domain.Metrics.MbsEvent;
import com.google.tca.domain.metric.IssuanceSubOperation;
import com.google.tca.domain.metric.JwksCacheResult;
import com.google.tca.domain.metric.Metrics;
import com.google.tca.domain.metric.ProcessingStatus;
import com.google.tca.domain.metric.Status;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.MultiGauge;
import io.micrometer.core.instrument.Tags;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.config.MeterFilter;
import io.micrometer.core.instrument.config.MeterFilterReply;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

@Singleton
public class SystemMetrics implements Metrics, com.google.mbs.domain.Metrics {

  private static final FluentLogger logger = FluentLogger.forEnclosingClass();
  private static final String PREFIX = "tca.";
  private static final String ACTIVE_SELF_SIGNED_CERT_METRIC =
      PREFIX + "mbsActiveSelfSignedCertificate";
  private static final String ACTIVE_CROSS_SIGNED_CERT_METRIC =
      PREFIX + "mbsActiveCrossSignedCertificate";
  private static final String EPOCH_TAG = "epoch";
  private static final int MAX_APPROVED_CLIENTS = 1000;

  // Caps the number of distinct "epoch" tag values exported per gauge over the
  // process lifetime (not concurrently active ones) to bound metrics export cost.
  // Resets on restart. We expect <10 in practice.
  // Note: MeterFilter.maximumAllowableTags matches by meter name prefix, so any
  // future meter sharing these names as a prefix and carrying an "epoch" tag
  // shares the same budget.
  @VisibleForTesting static final int MAX_ACTIVE_CERTIFICATE_TAGS = 100;

  private final PrometheusMeterRegistry registry;
  private final Counter[] authenticationCounter;
  private final Counter[] stsAuthenticationCounter;
  private final Counter[] processingCounter;
  private final AtomicInteger[] mbsStatusValues;
  private final AtomicInteger[] mbsGenerationStatusValues;
  private final AtomicInteger[] mbsLoadStatusValues;
  private final AtomicInteger[] mbsConfigStatusValues;
  private final MultiGauge mbsActiveSelfSignedCertificates;
  private final MultiGauge mbsActiveCrossSignedCertificates;
  private final Set<String> approvedClients = ConcurrentHashMap.newKeySet();
  private final ConcurrentHashMap<String, Counter> issuanceCounters = new ConcurrentHashMap<>();
  private final AtomicLong rootCertificateValiditySeconds = new AtomicLong(0);
  private final AtomicBoolean rootCertificateValiditySecondsRegistered = new AtomicBoolean(false);
  private final Counter[] jwksCacheLookupCounter;
  private final Timer jwksFetchTimer;
  private final Timer oidcAuthenticationTimer;
  private final Timer stsAuthenticationTimer;
  private final Timer[] subOperationTimers;

  @Inject
  public SystemMetrics(PrometheusMeterRegistry registry) {
    this.registry = registry;
    configureCertificateTagLimitFilters();
    this.authenticationCounter =
        createCounters(PREFIX + "authenticationStatus", "status", Status.class);
    this.stsAuthenticationCounter =
        createCounters(PREFIX + "stsAuthenticationStatus", "status", Status.class);
    this.processingCounter =
        createCounters(PREFIX + "processingStatus", "status", ProcessingStatus.class);
    this.mbsStatusValues = createGauges(PREFIX + "mbsStatus", "status", MbsEvent.class);
    this.mbsGenerationStatusValues =
        createGauges(PREFIX + "mbsGenerationStatus", "status", GenerationEvent.class);
    this.mbsLoadStatusValues = createGauges(PREFIX + "mbsLoadStatus", "status", LoadEvent.class);
    this.mbsConfigStatusValues =
        createGauges(PREFIX + "mbsConfigStatus", "status", ConfigEvent.class);
    this.mbsActiveSelfSignedCertificates =
        MultiGauge.builder(ACTIVE_SELF_SIGNED_CERT_METRIC)
            .description("Active self-signed certificate epochs")
            .register(registry);
    this.mbsActiveCrossSignedCertificates =
        MultiGauge.builder(ACTIVE_CROSS_SIGNED_CERT_METRIC)
            .description("Active cross-signed certificates")
            .register(registry);
    this.jwksCacheLookupCounter =
        createCounters(PREFIX + "oidc_jwks_cache_lookups", "result", JwksCacheResult.class);
    this.jwksFetchTimer =
        Timer.builder(PREFIX + "oidc_jwks_fetch_time")
            .description("Time spent fetching OIDC JWKS keys")
            .register(registry);
    this.oidcAuthenticationTimer =
        Timer.builder(PREFIX + "oidc_authentication_time")
            .description("Time spent performing OIDC JWT authentication in AuthInterceptor")
            .register(registry);
    this.stsAuthenticationTimer =
        Timer.builder(PREFIX + "sts_authentication_time")
            .description("Time spent performing AWS STS authentication")
            .register(registry);
    this.subOperationTimers =
        createTimers(PREFIX + "issuance_operation_time", "operation", IssuanceSubOperation.class);
  }

  @Override
  public void incrementAuthenticationCounter(Status status) {
    if (status != null) {
      authenticationCounter[status.ordinal()].increment();
    }
  }

  @Override
  public void incrementStsAuthenticationCounter(Status status) {
    stsAuthenticationCounter[status.ordinal()].increment();
  }

  @Override
  public void incrementProcessingCounter(ProcessingStatus status) {
    if (status != null) {
      processingCounter[status.ordinal()].increment();
    }
  }

  @Override
  public void allowMetricsForClientId(String clientId) {
    if (approvedClients.contains(clientId)) {
      return;
    }
    synchronized (this) {
      if (approvedClients.contains(clientId)) {
        return;
      }
      if (approvedClients.size() < MAX_APPROVED_CLIENTS) {
        approvedClients.add(clientId);
      } else {
        logger.atWarning().log(
            "Max approved clients limit (%d) reached. Rejecting client: %s",
            MAX_APPROVED_CLIENTS, clientId);
      }
    }
  }

  @Override
  public void incrementCertificateIssuanceCounter(String clientId) {
    if (clientId != null && approvedClients.contains(clientId)) {
      issuanceCounters
          .computeIfAbsent(
              clientId,
              id ->
                  Counter.builder(PREFIX + "certificateIssuance")
                      .tag("client_id", id)
                      .description("Number of certificates issued per client")
                      .register(registry))
          .increment();
    }
  }

  @Override
  public void recordEvent(MbsEvent event) {
    if (event != null) {
      for (MbsEvent e : MbsEvent.class.getEnumConstants()) {
        mbsStatusValues[e.ordinal()].set(e == event ? 1 : 0);
      }
    }
  }

  @Override
  public void recordGenerationEvent(GenerationEvent event) {
    if (event != null) {
      for (GenerationEvent e : GenerationEvent.class.getEnumConstants()) {
        mbsGenerationStatusValues[e.ordinal()].set(e == event ? 1 : 0);
      }
    }
  }

  @Override
  public void recordLoadEvent(LoadEvent event) {
    if (event != null) {
      for (LoadEvent e : LoadEvent.class.getEnumConstants()) {
        mbsLoadStatusValues[e.ordinal()].set(e == event ? 1 : 0);
      }
    }
  }

  @Override
  public void recordConfigEvent(ConfigEvent event) {
    if (event != null) {
      for (ConfigEvent e : ConfigEvent.class.getEnumConstants()) {
        mbsConfigStatusValues[e.ordinal()].set(e == event ? 1 : 0);
      }
    }
  }

  @Override
  public void recordActiveSelfSignedCertificates(Set<Integer> epochIds) {
    if (epochIds != null) {
      overwriteRows(
          mbsActiveSelfSignedCertificates, EPOCH_TAG, epochIds.stream().map(String::valueOf));
    }
  }

  @Override
  public void recordActiveCrossSignedCertificates(Set<CrossSignedCertificateId> certificateIds) {
    if (certificateIds != null) {
      overwriteRows(
          mbsActiveCrossSignedCertificates,
          EPOCH_TAG,
          certificateIds.stream().map(CrossSignedCertificateId::toKeyString));
    }
  }

  private static void overwriteRows(MultiGauge gauge, String tagKey, Stream<String> tagValues) {
    gauge.register(
        tagValues.map(value -> MultiGauge.Row.of(Tags.of(tagKey, value), 1)).toList(),
        /* overwrite= */ true);
  }

  @Override
  public void setRootCertificateValidity(Duration remaining) {
    rootCertificateValiditySeconds.set(remaining.toSeconds());
    if (rootCertificateValiditySecondsRegistered.compareAndSet(false, true)) {
      Gauge.builder(
              PREFIX + "root_certificate_validity_seconds",
              rootCertificateValiditySeconds,
              AtomicLong::get)
          .description("Seconds remaining until the root certificate expires")
          .register(registry);
    }
  }

  @Override
  public void recordOidcJwksLookup() {
    jwksCacheLookupCounter[JwksCacheResult.TOTAL.ordinal()].increment();
  }

  @Override
  public void recordOidcJwksMiss() {
    jwksCacheLookupCounter[JwksCacheResult.MISS.ordinal()].increment();
  }

  @Override
  public void recordOidcJwksFetchTime(Duration duration) {
    if (duration != null) {
      jwksFetchTimer.record(duration);
    }
  }

  @Override
  public void recordOidcAuthenticationTime(Duration duration) {
    if (duration != null) {
      oidcAuthenticationTimer.record(duration);
    }
  }

  @Override
  public void recordStsAuthenticationTime(Duration duration) {
    stsAuthenticationTimer.record(duration);
  }

  @Override
  public void recordIssuanceSubOperationTime(IssuanceSubOperation operation, Duration duration) {
    if (operation != null && duration != null) {
      subOperationTimers[operation.ordinal()].record(duration);
    }
  }

  @Override
  public IssuanceTimer startIssuanceTimer() {
    return new IssuanceTimerImpl();
  }

  private class IssuanceTimerImpl implements IssuanceTimer {
    private long subOpStartNano = System.nanoTime();

    @Override
    public void recordSubOperationAndResetTimer(IssuanceSubOperation operation) {
      long now = System.nanoTime();
      recordIssuanceSubOperationTime(operation, Duration.ofNanos(now - subOpStartNano));
      subOpStartNano = now;
    }
  }

  private <E extends Enum<E>> Counter[] createCounters(
      String name, String tagKey, Class<E> enumClass) {
    E[] constants = enumClass.getEnumConstants();
    Counter[] array = new Counter[constants.length];
    for (E item : constants) {
      array[item.ordinal()] =
          Counter.builder(name)
              .tag(tagKey, item.name().toLowerCase())
              .description("Metrics tracking for " + name)
              .register(registry);
    }
    return array;
  }

  private <E extends Enum<E>> AtomicInteger[] createGauges(
      String name, String tagKey, Class<E> enumClass) {
    E[] constants = enumClass.getEnumConstants();
    AtomicInteger[] array = new AtomicInteger[constants.length];
    for (E item : constants) {
      array[item.ordinal()] = new AtomicInteger(0);
      Gauge.builder(name, array[item.ordinal()], AtomicInteger::get)
          .tag(tagKey, item.name().toLowerCase())
          .description("Metrics tracking for " + name)
          .register(registry);
    }
    return array;
  }

  private <E extends Enum<E>> Timer[] createTimers(String name, String tagKey, Class<E> enumClass) {
    E[] constants = enumClass.getEnumConstants();
    Timer[] array = new Timer[constants.length];
    for (E item : constants) {
      array[item.ordinal()] =
          Timer.builder(name)
              .tag(tagKey, item.name().toLowerCase())
              .description("Metrics tracking for " + name)
              .register(registry);
    }
    return array;
  }

  private void configureCertificateTagLimitFilters() {
    MeterFilter onLimitReached = denyWithWarning();
    registry
        .config()
        .meterFilter(
            MeterFilter.maximumAllowableTags(
                ACTIVE_SELF_SIGNED_CERT_METRIC,
                EPOCH_TAG,
                MAX_ACTIVE_CERTIFICATE_TAGS,
                onLimitReached))
        .meterFilter(
            MeterFilter.maximumAllowableTags(
                ACTIVE_CROSS_SIGNED_CERT_METRIC,
                EPOCH_TAG,
                MAX_ACTIVE_CERTIFICATE_TAGS,
                onLimitReached));
  }

  private static MeterFilter denyWithWarning() {
    return new MeterFilter() {
      @Override
      public MeterFilterReply accept(Meter.Id id) {
        logger.atWarning().atMostEvery(2, TimeUnit.MINUTES).log(
            "Tag count limit (%d) reached for %s; dropping %s",
            MAX_ACTIVE_CERTIFICATE_TAGS, id.getName(), id.getTags());
        return MeterFilterReply.DENY;
      }
    };
  }
}
