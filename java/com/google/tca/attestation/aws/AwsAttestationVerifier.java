/*
 * Copyright 2025 Google LLC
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

package com.google.tca.attestation.aws;

import com.google.common.flogger.FluentLogger;
import com.google.tca.adapters.AwsAttestationEvidence;
import com.google.tca.cose.AttestationPayload;
import com.google.tca.cose.CoseSign1;
import com.google.tca.domain.KeyDecoder;
import com.google.tca.domain.TimeProvider;
import com.google.tca.domain.attestation.AttestationEvidence;
import com.google.tca.domain.attestation.AttestationVerifier;
import com.google.tca.domain.policy.ReferenceValues;
import com.google.tca.domain.policy.ReferenceValuesType;
import com.google.tca.policy.v2.AwsReferenceValues;
import com.google.tca.v1.AwsAttestationUserData;
import jakarta.inject.Inject;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/** Attestation verifier for AWS Nitro Enclaves. */
public class AwsAttestationVerifier implements AttestationVerifier {
  private static final FluentLogger logger = FluentLogger.forEnclosingClass();

  private static final String AWS_NITRO_ENCLAVES_ROOT_CERT_PATH =
      "com/google/tca/attestation/aws/res/AWS_NitroEnclaves_Root-G1.pem";
  private static final String EXPECTED_DIGEST = "SHA384";
  private static final int PCR_HEX_LENGTH = 96;
  static final Duration MAX_TIMESTAMP_SKEW = Duration.ofMinutes(5);

  /** Exception thrown when AWS Nitro attestation verification fails. */
  private static final class AttestationVerificationException extends Exception {
    AttestationVerificationException(String message) {
      super(message);
    }
  }

  private final X509Certificate rootCertificate;
  private final TrustAnchor trustAnchor;
  private final CertificateFactory certFactory;
  private final KeyDecoder keyDecoder;
  private final TimeProvider timeProvider;

  @Inject
  public AwsAttestationVerifier(KeyDecoder keyDecoder, TimeProvider timeProvider) {
    this.rootCertificate = loadRootCertificate();
    this.trustAnchor = new TrustAnchor(rootCertificate, null);
    this.keyDecoder = Objects.requireNonNull(keyDecoder, "keyDecoder");
    this.timeProvider = Objects.requireNonNull(timeProvider, "timeProvider");
    try {
      this.certFactory = CertificateFactory.getInstance("X.509");
    } catch (Exception e) {
      throw new RuntimeException("Failed to initialize CertificateFactory", e);
    }
  }

  private X509Certificate loadRootCertificate() {
    try (InputStream certInputStream =
        getClass().getClassLoader().getResourceAsStream(AWS_NITRO_ENCLAVES_ROOT_CERT_PATH)) {
      if (certInputStream == null) {
        throw new RuntimeException(
            "Could not find AWS root certificate: " + AWS_NITRO_ENCLAVES_ROOT_CERT_PATH);
      }
      CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
      return (X509Certificate) certFactory.generateCertificate(certInputStream);
    } catch (Exception e) {
      logger.atSevere().withCause(e).log("Failed to load AWS root certificate.");
      throw new RuntimeException("Failed to load AWS root certificate.", e);
    }
  }

  private X509Certificate bytesToCertificate(byte[] certBytes) throws GeneralSecurityException {
    return (X509Certificate) certFactory.generateCertificate(new ByteArrayInputStream(certBytes));
  }

  private void validateCertificateChain(List<X509Certificate> chain, Instant validationTime)
      throws GeneralSecurityException {
    logger.atFine().log("Validating certificate chain with %d certs.", chain.size());
    CertPath certPath = certFactory.generateCertPath(chain);
    CertPathValidator validator = CertPathValidator.getInstance("PKIX");
    PKIXParameters params = new PKIXParameters(Collections.singleton(trustAnchor));
    params.setRevocationEnabled(false); // Revocation checking is not implemented here
    params.setDate(Date.from(validationTime));
    validator.validate(certPath, params);
  }

  /**
   * Verifies an AWS Nitro Enclaves attestation evidence against {@link AwsReferenceValues}.
   *
   * @param evidence The attestation evidence to verify.
   * @param claimedPublicKey The public key embedded in the CSR.
   * @param referenceValues The policy {@link ReferenceValues} carrying {@link AwsReferenceValues}.
   * @return true if the document is valid, or false otherwise.
   */
  @Override
  public boolean verify(
      AttestationEvidence evidence, PublicKey claimedPublicKey, ReferenceValues referenceValues) {
    if (!(evidence instanceof AwsAttestationEvidence awsEvidence)) {
      return false;
    }
    try {
      AwsReferenceValues awsReferenceValues = parseReferenceValues(referenceValues);
      CoseSign1 coseSign1 = CoseSign1.decode(awsEvidence.getAttestationToken().toByteArray());
      AttestationPayload payload = AttestationPayload.parse(coseSign1.payload());
      Instant now = timeProvider.now();

      verifyCertificateChainAndSignature(coseSign1, payload, now);
      verifyDigestAndTimestamp(payload, now);
      verifyPcr0(payload, awsReferenceValues);
      verifyPublicKeyBinding(payload, claimedPublicKey);
      verifyUserData(payload, awsReferenceValues);
      return true;
    } catch (AttestationVerificationException
        | GeneralSecurityException
        | IOException
        | IllegalArgumentException e) {
      logger.atWarning().withCause(e).log("AWS Nitro attestation verification failed.");
      return false;
    }
  }

  private static AwsReferenceValues parseReferenceValues(ReferenceValues referenceValues)
      throws AttestationVerificationException, IOException {
    if (referenceValues.type() != ReferenceValuesType.AWS) {
      throw new AttestationVerificationException("Non-AWS reference values for AWS attestation.");
    }
    AwsReferenceValues awsReferenceValues = AwsReferenceValues.parseFrom(referenceValues.raw());
    if (awsReferenceValues.getAllowedPcr0HexList().isEmpty()
        || awsReferenceValues.getExpectedAccountId().isBlank()
        || awsReferenceValues.getAllowedRegionsList().isEmpty()) {
      throw new AttestationVerificationException("AwsReferenceValues has empty required fields.");
    }
    return awsReferenceValues;
  }

  private void verifyCertificateChainAndSignature(
      CoseSign1 coseSign1, AttestationPayload payload, Instant now)
      throws AttestationVerificationException, GeneralSecurityException, IOException {
    X509Certificate leafCert = bytesToCertificate(payload.certificate());

    List<X509Certificate> chain = new ArrayList<>();
    chain.add(leafCert);

    List<X509Certificate> intermediates = new ArrayList<>();
    for (byte[] certBytes : payload.caBundle()) {
      X509Certificate cert = bytesToCertificate(certBytes);
      // Exclude the root from the chain to be validated.
      if (!cert.getSubjectX500Principal().equals(rootCertificate.getSubjectX500Principal())) {
        intermediates.add(cert);
      }
    }
    // The cabundle is ordered from root to intermediate. For CertPathValidator, the order
    // must be from target to intermediate, so we reverse the list of intermediates.
    Collections.reverse(intermediates);
    chain.addAll(intermediates);

    validateCertificateChain(chain, now);

    if (!coseSign1.verifySignature(leafCert.getPublicKey())) {
      throw new AttestationVerificationException(
          "Attestation document signature verification failed.");
    }
  }

  private static void verifyDigestAndTimestamp(AttestationPayload payload, Instant now)
      throws AttestationVerificationException {
    if (!payload.digest().map(EXPECTED_DIGEST::equals).orElse(false)) {
      throw new AttestationVerificationException(
          String.format(
              "Missing or unsupported Nitro attestation digest: expected %s, got %s.",
              EXPECTED_DIGEST, payload.digest().orElse("<missing>")));
    }
    if (payload.timestamp().isEmpty()) {
      throw new AttestationVerificationException(
          "Missing timestamp in AWS Nitro attestation document.");
    }
    Instant docTimestamp = payload.timestamp().get();
    if (Duration.between(docTimestamp, now).abs().compareTo(MAX_TIMESTAMP_SKEW) > 0) {
      throw new AttestationVerificationException(
          String.format(
              "Nitro attestation timestamp %s outside allowed skew (%s) from %s.",
              docTimestamp, MAX_TIMESTAMP_SKEW, now));
    }
  }

  private static void verifyPcr0(AttestationPayload payload, AwsReferenceValues awsReferenceValues)
      throws AttestationVerificationException {
    Map<String, String> pcrs = payload.pcrs();
    String pcr0 = pcrs.get("0");
    if (pcr0 == null
        || pcr0.length() != PCR_HEX_LENGTH
        || awsReferenceValues.getAllowedPcr0HexList().stream().noneMatch(pcr0::equalsIgnoreCase)) {
      throw new AttestationVerificationException(
          "Missing, malformed, or disallowed PCR0 in attestation document.");
    }
  }

  private void verifyPublicKeyBinding(AttestationPayload payload, PublicKey claimedPublicKey)
      throws AttestationVerificationException {
    Optional<byte[]> publicKeyBytes = payload.publicKey();
    if (publicKeyBytes.isEmpty()) {
      throw new AttestationVerificationException("Public key not found in attestation document.");
    }
    PublicKey enclavePublicKey = keyDecoder.decodeRawPublicKey(publicKeyBytes.get());
    if (!enclavePublicKey.equals(claimedPublicKey)) {
      throw new AttestationVerificationException(
          String.format(
              "Key binding mismatch. Enclave key: %s, Expected key: %s",
              enclavePublicKey, claimedPublicKey));
    }
  }

  private static void verifyUserData(
      AttestationPayload payload, AwsReferenceValues awsReferenceValues)
      throws AttestationVerificationException, IOException {
    Optional<byte[]> userDataBytes = payload.userData();
    if (userDataBytes.isEmpty() || userDataBytes.get().length == 0) {
      throw new AttestationVerificationException("Missing user_data in AWS Nitro attestation.");
    }
    AwsAttestationUserData userData = AwsAttestationUserData.parseFrom(userDataBytes.get());
    if (userData.getAccountId().isBlank()
        || !userData.getAccountId().equals(awsReferenceValues.getExpectedAccountId())) {
      throw new AttestationVerificationException(
          String.format(
              "Nitro user_data account_id mismatch: expected %s, got %s.",
              awsReferenceValues.getExpectedAccountId(), userData.getAccountId()));
    }
    if (userData.getRegion().isBlank()
        || !awsReferenceValues.getAllowedRegionsList().contains(userData.getRegion())) {
      throw new AttestationVerificationException(
          String.format(
              "Nitro user_data region %s is not in policy allowed_regions.", userData.getRegion()));
    }
  }
}
