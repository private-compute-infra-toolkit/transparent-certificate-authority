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

package com.google.tca.attestation.aws;

import static com.google.common.truth.Truth.assertThat;
import static com.google.common.truth.Truth.assertWithMessage;

import com.google.common.io.Resources;
import com.google.protobuf.ByteString;
import com.google.tca.adapters.AwsAttestationEvidence;
import com.google.tca.adapters.KeyDecoderImpl;
import com.google.tca.cose.AttestationPayload;
import com.google.tca.cose.CoseSign1;
import com.google.tca.domain.KeyDecoder;
import com.google.tca.domain.TimeProvider;
import com.google.tca.domain.policy.ReferenceValues;
import com.google.tca.domain.policy.ReferenceValuesType;
import com.google.tca.policy.v2.AwsReferenceValues;
import com.google.tca.v1.AwsAttestationUserData;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.regex.Pattern;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/**
 * Offline verification of TCA's AWS Nitro attestation parsing and {@link AwsAttestationVerifier}
 * against a real, non-debug attestation document and CSR captured on Nitro hardware (b/594734232).
 */
@RunWith(JUnit4.class)
public class AwsNitroGoldenFixtureTest {

  private static final String GOLDEN_DOC_PATH =
      "com/google/tca/attestation/aws/resources/golden_attestation_doc.cbor";
  private static final String GOLDEN_CSR_PATH =
      "com/google/tca/attestation/aws/resources/golden_csr.der";

  private static final String EXPECTED_ACCOUNT_ID = "testAccountId12345";
  private static final String EXPECTED_REGION = "testRegionId";

  private static final int PCR_HEX_LENGTH = 96;
  private static final String ZERO_PCR = "0".repeat(PCR_HEX_LENGTH);
  private static final Pattern NITRO_MODULE_ID = Pattern.compile("^i-[0-9a-f]+-enc[0-9a-f]+$");

  private final KeyDecoder keyDecoder = new KeyDecoderImpl();

  @Test
  public void parseGoldenDocument_extractsExpectedNitroFields() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();

    CoseSign1 coseSign1 = CoseSign1.decode(docBytes);
    AttestationPayload payload = AttestationPayload.parse(coseSign1.payload());

    assertThat(payload.moduleId()).matches(NITRO_MODULE_ID);
    assertThat(payload.digest()).hasValue("SHA384");
    assertThat(payload.nonce()).isEmpty();
    assertThat(payload.caBundle()).isNotEmpty();

    for (String index : new String[] {"0", "1", "2"}) {
      String pcr = payload.pcrs().get(index);
      assertWithMessage("PCR%s", index).that(pcr).isNotNull();
      assertWithMessage("PCR%s length", index).that(pcr).hasLength(PCR_HEX_LENGTH);
      assertWithMessage("PCR%s must not be zero (debug mode)", index)
          .that(pcr)
          .isNotEqualTo(ZERO_PCR);
    }
  }

  @Test
  public void parseGoldenDocument_timestampFallsWithinNitroAttestationCertValidity()
      throws Exception {
    AttestationPayload payload =
        AttestationPayload.parse(CoseSign1.decode(loadGoldenDocBytes()).payload());
    X509Certificate nitroAttestationCert = parseX509(payload.certificate());

    Instant captureTime = payload.timestamp().orElseThrow();

    assertThat(captureTime).isAtLeast(nitroAttestationCert.getNotBefore().toInstant());
    assertThat(captureTime).isAtMost(nitroAttestationCert.getNotAfter().toInstant());
  }

  @Test
  public void coseSign1_verifiesGoldenDocumentSignature() throws Exception {
    CoseSign1 coseSign1 = CoseSign1.decode(loadGoldenDocBytes());
    AttestationPayload payload = AttestationPayload.parse(coseSign1.payload());
    X509Certificate nitroAttestationCert = parseX509(payload.certificate());

    assertThat(coseSign1.verifySignature(nitroAttestationCert.getPublicKey())).isTrue();
  }

  @Test
  public void coseSign1_rejectsTamperedGoldenDocumentSignature() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    X509Certificate nitroAttestationCert = parseX509(payload.certificate());

    byte[] tampered = docBytes.clone();
    tampered[tampered.length - 1] ^= 0x01;

    assertThat(CoseSign1.decode(tampered).verifySignature(nitroAttestationCert.getPublicKey()))
        .isFalse();
  }

  @Test
  public void parseGoldenDocument_userDataMatchesExpectedAccountAndRegion() throws Exception {
    AttestationPayload payload =
        AttestationPayload.parse(CoseSign1.decode(loadGoldenDocBytes()).payload());

    AwsAttestationUserData userData =
        AwsAttestationUserData.parseFrom(payload.userData().orElseThrow());

    assertThat(userData.getAccountId()).isEqualTo(EXPECTED_ACCOUNT_ID);
    assertThat(userData.getRegion()).isEqualTo(EXPECTED_REGION);
  }

  @Test
  public void goldenCsr_isValidRsa4096AndMatchesAttestedPublicKey() throws Exception {
    PKCS10CertificationRequest csr = new PKCS10CertificationRequest(loadGoldenCsrBytes());
    PublicKey csrPublicKey = new JcaPKCS10CertificationRequest(csr).getPublicKey();
    AttestationPayload payload =
        AttestationPayload.parse(CoseSign1.decode(loadGoldenDocBytes()).payload());

    assertThat(
            csr.isSignatureValid(
                new JcaContentVerifierProviderBuilder().build(csr.getSubjectPublicKeyInfo())))
        .isTrue();
    assertThat(csrPublicKey).isInstanceOf(RSAPublicKey.class);
    assertThat(((RSAPublicKey) csrPublicKey).getModulus().bitLength()).isEqualTo(4096);
    assertThat(payload.publicKey().orElseThrow()).isEqualTo(csrPublicKey.getEncoded());
    assertThat(keyDecoder.decodeRawPublicKey(payload.publicKey().orElseThrow()))
        .isEqualTo(csrPublicKey);
  }

  @Test
  public void verifier_acceptsGoldenDocumentMatchingPolicyAtCaptureTime() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    Instant captureTime = payload.timestamp().orElseThrow();
    PublicKey csrPublicKey = loadGoldenCsrPublicKey();
    AwsAttestationVerifier verifier =
        new AwsAttestationVerifier(keyDecoder, fixedTime(captureTime));

    assertThat(
            verifier.verify(
                goldenEvidence(docBytes),
                csrPublicKey,
                refValues(payload.pcrs().get("0"), EXPECTED_ACCOUNT_ID, EXPECTED_REGION)))
        .isTrue();
  }

  @Test
  public void verifier_acceptsUppercasePolicyPcr0Hex() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    Instant captureTime = payload.timestamp().orElseThrow();
    PublicKey csrPublicKey = loadGoldenCsrPublicKey();
    AwsAttestationVerifier verifier =
        new AwsAttestationVerifier(keyDecoder, fixedTime(captureTime));

    assertThat(
            verifier.verify(
                goldenEvidence(docBytes),
                csrPublicKey,
                refValues(
                    payload.pcrs().get("0").toUpperCase(Locale.ROOT),
                    EXPECTED_ACCOUNT_ID,
                    EXPECTED_REGION)))
        .isTrue();
  }

  @Test
  public void verifier_rejectsDifferentKey() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    Instant captureTime = payload.timestamp().orElseThrow();
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    PublicKey otherKey = generator.generateKeyPair().getPublic();
    AwsAttestationVerifier verifier =
        new AwsAttestationVerifier(keyDecoder, fixedTime(captureTime));

    assertThat(
            verifier.verify(
                goldenEvidence(docBytes),
                otherKey,
                refValues(payload.pcrs().get("0"), EXPECTED_ACCOUNT_ID, EXPECTED_REGION)))
        .isFalse();
  }

  @Test
  public void verifier_rejectsStaleTimestamp() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    Instant captureTime = payload.timestamp().orElseThrow();
    ReferenceValues validRef =
        refValues(payload.pcrs().get("0"), EXPECTED_ACCOUNT_ID, EXPECTED_REGION);
    AwsAttestationVerifier tooLate =
        new AwsAttestationVerifier(keyDecoder, fixedTime(captureTime.plus(Duration.ofMinutes(6))));

    assertThat(tooLate.verify(goldenEvidence(docBytes), loadGoldenCsrPublicKey(), validRef))
        .isFalse();
  }

  @Test
  public void verifier_rejectsFutureTimestamp() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    Instant captureTime = payload.timestamp().orElseThrow();
    ReferenceValues validRef =
        refValues(payload.pcrs().get("0"), EXPECTED_ACCOUNT_ID, EXPECTED_REGION);
    AwsAttestationVerifier tooEarly =
        new AwsAttestationVerifier(keyDecoder, fixedTime(captureTime.minus(Duration.ofMinutes(6))));

    assertThat(tooEarly.verify(goldenEvidence(docBytes), loadGoldenCsrPublicKey(), validRef))
        .isFalse();
  }

  @Test
  public void verifier_rejectsExpiredNitroCert() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    X509Certificate nitroAttestationCert = parseX509(payload.certificate());
    Instant afterNitroCertExpiry =
        nitroAttestationCert.getNotAfter().toInstant().plus(Duration.ofDays(1));
    ReferenceValues validRef =
        refValues(payload.pcrs().get("0"), EXPECTED_ACCOUNT_ID, EXPECTED_REGION);
    AwsAttestationVerifier expired =
        new AwsAttestationVerifier(keyDecoder, fixedTime(afterNitroCertExpiry));

    assertThat(expired.verify(goldenEvidence(docBytes), loadGoldenCsrPublicKey(), validRef))
        .isFalse();
  }

  @Test
  public void verifier_rejectsDisallowedPcr0() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    Instant captureTime = payload.timestamp().orElseThrow();
    AwsAttestationVerifier verifier =
        new AwsAttestationVerifier(keyDecoder, fixedTime(captureTime));

    assertThat(
            verifier.verify(
                goldenEvidence(docBytes),
                loadGoldenCsrPublicKey(),
                refValues("a".repeat(PCR_HEX_LENGTH), EXPECTED_ACCOUNT_ID, EXPECTED_REGION)))
        .isFalse();
  }

  @Test
  public void verifier_rejectsWrongAccountId() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    Instant captureTime = payload.timestamp().orElseThrow();
    AwsAttestationVerifier verifier =
        new AwsAttestationVerifier(keyDecoder, fixedTime(captureTime));

    assertThat(
            verifier.verify(
                goldenEvidence(docBytes),
                loadGoldenCsrPublicKey(),
                refValues(payload.pcrs().get("0"), "123456789012", EXPECTED_REGION)))
        .isFalse();
  }

  @Test
  public void verifier_rejectsDisallowedRegion() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    Instant captureTime = payload.timestamp().orElseThrow();
    AwsAttestationVerifier verifier =
        new AwsAttestationVerifier(keyDecoder, fixedTime(captureTime));

    assertThat(
            verifier.verify(
                goldenEvidence(docBytes),
                loadGoldenCsrPublicKey(),
                refValues(payload.pcrs().get("0"), EXPECTED_ACCOUNT_ID, "us-west-1")))
        .isFalse();
  }

  @Test
  public void verifier_rejectsEmptyRequiredPolicyFields() throws Exception {
    byte[] docBytes = loadGoldenDocBytes();
    AttestationPayload payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    Instant captureTime = payload.timestamp().orElseThrow();
    String goldenPcr0 = payload.pcrs().get("0");
    PublicKey csrPublicKey = loadGoldenCsrPublicKey();
    AwsAttestationVerifier verifier =
        new AwsAttestationVerifier(keyDecoder, fixedTime(captureTime));

    ReferenceValues noPcr0 =
        new ReferenceValues(
            ReferenceValuesType.AWS,
            AwsReferenceValues.newBuilder()
                .setExpectedAccountId(EXPECTED_ACCOUNT_ID)
                .addAllowedRegions(EXPECTED_REGION)
                .build()
                .toByteString());
    ReferenceValues noAccount =
        new ReferenceValues(
            ReferenceValuesType.AWS,
            AwsReferenceValues.newBuilder()
                .addAllowedPcr0Hex(goldenPcr0)
                .addAllowedRegions(EXPECTED_REGION)
                .build()
                .toByteString());
    ReferenceValues noRegion =
        new ReferenceValues(
            ReferenceValuesType.AWS,
            AwsReferenceValues.newBuilder()
                .addAllowedPcr0Hex(goldenPcr0)
                .setExpectedAccountId(EXPECTED_ACCOUNT_ID)
                .build()
                .toByteString());

    assertThat(verifier.verify(goldenEvidence(docBytes), csrPublicKey, noPcr0)).isFalse();
    assertThat(verifier.verify(goldenEvidence(docBytes), csrPublicKey, noAccount)).isFalse();
    assertThat(verifier.verify(goldenEvidence(docBytes), csrPublicKey, noRegion)).isFalse();
  }

  private static byte[] loadGoldenDocBytes() throws IOException {
    return Resources.toByteArray(Resources.getResource(GOLDEN_DOC_PATH));
  }

  private static byte[] loadGoldenCsrBytes() throws IOException {
    return Resources.toByteArray(Resources.getResource(GOLDEN_CSR_PATH));
  }

  private static PublicKey loadGoldenCsrPublicKey() throws Exception {
    return new JcaPKCS10CertificationRequest(new PKCS10CertificationRequest(loadGoldenCsrBytes()))
        .getPublicKey();
  }

  private static X509Certificate parseX509(byte[] certDer) throws CertificateException {
    return (X509Certificate)
        CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(certDer));
  }

  private static ReferenceValues refValues(String pcr0Hex, String accountId, String region) {
    return new ReferenceValues(
        ReferenceValuesType.AWS,
        AwsReferenceValues.newBuilder()
            .addAllowedPcr0Hex(pcr0Hex)
            .setExpectedAccountId(accountId)
            .addAllowedRegions(region)
            .build()
            .toByteString());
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

  private static AwsAttestationEvidence goldenEvidence(byte[] docBytes) {
    return AwsAttestationEvidence.create(ByteString.copyFrom(docBytes));
  }
}
