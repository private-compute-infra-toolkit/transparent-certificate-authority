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

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;

import com.google.common.io.Resources;
import com.google.protobuf.ByteString;
import com.google.tca.adapters.AwsAttestationEvidence;
import com.google.tca.adapters.KeyDecoderImpl;
import com.google.tca.cose.AttestationPayload;
import com.google.tca.cose.CoseSign1;
import com.google.tca.domain.KeyDecoder;
import com.google.tca.domain.TimeProvider;
import com.google.tca.domain.attestation.AttestationEvidence;
import com.google.tca.domain.policy.ReferenceValues;
import com.google.tca.domain.policy.ReferenceValuesType;
import com.google.tca.policy.v2.AwsReferenceValues;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Base64;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class AwsAttestationVerifierTest {

  private static final String GOLDEN_DOC_PATH =
      "com/google/tca/attestation/aws/resources/golden_attestation_doc.cbor";
  private static final String SAMPLE_ATTESTATION_PATH =
      "com/google/tca/attestation/aws/resources/sample_attestation.b64";

  private static final String EXPECTED_ACCOUNT_ID = "testAccountId12345";
  private static final String EXPECTED_REGION = "testRegionId";

  private final KeyDecoder keyDecoder = new KeyDecoderImpl();
  private AwsAttestationVerifier verifier;
  private byte[] goldenDoc;
  private PublicKey goldenPublicKey;
  private ReferenceValues validReferenceValues;

  @Before
  public void setUp() throws Exception {
    goldenDoc = Resources.toByteArray(Resources.getResource(GOLDEN_DOC_PATH));
    CoseSign1 sign1 = CoseSign1.decode(goldenDoc);
    AttestationPayload payload = AttestationPayload.parse(sign1.payload());

    goldenPublicKey = keyDecoder.decodeRawPublicKey(payload.publicKey().orElseThrow());
    verifier = new AwsAttestationVerifier(keyDecoder, fixedTime(payload.timestamp().orElseThrow()));
    validReferenceValues =
        new ReferenceValues(
            ReferenceValuesType.AWS,
            AwsReferenceValues.newBuilder()
                .addAllowedPcr0Hex(payload.pcrs().get("0"))
                .setExpectedAccountId(EXPECTED_ACCOUNT_ID)
                .addAllowedRegions(EXPECTED_REGION)
                .build()
                .toByteString());
  }

  @Test
  public void verifyAttestation_success() {
    assertThat(verifier.verify(createAwsEvidence(goldenDoc), goldenPublicKey, validReferenceValues))
        .isTrue();
  }

  @Test
  public void verifyAttestation_missingUserDataInLegacySample_returnsFalse() throws Exception {
    String legacyBase64 =
        Resources.toString(Resources.getResource(SAMPLE_ATTESTATION_PATH), UTF_8)
            .replaceAll("\\s", "");
    byte[] legacyDoc = Base64.getDecoder().decode(legacyBase64);
    AttestationPayload legacyPayload =
        AttestationPayload.parse(CoseSign1.decode(legacyDoc).payload());
    PublicKey legacyKey = keyDecoder.decodeRawPublicKey(legacyPayload.publicKey().orElseThrow());
    AwsAttestationVerifier legacyClockVerifier =
        new AwsAttestationVerifier(keyDecoder, fixedTime(legacyPayload.timestamp().orElseThrow()));
    ReferenceValues legacyRef =
        new ReferenceValues(
            ReferenceValuesType.AWS,
            AwsReferenceValues.newBuilder()
                .addAllowedPcr0Hex(legacyPayload.pcrs().get("0"))
                .setExpectedAccountId(EXPECTED_ACCOUNT_ID)
                .addAllowedRegions(EXPECTED_REGION)
                .build()
                .toByteString());

    assertThat(legacyClockVerifier.verify(createAwsEvidence(legacyDoc), legacyKey, legacyRef))
        .isFalse();
  }

  @Test
  public void verifyAttestation_emptyOrMalformedCbor_returnsFalse() {
    assertThat(
            verifier.verify(createAwsEvidence(new byte[0]), goldenPublicKey, validReferenceValues))
        .isFalse();
    assertThat(
            verifier.verify(
                createAwsEvidence("not-valid-cbor".getBytes(UTF_8)),
                goldenPublicKey,
                validReferenceValues))
        .isFalse();
  }

  @Test
  public void verifyAttestation_nonAwsReferenceValues_returnsFalse() {
    assertThat(
            verifier.verify(
                createAwsEvidence(goldenDoc),
                goldenPublicKey,
                new ReferenceValues(ReferenceValuesType.OAK, ByteString.EMPTY)))
        .isFalse();
  }

  @Test
  public void verifyAttestation_corruptedDocument_returnsFalse() {
    byte[] corrupted = goldenDoc.clone();
    corrupted[corrupted.length - 10] ^= 0xFF;

    assertThat(verifier.verify(createAwsEvidence(corrupted), goldenPublicKey, validReferenceValues))
        .isFalse();
  }

  @Test
  public void verifyAttestation_keyMismatch_returnsFalse() throws Exception {
    KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
    keyGen.initialize(2048);
    PublicKey differentKey = keyGen.generateKeyPair().getPublic();

    assertThat(verifier.verify(createAwsEvidence(goldenDoc), differentKey, validReferenceValues))
        .isFalse();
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

  private static AttestationEvidence createAwsEvidence(byte[] docBytes) {
    return AwsAttestationEvidence.create(ByteString.copyFrom(docBytes));
  }
}
