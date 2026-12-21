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

package com.google.tca.cose;

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.Assert.assertThrows;

import com.fasterxml.jackson.core.JsonParseException;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;
import com.google.common.io.Resources;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Map;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

/**
 * Standalone end-to-end AWS Nitro Enclave attestation parsing, verification, and wire-format tests
 * for {@link CoseSign1} and {@link AttestationPayload}.
 */
@RunWith(JUnit4.class)
public class NitroAttestationParsingTest {

  private static final String SAMPLE_ATTESTATION_PATH =
      "com/google/tca/attestation/aws/resources/sample_attestation.b64";
  private static final CBORFactory CBOR_FACTORY = new CBORFactory();

  private static byte[] loadRealNitroSample() throws IOException {
    String base64 =
        Resources.toString(Resources.getResource(SAMPLE_ATTESTATION_PATH), UTF_8)
            .replaceAll("\\s", "");
    return Base64.getDecoder().decode(base64);
  }

  private static KeyPair generateP384KeyPair() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp384r1"));
    return generator.generateKeyPair();
  }

  private static X509Certificate parseX509(byte[] derBytes) throws Exception {
    CertificateFactory factory = CertificateFactory.getInstance("X.509");
    return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(derBytes));
  }

  private static byte[] signEs384(KeyPair keyPair, boolean emitTag, byte[] payloadBytes)
      throws Exception {
    ByteArrayOutputStream protectedOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(protectedOut)) {
      gen.writeStartObject(null, 1);
      gen.writeFieldId(1L);
      gen.writeNumber(CoseSign1.COSE_ALG_ES384);
      gen.writeEndObject();
    }
    byte[] protectedBytes = protectedOut.toByteArray();

    ByteArrayOutputStream sigStructOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(sigStructOut)) {
      gen.writeStartArray(null, 4);
      gen.writeString("Signature1");
      gen.writeBinary(protectedBytes);
      gen.writeBinary(new byte[0]);
      gen.writeBinary(payloadBytes);
      gen.writeEndArray();
    }

    Signature signer = Signature.getInstance("SHA384withECDSAinP1363Format");
    signer.initSign(keyPair.getPrivate());
    signer.update(sigStructOut.toByteArray());
    byte[] signature = signer.sign();

    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      if (emitTag) {
        gen.writeTag(CoseSign1.COSE_SIGN1_TAG);
      }
      gen.writeStartArray(null, 4);
      gen.writeBinary(protectedBytes);
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeBinary(payloadBytes);
      gen.writeBinary(signature);
      gen.writeEndArray();
    }
    return out.toByteArray();
  }

  private static byte[] buildIndefiniteLengthNitroPayload(
      byte[] cert,
      byte[] intermediateCert,
      String moduleId,
      byte[] pcr0,
      byte[] pubKey,
      byte[] nonce)
      throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(); // indefinite-length CBOR map (0xbf ... 0xff)
      gen.writeStringField("module_id", moduleId);
      gen.writeStringField("digest", "SHA384");
      gen.writeNumberField("timestamp", 1_762_341_061_353L);
      gen.writeFieldName("pcrs");
      gen.writeStartObject(); // indefinite-length pcrs map (0xbf ... 0xff)
      gen.writeFieldId(0L);
      gen.writeBinary(pcr0);
      gen.writeFieldId(31L);
      gen.writeBinary(new byte[48]);
      gen.writeEndObject();
      gen.writeBinaryField("certificate", cert);
      gen.writeFieldName("cabundle");
      gen.writeStartArray(null, 1);
      gen.writeBinary(intermediateCert);
      gen.writeEndArray();
      gen.writeBinaryField("public_key", pubKey);
      gen.writeNullField("user_data");
      gen.writeBinaryField("nonce", nonce);
      gen.writeEndObject();
    }
    return out.toByteArray();
  }

  @Test
  public void realNitroSample_decodesAndVerifiesSuccessfully() throws Exception {
    byte[] realDoc = loadRealNitroSample();

    CoseSign1 sign1 = CoseSign1.decode(realDoc);
    AttestationPayload payload = AttestationPayload.parse(sign1.payload());
    X509Certificate leafCert = parseX509(payload.certificate());

    assertThat(sign1.verifySignature(leafCert.getPublicKey())).isTrue();
    assertThat(payload.moduleId()).isEqualTo("i-0221661718ac56fe7-enc019a53b66329b59b");
    assertThat(payload.caBundle()).hasSize(4);
    for (byte[] caCertBytes : payload.caBundle()) {
      assertThat(parseX509(caCertBytes)).isNotNull();
    }
    assertThat(payload.pcrs()).hasSize(16);
    assertThat(payload.pcrs()).containsKey("0");
    for (Map.Entry<String, String> pcr : payload.pcrs().entrySet()) {
      assertThat(pcr.getValue()).matches("[0-9a-f]{96}");
    }
    assertThat(payload.publicKey()).isPresent();
    assertThat(payload.publicKey().orElseThrow()).isNotEmpty();
    assertThat(payload.nonce()).isEmpty();
  }

  @Test
  public void realNitroSample_wrappedInCborTag18_decodesAndVerifiesSuccessfully() throws Exception {
    byte[] realDoc = loadRealNitroSample();
    byte[] taggedRealDoc = new byte[realDoc.length + 1];
    taggedRealDoc[0] = (byte) 0xd2; // CBOR tag 18 (COSE_Sign1)
    System.arraycopy(realDoc, 0, taggedRealDoc, 1, realDoc.length);

    CoseSign1 untaggedSign1 = CoseSign1.decode(realDoc);
    CoseSign1 taggedSign1 = CoseSign1.decode(taggedRealDoc);
    AttestationPayload untaggedPayload = AttestationPayload.parse(untaggedSign1.payload());
    AttestationPayload taggedPayload = AttestationPayload.parse(taggedSign1.payload());
    X509Certificate leafCert = parseX509(taggedPayload.certificate());

    assertThat(taggedPayload).isEqualTo(untaggedPayload);
    assertThat(taggedSign1.verifySignature(leafCert.getPublicKey())).isTrue();
  }

  @Test
  public void realNitroSample_tamperedSignatureAndWrongKey_failVerification() throws Exception {
    byte[] realDoc = loadRealNitroSample();
    X509Certificate leafCert =
        parseX509(AttestationPayload.parse(CoseSign1.decode(realDoc).payload()).certificate());

    byte[] tamperedSignature = realDoc.clone();
    tamperedSignature[tamperedSignature.length - 1] ^= 0x01;
    assertThat(CoseSign1.decode(tamperedSignature).verifySignature(leafCert.getPublicKey()))
        .isFalse();

    KeyPair unrelatedP384 = generateP384KeyPair();
    assertThat(CoseSign1.decode(realDoc).verifySignature(unrelatedP384.getPublic())).isFalse();
  }

  @Test
  public void realNitroSample_tamperedPayload_failsVerification() throws Exception {
    byte[] realDoc = loadRealNitroSample();
    // Flip a byte inside the ASCII "i-02216617..." module_id inside the payload while keeping the
    // original CBOR envelope and signature intact.
    byte[] tamperedPayload = realDoc.clone();
    int markerIndex = -1;
    byte[] marker = "module_id".getBytes(UTF_8);
    for (int i = 0; i <= tamperedPayload.length - marker.length; i++) {
      boolean match = true;
      for (int j = 0; j < marker.length; j++) {
        if (tamperedPayload[i + j] != marker[j]) {
          match = false;
          break;
        }
      }
      if (match) {
        markerIndex = i + marker.length + 3; // inside module_id value
        break;
      }
    }
    assertThat(markerIndex).isGreaterThan(0);
    tamperedPayload[markerIndex] ^= 0x01;

    CoseSign1 sign1 = CoseSign1.decode(tamperedPayload);
    AttestationPayload payload = AttestationPayload.parse(sign1.payload());
    X509Certificate leafCert = parseX509(payload.certificate());

    assertThat(payload.moduleId()).isNotEqualTo("i-0221661718ac56fe7-enc019a53b66329b59b");
    assertThat(sign1.verifySignature(leafCert.getPublicKey())).isFalse();
  }

  @Test
  public void realNitroSample_trailingBytes_throws() throws Exception {
    byte[] realDoc = loadRealNitroSample();
    byte[] withTrailing = new byte[realDoc.length + 1];
    System.arraycopy(realDoc, 0, withTrailing, 0, realDoc.length);
    withTrailing[realDoc.length] = 0x00;

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(withTrailing));
  }

  @Test
  public void indefiniteLengthNitroPayload_roundTripSignAndVerify_succeeds() throws Exception {
    KeyPair keyPair = generateP384KeyPair();
    byte[] cert = new byte[] {0x30, 0x03, 0x01, 0x01, 0x00};
    byte[] intermediate = new byte[] {0x30, 0x00};
    byte[] pcr0 = new byte[48];
    pcr0[0] = (byte) 0xab;
    pcr0[47] = (byte) 0xcd;
    byte[] pubKey = new byte[] {0x04, 0x05, 0x06};
    byte[] nonce = new byte[] {(byte) 0xde, (byte) 0xad, (byte) 0xbe, (byte) 0xef};

    byte[] rawPayload =
        buildIndefiniteLengthNitroPayload(
            cert, intermediate, "i-indefinite-enc", pcr0, pubKey, nonce);

    for (boolean emitTag : new boolean[] {false, true}) {
      byte[] signed = signEs384(keyPair, emitTag, rawPayload);
      CoseSign1 sign1 = CoseSign1.decode(signed);
      AttestationPayload payload = AttestationPayload.parse(sign1.payload());

      assertThat(sign1.verifySignature(keyPair.getPublic())).isTrue();
      assertThat(payload.certificate()).isEqualTo(cert);
      assertThat(payload.caBundle()).hasSize(1);
      assertThat(payload.caBundle().get(0)).isEqualTo(intermediate);
      assertThat(payload.moduleId()).isEqualTo("i-indefinite-enc");
      assertThat(payload.pcrs()).containsKey("0");
      assertThat(payload.pcrs()).containsKey("31");
      assertThat(payload.publicKey().orElseThrow()).isEqualTo(pubKey);
      assertThat(payload.nonce().orElseThrow()).isEqualTo(nonce);
    }
  }

  @Test
  public void deeplyNestedCborPayload_throwsStreamConstraintsException() throws Exception {
    // Verifies CVE-2024-23684 DoS mitigation: max nesting depth 32 is enforced even inside unknown
    // skipped payload fields.
    ByteArrayOutputStream nestedPayloadOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(nestedPayloadOut)) {
      gen.writeStartObject(null, 4);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "enc-nested");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeFieldName("deep");
      int depth = 40;
      for (int i = 0; i < depth; i++) {
        gen.writeStartArray(null, 1);
      }
      gen.writeNumber(0);
      for (int i = 0; i < depth; i++) {
        gen.writeEndArray();
      }
      gen.writeEndObject();
    }

    assertThrows(
        StreamConstraintsException.class,
        () -> AttestationPayload.parse(nestedPayloadOut.toByteArray()));
  }

  @Test
  public void duplicatePayloadKeys_throwsJsonParseException() throws Exception {
    ByteArrayOutputStream dupPayloadOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(dupPayloadOut)) {
      gen.writeStartObject(null, 4);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "first");
      gen.writeStringField("module_id", "second");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeEndObject();
    }

    assertThrows(
        JsonParseException.class, () -> AttestationPayload.parse(dupPayloadOut.toByteArray()));
  }
}
