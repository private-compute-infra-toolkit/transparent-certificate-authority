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
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.EllipticCurve;
import java.util.HexFormat;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class CoseSign1Test {

  private static final CBORFactory CBOR_FACTORY = new CBORFactory();

  private static KeyPair generateP384KeyPair() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp384r1"));
    return generator.generateKeyPair();
  }

  private static byte[] encodeProtectedHeader(long alg) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 1);
      gen.writeFieldId(1L);
      gen.writeNumber(alg);
      gen.writeEndObject();
    }
    return out.toByteArray();
  }

  private static byte[] signEs384(KeyPair keyPair, byte[] protectedBytes, byte[] payload)
      throws Exception {
    ByteArrayOutputStream sigStructOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(sigStructOut)) {
      gen.writeStartArray(null, 4);
      gen.writeString("Signature1");
      gen.writeBinary(protectedBytes);
      gen.writeBinary(new byte[0]);
      gen.writeBinary(payload);
      gen.writeEndArray();
    }
    Signature signer = Signature.getInstance("SHA384withECDSAinP1363Format");
    signer.initSign(keyPair.getPrivate());
    signer.update(sigStructOut.toByteArray());
    return signer.sign();
  }

  private static byte[] encodeCoseSign1(
      Integer tag, byte[] protectedBytes, byte[] payload, byte[] signature) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      if (tag != null) {
        gen.writeTag(tag);
      }
      gen.writeStartArray(null, 4);
      gen.writeBinary(protectedBytes);
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeBinary(payload);
      gen.writeBinary(signature);
      gen.writeEndArray();
    }
    return out.toByteArray();
  }

  @Test
  public void decodeAndVerify_untaggedEs384_succeeds() throws Exception {
    KeyPair keyPair = generateP384KeyPair();
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] payload = "nitro-attestation-payload".getBytes(UTF_8);
    byte[] signature = signEs384(keyPair, protectedBytes, payload);

    CoseSign1 message = CoseSign1.decode(encodeCoseSign1(null, protectedBytes, payload, signature));

    assertThat(message.payload()).isEqualTo(payload);
    assertThat(message.verifySignature(keyPair.getPublic())).isTrue();
  }

  @Test
  public void decodeAndVerify_tagged18Es384_succeeds() throws Exception {
    KeyPair keyPair = generateP384KeyPair();
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] payload = "tagged-payload".getBytes(UTF_8);
    byte[] signature = signEs384(keyPair, protectedBytes, payload);

    CoseSign1 message =
        CoseSign1.decode(
            encodeCoseSign1(CoseSign1.COSE_SIGN1_TAG, protectedBytes, payload, signature));

    assertThat(message.payload()).isEqualTo(payload);
    assertThat(message.verifySignature(keyPair.getPublic())).isTrue();
  }

  @Test
  public void verifySignature_tamperedPayload_returnsFalse() throws Exception {
    KeyPair keyPair = generateP384KeyPair();
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] payload = "original-payload".getBytes(UTF_8);
    byte[] signature = signEs384(keyPair, protectedBytes, payload);
    byte[] tamperedPayload = "tampered-payload".getBytes(UTF_8);

    CoseSign1 message =
        CoseSign1.decode(encodeCoseSign1(null, protectedBytes, tamperedPayload, signature));

    assertThat(message.verifySignature(keyPair.getPublic())).isFalse();
  }

  @Test
  public void verifySignature_wrongPublicKey_returnsFalse() throws Exception {
    KeyPair signingKeyPair = generateP384KeyPair();
    KeyPair otherKeyPair = generateP384KeyPair();
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] payload = "payload".getBytes(UTF_8);
    byte[] signature = signEs384(signingKeyPair, protectedBytes, payload);

    CoseSign1 message = CoseSign1.decode(encodeCoseSign1(null, protectedBytes, payload, signature));

    assertThat(message.verifySignature(otherKeyPair.getPublic())).isFalse();
  }

  @Test
  public void verifySignature_nonP384Key_returnsFalse() throws Exception {
    KeyPair p384KeyPair = generateP384KeyPair();
    KeyPairGenerator p256Gen = KeyPairGenerator.getInstance("EC");
    p256Gen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair p256KeyPair = p256Gen.generateKeyPair();

    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] payload = "payload".getBytes(UTF_8);
    byte[] signature = signEs384(p384KeyPair, protectedBytes, payload);

    CoseSign1 message = CoseSign1.decode(encodeCoseSign1(null, protectedBytes, payload, signature));

    assertThat(message.verifySignature(p256KeyPair.getPublic())).isFalse();
  }

  @Test
  public void verifySignature_invalidSignatureLength_returnsFalse() throws Exception {
    KeyPair keyPair = generateP384KeyPair();
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] payload = "payload".getBytes(UTF_8);

    CoseSign1 message =
        CoseSign1.decode(encodeCoseSign1(null, protectedBytes, payload, new byte[64]));

    assertThat(message.verifySignature(keyPair.getPublic())).isFalse();
  }

  @Test
  public void decode_unsupportedAlgorithm_throws() throws Exception {
    byte[] protectedBytes = encodeProtectedHeader(-7L); // ES256 instead of ES384
    byte[] cbor = encodeCoseSign1(null, protectedBytes, new byte[1], new byte[96]);

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(cbor));
  }

  @Test
  public void decode_emptyProtectedHeaderWithUnprotectedAlg_throws() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartArray(null, 4);
      gen.writeBinary(new byte[0]);
      gen.writeStartObject(null, 1);
      gen.writeFieldId(1L);
      gen.writeNumber(CoseSign1.COSE_ALG_ES384);
      gen.writeEndObject();
      gen.writeBinary(new byte[1]);
      gen.writeBinary(new byte[96]);
      gen.writeEndArray();
    }

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(out.toByteArray()));
  }

  @Test
  public void decode_algInBothProtectedAndUnprotectedHeader_throws() throws Exception {
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartArray(null, 4);
      gen.writeBinary(protectedBytes);
      gen.writeStartObject(null, 1);
      gen.writeFieldId(1L);
      gen.writeNumber(CoseSign1.COSE_ALG_ES384);
      gen.writeEndObject();
      gen.writeBinary(new byte[1]);
      gen.writeBinary(new byte[96]);
      gen.writeEndArray();
    }

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(out.toByteArray()));
  }

  @Test
  public void decode_unexpectedCborTag_throws() throws Exception {
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] cbor = encodeCoseSign1(98, protectedBytes, new byte[1], new byte[96]);

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(cbor));
  }

  @Test
  public void decode_wrongArrayLength_throws() throws Exception {
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartArray(null, 5);
      gen.writeBinary(protectedBytes);
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeBinary(new byte[1]);
      gen.writeBinary(new byte[96]);
      gen.writeBinary(new byte[1]);
      gen.writeEndArray();
    }

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(out.toByteArray()));
  }

  @Test
  public void decode_trailingBytes_throws() throws Exception {
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] valid = encodeCoseSign1(null, protectedBytes, new byte[1], new byte[96]);
    byte[] withTrailing = new byte[valid.length + 1];
    System.arraycopy(valid, 0, withTrailing, 0, valid.length);
    withTrailing[valid.length] = 0x00;

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(withTrailing));
  }

  @Test
  public void decode_duplicateKeyInProtectedHeader_throws() throws Exception {
    // CBOR map of 2 entries: {1: -35, 1: -35}
    byte[] duplicateProtected = new byte[] {(byte) 0xa2, 0x01, 0x38, 0x22, 0x01, 0x38, 0x22};
    byte[] cbor = encodeCoseSign1(null, duplicateProtected, new byte[1], new byte[96]);

    assertThrows(JsonParseException.class, () -> CoseSign1.decode(cbor));
  }

  @Test
  public void decode_emptyOrOversized_throws() {
    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(new byte[0]));
    assertThrows(
        IllegalArgumentException.class,
        () -> CoseSign1.decode(new byte[CoseSign1.MAX_CBOR_SIZE_BYTES + 1]));
  }

  @Test
  public void decode_stackedCborTags_throws() throws Exception {
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeTag(CoseSign1.COSE_SIGN1_TAG);
      gen.writeTag(99);
      gen.writeStartArray(null, 4);
      gen.writeBinary(protectedBytes);
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeBinary(new byte[1]);
      gen.writeBinary(new byte[96]);
      gen.writeEndArray();
    }

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(out.toByteArray()));
  }

  @Test
  public void decode_uint32MaxCborTag_throws() throws Exception {
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] untagged = encodeCoseSign1(null, protectedBytes, new byte[1], new byte[96]);
    // Prefix with CBOR tag 4294967295 (0xda 0xff 0xff 0xff 0xff), which decodes to signed int -1.
    byte[] taggedMax = new byte[5 + untagged.length];
    taggedMax[0] = (byte) 0xda;
    taggedMax[1] = (byte) 0xff;
    taggedMax[2] = (byte) 0xff;
    taggedMax[3] = (byte) 0xff;
    taggedMax[4] = (byte) 0xff;
    System.arraycopy(untagged, 0, taggedMax, 5, untagged.length);

    // Jackson 2.21+ rejects uint32 tag values > Integer.MAX_VALUE with JsonParseException.
    assertThrows(JsonParseException.class, () -> CoseSign1.decode(taggedMax));
  }

  @Test
  public void decode_taggedMapKeyInProtectedHeader_throws() throws Exception {
    // {Tag(99, 1): -35}
    byte[] taggedKeyHeader = new byte[] {(byte) 0xa1, (byte) 0xd8, 0x63, 0x01, 0x38, 0x22};
    byte[] cbor = encodeCoseSign1(null, taggedKeyHeader, new byte[1], new byte[96]);

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(cbor));
  }

  @Test
  public void decode_nonIntegerAlgKeyInProtectedHeader_throws() throws Exception {
    // {"1": -35} (text string key)
    byte[] textKeyHeader = new byte[] {(byte) 0xa1, 0x61, 0x31, 0x38, 0x22};
    // {h'31': -35} (byte string key)
    byte[] byteStringKeyHeader = new byte[] {(byte) 0xa1, 0x41, 0x31, 0x38, 0x22};
    // {(-2^64 + 1): -35} (negative 64-bit integer that overflows to 1 in signed long)
    byte[] negOverflowKeyHeader =
        new byte[] {
          (byte) 0xa1,
          0x3b,
          (byte) 0xff,
          (byte) 0xff,
          (byte) 0xff,
          (byte) 0xff,
          (byte) 0xff,
          (byte) 0xff,
          (byte) 0xff,
          (byte) 0xfe,
          0x38,
          0x22
        };

    assertThrows(
        IllegalArgumentException.class,
        () -> CoseSign1.decode(encodeCoseSign1(null, textKeyHeader, new byte[1], new byte[96])));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            CoseSign1.decode(
                encodeCoseSign1(null, byteStringKeyHeader, new byte[1], new byte[96])));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            CoseSign1.decode(
                encodeCoseSign1(null, negOverflowKeyHeader, new byte[1], new byte[96])));
  }

  @Test
  public void decode_critHeaderInProtectedOrUnprotectedHeader_throws() throws Exception {
    // Protected header: {1: -35, 2: [999], 999: 1}
    ByteArrayOutputStream protectedOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(protectedOut)) {
      gen.writeStartObject(null, 3);
      gen.writeFieldId(1L);
      gen.writeNumber(CoseSign1.COSE_ALG_ES384);
      gen.writeFieldId(2L);
      gen.writeStartArray(null, 1);
      gen.writeNumber(999);
      gen.writeEndArray();
      gen.writeFieldId(999L);
      gen.writeNumber(1);
      gen.writeEndObject();
    }
    byte[] cborProtectedCrit =
        encodeCoseSign1(null, protectedOut.toByteArray(), new byte[1], new byte[96]);
    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(cborProtectedCrit));

    // Unprotected header containing crit (label 2)
    byte[] validProtected = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    ByteArrayOutputStream unprotectedOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(unprotectedOut)) {
      gen.writeStartArray(null, 4);
      gen.writeBinary(validProtected);
      gen.writeStartObject(null, 1);
      gen.writeFieldId(2L);
      gen.writeStartArray(null, 1);
      gen.writeNumber(999);
      gen.writeEndArray();
      gen.writeEndObject();
      gen.writeBinary(new byte[1]);
      gen.writeBinary(new byte[96]);
      gen.writeEndArray();
    }
    assertThrows(
        IllegalArgumentException.class, () -> CoseSign1.decode(unprotectedOut.toByteArray()));
  }

  @Test
  public void decode_trailingLoneTagByte_throws() throws Exception {
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] valid = encodeCoseSign1(null, protectedBytes, new byte[1], new byte[96]);
    byte[] withTrailingTag = new byte[valid.length + 1];
    System.arraycopy(valid, 0, withTrailingTag, 0, valid.length);
    withTrailingTag[valid.length] = (byte) 0xc0; // CBOR tag 0 with no tagged item

    assertThrows(IllegalArgumentException.class, () -> CoseSign1.decode(withTrailingTag));
  }

  @Test
  public void decodeAndVerify_extraBenignHeaders_succeeds() throws Exception {
    KeyPair keyPair = generateP384KeyPair();
    ByteArrayOutputStream protectedOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(protectedOut)) {
      gen.writeStartObject(null, 2);
      gen.writeFieldId(1L);
      gen.writeNumber(CoseSign1.COSE_ALG_ES384);
      gen.writeFieldId(4L); // kid
      gen.writeBinary(new byte[] {0x0a, 0x0b});
      gen.writeEndObject();
    }
    byte[] protectedBytes = protectedOut.toByteArray();
    byte[] payload = "payload-with-headers".getBytes(UTF_8);
    byte[] signature = signEs384(keyPair, protectedBytes, payload);

    ByteArrayOutputStream coseOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(coseOut)) {
      gen.writeStartArray(null, 4);
      gen.writeBinary(protectedBytes);
      gen.writeStartObject(null, 1);
      gen.writeFieldId(4L);
      gen.writeBinary(new byte[] {0x0c});
      gen.writeEndObject();
      gen.writeBinary(payload);
      gen.writeBinary(signature);
      gen.writeEndArray();
    }

    CoseSign1 message = CoseSign1.decode(coseOut.toByteArray());
    assertThat(message.verifySignature(keyPair.getPublic())).isTrue();
  }

  @Test
  public void verifySignature_tamperedProtectedHeader_returnsFalse() throws Exception {
    KeyPair keyPair = generateP384KeyPair();
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] payload = "payload".getBytes(UTF_8);
    byte[] signature = signEs384(keyPair, protectedBytes, payload);

    ByteArrayOutputStream tamperedProtected = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(tamperedProtected)) {
      gen.writeStartObject(null, 2);
      gen.writeFieldId(1L);
      gen.writeNumber(CoseSign1.COSE_ALG_ES384);
      gen.writeFieldId(4L);
      gen.writeBinary(new byte[] {0x01});
      gen.writeEndObject();
    }

    CoseSign1 message =
        CoseSign1.decode(
            encodeCoseSign1(null, tamperedProtected.toByteArray(), payload, signature));

    assertThat(message.verifySignature(keyPair.getPublic())).isFalse();
  }

  @Test
  public void verifySignature_nonEcOrNonP384384BitCurve_returnsFalse() throws Exception {
    KeyPair keyPair = generateP384KeyPair();
    byte[] protectedBytes = encodeProtectedHeader(CoseSign1.COSE_ALG_ES384);
    byte[] payload = "payload".getBytes(UTF_8);
    byte[] signature = signEs384(keyPair, protectedBytes, payload);
    CoseSign1 message = CoseSign1.decode(encodeCoseSign1(null, protectedBytes, payload, signature));

    KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
    rsaGen.initialize(2048);
    assertThat(message.verifySignature(rsaGen.generateKeyPair().getPublic())).isFalse();

    // Synthesize an ECPublicKey with a 384-bit prime field that is NOT secp384r1 (different b).
    ECPublicKey p384Key = (ECPublicKey) keyPair.getPublic();
    ECParameterSpec p384Spec = p384Key.getParams();
    ECParameterSpec nonP384Spec =
        new ECParameterSpec(
            new EllipticCurve(
                new ECFieldFp(((ECFieldFp) p384Spec.getCurve().getField()).getP()),
                p384Spec.getCurve().getA(),
                p384Spec.getCurve().getB().add(BigInteger.ONE)),
            p384Spec.getGenerator(),
            p384Spec.getOrder(),
            p384Spec.getCofactor());
    ECPublicKey custom384BitKey =
        new ECPublicKey() {
          @Override
          public ECPoint getW() {
            return p384Key.getW();
          }

          @Override
          public String getAlgorithm() {
            return "EC";
          }

          @Override
          public String getFormat() {
            return p384Key.getFormat();
          }

          @Override
          public byte[] getEncoded() {
            return p384Key.getEncoded();
          }

          @Override
          public ECParameterSpec getParams() {
            return nonP384Spec;
          }
        };

    assertThat(message.verifySignature(custom384BitKey)).isFalse();
  }

  @Test
  public void encodeSigStructure_matchesRfc9052WireFormat() throws Exception {
    // Protected header: {1: -35} -> a1 01 38 22
    byte[] protectedBytes = new byte[] {(byte) 0xa1, 0x01, 0x38, 0x22};
    byte[] payload = new byte[] {0x01, 0x02, 0x03};
    CoseSign1 message =
        CoseSign1.decode(encodeCoseSign1(null, protectedBytes, payload, new byte[96]));

    // RFC 9052 Section 4.4 Sig_structure:
    // 84                                 # array(4)
    //   6a 5369676e617475726531          # text(10) "Signature1"
    //   44 a1013822                      # bytes(4) protectedHeaderBytes
    //   40                               # bytes(0) external_aad
    //   43 010203                        # bytes(3) payload
    String expectedHex = "846a5369676e61747572653144a10138224043010203";
    assertThat(HexFormat.of().formatHex(message.encodeSigStructure())).isEqualTo(expectedHex);
  }
}
