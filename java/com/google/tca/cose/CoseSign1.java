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

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;

/**
 * Minimal RFC 9052 {@code COSE_Sign1} decoder and verifier scoped to AWS Nitro Enclaves attestation
 * documents ({@code ES384} / ECDSA P-384 with SHA-384).
 */
public final class CoseSign1 {

  public static final int COSE_SIGN1_TAG = 18;
  public static final long COSE_ALG_ES384 = -35L;

  static final int MAX_CBOR_SIZE_BYTES = 1_000_000;
  static final int CBOR_MAJOR_TYPE_UNSIGNED_INT = 0;
  static final int CBOR_MAJOR_TYPE_TEXT_STRING = 3;

  private static final String HEADER_ALG = "1";
  private static final String HEADER_CRIT = "2";
  private static final String SIGNATURE1_CONTEXT = "Signature1";
  private static final byte[] EMPTY_EXTERNAL_AAD = new byte[0];
  private static final int ES384_SIGNATURE_LENGTH_BYTES = 96;
  private static final String JCA_ES384_P1363_ALGORITHM = "SHA384withECDSAinP1363Format";
  private static final ECParameterSpec P384_PARAMS = loadP384Params();

  private static final CBORFactory CBOR_FACTORY =
      CBORFactory.builder()
          .streamReadConstraints(
              StreamReadConstraints.builder()
                  .maxNestingDepth(32)
                  .maxStringLength(MAX_CBOR_SIZE_BYTES)
                  .maxNameLength(10_000)
                  .build())
          .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
          .enable(CBORParser.Feature.READ_UNDEFINED_AS_EMBEDDED_OBJECT)
          .enable(CBORParser.Feature.READ_SIMPLE_VALUE_AS_EMBEDDED_OBJECT)
          .build();

  private final byte[] protectedHeaderBytes;
  private final byte[] payload;
  private final byte[] signature;

  private CoseSign1(byte[] protectedHeaderBytes, byte[] payload, byte[] signature) {
    this.protectedHeaderBytes = protectedHeaderBytes;
    this.payload = payload;
    this.signature = signature;
  }

  private static ECParameterSpec loadP384Params() {
    try {
      AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
      params.init(new ECGenParameterSpec("secp384r1"));
      return params.getParameterSpec(ECParameterSpec.class);
    } catch (GeneralSecurityException e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  private static boolean isP384Params(ECParameterSpec params) {
    return params != null
        && P384_PARAMS.getCurve().equals(params.getCurve())
        && P384_PARAMS.getGenerator().equals(params.getGenerator())
        && P384_PARAMS.getOrder().equals(params.getOrder())
        && P384_PARAMS.getCofactor() == params.getCofactor();
  }

  static CBORFactory cborFactory() {
    return CBOR_FACTORY;
  }

  static boolean isUntagged(CBORParser parser) {
    return parser.getCurrentTags().isEmpty();
  }

  static int cborMajorType(CBORParser parser, byte[] source) {
    long offset = parser.currentTokenLocation().getByteOffset();
    if (offset < 0 || offset >= source.length) {
      throw new IllegalArgumentException("Invalid CBOR token offset: " + offset);
    }
    return (source[(int) offset] & 0xFF) >>> 5;
  }

  static void requireNoTrailingBytes(CBORParser parser, int totalLength, String context)
      throws IOException {
    if (parser.currentLocation().getByteOffset() != totalLength || parser.nextToken() != null) {
      throw new IllegalArgumentException("Unexpected trailing data after " + context + ".");
    }
  }

  /**
   * Decodes a CBOR-encoded {@code COSE_Sign1} structure (either untagged or tagged with CBOR tag
   * 18) and validates that its protected header specifies {@code alg = ES384 (-35)}.
   */
  public static CoseSign1 decode(byte[] cborBytes) throws IOException {
    if (cborBytes.length == 0) {
      throw new IllegalArgumentException("COSE_Sign1 input must not be empty.");
    }
    if (cborBytes.length > MAX_CBOR_SIZE_BYTES) {
      throw new IllegalArgumentException("COSE_Sign1 input exceeds maximum allowed size.");
    }

    try (CBORParser parser = CBOR_FACTORY.createParser(cborBytes)) {
      if (parser.nextToken() != JsonToken.START_ARRAY) {
        throw new IllegalArgumentException("COSE_Sign1 must be a CBOR array.");
      }

      CBORParser.TagList tags = parser.getCurrentTags();
      if (tags.size() > 1 || (tags.size() == 1 && tags.getFirstTag() != COSE_SIGN1_TAG)) {
        throw new IllegalArgumentException(
            "Unexpected CBOR tag(s) for COSE_Sign1: count="
                + tags.size()
                + ", first="
                + tags.getFirstTag());
      }

      parser.nextToken();
      byte[] protectedHeaderBytes = readByteString(parser, "protected header");
      validateProtectedHeader(protectedHeaderBytes);

      if (parser.nextToken() != JsonToken.START_OBJECT || !isUntagged(parser)) {
        throw new IllegalArgumentException("COSE_Sign1 unprotected header must be a CBOR map.");
      }
      validateUnprotectedHeader(parser);

      parser.nextToken();
      byte[] payload = readByteString(parser, "payload");

      parser.nextToken();
      byte[] signature = readByteString(parser, "signature");

      if (parser.nextToken() != JsonToken.END_ARRAY) {
        throw new IllegalArgumentException("COSE_Sign1 must contain exactly 4 elements.");
      }
      requireNoTrailingBytes(parser, cborBytes.length, "COSE_Sign1 structure");

      return new CoseSign1(protectedHeaderBytes, payload, signature);
    }
  }

  public byte[] payload() {
    return payload.clone();
  }

  /**
   * Verifies the {@code COSE_Sign1} {@code ES384} signature over the RFC 9052 {@code Sig_structure}
   * using OpenJDK's standard JCA P1363 ECDSA verifier.
   */
  public boolean verifySignature(PublicKey publicKey) throws GeneralSecurityException, IOException {
    if (!(publicKey instanceof ECPublicKey ecPublicKey) || !isP384Params(ecPublicKey.getParams())) {
      return false;
    }
    if (signature.length != ES384_SIGNATURE_LENGTH_BYTES) {
      return false;
    }

    byte[] sigStructure = encodeSigStructure();
    Signature verifier = Signature.getInstance(JCA_ES384_P1363_ALGORITHM);
    verifier.initVerify(ecPublicKey);
    verifier.update(sigStructure);
    return verifier.verify(signature);
  }

  byte[] encodeSigStructure() throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator generator = CBOR_FACTORY.createGenerator(out)) {
      generator.writeStartArray(null, 4);
      generator.writeString(SIGNATURE1_CONTEXT);
      generator.writeBinary(protectedHeaderBytes);
      generator.writeBinary(EMPTY_EXTERNAL_AAD);
      generator.writeBinary(payload);
      generator.writeEndArray();
    }
    return out.toByteArray();
  }

  static byte[] readByteString(CBORParser parser, String fieldName) throws IOException {
    if (parser.currentToken() != JsonToken.VALUE_EMBEDDED_OBJECT || !isUntagged(parser)) {
      throw new IllegalArgumentException(
          "Expected untagged CBOR byte string for " + fieldName + ", got " + parser.currentToken());
    }
    Object embedded = parser.getEmbeddedObject();
    if (!(embedded instanceof byte[] bytes)) {
      throw new IllegalArgumentException(
          "Expected CBOR byte string for " + fieldName + ", got non-binary embedded object.");
    }
    return bytes;
  }

  private static void validateProtectedHeader(byte[] protectedHeaderBytes) throws IOException {
    if (protectedHeaderBytes.length == 0) {
      throw new IllegalArgumentException("COSE_Sign1 protected header must not be empty.");
    }

    boolean foundAlg = false;
    try (CBORParser parser = CBOR_FACTORY.createParser(protectedHeaderBytes)) {
      if (parser.nextToken() != JsonToken.START_OBJECT || !isUntagged(parser)) {
        throw new IllegalArgumentException("COSE_Sign1 protected header must be a CBOR map.");
      }

      JsonToken token;
      while ((token = parser.nextToken()) != JsonToken.END_OBJECT) {
        if (token != JsonToken.FIELD_NAME || !isUntagged(parser)) {
          throw new IllegalArgumentException(
              "Expected untagged CBOR map key in protected header, got " + token);
        }
        int keyMajorType = cborMajorType(parser, protectedHeaderBytes);
        String key = parser.currentName();
        JsonToken valueToken = parser.nextToken();
        if (HEADER_ALG.equals(key)) {
          if (keyMajorType != CBOR_MAJOR_TYPE_UNSIGNED_INT) {
            throw new IllegalArgumentException(
                "COSE alg header label must be an unsigned integer.");
          }
          if (valueToken != JsonToken.VALUE_NUMBER_INT
              || !isUntagged(parser)
              || parser.getNumberType() == JsonParser.NumberType.BIG_INTEGER
              || parser.getLongValue() != COSE_ALG_ES384) {
            throw new IllegalArgumentException("Unsupported COSE algorithm in protected header.");
          }
          foundAlg = true;
        } else if (HEADER_CRIT.equals(key) && keyMajorType == CBOR_MAJOR_TYPE_UNSIGNED_INT) {
          throw new IllegalArgumentException(
              "Unsupported critical header parameters in protected header.");
        } else {
          parser.skipChildren();
        }
      }

      requireNoTrailingBytes(parser, protectedHeaderBytes.length, "protected header");
    }

    if (!foundAlg) {
      throw new IllegalArgumentException("Missing ES384 alg parameter in protected header.");
    }
  }

  private static void validateUnprotectedHeader(CBORParser parser) throws IOException {
    JsonToken token;
    while ((token = parser.nextToken()) != JsonToken.END_OBJECT) {
      if (token != JsonToken.FIELD_NAME || !isUntagged(parser)) {
        throw new IllegalArgumentException(
            "Expected untagged CBOR map key in unprotected header, got " + token);
      }
      String key = parser.currentName();
      if (HEADER_ALG.equals(key)) {
        throw new IllegalArgumentException(
            "COSE alg parameter must not appear in unprotected header.");
      }
      if (HEADER_CRIT.equals(key)) {
        throw new IllegalArgumentException(
            "COSE crit parameter must not appear in unprotected header.");
      }
      parser.nextToken();
      parser.skipChildren();
    }
  }
}
