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
import com.fasterxml.jackson.dataformat.cbor.CBORParser;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Parsed inner CBOR payload (extracted via {@link CoseSign1#payload()}) of an AWS Nitro Enclaves
 * attestation document produced by {@code /dev/nsm}.
 */
public record AttestationPayload(
    byte[] certificate,
    List<byte[]> caBundle,
    String moduleId,
    Map<String, String> pcrs,
    Optional<byte[]> publicKey,
    Optional<byte[]> nonce,
    Optional<String> digest,
    Optional<Instant> timestamp,
    Optional<byte[]> userData) {

  private static final HexFormat LOWERCASE_HEX = HexFormat.of();

  public AttestationPayload {
    Objects.requireNonNull(moduleId, "moduleId must not be null");
    Objects.requireNonNull(digest, "digest must not be null");
    Objects.requireNonNull(timestamp, "timestamp must not be null");
    certificate = certificate.clone();
    List<byte[]> copiedBundle = new ArrayList<>(caBundle.size());
    for (byte[] cert : caBundle) {
      copiedBundle.add(cert.clone());
    }
    caBundle = List.copyOf(copiedBundle);
    pcrs = Map.copyOf(pcrs);
    publicKey = publicKey.map(byte[]::clone);
    nonce = nonce.map(byte[]::clone);
    userData = userData.map(byte[]::clone);
  }

  @Override
  public byte[] certificate() {
    return certificate.clone();
  }

  @Override
  public List<byte[]> caBundle() {
    List<byte[]> copy = new ArrayList<>(caBundle.size());
    for (byte[] cert : caBundle) {
      copy.add(cert.clone());
    }
    return List.copyOf(copy);
  }

  @Override
  public Optional<byte[]> publicKey() {
    return publicKey.map(byte[]::clone);
  }

  @Override
  public Optional<byte[]> nonce() {
    return nonce.map(byte[]::clone);
  }

  @Override
  public Optional<byte[]> userData() {
    return userData.map(byte[]::clone);
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof AttestationPayload other)) {
      return false;
    }
    if (!Arrays.equals(certificate, other.certificate)
        || !moduleId.equals(other.moduleId)
        || !pcrs.equals(other.pcrs)
        || !Arrays.equals(publicKey.orElse(null), other.publicKey.orElse(null))
        || !Arrays.equals(nonce.orElse(null), other.nonce.orElse(null))
        || !digest.equals(other.digest)
        || !timestamp.equals(other.timestamp)
        || !Arrays.equals(userData.orElse(null), other.userData.orElse(null))
        || caBundle.size() != other.caBundle.size()) {
      return false;
    }
    for (int i = 0; i < caBundle.size(); i++) {
      if (!Arrays.equals(caBundle.get(i), other.caBundle.get(i))) {
        return false;
      }
    }
    return true;
  }

  @Override
  public int hashCode() {
    int bundleHash = 1;
    for (byte[] cert : caBundle) {
      bundleHash = 31 * bundleHash + Arrays.hashCode(cert);
    }
    int result = Arrays.hashCode(certificate);
    result = 31 * result + bundleHash;
    result = 31 * result + moduleId.hashCode();
    result = 31 * result + pcrs.hashCode();
    result = 31 * result + Arrays.hashCode(publicKey.orElse(null));
    result = 31 * result + Arrays.hashCode(nonce.orElse(null));
    result = 31 * result + digest.hashCode();
    result = 31 * result + timestamp.hashCode();
    result = 31 * result + Arrays.hashCode(userData.orElse(null));
    return result;
  }

  @Override
  public String toString() {
    return "AttestationPayload[moduleId="
        + moduleId
        + ", caBundleSize="
        + caBundle.size()
        + ", pcrs="
        + pcrs.keySet()
        + ", hasPublicKey="
        + publicKey.isPresent()
        + ", hasNonce="
        + nonce.isPresent()
        + ", digest="
        + digest
        + ", timestamp="
        + timestamp
        + ", hasUserData="
        + userData.isPresent()
        + "]";
  }

  public static AttestationPayload parse(byte[] payloadBytes) throws IOException {
    if (payloadBytes.length == 0) {
      throw new IllegalArgumentException("Attestation payload must not be empty.");
    }
    if (payloadBytes.length > CoseSign1.MAX_CBOR_SIZE_BYTES) {
      throw new IllegalArgumentException("Attestation payload exceeds maximum allowed size.");
    }

    byte[] certificate = null;
    List<byte[]> caBundle = new ArrayList<>();
    String moduleId = null;
    Map<String, String> pcrs = null;
    byte[] publicKey = null;
    byte[] nonce = null;
    String digest = null;
    Long timestamp = null;
    byte[] userData = null;

    try (CBORParser parser = CoseSign1.cborFactory().createParser(payloadBytes)) {
      if (parser.nextToken() != JsonToken.START_OBJECT || !CoseSign1.isUntagged(parser)) {
        throw new IllegalArgumentException("Attestation payload must be a CBOR map.");
      }

      JsonToken token;
      while ((token = parser.nextToken()) != JsonToken.END_OBJECT) {
        if (token != JsonToken.FIELD_NAME
            || !CoseSign1.isUntagged(parser)
            || CoseSign1.cborMajorType(parser, payloadBytes)
                != CoseSign1.CBOR_MAJOR_TYPE_TEXT_STRING) {
          throw new IllegalArgumentException(
              "Expected untagged CBOR text key in attestation payload, got " + token);
        }
        String fieldName = parser.currentName();
        JsonToken valueToken = parser.nextToken();
        switch (fieldName) {
          case "certificate":
            certificate = CoseSign1.readByteString(parser, "certificate");
            break;
          case "cabundle":
            if (valueToken == JsonToken.START_ARRAY && CoseSign1.isUntagged(parser)) {
              while (parser.nextToken() != JsonToken.END_ARRAY) {
                caBundle.add(CoseSign1.readByteString(parser, "cabundle entry"));
              }
            } else if (valueToken != JsonToken.VALUE_NULL || !CoseSign1.isUntagged(parser)) {
              throw new IllegalArgumentException("Invalid cabundle field in attestation payload.");
            }
            break;
          case "module_id":
            if (valueToken != JsonToken.VALUE_STRING || !CoseSign1.isUntagged(parser)) {
              throw new IllegalArgumentException("Invalid module_id field in attestation payload.");
            }
            moduleId = parser.getText();
            break;
          case "digest":
            if (valueToken != JsonToken.VALUE_STRING || !CoseSign1.isUntagged(parser)) {
              throw new IllegalArgumentException("Invalid digest field in attestation payload.");
            }
            digest = parser.getText();
            break;
          case "timestamp":
            timestamp = readUnsignedLong(parser, payloadBytes, "timestamp");
            break;
          case "pcrs":
            if (valueToken != JsonToken.START_OBJECT || !CoseSign1.isUntagged(parser)) {
              throw new IllegalArgumentException("Invalid pcrs field in attestation payload.");
            }
            pcrs = new HashMap<>();
            JsonToken pcrToken;
            while ((pcrToken = parser.nextToken()) != JsonToken.END_OBJECT) {
              if (pcrToken != JsonToken.FIELD_NAME
                  || !CoseSign1.isUntagged(parser)
                  || CoseSign1.cborMajorType(parser, payloadBytes)
                      != CoseSign1.CBOR_MAJOR_TYPE_UNSIGNED_INT) {
                throw new IllegalArgumentException(
                    "Expected untagged unsigned integer key in pcrs map, got " + pcrToken);
              }
              String pcrKey = parser.currentName();
              if (pcrKey.startsWith("-")) {
                throw new IllegalArgumentException("PCR index out of supported range: " + pcrKey);
              }
              parser.nextToken();
              byte[] pcrValue = CoseSign1.readByteString(parser, "pcr " + pcrKey);
              pcrs.put(pcrKey, LOWERCASE_HEX.formatHex(pcrValue));
            }
            break;
          case "public_key":
            if (valueToken == JsonToken.VALUE_EMBEDDED_OBJECT) {
              publicKey = CoseSign1.readByteString(parser, "public_key");
            } else if (valueToken != JsonToken.VALUE_NULL || !CoseSign1.isUntagged(parser)) {
              throw new IllegalArgumentException(
                  "Invalid public_key field in attestation payload.");
            }
            break;
          case "nonce":
            if (valueToken == JsonToken.VALUE_EMBEDDED_OBJECT) {
              nonce = CoseSign1.readByteString(parser, "nonce");
            } else if (valueToken != JsonToken.VALUE_NULL || !CoseSign1.isUntagged(parser)) {
              throw new IllegalArgumentException("Invalid nonce field in attestation payload.");
            }
            break;
          case "user_data":
            if (valueToken == JsonToken.VALUE_EMBEDDED_OBJECT) {
              userData = CoseSign1.readByteString(parser, "user_data");
            } else if (valueToken != JsonToken.VALUE_NULL || !CoseSign1.isUntagged(parser)) {
              throw new IllegalArgumentException("Invalid user_data field in attestation payload.");
            }
            break;
          default:
            parser.skipChildren();
            break;
        }
      }

      CoseSign1.requireNoTrailingBytes(parser, payloadBytes.length, "attestation payload");
    }

    if (certificate == null) {
      throw new IllegalArgumentException("Missing certificate in attestation payload.");
    }
    if (moduleId == null) {
      throw new IllegalArgumentException("Missing module_id in attestation payload.");
    }
    if (pcrs == null) {
      throw new IllegalArgumentException("Missing pcrs in attestation payload.");
    }

    return new AttestationPayload(
        certificate,
        caBundle,
        moduleId,
        pcrs,
        Optional.ofNullable(publicKey),
        Optional.ofNullable(nonce),
        Optional.ofNullable(digest),
        Optional.ofNullable(timestamp).map(Instant::ofEpochMilli),
        Optional.ofNullable(userData));
  }

  private static long readUnsignedLong(CBORParser parser, byte[] source, String fieldName)
      throws IOException {
    if (parser.currentToken() != JsonToken.VALUE_NUMBER_INT
        || !CoseSign1.isUntagged(parser)
        || CoseSign1.cborMajorType(parser, source) != CoseSign1.CBOR_MAJOR_TYPE_UNSIGNED_INT
        || parser.getNumberType() == JsonParser.NumberType.BIG_INTEGER) {
      throw new IllegalArgumentException(
          "Expected untagged CBOR unsigned integer (<= Long.MAX_VALUE) for "
              + fieldName
              + ", got "
              + parser.currentToken());
    }
    long value = parser.getLongValue();
    if (value < 0) {
      throw new IllegalArgumentException(
          "Expected non-negative CBOR unsigned integer for " + fieldName + ", got " + value);
    }
    return value;
  }
}
