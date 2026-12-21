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
import static org.junit.Assert.assertThrows;

import com.fasterxml.jackson.core.JsonParseException;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.time.Instant;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class AttestationPayloadTest {

  private static final CBORFactory CBOR_FACTORY = new CBORFactory();

  @Test
  public void parse_validPayload_succeeds() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 6);
      gen.writeBinaryField("certificate", new byte[] {0x01, 0x02});
      gen.writeFieldName("cabundle");
      gen.writeStartArray(null, 1);
      gen.writeBinary(new byte[] {0x03, 0x04});
      gen.writeEndArray();
      gen.writeStringField("module_id", "enc-1");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 2);
      gen.writeFieldId(0L);
      gen.writeBinary(new byte[] {(byte) 0xab, (byte) 0xcd});
      gen.writeFieldId(31L);
      gen.writeBinary(new byte[] {(byte) 0xef});
      gen.writeEndObject();
      gen.writeBinaryField("public_key", new byte[] {0x05, 0x06});
      gen.writeBinaryField("nonce", new byte[] {0x07, 0x08});
      gen.writeEndObject();
    }

    AttestationPayload payload = AttestationPayload.parse(out.toByteArray());

    assertThat(payload.certificate()).isEqualTo(new byte[] {0x01, 0x02});
    assertThat(payload.caBundle()).hasSize(1);
    assertThat(payload.caBundle().get(0)).isEqualTo(new byte[] {0x03, 0x04});
    assertThat(payload.moduleId()).isEqualTo("enc-1");
    assertThat(payload.pcrs()).containsExactly("0", "abcd", "31", "ef");
    assertThat(payload.publicKey().orElseThrow()).isEqualTo(new byte[] {0x05, 0x06});
    assertThat(payload.nonce().orElseThrow()).isEqualTo(new byte[] {0x07, 0x08});
  }

  @Test
  public void parse_missingRequiredFields_throws() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 1);
      gen.writeStringField("module_id", "enc-1");
      gen.writeEndObject();
    }

    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(out.toByteArray()));
  }

  @Test
  public void parse_duplicateField_throws() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 2);
      gen.writeStringField("module_id", "enc-1");
      gen.writeStringField("module_id", "enc-2");
      gen.writeEndObject();
    }

    assertThrows(JsonParseException.class, () -> AttestationPayload.parse(out.toByteArray()));
  }

  @Test
  public void parse_emptyOrOversized_throws() {
    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(new byte[0]));
    assertThrows(
        IllegalArgumentException.class,
        () -> AttestationPayload.parse(new byte[CoseSign1.MAX_CBOR_SIZE_BYTES + 1]));
  }

  @Test
  public void parse_optionalFieldsNullAndUnknownFieldsSkipped_succeeds() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 9);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeNullField("cabundle");
      gen.writeStringField("module_id", "enc-1");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 1);
      gen.writeFieldId(0L);
      gen.writeBinary(new byte[] {0x00, 0x0f});
      gen.writeEndObject();
      gen.writeNullField("public_key");
      gen.writeNullField("nonce");
      gen.writeStringField("digest", "SHA384");
      gen.writeNumberField("timestamp", 1_700_000_000_000L);
      gen.writeFieldName("extra_nested");
      gen.writeStartObject(null, 1);
      gen.writeFieldName("arr");
      gen.writeStartArray(null, 2);
      gen.writeNumber(1);
      gen.writeString("ignored");
      gen.writeEndArray();
      gen.writeEndObject();
      gen.writeEndObject();
    }

    AttestationPayload payload = AttestationPayload.parse(out.toByteArray());

    assertThat(payload.caBundle()).isEmpty();
    assertThat(payload.publicKey()).isEmpty();
    assertThat(payload.nonce()).isEmpty();
    assertThat(payload.pcrs()).containsExactly("0", "000f");
  }

  @Test
  public void parse_cborUndefinedInOptionalFields_throws() throws Exception {
    // { "certificate": h'01', "module_id": "m", "pcrs": {}, "public_key": undefined (0xf7) }
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 3);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeEndObject();
    }
    byte[] base = out.toByteArray();
    // Change map length 0xa3 -> 0xa4 and append "public_key" (0x6a + ASCII) + undefined (0xf7).
    byte[] suffix =
        new byte[] {0x6a, 'p', 'u', 'b', 'l', 'i', 'c', '_', 'k', 'e', 'y', (byte) 0xf7};
    byte[] withUndefined = new byte[base.length + suffix.length];
    System.arraycopy(base, 0, withUndefined, 0, base.length);
    withUndefined[0] = (byte) 0xa4;
    System.arraycopy(suffix, 0, withUndefined, base.length, suffix.length);

    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(withUndefined));
  }

  @Test
  public void parse_taggedNullOrUint32MaxTag_throws() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 4);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeFieldName("nonce");
      gen.writeTag(99);
      gen.writeNull();
      gen.writeEndObject();
    }
    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(out.toByteArray()));

    // Prefix valid payload with Tag(0xFFFFFFFF) (signed -1).
    ByteArrayOutputStream validOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(validOut)) {
      gen.writeStartObject(null, 3);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeEndObject();
    }
    byte[] valid = validOut.toByteArray();
    byte[] taggedMax = new byte[5 + valid.length];
    taggedMax[0] = (byte) 0xda;
    taggedMax[1] = (byte) 0xff;
    taggedMax[2] = (byte) 0xff;
    taggedMax[3] = (byte) 0xff;
    taggedMax[4] = (byte) 0xff;
    System.arraycopy(valid, 0, taggedMax, 5, valid.length);
    // Jackson 2.21+ rejects uint32 tag values > Integer.MAX_VALUE with JsonParseException.
    assertThrows(JsonParseException.class, () -> AttestationPayload.parse(taggedMax));

    // Any valid CBOR tag (e.g. tag 99) on the root payload map must also be rejected.
    ByteArrayOutputStream taggedRootOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(taggedRootOut)) {
      gen.writeTag(99);
      gen.writeStartObject(null, 3);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeEndObject();
    }
    assertThrows(
        IllegalArgumentException.class,
        () -> AttestationPayload.parse(taggedRootOut.toByteArray()));
  }

  @Test
  public void parse_nonTextTopLevelKey_throws() throws Exception {
    // { h'6d6f64756c655f6964' ("module_id" as byte string): "m" }
    byte[] byteStringKeyMap =
        new byte[] {(byte) 0xa1, 0x49, 'm', 'o', 'd', 'u', 'l', 'e', '_', 'i', 'd', 0x61, 'm'};
    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(byteStringKeyMap));
  }

  @Test
  public void parse_invalidFieldTypes_throws() throws Exception {
    // certificate as text string instead of byte string
    ByteArrayOutputStream badCert = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(badCert)) {
      gen.writeStartObject(null, 3);
      gen.writeStringField("certificate", "not-bytes");
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeEndObject();
    }
    assertThrows(
        IllegalArgumentException.class, () -> AttestationPayload.parse(badCert.toByteArray()));

    // module_id as integer instead of text string
    ByteArrayOutputStream badModuleId = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(badModuleId)) {
      gen.writeStartObject(null, 3);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeNumberField("module_id", 123);
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeEndObject();
    }
    assertThrows(
        IllegalArgumentException.class, () -> AttestationPayload.parse(badModuleId.toByteArray()));

    // public_key as integer instead of byte string or null
    ByteArrayOutputStream badPublicKey = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(badPublicKey)) {
      gen.writeStartObject(null, 4);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeNumberField("public_key", 42);
      gen.writeEndObject();
    }
    assertThrows(
        IllegalArgumentException.class, () -> AttestationPayload.parse(badPublicKey.toByteArray()));
  }

  @Test
  public void parse_nonUnsignedIntPcrKey_throws() throws Exception {
    // Text string key "0" in pcrs map
    ByteArrayOutputStream textKeyOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(textKeyOut)) {
      gen.writeStartObject(null, 3);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 1);
      gen.writeBinaryField("0", new byte[] {0x01});
      gen.writeEndObject();
      gen.writeEndObject();
    }
    assertThrows(
        IllegalArgumentException.class, () -> AttestationPayload.parse(textKeyOut.toByteArray()));

    // Negative integer key -1 in pcrs map
    ByteArrayOutputStream negKeyOut = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(negKeyOut)) {
      gen.writeStartObject(null, 3);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 1);
      gen.writeFieldId(-1L);
      gen.writeBinary(new byte[] {0x01});
      gen.writeEndObject();
      gen.writeEndObject();
    }
    assertThrows(
        IllegalArgumentException.class, () -> AttestationPayload.parse(negKeyOut.toByteArray()));
  }

  @Test
  public void parse_trailingLoneTagByte_throws() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 3);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 0);
      gen.writeEndObject();
      gen.writeEndObject();
    }
    byte[] valid = out.toByteArray();
    byte[] withTrailingTag = new byte[valid.length + 1];
    System.arraycopy(valid, 0, withTrailingTag, 0, valid.length);
    withTrailingTag[valid.length] = (byte) 0xc0;

    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(withTrailingTag));
  }

  @Test
  public void parse_duplicatePcrKey_throws() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 3);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "m");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 2);
      gen.writeFieldId(0L);
      gen.writeBinary(new byte[] {0x01});
      gen.writeFieldId(0L);
      gen.writeBinary(new byte[] {0x02});
      gen.writeEndObject();
      gen.writeEndObject();
    }

    assertThrows(JsonParseException.class, () -> AttestationPayload.parse(out.toByteArray()));
  }

  @Test
  public void defensiveCopiesAndContentEquality_work() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 6);
      gen.writeBinaryField("certificate", new byte[] {0x01, 0x02});
      gen.writeFieldName("cabundle");
      gen.writeStartArray(null, 1);
      gen.writeBinary(new byte[] {0x03, 0x04});
      gen.writeEndArray();
      gen.writeStringField("module_id", "enc-1");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 1);
      gen.writeFieldId(0L);
      gen.writeBinary(new byte[] {(byte) 0xab});
      gen.writeEndObject();
      gen.writeBinaryField("public_key", new byte[] {0x05});
      gen.writeBinaryField("nonce", new byte[] {0x06});
      gen.writeEndObject();
    }

    AttestationPayload first = AttestationPayload.parse(out.toByteArray());
    AttestationPayload second = AttestationPayload.parse(out.toByteArray());

    assertThat(first).isEqualTo(second);
    assertThat(first.hashCode()).isEqualTo(second.hashCode());

    // Mutating returned arrays must not affect stored values.
    first.certificate()[0] = 0x7f;
    first.caBundle().get(0)[0] = 0x7f;
    first.publicKey().orElseThrow()[0] = 0x7f;
    first.nonce().orElseThrow()[0] = 0x7f;

    assertThat(first).isEqualTo(second);
    assertThat(first.certificate()).isEqualTo(new byte[] {0x01, 0x02});
    assertThat(first.caBundle().get(0)).isEqualTo(new byte[] {0x03, 0x04});
    assertThat(first.publicKey().orElseThrow()).isEqualTo(new byte[] {0x05});
    assertThat(first.nonce().orElseThrow()).isEqualTo(new byte[] {0x06});
  }

  @Test
  public void parse_digestTimestampAndUserData_succeeds() throws Exception {
    long sampleTimestamp = 1_765_300_000_000L;
    byte[] raw =
        buildPayloadWithExtraFields(
            3,
            gen -> {
              gen.writeStringField("digest", "SHA384");
              gen.writeNumberField("timestamp", sampleTimestamp);
              gen.writeBinaryField("user_data", new byte[] {0x09, 0x0a});
            });

    AttestationPayload payload = AttestationPayload.parse(raw);

    assertThat(payload.digest()).hasValue("SHA384");
    assertThat(payload.timestamp()).hasValue(Instant.ofEpochMilli(sampleTimestamp));
    assertThat(payload.userData().orElseThrow()).isEqualTo(new byte[] {0x09, 0x0a});
  }

  @Test
  public void parse_omittedDigestTimestampAndUserData_returnsEmpty() throws Exception {
    byte[] raw = buildPayloadWithExtraFields(0, gen -> {});

    AttestationPayload payload = AttestationPayload.parse(raw);

    assertThat(payload.digest()).isEmpty();
    assertThat(payload.timestamp()).isEmpty();
    assertThat(payload.userData()).isEmpty();
  }

  @Test
  public void parse_nullUserData_returnsEmpty() throws Exception {
    byte[] raw = buildPayloadWithExtraFields(1, gen -> gen.writeNullField("user_data"));

    AttestationPayload payload = AttestationPayload.parse(raw);

    assertThat(payload.userData()).isEmpty();
  }

  @Test
  public void parse_nonStringOrNullDigest_throws() throws Exception {
    byte[] intDigest = buildPayloadWithExtraFields(1, gen -> gen.writeNumberField("digest", 384));
    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(intDigest));

    byte[] nullDigest = buildPayloadWithExtraFields(1, gen -> gen.writeNullField("digest"));
    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(nullDigest));
  }

  @Test
  public void parse_negativeTimestamp_throws() throws Exception {
    byte[] raw = buildPayloadWithExtraFields(1, gen -> gen.writeNumberField("timestamp", -1L));

    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(raw));
  }

  @Test
  public void parse_taggedTimestamp_throws() throws Exception {
    byte[] raw =
        buildPayloadWithExtraFields(
            1,
            gen -> {
              gen.writeFieldName("timestamp");
              gen.writeTag(1);
              gen.writeNumber(1_765_300_000_000L);
            });

    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(raw));
  }

  @Test
  public void parse_overflowTimestamp_throws() throws Exception {
    BigInteger tooLarge = BigInteger.valueOf(Long.MAX_VALUE).add(BigInteger.ONE);
    byte[] raw =
        buildPayloadWithExtraFields(
            1,
            gen -> {
              gen.writeFieldName("timestamp");
              gen.writeNumber(tooLarge);
            });

    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(raw));
  }

  @Test
  public void parse_nonBinaryUserData_throws() throws Exception {
    byte[] raw =
        buildPayloadWithExtraFields(1, gen -> gen.writeStringField("user_data", "not-bytes"));

    assertThrows(IllegalArgumentException.class, () -> AttestationPayload.parse(raw));
  }

  @Test
  public void userData_defensiveCopyAndFieldEquality_work() throws Exception {
    byte[] raw =
        buildPayloadWithExtraFields(
            3,
            gen -> {
              gen.writeStringField("digest", "SHA384");
              gen.writeNumberField("timestamp", 1_765_300_000_000L);
              gen.writeBinaryField("user_data", new byte[] {0x07});
            });

    AttestationPayload first = AttestationPayload.parse(raw);
    AttestationPayload second = AttestationPayload.parse(raw);
    first.userData().orElseThrow()[0] = 0x7f;

    assertThat(first).isEqualTo(second);
    assertThat(first.hashCode()).isEqualTo(second.hashCode());
    assertThat(first.userData().orElseThrow()).isEqualTo(new byte[] {0x07});
  }

  @Test
  public void equalsAndHashCode_differWhenDigestTimestampOrUserDataDiffer() throws Exception {
    AttestationPayload base =
        AttestationPayload.parse(
            buildPayloadWithExtraFields(
                3,
                gen -> {
                  gen.writeStringField("digest", "SHA384");
                  gen.writeNumberField("timestamp", 1_765_300_000_000L);
                  gen.writeBinaryField("user_data", new byte[] {0x07});
                }));
    AttestationPayload differentDigest =
        AttestationPayload.parse(
            buildPayloadWithExtraFields(
                3,
                gen -> {
                  gen.writeStringField("digest", "SHA256");
                  gen.writeNumberField("timestamp", 1_765_300_000_000L);
                  gen.writeBinaryField("user_data", new byte[] {0x07});
                }));
    AttestationPayload differentTimestamp =
        AttestationPayload.parse(
            buildPayloadWithExtraFields(
                3,
                gen -> {
                  gen.writeStringField("digest", "SHA384");
                  gen.writeNumberField("timestamp", 1_765_300_001_000L);
                  gen.writeBinaryField("user_data", new byte[] {0x07});
                }));
    AttestationPayload differentUserData =
        AttestationPayload.parse(
            buildPayloadWithExtraFields(
                3,
                gen -> {
                  gen.writeStringField("digest", "SHA384");
                  gen.writeNumberField("timestamp", 1_765_300_000_000L);
                  gen.writeBinaryField("user_data", new byte[] {0x08});
                }));

    assertThat(base).isNotEqualTo(differentDigest);
    assertThat(base).isNotEqualTo(differentTimestamp);
    assertThat(base).isNotEqualTo(differentUserData);
    assertThat(base.hashCode()).isNotEqualTo(differentDigest.hashCode());
    assertThat(base.hashCode()).isNotEqualTo(differentTimestamp.hashCode());
    assertThat(base.hashCode()).isNotEqualTo(differentUserData.hashCode());
  }

  @FunctionalInterface
  private interface ExtraFieldWriter {
    void write(CBORGenerator gen) throws IOException;
  }

  private static byte[] buildPayloadWithExtraFields(int extraFields, ExtraFieldWriter writer)
      throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (CBORGenerator gen = CBOR_FACTORY.createGenerator(out)) {
      gen.writeStartObject(null, 3 + extraFields);
      gen.writeBinaryField("certificate", new byte[] {0x01});
      gen.writeStringField("module_id", "enc-1");
      gen.writeFieldName("pcrs");
      gen.writeStartObject(null, 1);
      gen.writeFieldId(0L);
      gen.writeBinary(new byte[] {(byte) 0xab});
      gen.writeEndObject();
      writer.write(gen);
      gen.writeEndObject();
    }
    return out.toByteArray();
  }
}
