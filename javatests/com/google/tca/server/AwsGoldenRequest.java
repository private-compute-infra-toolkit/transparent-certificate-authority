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

import com.google.common.io.Resources;
import com.google.protobuf.ByteString;
import com.google.tca.cose.AttestationPayload;
import com.google.tca.cose.CoseSign1;
import com.google.tca.v1.AttestationEvidence;
import com.google.tca.v1.AwsAttestationEvidence;
import com.google.tca.v1.AwsAttestationUserData;
import com.google.tca.v1.IssueCertificateRequest;
import java.time.Instant;

/** Loads the captured real AWS Nitro hardware attestation document and matching RSA-4096 CSR. */
public final class AwsGoldenRequest {

  private static final String GOLDEN_DOC_PATH =
      "com/google/tca/attestation/aws/resources/golden_attestation_doc.cbor";
  private static final String GOLDEN_CSR_PATH =
      "com/google/tca/attestation/aws/resources/golden_csr.der";

  private final byte[] docBytes;
  private final byte[] csrBytes;
  private final AttestationPayload payload;
  private final AwsAttestationUserData userData;

  public AwsGoldenRequest() throws Exception {
    this.docBytes = Resources.toByteArray(Resources.getResource(GOLDEN_DOC_PATH));
    this.csrBytes = Resources.toByteArray(Resources.getResource(GOLDEN_CSR_PATH));
    this.payload = AttestationPayload.parse(CoseSign1.decode(docBytes).payload());
    this.userData = AwsAttestationUserData.parseFrom(payload.userData().orElseThrow());
  }

  public IssueCertificateRequest getRequestBody() {
    return IssueCertificateRequest.newBuilder()
        .setCertificateSigningRequest(ByteString.copyFrom(csrBytes))
        .setAttestationEvidence(
            AttestationEvidence.newBuilder()
                .setAwsAttestationEvidence(
                    AwsAttestationEvidence.newBuilder()
                        .setAttestationToken(ByteString.copyFrom(docBytes))))
        .build();
  }

  public Instant getCaptureTime() {
    return payload.timestamp().orElseThrow();
  }

  public String getPcr0Hex() {
    return payload.pcrs().get("0");
  }

  public String getAccountId() {
    return userData.getAccountId();
  }

  public String getRegion() {
    return userData.getRegion();
  }
}
