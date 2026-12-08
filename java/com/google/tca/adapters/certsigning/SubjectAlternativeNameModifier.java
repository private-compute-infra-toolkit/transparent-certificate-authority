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

package com.google.tca.adapters.certsigning;

import com.google.tca.domain.CertificateModifier;
import com.google.tca.domain.policy.Policy;
import java.util.regex.Pattern;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.CertIOException;
import org.bouncycastle.cert.X509v3CertificateBuilder;

public class SubjectAlternativeNameModifier implements CertificateModifier {

  private static final int MAX_TRUST_DOMAIN_LENGTH = 255;
  private static final int MAX_SPIFFE_ID_LENGTH = 2048;

  // Lowercase RFC 1123 DNS labels form a stricter subset of SPIFFE trust-domain characters
  // that remains compatible with X.509 URI name constraints and URI host parsing.
  private static final Pattern TRUST_DOMAIN_LABEL_PATTERN =
      Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");

  // SPIFFE path segments allow ASCII letters, digits, dots, hyphens, and underscores.
  private static final Pattern PATH_SEGMENT_PATTERN = Pattern.compile("[A-Za-z0-9._-]+");

  private final Policy policy;
  private final String tcaTrustDomain;

  public SubjectAlternativeNameModifier(Policy policy, String tcaTrustDomain) {
    this.policy = policy;
    this.tcaTrustDomain = tcaTrustDomain;
  }

  @Override
  public void apply(X509v3CertificateBuilder builder) {
    String operatorDomain = validateTrustDomainPart(policy.operatorDomain(), "operator domain");
    String validatedTcaTrustDomain = validateTrustDomainPart(tcaTrustDomain, "TCA trust domain");
    String operatorRole = validatePathSegment(policy.operatorRole(), "operator role");
    String publisherPath = toSpiffeIdPublisher(policy.publisherId());
    String workloadId = validatePathSegment(policy.workloadId(), "workload ID");

    String workloadTrustDomain = operatorDomain + "." + validatedTcaTrustDomain;
    if (workloadTrustDomain.length() > MAX_TRUST_DOMAIN_LENGTH) {
      throw new IllegalArgumentException(
          "SPIFFE trust domain exceeds maximum length of "
              + MAX_TRUST_DOMAIN_LENGTH
              + " characters");
    }

    String san =
        String.format(
            "spiffe://%s/operator/%s/%s/publisher/%s/workload/%s",
            workloadTrustDomain, operatorDomain, operatorRole, publisherPath, workloadId);
    if (san.length() > MAX_SPIFFE_ID_LENGTH) {
      throw new IllegalArgumentException(
          "SPIFFE ID exceeds maximum length of " + MAX_SPIFFE_ID_LENGTH + " characters");
    }

    try {
      builder.addExtension(
          Extension.subjectAlternativeName,
          true,
          new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, san)));
    } catch (CertIOException e) {
      throw new RuntimeException(
          "Error occurred during application of SAN certificate extension", e);
    }
  }

  static String toSpiffeIdPublisher(String publisherId) {
    int atIndex = publisherId.indexOf('@');
    if (atIndex == -1) {
      throw new IllegalArgumentException("Publisher ID must be in email-like format (role@domain)");
    }
    String role = validatePathSegment(publisherId.substring(0, atIndex), "publisher role");
    String domain = validateTrustDomainPart(publisherId.substring(atIndex + 1), "publisher domain");
    return domain + "/" + role;
  }

  private static String validateTrustDomainPart(String value, String fieldName) {
    if (value.isEmpty()) {
      throw new IllegalArgumentException("Invalid SPIFFE " + fieldName + ": must not be empty");
    }
    String[] labels = value.split("\\.", -1);
    for (int i = 0; i < labels.length; i++) {
      if (!TRUST_DOMAIN_LABEL_PATTERN.matcher(labels[i]).matches()) {
        throw new IllegalArgumentException(
            "Invalid SPIFFE "
                + fieldName
                + ": label at index "
                + i
                + " must be a valid lowercase DNS label");
      }
    }
    return value;
  }

  // Path segments allow internal dots per SPIFFE, while rejecting single-dot and double-dot
  // relative segments.
  private static String validatePathSegment(String value, String fieldName) {
    if (value.isEmpty()) {
      throw new IllegalArgumentException("Invalid SPIFFE " + fieldName + ": must not be empty");
    }
    if (value.equals(".") || value.equals("..")) {
      throw new IllegalArgumentException(
          "Invalid SPIFFE " + fieldName + ": dot segments are not allowed");
    }
    if (!PATH_SEGMENT_PATTERN.matcher(value).matches()) {
      throw new IllegalArgumentException(
          "Invalid SPIFFE " + fieldName + ": contains disallowed characters");
    }
    return value;
  }
}
