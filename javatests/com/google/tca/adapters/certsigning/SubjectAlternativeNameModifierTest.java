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

import static com.google.common.truth.Truth.assertThat;
import static com.google.common.truth.Truth.assertWithMessage;
import static org.junit.Assert.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.google.protobuf.ByteString;
import com.google.tca.domain.policy.Policy;
import com.google.tca.domain.policy.ReferenceValues;
import com.google.tca.domain.policy.ReferenceValuesType;
import com.google.tca.domain.policy.X500NameAttributes;
import com.google.tca.domain.policy.X509CertificateAttributes;
import com.google.tca.domain.policy.X509Extensions;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.CertIOException;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class SubjectAlternativeNameModifierTest {

  private X509v3CertificateBuilder builder;
  private ContentSigner signer;

  @Before
  public void setUp() throws Exception {
    KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
    keyGen.initialize(2048);
    KeyPair keyPair = keyGen.generateKeyPair();

    builder =
        new JcaX509v3CertificateBuilder(
            new X500Name("CN=Issuer"),
            BigInteger.ONE,
            new Date(),
            new Date(System.currentTimeMillis() + 100000),
            new X500Name("CN=Subject"),
            keyPair.getPublic());
    signer = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
  }

  @Test
  public void apply_addsSubjectAlternativeNameExtension() throws Exception {
    Policy policy =
        Policy.builder()
            .setPublisherId("test-publisher@example.com")
            .setWorkloadId("test-app")
            .setOperatorDomain("example.org")
            .setOperatorRole("test-operator-role")
            .setReferenceValuesList(
                List.of(new ReferenceValues(ReferenceValuesType.GCP, ByteString.EMPTY)))
            .setCertificateAttributes(
                new X509CertificateAttributes(
                    Duration.ofHours(1),
                    new X509Extensions(Optional.empty(), Optional.empty()),
                    new X500NameAttributes(Map.of("2.5.4.3", "test-subject"))))
            .build();

    SubjectAlternativeNameModifier modifier =
        new SubjectAlternativeNameModifier(policy, "tca.local.test");

    modifier.apply(builder);

    X509CertificateHolder holder = builder.build(signer);
    Extension ext = holder.getExtension(Extension.subjectAlternativeName);
    assertThat(ext).isNotNull();

    GeneralNames names = GeneralNames.getInstance(ext.getParsedValue());
    GeneralName[] namesArray = names.getNames();
    assertThat(namesArray).hasLength(1);
    assertThat(namesArray[0].getTagNo()).isEqualTo(GeneralName.uniformResourceIdentifier);
    assertThat(namesArray[0].getName().toString())
        .isEqualTo(
            "spiffe://example.org.tca.local.test/operator/example.org/test-operator-role/publisher/example.com/test-publisher/workload/test-app");
  }

  @Test
  public void apply_throwsRuntimeExceptionOnCertIOException() throws Exception {
    Policy policy =
        Policy.builder()
            .setPublisherId("test-publisher@example.com")
            .setWorkloadId("test-app")
            .setOperatorDomain("example.org")
            .setOperatorRole("test-operator-role")
            .setReferenceValuesList(
                List.of(new ReferenceValues(ReferenceValuesType.GCP, ByteString.EMPTY)))
            .setCertificateAttributes(
                new X509CertificateAttributes(
                    Duration.ofHours(1),
                    new X509Extensions(Optional.empty(), Optional.empty()),
                    new X500NameAttributes(Map.of("2.5.4.3", "test-subject"))))
            .build();

    SubjectAlternativeNameModifier modifier =
        new SubjectAlternativeNameModifier(policy, "tca.local.test");

    X509v3CertificateBuilder mockBuilder = mock(X509v3CertificateBuilder.class);
    when(mockBuilder.addExtension(
            any(ASN1ObjectIdentifier.class), anyBoolean(), any(ASN1Encodable.class)))
        .thenThrow(new CertIOException("Test exception"));

    RuntimeException thrown =
        assertThrows(RuntimeException.class, () -> modifier.apply(mockBuilder));
    assertThat(thrown)
        .hasMessageThat()
        .isEqualTo("Error occurred during application of SAN certificate extension");
    assertThat(thrown).hasCauseThat().isInstanceOf(CertIOException.class);
  }

  @Test
  public void toSpiffeIdPublisher_missingAt_throwsException() {
    IllegalArgumentException thrown =
        assertThrows(
            IllegalArgumentException.class,
            () -> SubjectAlternativeNameModifier.toSpiffeIdPublisher("invalid-publisher"));
    assertThat(thrown)
        .hasMessageThat()
        .isEqualTo("Publisher ID must be in email-like format (role@domain)");
  }

  @Test
  public void apply_allowsValidSpecialCharactersAndLabelBoundaries() throws Exception {
    String maxLabel = "a".repeat(63);
    Policy policy =
        buildPolicy(
            "Pub_Role.1-a@sub.example-1.com",
            "App_Name.v1..2-rc",
            "a.1.io." + maxLabel + ".op-1",
            ".Role_1-a.");
    SubjectAlternativeNameModifier modifier =
        new SubjectAlternativeNameModifier(policy, "tca-1.local-test.example");

    modifier.apply(builder);

    assertSingleUriSan(
        builder,
        String.format(
            "spiffe://a.1.io.%s.op-1.tca-1.local-test.example/operator/a.1.io.%s.op-1/.Role_1-a./publisher/sub.example-1.com/Pub_Role.1-a/workload/App_Name.v1..2-rc",
            maxLabel, maxLabel));
  }

  @Test
  public void apply_rejectsInvalidOperatorDomain() {
    assertAllModifiersRejected(
        invalidTrustDomains(),
        domain ->
            new SubjectAlternativeNameModifier(
                buildPolicy("test-publisher@example.com", "test-app", domain, "test-operator-role"),
                "tca.local.test"),
        "Invalid SPIFFE operator domain: ");
  }

  @Test
  public void apply_invalidTrustDomainLabel_reportsFailingLabelIndex() {
    assertModifierRejected(
        new SubjectAlternativeNameModifier(
            buildPolicy("test-publisher@example.com", "test-app", ".example.org", "role"),
            "tca.local.test"),
        "Invalid SPIFFE operator domain: label at index 0 must be a valid lowercase DNS label");
    assertModifierRejected(
        new SubjectAlternativeNameModifier(
            buildPolicy("test-publisher@example.com", "test-app", "example.Bad.org", "role"),
            "tca.local.test"),
        "Invalid SPIFFE operator domain: label at index 1 must be a valid lowercase DNS label");
    assertModifierRejected(
        new SubjectAlternativeNameModifier(
            buildPolicy("test-publisher@example.com", "test-app", "example.org.", "role"),
            "tca.local.test"),
        "Invalid SPIFFE operator domain: label at index 2 must be a valid lowercase DNS label");
  }

  @Test
  public void apply_rejectsInvalidTcaTrustDomain() {
    Policy policy =
        buildPolicy("test-publisher@example.com", "test-app", "example.org", "test-operator-role");
    assertAllModifiersRejected(
        invalidTrustDomains(),
        trustDomain -> new SubjectAlternativeNameModifier(policy, trustDomain),
        "Invalid SPIFFE TCA trust domain: ");
  }

  @Test
  public void apply_rejectsInvalidOperatorRole() {
    assertAllModifiersRejected(
        invalidPathSegments(),
        role ->
            new SubjectAlternativeNameModifier(
                buildPolicy("test-publisher@example.com", "test-app", "example.org", role),
                "tca.local.test"),
        "Invalid SPIFFE operator role: ");
  }

  @Test
  public void apply_rejectsInvalidWorkloadId() {
    assertAllModifiersRejected(
        invalidPathSegments(),
        workloadId ->
            new SubjectAlternativeNameModifier(
                buildPolicy(
                    "test-publisher@example.com", workloadId, "example.org", "test-operator-role"),
                "tca.local.test"),
        "Invalid SPIFFE workload ID: ");
  }

  @Test
  public void apply_rejectsInvalidPublisherId() {
    assertAllModifiersRejected(
        List.of("", "invalid-publisher"),
        publisherId ->
            new SubjectAlternativeNameModifier(
                buildPolicy(publisherId, "test-app", "example.org", "test-operator-role"),
                "tca.local.test"),
        "Publisher ID must be in email-like format \\(role@domain\\)");

    assertAllModifiersRejected(
        List.of("role@sub@example.com", "user@host@example.com"),
        publisherId ->
            new SubjectAlternativeNameModifier(
                buildPolicy(publisherId, "test-app", "example.org", "test-operator-role"),
                "tca.local.test"),
        "Invalid SPIFFE publisher domain: ");

    assertAllModifiersRejected(
        invalidPathSegments().stream()
            .filter(segment -> !segment.contains("@"))
            .map(role -> role + "@example.com")
            .toList(),
        publisherId ->
            new SubjectAlternativeNameModifier(
                buildPolicy(publisherId, "test-app", "example.org", "test-operator-role"),
                "tca.local.test"),
        "Invalid SPIFFE publisher role: ");

    assertAllModifiersRejected(
        invalidTrustDomains().stream().map(domain -> "test-publisher@" + domain).toList(),
        publisherId ->
            new SubjectAlternativeNameModifier(
                buildPolicy(publisherId, "test-app", "example.org", "test-operator-role"),
                "tca.local.test"),
        "Invalid SPIFFE publisher domain: ");
  }

  @Test
  public void apply_enforcesTrustDomainLengthLimit() throws Exception {
    String tcaTrustDomain = "tca.local.test";
    // Build a 240-character multi-label operator domain (each DNS label <= 63 chars) so
    // "<operatorDomain>.<tcaTrustDomain>" equals exactly 255 characters.
    String maxOperatorDomain =
        "a".repeat(63) + "." + "b".repeat(63) + "." + "c".repeat(63) + "." + "d".repeat(48);
    Policy validPolicy =
        buildPolicy("test-publisher@example.com", "test-app", maxOperatorDomain, "operator-role");
    new SubjectAlternativeNameModifier(validPolicy, tcaTrustDomain).apply(builder);
    assertSingleUriSan(
        builder,
        String.format(
            "spiffe://%s.%s/operator/%s/operator-role/publisher/example.com/test-publisher/workload/test-app",
            maxOperatorDomain, tcaTrustDomain, maxOperatorDomain));

    // Rejects an oversized operator domain pushing combined trust domain to 256 characters.
    Policy tooLongOperatorPolicy =
        buildPolicy(
            "test-publisher@example.com", "test-app", maxOperatorDomain + "d", "operator-role");
    assertModifierRejected(
        new SubjectAlternativeNameModifier(tooLongOperatorPolicy, tcaTrustDomain),
        "SPIFFE trust domain exceeds maximum length of 255 characters");

    // Rejects an oversized TCA trust domain pushing combined trust domain to 256 characters.
    Policy smallOperatorPolicy =
        buildPolicy("test-publisher@example.com", "test-app", "a".repeat(15), "operator-role");
    assertModifierRejected(
        new SubjectAlternativeNameModifier(smallOperatorPolicy, maxOperatorDomain),
        "SPIFFE trust domain exceeds maximum length of 255 characters");
  }

  @Test
  public void apply_enforcesSpiffeIdLengthLimit() throws Exception {
    String basePrefix =
        "spiffe://example.org.tca.local.test/operator/example.org/operator-role/publisher/example.com/publisher/workload/";
    String maxWorkloadId = "w".repeat(2048 - basePrefix.length());
    Policy validPolicy =
        buildPolicy("publisher@example.com", maxWorkloadId, "example.org", "operator-role");
    new SubjectAlternativeNameModifier(validPolicy, "tca.local.test").apply(builder);
    assertSingleUriSan(builder, basePrefix + maxWorkloadId);

    Policy invalidPolicy =
        buildPolicy("publisher@example.com", maxWorkloadId + "w", "example.org", "operator-role");
    assertModifierRejected(
        new SubjectAlternativeNameModifier(invalidPolicy, "tca.local.test"),
        "SPIFFE ID exceeds maximum length of 2048 characters");
  }

  private static void assertModifierRejected(
      SubjectAlternativeNameModifier modifier, String expectedMessageRegex) {
    X509v3CertificateBuilder mockBuilder = mock(X509v3CertificateBuilder.class);
    IllegalArgumentException thrown =
        assertThrows(IllegalArgumentException.class, () -> modifier.apply(mockBuilder));
    assertThat(thrown).hasMessageThat().containsMatch(expectedMessageRegex);
    verifyNoInteractions(mockBuilder);
  }

  private static void assertAllModifiersRejected(
      List<String> invalidInputs,
      Function<String, SubjectAlternativeNameModifier> modifierFactory,
      String expectedMessageRegex) {
    X509v3CertificateBuilder mockBuilder = mock(X509v3CertificateBuilder.class);
    for (String input : invalidInputs) {
      SubjectAlternativeNameModifier modifier = modifierFactory.apply(input);
      IllegalArgumentException thrown =
          assertThrows(
              "Expected rejection for input: " + input,
              IllegalArgumentException.class,
              () -> modifier.apply(mockBuilder));
      assertWithMessage("For input: %s", input)
          .that(thrown)
          .hasMessageThat()
          .containsMatch(expectedMessageRegex);
    }
    verifyNoInteractions(mockBuilder);
  }

  private void assertSingleUriSan(X509v3CertificateBuilder certBuilder, String expectedSan)
      throws Exception {
    X509CertificateHolder holder = certBuilder.build(signer);
    Extension ext = holder.getExtension(Extension.subjectAlternativeName);
    assertThat(ext).isNotNull();
    assertThat(ext.isCritical()).isTrue();
    GeneralNames names = GeneralNames.getInstance(ext.getParsedValue());
    GeneralName[] namesArray = names.getNames();
    assertThat(namesArray).hasLength(1);
    assertThat(namesArray[0].getTagNo()).isEqualTo(GeneralName.uniformResourceIdentifier);
    assertThat(namesArray[0].getName().toString()).isEqualTo(expectedSan);
  }

  private static List<String> invalidTrustDomains() {
    return List.of(
        "",
        ".",
        "..",
        "-",
        ".example.org",
        "example.org.",
        "example..org",
        "-example.org",
        "example-.org",
        "example.-.org",
        "a".repeat(64),
        "sub." + "a".repeat(64) + ".org",
        "op_1.example.org",
        "Example.org",
        "example.org/evil",
        "example.org\\evil",
        "../evil",
        " example.org",
        "example.org ",
        "example .org",
        "example.org\t",
        "example.org\n",
        "example.org\r",
        "example.org?q=1",
        "example.org#frag",
        "user@example.org",
        "example.org%2f",
        "example.org\0",
        "example.org:443",
        "example.\u00e9");
  }

  private static List<String> invalidPathSegments() {
    return List.of(
        "",
        ".",
        "..",
        "a/b",
        "../admin",
        "a\\b",
        "with space",
        "tab\tchar",
        "newline\n",
        "carriage\rreturn",
        "query?param=1",
        "frag#section",
        "user@host",
        "percent%2f",
        "null\0byte",
        "colon:value",
        "semi;colon",
        "nonascii-\u00e9");
  }

  private static Policy buildPolicy(
      String publisherId, String workloadId, String operatorDomain, String operatorRole) {
    return Policy.builder()
        .setPublisherId(publisherId)
        .setWorkloadId(workloadId)
        .setOperatorDomain(operatorDomain)
        .setOperatorRole(operatorRole)
        .setReferenceValuesList(
            List.of(new ReferenceValues(ReferenceValuesType.GCP, ByteString.EMPTY)))
        .setCertificateAttributes(
            new X509CertificateAttributes(
                Duration.ofHours(1),
                new X509Extensions(Optional.empty(), Optional.empty()),
                new X500NameAttributes(Map.of("2.5.4.3", "test-subject"))))
        .build();
  }
}
