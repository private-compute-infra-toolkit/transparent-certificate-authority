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

package com.google.tca.adapters;

import static com.google.common.truth.Truth.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.google.protobuf.ByteString;
import com.google.tca.domain.CallerIdentity;
import com.google.tca.domain.FileFetcher;
import com.google.tca.domain.metric.Metrics;
import com.google.tca.domain.policy.Policy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collection;
import java.util.Optional;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

@RunWith(Parameterized.class)
public class FileSourcedPolicyProviderTest {

  @Parameters(name = "{0}")
  public static Collection<Object[]> data() {
    return Arrays.asList(
        new Object[][] {
          {"javatests/com/google/tca/adapters/resources/policy/v2/test_policies.textproto"}
        });
  }

  @Parameter public String policyPath;

  @Mock private FileFetcher mockFileFetcher;
  @Mock private Metrics mockMetrics;

  private FileSourcedPolicyProvider policyProvider;

  @Before
  public void setUp() {
    MockitoAnnotations.initMocks(this);
    policyProvider = new FileSourcedPolicyProvider(mockFileFetcher, mockMetrics);
  }

  @Test
  public void getPolicy_whenFileFetches_mapsToTcaDomainPolicy() throws Exception {
    String fileContent = Files.readString(Paths.get(policyPath));
    String clientId = "test-client-id";
    when(mockFileFetcher.fetchFile(clientId))
        .thenReturn(Optional.of(ByteString.copyFromUtf8(fileContent)));

    CallerIdentity mockIdentity = mock(CallerIdentity.class);
    when(mockIdentity.getClientId()).thenReturn(clientId);
    when(mockIdentity.issuer()).thenReturn("");
    when(mockIdentity.subject()).thenReturn("");

    Optional<Policy> policyOpt =
        policyProvider.getPolicy(mockIdentity, "publisher-1@testpublisher.com", "workload-1");

    assertThat(policyOpt).isPresent();
    Policy policy = policyOpt.get();
    assertThat(policy.publisherId()).isEqualTo("publisher-1@testpublisher.com");
    assertThat(policy.workloadId()).isEqualTo("workload-1");
  }

  @Test
  public void getSolePolicy_whenMultipleEntries_returnsEmpty() throws Exception {
    String fileContent = Files.readString(Paths.get(policyPath));
    String clientId = "test-client-id";
    when(mockFileFetcher.fetchFile(clientId))
        .thenReturn(Optional.of(ByteString.copyFromUtf8(fileContent)));

    CallerIdentity mockIdentity = mock(CallerIdentity.class);
    when(mockIdentity.getClientId()).thenReturn(clientId);
    when(mockIdentity.issuer()).thenReturn("");
    when(mockIdentity.subject()).thenReturn("");

    assertThat(policyProvider.getSolePolicy(mockIdentity)).isEmpty();
  }

  @Test
  public void getSolePolicy_whenSingleEntry_returnsPolicy() {
    String singlePolicyContent =
        """
        issuer: "https://sts.amazonaws.com"
        subject: "arn:aws:iam::123456789012:role/krs-ec2-role-us-east-1"
        policies {
          key: "pcit-release@pcit.goog/krs"
          value {
            publisher_id: "pcit-release@pcit.goog"
            workload_id: "krs"
            operator_domain: "pcit.goog"
            operator_role: "123456789012"
            certificate_attributes {
              max_certificate_validity { seconds: 86400 }
              x509_extensions {
                basic_constraints { leaf_certificate {} }
              }
              certificate_subject {
                attributes { key: "2.5.4.3" value: "krs" }
              }
            }
            reference_values {
              aws_reference_values {
                allowed_pcr0_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                expected_account_id: "123456789012"
                allowed_regions: "us-east-1"
              }
            }
          }
        }
        """;
    CallerIdentity identity =
        new CallerIdentity(
            "https://sts.amazonaws.com",
            "arn:aws:iam::123456789012:role/krs-ec2-role-us-east-1",
            java.util.Set.of());
    when(mockFileFetcher.fetchFile(identity.getClientId()))
        .thenReturn(Optional.of(ByteString.copyFromUtf8(singlePolicyContent)));

    Optional<Policy> policyOpt = policyProvider.getSolePolicy(identity);

    assertThat(policyOpt).isPresent();
    assertThat(policyOpt.get().workloadId()).isEqualTo("krs");
    assertThat(policyOpt.get().operatorRole()).isEqualTo("123456789012");
  }
}
