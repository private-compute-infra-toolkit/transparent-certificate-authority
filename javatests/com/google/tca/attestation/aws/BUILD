# Copyright 2025 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

load("@rules_java//java:defs.bzl", "java_library", "java_test")

package(default_visibility = ["//visibility:public"])

java_library(
    name = "tests",
    srcs = [
        "AwsAttestationVerifierTest.java",
        "AwsNitroGoldenFixtureTest.java",
    ],
    resources = [
        ":golden_nitro_fixture",
        ":sample_attestation",
    ],
    deps = [
        "//java/com/google/tca/adapters",
        "//java/com/google/tca/attestation/aws",
        "//java/com/google/tca/attestation/common",
        "//java/com/google/tca/cose",
        "//java/com/google/tca/domain",
        "//java/com/google/tca/domain/attestation",
        "//java/com/google/tca/domain/policy",
        "//java/com/google/tca/proto:tca_policy_java_proto",
        "//java/com/google/tca/proto:transparent_certificate_authority_java_proto",
        "@com_google_protobuf//java/core",
        "@maven//:com_google_guava_guava",
        "@maven//:com_google_truth_truth",
        "@maven//:junit_junit",
        "@maven//:org_bouncycastle_bcpkix_jdk18on",
        "@maven//:org_bouncycastle_bcprov_jdk18on",
    ],
)

java_test(
    name = "AwsAttestationVerifierTest",
    size = "small",
    test_class = "com.google.tca.attestation.aws.AwsAttestationVerifierTest",
    runtime_deps = [
        ":tests",
        "@maven//:com_google_flogger_flogger_system_backend",
    ],
)

java_test(
    name = "AwsNitroGoldenFixtureTest",
    size = "small",
    test_class = "com.google.tca.attestation.aws.AwsNitroGoldenFixtureTest",
    runtime_deps = [
        ":tests",
        "@maven//:com_google_flogger_flogger_system_backend",
    ],
)

filegroup(
    name = "golden_nitro_fixture",
    srcs = [
        "resources/golden_attestation_doc.cbor",
        "resources/golden_csr.der",
    ],
)

filegroup(
    name = "sample_attestation",
    srcs = [
        "resources/sample_attestation.b64",
        "resources/tca_root_certificate.pem",
    ],
)
