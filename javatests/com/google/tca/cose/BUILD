# Copyright 2026 Google LLC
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

load("@rules_java//java:defs.bzl", "java_test")

java_test(
    name = "CoseSign1Test",
    size = "small",
    srcs = ["CoseSign1Test.java"],
    test_class = "com.google.tca.cose.CoseSign1Test",
    deps = [
        "//java/com/google/tca/cose",
        "@maven//:com_fasterxml_jackson_core_jackson_core",
        "@maven//:com_fasterxml_jackson_dataformat_jackson_dataformat_cbor",
        "@maven//:com_google_truth_truth",
        "@maven//:junit_junit",
    ],
)

java_test(
    name = "AttestationPayloadTest",
    size = "small",
    srcs = ["AttestationPayloadTest.java"],
    test_class = "com.google.tca.cose.AttestationPayloadTest",
    deps = [
        "//java/com/google/tca/cose",
        "@maven//:com_fasterxml_jackson_core_jackson_core",
        "@maven//:com_fasterxml_jackson_dataformat_jackson_dataformat_cbor",
        "@maven//:com_google_truth_truth",
        "@maven//:junit_junit",
    ],
)

java_test(
    name = "NitroAttestationParsingTest",
    size = "small",
    srcs = ["NitroAttestationParsingTest.java"],
    resources = [
        "//javatests/com/google/tca/attestation/aws:sample_attestation",
    ],
    test_class = "com.google.tca.cose.NitroAttestationParsingTest",
    deps = [
        "//java/com/google/tca/cose",
        "@maven//:com_fasterxml_jackson_core_jackson_core",
        "@maven//:com_fasterxml_jackson_dataformat_jackson_dataformat_cbor",
        "@maven//:com_google_guava_guava",
        "@maven//:com_google_truth_truth",
        "@maven//:junit_junit",
    ],
)
