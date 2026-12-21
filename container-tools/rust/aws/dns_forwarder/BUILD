# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

load("@rules_cc//cc:defs.bzl", "cc_library")
load("@rules_rust//rust:defs.bzl", "rust_binary", "rust_library", "rust_test")

package(default_visibility = ["//visibility:public"])

cc_library(
    name = "vsock_dial",
    srcs = ["csrc/vsock_dial.c"],
    hdrs = ["csrc/vsock_dial.h"],
    copts = ["-std=c23"],
    visibility = ["//visibility:private"],
)

rust_library(
    name = "dns_forwarder_lib",
    srcs = [
        "src/forwarder.rs",
        "src/framing.rs",
        "src/lib.rs",
        "src/socks5.rs",
        "src/vsock.rs",
    ],
    edition = "2021",
    deps = [":vsock_dial"],
)

rust_binary(
    name = "dns_forwarder",
    srcs = ["src/main.rs"],
    edition = "2021",
    deps = [":dns_forwarder_lib"],
)

rust_test(
    name = "dns_forwarder_unit_test",
    size = "small",
    crate = ":dns_forwarder_lib",
)

rust_test(
    name = "dns_forwarder_integration_test",
    size = "small",
    srcs = ["tests/forwarder_test.rs"],
    edition = "2021",
    deps = [":dns_forwarder_lib"],
)
