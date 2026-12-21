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

load("@bazel_skylib//rules:common_settings.bzl", "string_flag")
load("@rules_java//java:defs.bzl", "java_binary")
load("//build_defs/aws/enclave:aws_eif_and_ami.bzl", "aws_eif_and_ami")
load("//build_defs/aws/enclave:container.bzl", "java_enclave_image")

java_binary(
    name = "hello_world",
    srcs = ["hello_world.java"],
    main_class = "hello_world",
)

java_enclave_image(
    name = "test_image",
    jar_filename = "/hello_world_deploy.jar",
    jar_target = ":hello_world_deploy.jar",
)

java_binary(
    name = "smoke_enclave_server",
    srcs = ["SmokeEnclaveServer.java"],
    main_class = "SmokeEnclaveServer",
)

string_flag(
    name = "ami_name_flag",
    build_setting_default = "container-tools-smoke-enclave",
)

string_flag(
    name = "aws_region_flag",
    build_setting_default = "us-east-1",
)

string_flag(
    name = "subnet_id_flag",
    build_setting_default = "",
)

aws_eif_and_ami(
    name = "smoke_enclave_ami",
    ami_name = ":ami_name_flag",
    aws_region = ":aws_region_flag",
    enable_worker_debug_mode = True,
    enclave_memory_mib = 2048,
    jar_file = "/smoke_enclave_server_deploy.jar",
    jar_path = ":smoke_enclave_server_deploy.jar",
    service_name = "smoke-enclave",
    subnet_id = ":subnet_id_flag",
    uninstall_ssh_server = False,
)
