/*
 * Copyright 2022 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#pragma once

#include <netinet/in.h>
#include <netinet/ip.h>
#include <stdint.h>
#include <sys/socket.h>

#include <linux/vm_sockets.h>

static constexpr char kParentCidEnv[] = "PROXY_PARENT_CID";
static constexpr char kParentPortEnv[] = "PROXY_PARENT_PORT";
static constexpr unsigned int kDefaultParentCid = 3;
static constexpr unsigned int kDefaultParentPort = 8888;

static constexpr uint16_t kDefaultDnsPort = 53;
// AWS VPC Route 53 resolver reachable from the parent EC2 host.
static constexpr char kAwsVpcDnsResolverIp[] = "169.254.169.253";

static constexpr char kSocketVendorUdsPath[] = "/tmp/socket_vendor.sock";

static constexpr int kDefaultSocketBufferSize = 32768;

// Given a request/response, fill the address and port. Returns the number of
// bytes copied into msg.
size_t FillAddrPort(void* msg, const sockaddr* addr);

// Construct a sockaddr of the parent instance by looking and env variables, or
// default if env not set.
sockaddr_vm GetProxyVsockAddr();

// Get value from environment and convert to unsigned int. val is overwritten if
// everything succeeds, otherwise untouched.
void EnvGetVal(const char* env_name, unsigned int& val);

// Returns true when the address targets a local loopback or unspecified
// address on DNS port 53.
bool IsLocalDnsForwarderAddr(const sockaddr* addr, socklen_t addrlen);

// Populates an IPv4 address for the AWS VPC DNS resolver on port 53.
bool MakeAwsDnsAddr(sockaddr_in* out_addr);
