/*
 * Copyright 2026 Google LLC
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

#ifndef RUST_AWS_DNS_FORWARDER_CSRC_VSOCK_DIAL_H_
#define RUST_AWS_DNS_FORWARDER_CSRC_VSOCK_DIAL_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Opens a close-on-exec vsock stream socket, connects to the given CID and port
 * within the timeout in milliseconds, restores blocking mode, and applies send
 * and receive socket timeouts. Returns the file descriptor or -1 on error.
 */
int pcit_vsock_dial(uint32_t cid, uint32_t port, int timeout_ms);

#ifdef __cplusplus
}
#endif

#endif  /* RUST_AWS_DNS_FORWARDER_CSRC_VSOCK_DIAL_H_ */
