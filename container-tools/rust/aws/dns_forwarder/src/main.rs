// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Standalone loopback DNS forwarder binary spawned by proxify inside Nitro Enclaves.

use std::env;
use std::process::ExitCode;
use std::thread;

use dns_forwarder_lib::forwarder::{DnsForwarder, DnsForwarderConfig};
use dns_forwarder_lib::vsock::VsockDialer;

const DEFAULT_PARENT_CID: u32 = 3;
const DEFAULT_PARENT_PORT: u32 = 8888;
const PARENT_CID_ENV: &str = "PROXY_PARENT_CID";
const PARENT_PORT_ENV: &str = "PROXY_PARENT_PORT";

fn parse_env_u32(name: &str, default: u32) -> u32 {
    env::var(name)
        .ok()
        .and_then(|raw| raw.parse::<u32>().ok())
        .unwrap_or(default)
}

fn main() -> ExitCode {
    let cid = parse_env_u32(PARENT_CID_ENV, DEFAULT_PARENT_CID);
    let port = parse_env_u32(PARENT_PORT_ENV, DEFAULT_PARENT_PORT);

    let dialer = VsockDialer::new(cid, port);
    let _forwarder = match DnsForwarder::start(DnsForwarderConfig::default(), dialer) {
        Ok(fwd) => fwd,
        Err(err) => {
            eprintln!("dns_forwarder: failed to start: {err}");
            return ExitCode::FAILURE;
        }
    };

    loop {
        thread::park();
    }
}
