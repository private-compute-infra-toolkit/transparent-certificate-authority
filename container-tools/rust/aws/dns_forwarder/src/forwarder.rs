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

//! In-enclave loopback DNS forwarder listening on 127.0.0.1:53 (UDP and TCP).
//!
//! Bridges local UDP DNS queries to length-prefixed TCP over the host vsock
//! SOCKS5 proxy, truncating oversized UDP answers with TC=1 so clients retry
//! cleanly over the companion TCP relay on 127.0.0.1:53.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::framing;
use crate::socks5;
use crate::vsock::{StreamDialer, UpstreamStream};

pub const DEFAULT_DNS_PORT: u16 = 53;
/// AWS-documented VPC link-local address for AmazonProvidedDNS (Route 53
/// Resolver), reachable from the parent EC2 host.
pub const AWS_VPC_DNS_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 253);
// Keep each upstream attempt well below glibc's 2-second resolver timeout so
// failover across resolvers completes inside a single query window.
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_millis(500);
pub const DEFAULT_TCP_RELAY_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_CONCURRENT_UDP: usize = 32;
pub const DEFAULT_MAX_TCP_RELAYS: usize = 32;

const UDP_RECV_BUF_SIZE: usize = 4096;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Returns the default upstream DNS resolver list containing the AWS VPC
/// Route 53 Resolver.
pub fn default_upstreams() -> Vec<SocketAddr> {
    vec![SocketAddr::V4(SocketAddrV4::new(
        AWS_VPC_DNS_IP,
        DEFAULT_DNS_PORT,
    ))]
}

/// Configuration for the loopback DNS forwarder.
#[derive(Debug, Clone)]
pub struct DnsForwarderConfig {
    pub listen_port: u16,
    pub upstreams: Vec<SocketAddr>,
    pub upstream_timeout: Duration,
    pub tcp_relay_timeout: Duration,
    pub max_concurrent_udp: usize,
    pub max_tcp_relays: usize,
}

impl Default for DnsForwarderConfig {
    fn default() -> Self {
        Self {
            listen_port: DEFAULT_DNS_PORT,
            upstreams: default_upstreams(),
            upstream_timeout: DEFAULT_UPSTREAM_TIMEOUT,
            tcp_relay_timeout: DEFAULT_TCP_RELAY_TIMEOUT,
            max_concurrent_udp: DEFAULT_MAX_CONCURRENT_UDP,
            max_tcp_relays: DEFAULT_MAX_TCP_RELAYS,
        }
    }
}

/// Scoped permit bounding concurrent worker threads for UDP or TCP handling.
struct ConcurrencyPermit {
    counter: Arc<AtomicUsize>,
}

impl ConcurrencyPermit {
    fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < limit).then_some(cur + 1)
            })
            .ok()
            .map(|_| Self {
                counter: Arc::clone(counter),
            })
    }
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn remaining_before(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                ErrorKind::TimedOut,
                "upstream DNS attempt deadline exceeded",
            )
        })
}

fn exchange_udp_with_upstream<S: UpstreamStream>(
    mut stream: S,
    upstream: SocketAddr,
    framed_query: &[u8],
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    stream.set_io_timeout(Some(remaining_before(deadline)?))?;
    socks5::connect(&mut stream, upstream)?;

    stream.set_io_timeout(Some(remaining_before(deadline)?))?;
    stream.write_all(framed_query)?;

    stream.set_io_timeout(Some(remaining_before(deadline)?))?;
    framing::read_framed_reply(&mut stream)
}

fn resolve_udp_query<D: StreamDialer>(
    dialer: &D,
    upstreams: &[SocketAddr],
    upstream_timeout: Duration,
    query: &[u8],
) -> Option<Vec<u8>> {
    let framed_query = match framing::frame_dns_query(query) {
        Ok(buf) => buf,
        Err(err) => {
            eprintln!("dns_forwarder: dropping invalid UDP DNS query: {err}");
            return None;
        }
    };
    let max_udp_len = framing::client_udp_payload_limit(query);

    for &upstream in upstreams {
        let deadline = Instant::now() + upstream_timeout;
        let result = dialer.dial(upstream_timeout).and_then(|stream| {
            exchange_udp_with_upstream(stream, upstream, &framed_query, deadline)
        });
        match result {
            Ok(reply) => return Some(framing::truncate_udp_reply(&reply, max_udp_len)),
            Err(err) => {
                eprintln!("dns_forwarder: UDP upstream {upstream} failed: {err}");
            }
        }
    }
    None
}

fn dial_first_upstream<D: StreamDialer>(
    dialer: &D,
    upstreams: &[SocketAddr],
    upstream_timeout: Duration,
) -> Option<D::Stream> {
    for &upstream in upstreams {
        let deadline = Instant::now() + upstream_timeout;
        let result = dialer.dial(upstream_timeout).and_then(|mut stream| {
            stream.set_io_timeout(Some(remaining_before(deadline)?))?;
            socks5::connect(&mut stream, upstream)?;
            Ok(stream)
        });
        match result {
            Ok(stream) => return Some(stream),
            Err(err) => {
                eprintln!("dns_forwarder: TCP upstream {upstream} failed: {err}");
            }
        }
    }
    None
}

fn handle_tcp_client<D: StreamDialer>(
    mut client: TcpStream,
    dialer: &D,
    upstreams: &[SocketAddr],
    upstream_timeout: Duration,
    relay_timeout: Duration,
) {
    if let Err(err) = client
        .set_read_timeout(Some(relay_timeout))
        .and_then(|()| client.set_write_timeout(Some(relay_timeout)))
    {
        eprintln!("dns_forwarder: failed to set client TCP timeouts: {err}");
        return;
    }

    // Read the client's first bytes before dialing upstream so readiness probes
    // that connect and immediately close do not waste an upstream vsock dial.
    let mut initial = [0u8; 512];
    let initial_len = match client.read(&mut initial) {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };

    let Some(mut upstream) = dial_first_upstream(dialer, upstreams, upstream_timeout) else {
        return;
    };
    if let Err(err) = upstream
        .set_io_timeout(Some(relay_timeout))
        .and_then(|()| upstream.write_all(&initial[..initial_len]))
    {
        eprintln!("dns_forwarder: failed to forward initial TCP query: {err}");
        return;
    }

    let (mut client_w, mut upstream_r) = match (client.try_clone(), upstream.try_clone_stream()) {
        (Ok(cw), Ok(ur)) => (cw, ur),
        (Err(err), _) | (_, Err(err)) => {
            eprintln!("dns_forwarder: failed to clone sockets for TCP relay: {err}");
            return;
        }
    };

    thread::scope(|scope| {
        let up_res = thread::Builder::new()
            .name("dns-tcp-relay-up".to_string())
            .spawn_scoped(scope, move || {
                let _ = io::copy(&mut client, &mut upstream);
                let _ = upstream.shutdown_write();
            });
        if let Err(err) = up_res {
            eprintln!("dns_forwarder: failed to spawn TCP relay helper thread: {err}");
            return;
        }
        let _ = io::copy(&mut upstream_r, &mut client_w);
        let _ = client_w.shutdown(Shutdown::Write);
    });
}

fn run_udp_loop<D: StreamDialer>(
    udp_socket: Arc<UdpSocket>,
    dialer: Arc<D>,
    upstreams: Arc<Vec<SocketAddr>>,
    stopped: Arc<AtomicBool>,
    upstream_timeout: Duration,
    max_concurrent_udp: usize,
) {
    let active = Arc::new(AtomicUsize::new(0));
    let mut buf = [0u8; UDP_RECV_BUF_SIZE];

    while !stopped.load(Ordering::Acquire) {
        match udp_socket.recv_from(&mut buf) {
            Ok((0, _)) => continue,
            Ok((n, peer)) => {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                let Some(permit) = ConcurrencyPermit::try_acquire(&active, max_concurrent_udp)
                else {
                    eprintln!(
                        "dns_forwarder: max concurrent UDP queries ({max_concurrent_udp}) reached; dropping query from {peer}"
                    );
                    continue;
                };
                let query = buf[..n].to_vec();
                let sock = Arc::clone(&udp_socket);
                let dialer = Arc::clone(&dialer);
                let upstreams = Arc::clone(&upstreams);
                let spawn_res = thread::Builder::new()
                    .name("dns-udp-query".to_string())
                    .spawn(move || {
                        let _permit = permit;
                        if let Some(reply) =
                            resolve_udp_query(&*dialer, &upstreams, upstream_timeout, &query)
                        {
                            if let Err(err) = sock.send_to(&reply, peer) {
                                eprintln!(
                                    "dns_forwarder: failed to send UDP reply to {peer}: {err}"
                                );
                            }
                        }
                    });
                if let Err(err) = spawn_res {
                    eprintln!("dns_forwarder: failed to spawn UDP worker thread: {err}");
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                eprintln!("dns_forwarder: UDP recv_from error: {err}");
                thread::sleep(ACCEPT_ERROR_BACKOFF);
            }
        }
    }
}

fn run_tcp_loop<D: StreamDialer>(
    tcp_listener: TcpListener,
    dialer: Arc<D>,
    upstreams: Arc<Vec<SocketAddr>>,
    stopped: Arc<AtomicBool>,
    upstream_timeout: Duration,
    relay_timeout: Duration,
    max_tcp_relays: usize,
) {
    let active = Arc::new(AtomicUsize::new(0));

    while !stopped.load(Ordering::Acquire) {
        match tcp_listener.accept() {
            Ok((client, _peer)) => {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                let Some(permit) = ConcurrencyPermit::try_acquire(&active, max_tcp_relays) else {
                    eprintln!(
                        "dns_forwarder: max concurrent TCP relays ({max_tcp_relays}) reached; dropping connection"
                    );
                    continue;
                };
                let dialer = Arc::clone(&dialer);
                let upstreams = Arc::clone(&upstreams);
                let spawn_res = thread::Builder::new()
                    .name("dns-tcp-relay".to_string())
                    .spawn(move || {
                        let _permit = permit;
                        handle_tcp_client(
                            client,
                            &*dialer,
                            &upstreams,
                            upstream_timeout,
                            relay_timeout,
                        );
                    });
                if let Err(err) = spawn_res {
                    eprintln!("dns_forwarder: failed to spawn TCP relay thread: {err}");
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                eprintln!("dns_forwarder: TCP accept error: {err}");
                thread::sleep(ACCEPT_ERROR_BACKOFF);
            }
        }
    }
}

/// Running loopback DNS forwarder with deterministic teardown on stop or drop.
pub struct DnsForwarder {
    udp_port: u16,
    tcp_port: u16,
    stopped: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl DnsForwarder {
    /// Binds UDP first and TCP second on 127.0.0.1 so a successful TCP connect
    /// confirms both listeners are ready, then starts the listener threads.
    pub fn start<D: StreamDialer>(config: DnsForwarderConfig, dialer: D) -> io::Result<Self> {
        let upstreams = Arc::new(if config.upstreams.is_empty() {
            default_upstreams()
        } else {
            config.upstreams
        });
        let max_concurrent_udp = config.max_concurrent_udp.max(1);
        let max_tcp_relays = config.max_tcp_relays.max(1);

        let udp_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, config.listen_port))?);
        let udp_port = udp_socket.local_addr()?.port();

        let desired_tcp_port = if config.listen_port == 0 {
            udp_port
        } else {
            config.listen_port
        };
        let tcp_listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, desired_tcp_port)) {
            Ok(listener) => listener,
            Err(_) if config.listen_port == 0 => TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?,
            Err(err) => return Err(err),
        };
        let tcp_port = tcp_listener.local_addr()?.port();

        let stopped = Arc::new(AtomicBool::new(false));
        let dialer = Arc::new(dialer);
        let mut forwarder = Self {
            udp_port,
            tcp_port,
            stopped: Arc::clone(&stopped),
            threads: Vec::with_capacity(2),
        };

        let udp_thread = thread::Builder::new()
            .name("dns-udp-loop".to_string())
            .spawn({
                let dialer = Arc::clone(&dialer);
                let upstreams = Arc::clone(&upstreams);
                let stopped = Arc::clone(&stopped);
                move || {
                    run_udp_loop(
                        udp_socket,
                        dialer,
                        upstreams,
                        stopped,
                        config.upstream_timeout,
                        max_concurrent_udp,
                    );
                }
            })?;
        forwarder.threads.push(udp_thread);

        let tcp_thread = thread::Builder::new()
            .name("dns-tcp-loop".to_string())
            .spawn(move || {
                run_tcp_loop(
                    tcp_listener,
                    dialer,
                    upstreams,
                    stopped,
                    config.upstream_timeout,
                    config.tcp_relay_timeout,
                    max_tcp_relays,
                );
            })?;
        forwarder.threads.push(tcp_thread);

        eprintln!(
            "dns_forwarder: listening on 127.0.0.1 UDP port {udp_port}, TCP port {tcp_port}"
        );
        Ok(forwarder)
    }

    pub fn udp_port(&self) -> u16 {
        self.udp_port
    }

    pub fn tcp_port(&self) -> u16 {
        self.tcp_port
    }

    /// Signals shutdown, wakes the listener loops, and joins listener threads.
    pub fn stop(&mut self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(waker) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            let _ = waker.send_to(&[], (Ipv4Addr::LOCALHOST, self.udp_port));
        }
        let tcp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.tcp_port));
        let _ = TcpStream::connect_timeout(&tcp_addr, Duration::from_millis(200));

        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for DnsForwarder {
    fn drop(&mut self) {
        self.stop();
    }
}
