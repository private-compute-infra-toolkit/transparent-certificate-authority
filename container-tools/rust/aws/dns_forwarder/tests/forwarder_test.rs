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

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use dns_forwarder_lib::forwarder::{DnsForwarder, DnsForwarderConfig, AWS_VPC_DNS_IP};
use dns_forwarder_lib::framing::{frame_dns_query, read_framed_reply};
use dns_forwarder_lib::vsock::TcpDialer;

#[derive(Clone, Copy)]
enum UpstreamBehavior {
    Respond,
    RespondLarge,
    Refuse,
    Stall,
}

struct MockSocks5DnsServer {
    addr: SocketAddr,
    stopped: Arc<AtomicBool>,
    requests_seen: Arc<AtomicUsize>,
    thread: Option<thread::JoinHandle<()>>,
}

impl MockSocks5DnsServer {
    fn start(rules: Vec<(Ipv4Addr, UpstreamBehavior)>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind mock socks5");
        let addr = listener.local_addr().expect("mock local_addr");
        let stopped = Arc::new(AtomicBool::new(false));
        let requests_seen = Arc::new(AtomicUsize::new(0));

        let stopped_bg = Arc::clone(&stopped);
        let seen_bg = Arc::clone(&requests_seen);
        let rules = Arc::new(rules);

        let handle = thread::spawn(move || {
            while !stopped_bg.load(Ordering::Acquire) {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                if stopped_bg.load(Ordering::Acquire) {
                    break;
                }
                let rules = Arc::clone(&rules);
                let seen = Arc::clone(&seen_bg);
                let stopped_conn = Arc::clone(&stopped_bg);
                thread::spawn(move || {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = sock.set_write_timeout(Some(Duration::from_secs(3)));
                    let mut req = [0u8; 13];
                    if sock.read_exact(&mut req).is_err() {
                        return;
                    }
                    if req[0] != 0x05 || req[3] != 0x05 || req[4] != 0x01 || req[6] != 0x01 {
                        return;
                    }
                    let target_ip = Ipv4Addr::new(req[7], req[8], req[9], req[10]);
                    seen.fetch_add(1, Ordering::AcqRel);

                    let behavior = rules
                        .iter()
                        .find(|(ip, _)| *ip == target_ip)
                        .map(|(_, b)| *b)
                        .unwrap_or(UpstreamBehavior::Refuse);

                    match behavior {
                        UpstreamBehavior::Refuse => {
                            let _ = sock
                                .write_all(&[0x05, 0x00, 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                        }
                        UpstreamBehavior::Stall => {
                            let _ = sock.write_all(&[
                                0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53,
                            ]);
                            for _ in 0..30 {
                                if stopped_conn.load(Ordering::Acquire) {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(100));
                            }
                        }
                        UpstreamBehavior::Respond | UpstreamBehavior::RespondLarge => {
                            if sock
                                .write_all(&[
                                    0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53,
                                ])
                                .is_err()
                            {
                                return;
                            }
                            let Ok(query) = read_framed_reply(&mut sock) else {
                                return;
                            };
                            let mut reply = make_dns_response(&query);
                            if matches!(behavior, UpstreamBehavior::RespondLarge) {
                                reply.resize(1500, 0x42);
                            }
                            if let Ok(framed) = frame_dns_query(&reply) {
                                let _ = sock.write_all(&framed);
                            }
                        }
                    }
                });
            }
        });

        Self {
            addr,
            stopped,
            requests_seen,
            thread: Some(handle),
        }
    }

    fn requests_seen(&self) -> usize {
        self.requests_seen.load(Ordering::Acquire)
    }
}

impl Drop for MockSocks5DnsServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn make_dns_query(txid: u16) -> Vec<u8> {
    let mut q = vec![0u8; 28];
    q[0..2].copy_from_slice(&txid.to_be_bytes());
    q[2] = 0x01; // RD=1
    q[5] = 0x01; // QDCOUNT=1
    q[12..24].copy_from_slice(b"\x06google\x03com\x00");
    q[25] = 0x01; // QTYPE=A
    q[27] = 0x01; // QCLASS=IN
    q
}

fn make_edns0_query(txid: u16, udp_size: u16) -> Vec<u8> {
    let mut q = make_dns_query(txid);
    q[11] = 0x01; // ARCOUNT=1
    q.push(0x00); // root label
    q.extend_from_slice(&41u16.to_be_bytes()); // OPT
    q.extend_from_slice(&udp_size.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // flags + RDLENGTH=0
    q
}

fn make_dns_response(query: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() >= 4 {
        resp[2] |= 0x80; // QR=1
        resp[3] |= 0x80; // RA=1
        resp[7] = 0x01; // ANCOUNT=1
    }
    resp.extend_from_slice(&[
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4,
    ]);
    resp
}

#[test]
fn udp_query_forwards_and_fails_over_within_resolver_window() {
    let refused_ip = Ipv4Addr::new(10, 0, 0, 1);
    let stalled_ip = Ipv4Addr::new(10, 0, 0, 2);
    let healthy_ip = Ipv4Addr::new(10, 0, 0, 3);

    let mock = MockSocks5DnsServer::start(vec![
        (refused_ip, UpstreamBehavior::Refuse),
        (stalled_ip, UpstreamBehavior::Stall),
        (healthy_ip, UpstreamBehavior::Respond),
    ]);

    let config = DnsForwarderConfig {
        listen_port: 0,
        upstreams: vec![
            SocketAddr::V4(SocketAddrV4::new(refused_ip, 53)),
            SocketAddr::V4(SocketAddrV4::new(stalled_ip, 53)),
            SocketAddr::V4(SocketAddrV4::new(healthy_ip, 53)),
        ],
        ..DnsForwarderConfig::default()
    };
    let mut fwd = DnsForwarder::start(config, TcpDialer::new(mock.addr)).expect("start forwarder");

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp client");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("set timeout");

    let start = Instant::now();
    let query = make_dns_query(0xBEEF);
    client
        .send_to(&query, (Ipv4Addr::LOCALHOST, fwd.udp_port()))
        .expect("send udp query");

    let mut resp_buf = [0u8; 4096];
    let (n, _) = client.recv_from(&mut resp_buf).expect("recv udp reply");
    assert_eq!(&resp_buf[..n], make_dns_response(&query).as_slice());
    assert_eq!(mock.requests_seen(), 3);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "failover exceeded 2s glibc window: {:?}",
        start.elapsed()
    );

    fwd.stop();
}

#[test]
fn concurrent_udp_burst_matches_all_txids() {
    let healthy_ip = AWS_VPC_DNS_IP;
    let mock = MockSocks5DnsServer::start(vec![(healthy_ip, UpstreamBehavior::Respond)]);

    let config = DnsForwarderConfig {
        listen_port: 0,
        upstreams: vec![SocketAddr::V4(SocketAddrV4::new(healthy_ip, 53))],
        ..DnsForwarderConfig::default()
    };
    let mut fwd = DnsForwarder::start(config, TcpDialer::new(mock.addr)).expect("start forwarder");
    let udp_port = fwd.udp_port();

    let mut handles = Vec::new();
    for idx in 0u16..32 {
        handles.push(thread::spawn(move || {
            let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind client");
            sock.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            let query = make_dns_query(0x4000 + idx);
            sock.send_to(&query, (Ipv4Addr::LOCALHOST, udp_port))
                .expect("send");
            let mut buf = [0u8; 4096];
            let (n, _) = sock.recv_from(&mut buf).expect("recv");
            assert_eq!(&buf[..n], make_dns_response(&query).as_slice());
        }));
    }
    for h in handles {
        h.join().expect("worker client joined");
    }
    fwd.stop();
}

#[test]
fn large_udp_reply_truncates_with_tc_and_succeeds_over_tcp_fallback() {
    let healthy_ip = Ipv4Addr::new(10, 0, 0, 11);
    let mock = MockSocks5DnsServer::start(vec![(healthy_ip, UpstreamBehavior::RespondLarge)]);

    let config = DnsForwarderConfig {
        listen_port: 0,
        upstreams: vec![SocketAddr::V4(SocketAddrV4::new(healthy_ip, 53))],
        ..DnsForwarderConfig::default()
    };
    let mut fwd = DnsForwarder::start(config, TcpDialer::new(mock.addr)).expect("start forwarder");

    // 1. Plain 512-byte UDP client receives a truncated TC=1 reply.
    let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp client");
    udp_client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let plain_query = make_dns_query(0xCAFE);
    udp_client
        .send_to(&plain_query, (Ipv4Addr::LOCALHOST, fwd.udp_port()))
        .expect("send udp query");

    let mut udp_buf = [0u8; 4096];
    let (n, _) = udp_client.recv_from(&mut udp_buf).expect("recv tc reply");
    assert!(n <= 512);
    assert_eq!(&udp_buf[0..2], &[0xCA, 0xFE]);
    assert_ne!(udp_buf[2] & 0x02, 0, "TC flag must be set on truncated UDP reply");

    // 2. Client retries the same query over TCP and gets the full 1500-byte reply.
    let mut tcp_client =
        TcpStream::connect((Ipv4Addr::LOCALHOST, fwd.tcp_port())).expect("connect tcp forwarder");
    tcp_client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    let framed = frame_dns_query(&plain_query).expect("frame query");
    tcp_client.write_all(&framed).expect("write tcp query");
    let tcp_reply = read_framed_reply(&mut tcp_client).expect("read full tcp reply");
    assert_eq!(tcp_reply.len(), 1500);
    assert_eq!(&tcp_reply[0..2], &[0xCA, 0xFE]);

    // 3. EDNS0 client advertising 4096 bytes receives the full reply over UDP.
    let edns_query = make_edns0_query(0xD00D, 4096);
    udp_client
        .send_to(&edns_query, (Ipv4Addr::LOCALHOST, fwd.udp_port()))
        .expect("send edns0 query");
    let (edns_n, _) = udp_client.recv_from(&mut udp_buf).expect("recv edns0 reply");
    assert_eq!(edns_n, 1500);
    assert_eq!(&udp_buf[0..2], &[0xD0, 0x0D]);
    assert_eq!(udp_buf[2] & 0x02, 0);

    drop(tcp_client);
    fwd.stop();
}

#[test]
fn tcp_relay_fails_over_on_refused_upstream() {
    let refused_ip = Ipv4Addr::new(10, 0, 0, 20);
    let healthy_ip = Ipv4Addr::new(10, 0, 0, 21);
    let mock = MockSocks5DnsServer::start(vec![
        (refused_ip, UpstreamBehavior::Refuse),
        (healthy_ip, UpstreamBehavior::RespondLarge),
    ]);

    let config = DnsForwarderConfig {
        listen_port: 0,
        upstreams: vec![
            SocketAddr::V4(SocketAddrV4::new(refused_ip, 53)),
            SocketAddr::V4(SocketAddrV4::new(healthy_ip, 53)),
        ],
        ..DnsForwarderConfig::default()
    };
    let mut fwd = DnsForwarder::start(config, TcpDialer::new(mock.addr)).expect("start forwarder");

    let mut client =
        TcpStream::connect((Ipv4Addr::LOCALHOST, fwd.tcp_port())).expect("connect tcp forwarder");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");

    let query = make_dns_query(0x1337);
    let framed = frame_dns_query(&query).expect("frame query");
    client.write_all(&framed).expect("write tcp query");

    let reply = read_framed_reply(&mut client).expect("read large tcp reply");
    assert_eq!(reply.len(), 1500);
    assert_eq!(&reply[..2], &[0x13, 0x37]);
    assert_eq!(mock.requests_seen(), 2);

    drop(client);
    fwd.stop();
}

#[test]
fn empty_tcp_probe_does_not_dial_upstream() {
    let healthy_ip = Ipv4Addr::new(10, 0, 0, 30);
    let mock = MockSocks5DnsServer::start(vec![(healthy_ip, UpstreamBehavior::Respond)]);

    let config = DnsForwarderConfig {
        listen_port: 0,
        upstreams: vec![SocketAddr::V4(SocketAddrV4::new(healthy_ip, 53))],
        ..DnsForwarderConfig::default()
    };
    let mut fwd = DnsForwarder::start(config, TcpDialer::new(mock.addr)).expect("start forwarder");

    // Simulate proxify's connect-and-close readiness check.
    let probe =
        TcpStream::connect((Ipv4Addr::LOCALHOST, fwd.tcp_port())).expect("connect tcp probe");
    drop(probe);
    thread::sleep(Duration::from_millis(50));

    assert_eq!(mock.requests_seen(), 0);
    fwd.stop();
}
