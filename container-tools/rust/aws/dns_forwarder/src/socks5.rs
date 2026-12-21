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

//! RFC 1928 pipelined SOCKS5 no-auth client CONNECT handshake.

use std::io::{self, Read, Write};
use std::net::SocketAddr;

const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// Maximum byte length of a pipelined SOCKS5 greeting and IPv6 CONNECT request.
pub const MAX_CONNECT_REQUEST_LEN: usize = 25;

/// Builds a pipelined SOCKS5 no-auth greeting and CONNECT request into a fixed
/// buffer, returning the buffer and active byte length.
pub fn build_connect_request(addr: SocketAddr) -> ([u8; MAX_CONNECT_REQUEST_LEN], usize) {
    let mut buf = [0u8; MAX_CONNECT_REQUEST_LEN];
    buf[0] = SOCKS5_VERSION;
    buf[1] = 0x01;
    buf[2] = SOCKS5_AUTH_NONE;
    buf[3] = SOCKS5_VERSION;
    buf[4] = SOCKS5_CMD_CONNECT;
    buf[5] = 0x00;

    let len = match addr {
        SocketAddr::V4(v4) => {
            buf[6] = SOCKS5_ATYP_IPV4;
            buf[7..11].copy_from_slice(&v4.ip().octets());
            buf[11..13].copy_from_slice(&v4.port().to_be_bytes());
            13
        }
        SocketAddr::V6(v6) => {
            buf[6] = SOCKS5_ATYP_IPV6;
            buf[7..23].copy_from_slice(&v6.ip().octets());
            buf[23..25].copy_from_slice(&v6.port().to_be_bytes());
            25
        }
    };
    (buf, len)
}

/// Runs the pipelined SOCKS5 no-auth CONNECT handshake and drains the reply.
pub fn connect<S: Read + Write>(stream: &mut S, addr: SocketAddr) -> io::Result<()> {
    let (req_buf, req_len) = build_connect_request(addr);
    stream.write_all(&req_buf[..req_len])?;

    let mut greeting_reply = [0u8; 2];
    stream.read_exact(&mut greeting_reply)?;
    if greeting_reply[0] != SOCKS5_VERSION || greeting_reply[1] != SOCKS5_AUTH_NONE {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "SOCKS5 greeting rejected: ver={:#x} method={:#x}",
                greeting_reply[0], greeting_reply[1]
            ),
        ));
    }

    let mut reply_hdr = [0u8; 4];
    stream.read_exact(&mut reply_hdr)?;
    if reply_hdr[0] != SOCKS5_VERSION || reply_hdr[2] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "malformed SOCKS5 reply header: ver={:#x} rsv={:#x}",
                reply_hdr[0], reply_hdr[2]
            ),
        ));
    }
    if reply_hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT failed with REP={:#x}", reply_hdr[1]),
        ));
    }

    let mut drain = [0u8; 257];
    let tail_len = match reply_hdr[3] {
        SOCKS5_ATYP_IPV4 => 4 + 2,
        SOCKS5_ATYP_IPV6 => 16 + 2,
        SOCKS5_ATYP_DOMAIN => {
            let mut domain_len = [0u8; 1];
            stream.read_exact(&mut domain_len)?;
            usize::from(domain_len[0]) + 2
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported SOCKS5 reply ATYP={other:#x}"),
            ));
        }
    };
    stream.read_exact(&mut drain[..tail_len])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forwarder::AWS_VPC_DNS_IP;
    use std::io::Cursor;
    use std::net::{Ipv6Addr, SocketAddrV4, SocketAddrV6};

    struct MockStream {
        written: Vec<u8>,
        read_cursor: Cursor<Vec<u8>>,
    }

    impl MockStream {
        fn new(response: Vec<u8>) -> Self {
            Self {
                written: Vec::new(),
                read_cursor: Cursor::new(response),
            }
        }
    }

    impl Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.read_cursor.read(buf)
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn connect_ipv4_consumes_exact_reply() {
        let target = SocketAddr::V4(SocketAddrV4::new(AWS_VPC_DNS_IP, 53));
        let mut resp = vec![0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x35];
        resp.extend_from_slice(b"OK");
        let mut mock = MockStream::new(resp);

        connect(&mut mock, target).expect("SOCKS5 IPv4 handshake succeeds");
        assert_eq!(
            mock.written,
            vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 169, 254, 169, 253, 0x00, 0x35]
        );
        let mut leftover = [0u8; 2];
        mock.read_exact(&mut leftover).expect("payload left intact");
        assert_eq!(&leftover, b"OK");
    }

    #[test]
    fn connect_ipv6_and_domain_reply_succeed() {
        let target = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 53, 0, 0));
        let resp = vec![
            0x05, 0x00, 0x05, 0x00, 0x00, 0x03, 0x03, b'd', b'n', b's', 0x00, 0x35,
        ];
        let mut mock = MockStream::new(resp);
        connect(&mut mock, target).expect("SOCKS5 IPv6 + domain reply succeeds");
        assert_eq!(mock.written.len(), 25);
        assert_eq!(mock.written[6], SOCKS5_ATYP_IPV6);
    }

    #[test]
    fn connect_rejects_error_rep_and_bad_atyp() {
        let target = SocketAddr::V4(SocketAddrV4::new(AWS_VPC_DNS_IP, 53));

        let mut refused =
            MockStream::new(vec![0x05, 0x00, 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        let err = connect(&mut refused, target).expect_err("REP=0x05 rejected");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        let mut bad_atyp = MockStream::new(vec![0x05, 0x00, 0x05, 0x00, 0x00, 0x09]);
        let err = connect(&mut bad_atyp, target).expect_err("ATYP=0x09 rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
