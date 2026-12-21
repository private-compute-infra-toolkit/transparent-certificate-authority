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

//! RFC 1035 TCP DNS framing and UDP response truncation helpers.

use std::io::{self, Read};

/// Maximum payload length representable in a 2-byte RFC 1035 TCP length prefix.
pub const MAX_DNS_MESSAGE_LEN: usize = u16::MAX as usize;

/// Standard RFC 1035 UDP DNS payload limit when a client omits EDNS0.
pub const DEFAULT_UDP_PAYLOAD_LEN: usize = 512;

/// Maximum IPv4 UDP datagram payload size (65,535 - 20 IP - 8 UDP).
pub const MAX_IPV4_UDP_PAYLOAD_LEN: usize = 65_507;

const DNS_HEADER_LEN: usize = 12;
const DNS_FLAG_TC: u8 = 0x02;
const DNS_TYPE_OPT: u16 = 41;
// High two bits of a DNS label length octet distinguish normal labels (00)
// from RFC 1035 section 4.1.4 compression pointers (11) and reserved values.
const DNS_LABEL_TYPE_MASK: u8 = 0xC0;

/// Prepends the 2-byte big-endian RFC 1035 TCP length prefix to a DNS message.
pub fn frame_dns_query(payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS payload is empty",
        ));
    }
    let len = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "DNS payload length {} exceeds RFC 1035 max ({MAX_DNS_MESSAGE_LEN})",
                payload.len()
            ),
        )
    })?;
    let mut framed = Vec::with_capacity(2 + payload.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(payload);
    Ok(framed)
}

/// Reads a single 2-byte length-prefixed DNS message and returns the payload.
pub fn read_framed_reply<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut len_hdr = [0u8; 2];
    reader.read_exact(&mut len_hdr)?;
    let reply_len = u16::from_be_bytes(len_hdr) as usize;
    if reply_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream returned zero-length TCP DNS frame",
        ));
    }
    let mut body = vec![0u8; reply_len];
    reader.read_exact(&mut body)?;
    Ok(body)
}

/// Advances past one wire-format DNS domain name starting at offset, returning
/// the index immediately following it or None if the name is malformed.
fn skip_dns_name(msg: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let label = *msg.get(offset)?;
        if label == 0 {
            return Some(offset + 1);
        }
        // Compression pointer occupies 2 bytes and terminates the name.
        if (label & DNS_LABEL_TYPE_MASK) == DNS_LABEL_TYPE_MASK {
            if offset + 2 > msg.len() {
                return None;
            }
            return Some(offset + 2);
        }
        // Reject reserved label flag combinations.
        if (label & DNS_LABEL_TYPE_MASK) != 0 {
            return None;
        }
        let next = offset + 1 + usize::from(label);
        if next > msg.len() {
            return None;
        }
        offset = next;
    }
}

fn read_u16_be(msg: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = msg.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

fn skip_questions(msg: &[u8], mut offset: usize, count: u16) -> Option<usize> {
    for _ in 0..count {
        offset = skip_dns_name(msg, offset)?;
        if offset + 4 > msg.len() {
            return None;
        }
        offset += 4; // QTYPE + QCLASS
    }
    Some(offset)
}

fn skip_resource_records(msg: &[u8], mut offset: usize, count: u16) -> Option<usize> {
    for _ in 0..count {
        offset = skip_dns_name(msg, offset)?;
        let rdlength = usize::from(read_u16_be(msg, offset + 8)?);
        let next = offset + 10 + rdlength;
        if next > msg.len() {
            return None;
        }
        offset = next;
    }
    Some(offset)
}

/// Returns the maximum UDP reply payload size accepted by the client that sent
/// the query, using its EDNS0 OPT record when present and falling back to 512.
pub fn client_udp_payload_limit(query: &[u8]) -> usize {
    if query.len() < DNS_HEADER_LEN {
        return DEFAULT_UDP_PAYLOAD_LEN;
    }
    let qdcount = read_u16_be(query, 4).unwrap_or(0);
    let ancount = read_u16_be(query, 6).unwrap_or(0);
    let nscount = read_u16_be(query, 8).unwrap_or(0);
    let arcount = read_u16_be(query, 10).unwrap_or(0);
    if arcount == 0 {
        return DEFAULT_UDP_PAYLOAD_LEN;
    }

    let Some(offset) = skip_questions(query, DNS_HEADER_LEN, qdcount) else {
        return DEFAULT_UDP_PAYLOAD_LEN;
    };
    let Some(offset) = skip_resource_records(query, offset, ancount) else {
        return DEFAULT_UDP_PAYLOAD_LEN;
    };
    let Some(mut offset) = skip_resource_records(query, offset, nscount) else {
        return DEFAULT_UDP_PAYLOAD_LEN;
    };

    for _ in 0..arcount {
        let Some(rr_start) = skip_dns_name(query, offset) else {
            return DEFAULT_UDP_PAYLOAD_LEN;
        };
        let Some(rr_type) = read_u16_be(query, rr_start) else {
            return DEFAULT_UDP_PAYLOAD_LEN;
        };
        let Some(rr_class) = read_u16_be(query, rr_start + 2) else {
            return DEFAULT_UDP_PAYLOAD_LEN;
        };
        let Some(rdlength) = read_u16_be(query, rr_start + 8) else {
            return DEFAULT_UDP_PAYLOAD_LEN;
        };
        let next = rr_start + 10 + usize::from(rdlength);
        if next > query.len() {
            return DEFAULT_UDP_PAYLOAD_LEN;
        }
        if rr_type == DNS_TYPE_OPT {
            return usize::from(rr_class)
                .clamp(DEFAULT_UDP_PAYLOAD_LEN, MAX_IPV4_UDP_PAYLOAD_LEN);
        }
        offset = next;
    }

    DEFAULT_UDP_PAYLOAD_LEN
}

/// Truncates a DNS reply that exceeds the client's UDP payload limit so the
/// caller observes the TC flag and retries over TCP.
pub fn truncate_udp_reply(reply: &[u8], max_udp_len: usize) -> Vec<u8> {
    let limit = max_udp_len.clamp(DEFAULT_UDP_PAYLOAD_LEN, MAX_IPV4_UDP_PAYLOAD_LEN);
    if reply.len() <= limit || reply.len() < DNS_HEADER_LEN {
        return reply.to_vec();
    }

    let qdcount = read_u16_be(reply, 4).unwrap_or(0);
    let question_end = skip_questions(reply, DNS_HEADER_LEN, qdcount)
        .filter(|&end| end <= limit);

    let mut truncated = match question_end {
        Some(end) => reply[..end].to_vec(),
        None => {
            let mut hdr = reply[..DNS_HEADER_LEN].to_vec();
            hdr[4] = 0;
            hdr[5] = 0;
            hdr
        }
    };
    // Set the truncation flag and clear answer, authority, and additional counts.
    truncated[2] |= DNS_FLAG_TC;
    truncated[6..12].fill(0);
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_query() -> Vec<u8> {
        let mut q = vec![0u8; 28];
        q[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
        q[2] = 0x01; // RD=1
        q[5] = 0x01; // QDCOUNT=1
        q[12..24].copy_from_slice(b"\x06google\x03com\x00");
        q[25] = 0x01; // QTYPE=A
        q[27] = 0x01; // QCLASS=IN
        q
    }

    fn append_edns0_opt(msg: &mut Vec<u8>, udp_size: u16) {
        let arcount = read_u16_be(msg, 10).unwrap() + 1;
        msg[10..12].copy_from_slice(&arcount.to_be_bytes());
        msg.push(0x00); // root name
        msg.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
        msg.extend_from_slice(&udp_size.to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]); // extended RCODE + flags
        msg.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH=0
    }

    #[test]
    fn frame_rejects_empty_and_oversized() {
        let empty_err = frame_dns_query(&[]).expect_err("empty payload rejected");
        assert_eq!(empty_err.kind(), io::ErrorKind::InvalidInput);

        let oversized = vec![0u8; MAX_DNS_MESSAGE_LEN + 1];
        let large_err = frame_dns_query(&oversized).expect_err("oversized payload rejected");
        assert_eq!(large_err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn frame_and_unframe_round_trip() {
        let payload = sample_query();
        let framed = frame_dns_query(&payload).expect("valid payload frames");
        assert_eq!(framed.len(), 2 + payload.len());
        assert_eq!(&framed[..2], &(payload.len() as u16).to_be_bytes());
        assert_eq!(&framed[2..], payload.as_slice());

        let mut cursor = Cursor::new(framed);
        let unframed = read_framed_reply(&mut cursor).expect("valid frame decodes");
        assert_eq!(unframed, payload);
    }

    #[test]
    fn read_framed_reply_rejects_zero_length_and_truncation() {
        let mut zero = Cursor::new(vec![0x00, 0x00]);
        let err = read_framed_reply(&mut zero).expect_err("zero-length rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let mut truncated = Cursor::new(vec![0x00, 0x05, 0x01, 0x02]);
        let err = read_framed_reply(&mut truncated).expect_err("truncated rejected");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn client_udp_payload_limit_respects_edns0_and_clamps() {
        let plain = sample_query();
        assert_eq!(client_udp_payload_limit(&plain), DEFAULT_UDP_PAYLOAD_LEN);

        let mut edns = sample_query();
        append_edns0_opt(&mut edns, 4096);
        assert_eq!(client_udp_payload_limit(&edns), 4096);

        let mut tiny_edns = sample_query();
        append_edns0_opt(&mut tiny_edns, 256);
        assert_eq!(client_udp_payload_limit(&tiny_edns), DEFAULT_UDP_PAYLOAD_LEN);

        let mut huge_edns = sample_query();
        append_edns0_opt(&mut huge_edns, u16::MAX);
        assert_eq!(client_udp_payload_limit(&huge_edns), MAX_IPV4_UDP_PAYLOAD_LEN);

        // Malformed query safely falls back to 512 bytes.
        let malformed = vec![0u8; 5];
        assert_eq!(client_udp_payload_limit(&malformed), DEFAULT_UDP_PAYLOAD_LEN);
    }

    #[test]
    fn truncate_udp_reply_sets_tc_bit_and_preserves_question() {
        let mut large_reply = sample_query();
        large_reply[2] |= 0x80; // QR=1
        large_reply[7] = 0x05; // ANCOUNT=5
        large_reply.resize(1500, 0x42);

        let truncated = truncate_udp_reply(&large_reply, DEFAULT_UDP_PAYLOAD_LEN);
        assert_eq!(truncated.len(), 28);
        assert_eq!(&truncated[0..2], &0x1234u16.to_be_bytes());
        assert_ne!(truncated[2] & DNS_FLAG_TC, 0);
        assert_eq!(&truncated[4..6], &[0, 1]); // QDCOUNT preserved
        assert_eq!(&truncated[6..12], &[0, 0, 0, 0, 0, 0]);

        // Unchanged when reply fits within limit.
        let full = truncate_udp_reply(&large_reply, 4096);
        assert_eq!(full.len(), 1500);
        assert_eq!(full[2] & DNS_FLAG_TC, 0);
    }
}
