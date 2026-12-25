//! Bounded parser for classic libpcap captures produced by QEMU `filter-dump`.
//!
//! Supports Ethernet/raw-IP link types, IPv4 TCP/UDP, flow aggregation, DNS
//! query/response names, HTTP request headers (`Host`, `User-Agent`), and TLS
//! ClientHello SNI. Malformed or truncated records are skipped and flagged.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use time::serde::rfc3339;

/// Default maximum PCAP bytes accepted by the parser.
pub const DEFAULT_MAX_PCAP_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum packet records parsed.
pub const DEFAULT_MAX_PCAP_PACKETS: usize = 200_000;
const MAX_PCAP_EVENTS: usize = 10_000;
const MAX_PACKET_LEN: usize = 262_144;
const MAX_HTTP_HEADER_BYTES: usize = 8_192;
const MAX_TEXT_FIELD: usize = 1_024;
const MAX_TCP_PENDING_BYTES: usize = 32_768;
const MAX_TCP_PENDING_FLOWS: usize = 4_096;

/// Aggregated network flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFlow {
    /// Source IP.
    pub src_ip: String,
    /// Source port (0 for non-TCP/UDP).
    pub src_port: u16,
    /// Destination IP.
    pub dst_ip: String,
    /// Destination port (0 for non-TCP/UDP).
    pub dst_port: u16,
    /// Transport protocol (`tcp`, `udp`, `ip`, ...).
    pub protocol: String,
    /// Packet count.
    pub packets: u64,
    /// Captured payload bytes.
    pub bytes: u64,
    /// First packet timestamp.
    #[serde(with = "rfc3339")]
    pub first_seen: OffsetDateTime,
    /// Last packet timestamp.
    #[serde(with = "rfc3339")]
    pub last_seen: OffsetDateTime,
}

/// DNS query or response extracted from a UDP/53 packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsMessage {
    /// Packet timestamp.
    #[serde(with = "rfc3339")]
    pub timestamp: OffsetDateTime,
    /// Source IP.
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination IP.
    pub dst_ip: String,
    /// Destination port.
    pub dst_port: u16,
    /// DNS transaction id.
    pub id: u16,
    /// True for a response.
    pub is_response: bool,
    /// Normalized query name (without trailing dot).
    pub query: String,
    /// Query type (A=1, AAAA=28, ...).
    pub qtype: u16,
    /// Response code for responses.
    pub rcode: Option<u8>,
}

/// HTTP request headers extracted from a TCP payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    /// Packet timestamp.
    #[serde(with = "rfc3339")]
    pub timestamp: OffsetDateTime,
    /// Source IP.
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination IP.
    pub dst_ip: String,
    /// Destination port.
    pub dst_port: u16,
    /// HTTP method.
    pub method: String,
    /// Request URI.
    pub uri: String,
    /// `Host` header.
    pub host: Option<String>,
    /// `User-Agent` header.
    pub user_agent: Option<String>,
}

/// TLS ClientHello SNI extracted from a TCP payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsClientHello {
    /// Packet timestamp.
    #[serde(with = "rfc3339")]
    pub timestamp: OffsetDateTime,
    /// Source IP.
    pub src_ip: String,
    /// Source port.
    pub src_port: u16,
    /// Destination IP.
    pub dst_ip: String,
    /// Destination port.
    pub dst_port: u16,
    /// Server Name Indication host.
    pub sni: String,
}

/// Bounded parsed PCAP summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PcapSummary {
    /// True if input, packet count, event count, or a record was truncated.
    pub truncated: bool,
    /// Number of malformed/truncated packets skipped.
    pub skipped_packets: u64,
    /// Aggregated flows.
    pub flows: Vec<NetworkFlow>,
    /// DNS messages.
    pub dns: Vec<DnsMessage>,
    /// HTTP requests.
    pub http: Vec<HttpRequest>,
    /// TLS ClientHello SNI records.
    pub tls: Vec<TlsClientHello>,
}

impl PcapSummary {
    /// True when no flows or application records were extracted.
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty() && self.dns.is_empty() && self.http.is_empty() && self.tls.is_empty()
    }
}

/// Parses a classic PCAP capture with byte/packet/record limits.
pub fn parse_pcap(bytes: &[u8], max_packets: usize) -> PcapSummary {
    let mut summary = PcapSummary::default();
    let max_packets = max_packets.max(1);
    if bytes.len() < 24 {
        summary.truncated = true;
        summary.skipped_packets = summary.skipped_packets.saturating_add(1);
        return summary;
    }
    let limited = if bytes.len() > DEFAULT_MAX_PCAP_BYTES {
        summary.truncated = true;
        &bytes[..DEFAULT_MAX_PCAP_BYTES]
    } else {
        bytes
    };
    let Some((little, nano)) = pcap_magic(&limited[0..4]) else {
        summary.truncated = true;
        summary.skipped_packets = summary.skipped_packets.saturating_add(1);
        return summary;
    };
    let link_type = read_u32(limited, 20, little).unwrap_or(1);
    let mut offset = 24_usize;
    let mut packets = 0_usize;
    type FlowKey = (String, u16, String, u16, String);
    type FlowStats = (u64, u64, OffsetDateTime, OffsetDateTime);
    type StreamKey = (String, u16, String, u16);
    let mut flows: BTreeMap<FlowKey, FlowStats> = BTreeMap::new();
    let mut http_streams: BTreeMap<StreamKey, Vec<u8>> = BTreeMap::new();
    let mut tls_streams: BTreeMap<StreamKey, Vec<u8>> = BTreeMap::new();

    while offset.saturating_add(16) <= limited.len() {
        if packets >= max_packets {
            summary.truncated = true;
            break;
        }
        let Some(sec) = read_u32(limited, offset, little) else {
            break;
        };
        let Some(frac) = read_u32(limited, offset + 4, little) else {
            break;
        };
        let Some(incl_len) = read_u32(limited, offset + 8, little).map(|v| v as usize) else {
            break;
        };
        let data_start = offset + 16;
        if incl_len > MAX_PACKET_LEN || data_start.saturating_add(incl_len) > limited.len() {
            summary.truncated = true;
            summary.skipped_packets = summary.skipped_packets.saturating_add(1);
            break;
        }
        let frame = &limited[data_start..data_start + incl_len];
        offset = data_start + incl_len;
        packets += 1;

        let nanos = if nano {
            frac
        } else {
            frac.saturating_mul(1000)
        };
        let Some(timestamp) = OffsetDateTime::from_unix_timestamp_nanos(
            i128::from(sec) * 1_000_000_000 + i128::from(nanos),
        )
        .ok() else {
            summary.skipped_packets = summary.skipped_packets.saturating_add(1);
            continue;
        };
        let Some(ip_packet) = extract_ipv4(frame, link_type) else {
            summary.skipped_packets = summary.skipped_packets.saturating_add(1);
            continue;
        };
        let (payload, protocol, src_ip, dst_ip) = ip_packet;
        let (src_port, dst_port, transport_payload) = match protocol {
            6 | 17 => {
                if payload.len() < 8 {
                    summary.skipped_packets = summary.skipped_packets.saturating_add(1);
                    continue;
                }
                let sport = u16::from_be_bytes([payload[0], payload[1]]);
                let dport = u16::from_be_bytes([payload[2], payload[3]]);
                let transport = if protocol == 6 {
                    if payload.len() < 20 {
                        summary.skipped_packets = summary.skipped_packets.saturating_add(1);
                        continue;
                    }
                    let data_offset = usize::from(payload[12] >> 4) * 4;
                    if data_offset < 20 || data_offset > payload.len() {
                        summary.skipped_packets = summary.skipped_packets.saturating_add(1);
                        continue;
                    }
                    &payload[data_offset..]
                } else {
                    &payload[8..]
                };
                (sport, dport, transport)
            }
            _ => (0, 0, &[][..]),
        };
        let proto_name = match protocol {
            6 => "tcp",
            17 => "udp",
            1 => "icmp",
            _ => "ip",
        };
        let key = (
            src_ip.clone(),
            src_port,
            dst_ip.clone(),
            dst_port,
            proto_name.to_string(),
        );
        let entry = flows.entry(key).or_insert((0, 0, timestamp, timestamp));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry
            .1
            .saturating_add(u64::try_from(incl_len).unwrap_or(u64::MAX));
        if timestamp < entry.2 {
            entry.2 = timestamp;
        }
        if timestamp > entry.3 {
            entry.3 = timestamp;
        }

        if protocol == 17 && transport_payload.len() >= 12 && (src_port == 53 || dst_port == 53) {
            if summary.dns.len() >= MAX_PCAP_EVENTS {
                summary.truncated = true;
            } else if let Some(dns) = parse_dns(
                transport_payload,
                timestamp,
                &src_ip,
                src_port,
                &dst_ip,
                dst_port,
            ) {
                summary.dns.push(dns);
            }
        }
        if protocol == 6 && !transport_payload.is_empty() {
            let stream_key = (src_ip.clone(), src_port, dst_ip.clone(), dst_port);
            let http_ready =
                append_tcp_stream(&mut http_streams, stream_key.clone(), transport_payload);
            if http_ready {
                while let Some(buffer) = http_streams.get(&stream_key) {
                    let Some(header_end) = find_header_end(buffer) else {
                        if !looks_like_http_start(buffer) {
                            http_streams.remove(&stream_key);
                        }
                        break;
                    };
                    if summary.http.len() >= MAX_PCAP_EVENTS {
                        summary.truncated = true;
                        http_streams.remove(&stream_key);
                        break;
                    }
                    let parsed =
                        parse_http(buffer, timestamp, &src_ip, src_port, &dst_ip, dst_port);
                    let delimiter_len = if buffer.get(header_end..header_end.saturating_add(4))
                        == Some(b"\r\n\r\n".as_slice())
                    {
                        4
                    } else {
                        2
                    };
                    let consume = header_end.saturating_add(delimiter_len);
                    if let Some(http) = parsed {
                        summary.http.push(http);
                        if let Some(buffer) = http_streams.get_mut(&stream_key) {
                            buffer.drain(..consume.min(buffer.len()));
                        }
                    } else {
                        http_streams.remove(&stream_key);
                    }
                    if http_streams.get(&stream_key).is_some_and(Vec::is_empty) {
                        http_streams.remove(&stream_key);
                        break;
                    }
                }
            }
            let tls_ready =
                append_tcp_stream(&mut tls_streams, stream_key.clone(), transport_payload);
            if tls_ready {
                let parsed = tls_streams.get(&stream_key).and_then(|buffer| {
                    parse_tls_client_hello(buffer, timestamp, &src_ip, src_port, &dst_ip, dst_port)
                });
                if let Some(tls) = parsed {
                    if summary.tls.len() >= MAX_PCAP_EVENTS {
                        summary.truncated = true;
                    } else {
                        summary.tls.push(tls);
                    }
                    tls_streams.remove(&stream_key);
                } else if let Some(buffer) = tls_streams.get(&stream_key) {
                    let possible_tls = buffer.is_empty()
                        || buffer[0] == 0x16
                        || (buffer.len() == 1 && buffer[0] == 0x16);
                    if !possible_tls {
                        tls_streams.remove(&stream_key);
                    }
                }
            }
        }
    }

    if offset < limited.len() && packets < max_packets {
        // Remaining bytes too short for a record header: mark capture tail.
        summary.truncated = true;
    }

    summary.flows = flows
        .into_iter()
        .map(
            |((src_ip, src_port, dst_ip, dst_port, protocol), (packets, bytes, first, last))| {
                NetworkFlow {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    protocol,
                    packets,
                    bytes,
                    first_seen: first,
                    last_seen: last,
                }
            },
        )
        .collect();
    summary
}

fn pcap_magic(bytes: &[u8]) -> Option<(bool, bool)> {
    match bytes {
        [0xd4, 0xc3, 0xb2, 0xa1] => Some((true, false)),
        [0xa1, 0xb2, 0xc3, 0xd4] => Some((false, false)),
        [0x4d, 0x3c, 0xb2, 0xa1] => Some((true, true)),
        [0xa1, 0xb2, 0x3c, 0x4d] => Some((false, true)),
        _ => None,
    }
}

fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(if little {
        u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
    } else {
        u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
    })
}

fn extract_ipv4(frame: &[u8], link_type: u32) -> Option<(&[u8], u8, String, String)> {
    let ip = match link_type {
        1 => {
            if frame.len() < 14 {
                return None;
            }
            let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            let mut offset = 14;
            if ethertype == 0x8100 {
                if frame.len() < 18 {
                    return None;
                }
                ethertype = u16::from_be_bytes([frame[16], frame[17]]);
                offset = 18;
            }
            if ethertype != 0x0800 {
                return None;
            }
            &frame[offset..]
        }
        101 => frame,
        113 => {
            if frame.len() < 16 {
                return None;
            }
            if u16::from_be_bytes([frame[14], frame[15]]) != 0x0800 {
                return None;
            }
            &frame[16..]
        }
        _ => return None,
    };
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < 20 || ihl > ip.len() {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total < ihl {
        return None;
    }
    let end = total.min(ip.len());
    let protocol = ip[9];
    let src = format!("{}.{}.{}.{}", ip[12], ip[13], ip[14], ip[15]);
    let dst = format!("{}.{}.{}.{}", ip[16], ip[17], ip[18], ip[19]);
    Some((&ip[ihl..end], protocol, src, dst))
}

fn parse_dns(
    payload: &[u8],
    timestamp: OffsetDateTime,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
) -> Option<DnsMessage> {
    if payload.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([payload[0], payload[1]]);
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return None;
    }
    let (query, next) = read_dns_name(payload, 12, 0)?;
    if query.is_empty() || next + 4 > payload.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([payload[next], payload[next + 1]]);
    let is_response = flags & 0x8000 != 0;
    Some(DnsMessage {
        timestamp,
        src_ip: src_ip.to_string(),
        src_port,
        dst_ip: dst_ip.to_string(),
        dst_port,
        id,
        is_response,
        query: query.to_ascii_lowercase(),
        qtype,
        rcode: is_response.then_some((flags & 0x000f) as u8),
    })
}

fn read_dns_name(payload: &[u8], mut offset: usize, depth: usize) -> Option<(String, usize)> {
    if depth > 8 {
        return None;
    }
    let mut labels = Vec::new();
    let next_offset: usize;
    let mut steps = 0_usize;
    loop {
        steps += 1;
        if steps > 128 {
            return None;
        }
        let length = *payload.get(offset)?;
        if length == 0 {
            next_offset = offset + 1;
            break;
        }
        if length & 0xc0 == 0xc0 {
            let second = *payload.get(offset + 1)?;
            let pointer = (usize::from(length & 0x3f) << 8) | usize::from(second);
            next_offset = offset + 2;
            let (suffix, _) = read_dns_name(payload, pointer, depth + 1)?;
            if !suffix.is_empty() {
                labels.push(suffix);
            }
            break;
        }
        let length = usize::from(length);
        if length > 63 || offset + 1 + length > payload.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&payload[offset + 1..offset + 1 + length]);
        if label.bytes().any(|byte| byte.is_ascii_control()) {
            return None;
        }
        labels.push(label.into_owned());
        offset += 1 + length;
        if labels.iter().map(String::len).sum::<usize>() > 253 {
            return None;
        }
    }
    let name = labels.join(".");
    Some((name, next_offset))
}

fn append_tcp_stream(
    streams: &mut BTreeMap<(String, u16, String, u16), Vec<u8>>,
    key: (String, u16, String, u16),
    payload: &[u8],
) -> bool {
    if !streams.contains_key(&key) && streams.len() >= MAX_TCP_PENDING_FLOWS {
        return false;
    }
    let buffer = streams.entry(key).or_default();
    if buffer.len().saturating_add(payload.len()) > MAX_TCP_PENDING_BYTES {
        let keep = MAX_TCP_PENDING_BYTES.saturating_sub(payload.len());
        if buffer.len() > keep {
            buffer.drain(..buffer.len() - keep);
        }
    }
    buffer.extend_from_slice(payload);
    true
}

fn looks_like_http_start(buffer: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    PREFIXES.iter().any(|prefix| buffer.starts_with(prefix))
}

fn parse_http(
    payload: &[u8],
    timestamp: OffsetDateTime,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
) -> Option<HttpRequest> {
    if payload.len() < 16 || payload.len() > MAX_HTTP_HEADER_BYTES * 4 {
        return None;
    }
    let header_end = find_header_end(payload)?;
    if header_end > MAX_HTTP_HEADER_BYTES {
        return None;
    }
    let text = String::from_utf8_lossy(&payload[..header_end]);
    let mut lines = text.lines();
    let request_line = lines.next()?.trim();
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let uri = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") || !is_http_method(method) {
        return None;
    }
    let mut host = None;
    let mut user_agent = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            host = Some(truncate_text(value));
        } else if name.eq_ignore_ascii_case("user-agent") {
            user_agent = Some(truncate_text(value));
        }
    }
    Some(HttpRequest {
        timestamp,
        src_ip: src_ip.to_string(),
        src_port,
        dst_ip: dst_ip.to_string(),
        dst_port,
        method: truncate_text(method),
        uri: truncate_text(uri),
        host,
        user_agent,
    })
}

fn find_header_end(payload: &[u8]) -> Option<usize> {
    payload
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .or_else(|| payload.windows(2).position(|window| window == b"\n\n"))
}

fn is_http_method(method: &str) -> bool {
    matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH" | "CONNECT" | "TRACE"
    )
}

fn truncate_text(value: &str) -> String {
    if value.chars().count() <= MAX_TEXT_FIELD {
        value.to_string()
    } else {
        value.chars().take(MAX_TEXT_FIELD).collect()
    }
}

fn parse_tls_client_hello(
    payload: &[u8],
    timestamp: OffsetDateTime,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
) -> Option<TlsClientHello> {
    if payload.len() < 9 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    let record_end = 5_usize.checked_add(record_len)?;
    if record_len < 4 || record_end > payload.len() {
        return None;
    }
    let handshake = &payload[5..record_end];
    if handshake[0] != 0x01 {
        return None;
    }
    let handshake_len = (usize::from(handshake[1]) << 16)
        | (usize::from(handshake[2]) << 8)
        | usize::from(handshake[3]);
    let body_end = 4_usize.checked_add(handshake_len)?;
    if handshake_len < 38 || body_end > handshake.len() {
        return None;
    }
    let mut offset = 4 + 2 + 32;
    let session_id_len = usize::from(*handshake.get(offset)?);
    offset = offset.checked_add(1 + session_id_len)?;
    let cipher_len = usize::from(u16::from_be_bytes([
        *handshake.get(offset)?,
        *handshake.get(offset + 1)?,
    ]));
    offset = offset.checked_add(2 + cipher_len)?;
    let compression_len = usize::from(*handshake.get(offset)?);
    offset = offset.checked_add(1 + compression_len)?;
    if offset + 2 > body_end {
        return None;
    }
    let extensions_len = usize::from(u16::from_be_bytes([
        handshake[offset],
        handshake[offset + 1],
    ]));
    offset += 2;
    let extensions_end = offset.checked_add(extensions_len)?.min(body_end);
    while offset + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes([handshake[offset], handshake[offset + 1]]);
        let extension_len = usize::from(u16::from_be_bytes([
            handshake[offset + 2],
            handshake[offset + 3],
        ]));
        offset += 4;
        let extension_end = offset.checked_add(extension_len)?;
        if extension_end > extensions_end {
            return None;
        }
        if extension_type == 0x0000 && extension_len >= 5 {
            let list_len = usize::from(u16::from_be_bytes([
                handshake[offset],
                handshake[offset + 1],
            ]));
            let list_end = (offset + 2 + list_len).min(extension_end);
            let mut cursor = offset + 2;
            while cursor + 3 <= list_end {
                let name_type = handshake[cursor];
                let name_len = usize::from(u16::from_be_bytes([
                    handshake[cursor + 1],
                    handshake[cursor + 2],
                ]));
                cursor += 3;
                if cursor + name_len > list_end {
                    return None;
                }
                if name_type == 0 && name_len > 0 && name_len <= 253 {
                    let raw = &handshake[cursor..cursor + name_len];
                    if raw
                        .iter()
                        .all(|byte| byte.is_ascii_graphic() || *byte == b'.' || *byte == b'-')
                    {
                        let sni = String::from_utf8_lossy(raw).to_ascii_lowercase();
                        if !sni.is_empty() {
                            return Some(TlsClientHello {
                                timestamp,
                                src_ip: src_ip.to_string(),
                                src_port,
                                dst_ip: dst_ip.to_string(),
                                dst_port,
                                sni,
                            });
                        }
                    }
                }
                cursor += name_len;
            }
        }
        offset = extension_end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcap_with_packet(packet: &[u8], link_type: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2c3d4_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u16.to_le_bytes());
        bytes.extend_from_slice(&4_u16.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&65_535_u32.to_le_bytes());
        bytes.extend_from_slice(&link_type.to_le_bytes());
        bytes.extend_from_slice(&1_700_000_000_u32.to_le_bytes());
        bytes.extend_from_slice(&123_456_u32.to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(packet);
        bytes
    }

    fn ethernet_ipv4(protocol: u8, src: [u8; 4], dst: [u8; 4], transport: &[u8]) -> Vec<u8> {
        let total = 20 + transport.len();
        let mut packet = vec![0_u8; 14];
        packet[12] = 0x08;
        packet[13] = 0x00;
        let mut ip = vec![0_u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[9] = protocol;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        packet.extend_from_slice(&ip);
        packet.extend_from_slice(transport);
        packet
    }

    fn tcp_segment(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut tcp = vec![0_u8; 20];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[12] = 0x50;
        tcp.extend_from_slice(payload);
        tcp
    }

    fn dns_query(query: &str) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in query.split('.') {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes
    }

    fn tls_client_hello(sni: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0_u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // ciphers
        body.push(1);
        body.push(0); // compression
        let sni_bytes = sni.as_bytes();
        let mut server_name = vec![0x00];
        server_name.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        server_name.extend_from_slice(sni_bytes);
        let mut extension_data = Vec::new();
        extension_data.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
        extension_data.extend_from_slice(&server_name);
        body.extend_from_slice(&((extension_data.len() + 4) as u16).to_be_bytes());
        body.extend_from_slice(&0_u16.to_be_bytes());
        body.extend_from_slice(&(extension_data.len() as u16).to_be_bytes());
        body.extend_from_slice(&extension_data);
        let mut handshake = vec![0x01, 0, 0, 0];
        handshake[1] = ((body.len() >> 16) & 0xff) as u8;
        handshake[2] = ((body.len() >> 8) & 0xff) as u8;
        handshake[3] = (body.len() & 0xff) as u8;
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_dns_http_and_tls_sni_from_flows() {
        let dns_payload = dns_query("Example.Test");
        let mut udp = vec![0_u8; 8];
        udp[0..2].copy_from_slice(&40000_u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53_u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(8 + dns_payload.len() as u16).to_be_bytes());
        udp.extend_from_slice(&dns_payload);
        let dns_packet = ethernet_ipv4(17, [10, 0, 2, 15], [10, 0, 2, 3], &udp);

        let http_payload = b"GET /hello?x=1 HTTP/1.1\r\nHost: simulated.argus.test\r\nUser-Agent: argus-e2e/1.0\r\n\r\n";
        let http_packet = ethernet_ipv4(
            6,
            [10, 0, 2, 15],
            [10, 0, 2, 100],
            &tcp_segment(50000, 80, http_payload),
        );

        let tls_payload = tls_client_hello("secure.argus.test");
        let tls_packet = ethernet_ipv4(
            6,
            [10, 0, 2, 15],
            [10, 0, 2, 100],
            &tcp_segment(50001, 443, &tls_payload),
        );

        let mut global = pcap_with_packet(&dns_packet, 1);
        global.truncate(24);
        for packet in [&dns_packet, &http_packet, &tls_packet] {
            global.extend_from_slice(&1_700_000_000_u32.to_le_bytes());
            global.extend_from_slice(&123_456_u32.to_le_bytes());
            global.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            global.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            global.extend_from_slice(packet);
        }

        let summary = parse_pcap(&global, DEFAULT_MAX_PCAP_PACKETS);
        assert!(!summary.truncated);
        assert_eq!(summary.dns.len(), 1);
        assert_eq!(summary.dns[0].query, "example.test");
        assert!(!summary.dns[0].is_response);
        assert_eq!(summary.http.len(), 1);
        assert_eq!(summary.http[0].method, "GET");
        assert_eq!(summary.http[0].uri, "/hello?x=1");
        assert_eq!(
            summary.http[0].host.as_deref(),
            Some("simulated.argus.test")
        );
        assert_eq!(summary.http[0].user_agent.as_deref(), Some("argus-e2e/1.0"));
        assert_eq!(summary.tls.len(), 1);
        assert_eq!(summary.tls[0].sni, "secure.argus.test");
        assert!(summary.flows.len() >= 3);
    }

    #[test]
    fn rejects_truncated_and_malformed_input() {
        assert!(parse_pcap(b"", 10).truncated);
        assert!(parse_pcap(b"not a pcap file with enough bytes", 10).truncated);
        let mut pcap = pcap_with_packet(
            &ethernet_ipv4(17, [10, 0, 2, 15], [10, 0, 2, 3], &[0_u8; 8]),
            1,
        );
        pcap.truncate(pcap.len() - 5);
        let summary = parse_pcap(&pcap, 10);
        assert!(summary.truncated);
        assert!(summary.skipped_packets >= 1);
    }
}
