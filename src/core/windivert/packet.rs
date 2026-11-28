//! IPv4/IPv6 + TCP/UDP packet parsing, checksums and decoy construction.

#![cfg(windows)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Fixed size of the IPv6 base header; extension headers come after it.
const IPV6_BASE_HDR_LEN: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpView {
    pub ip_start: usize,
    pub ip_hdr_len: usize,
    pub total_len: usize,
    pub tcp_off: usize,
    pub tcp_hdr_len: usize,
    pub payload_off: usize,
    pub payload_len: usize,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub ipv6: bool,
}

impl TcpView {
    pub fn is_syn(&self) -> bool {
        self.flags & TCP_FLAG_SYN != 0
    }

    pub fn is_syn_ack(&self) -> bool {
        self.is_syn() && self.flags & TCP_FLAG_ACK != 0
    }

    pub fn payload<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        &packet[self.payload_off..self.payload_off + self.payload_len]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpView {
    pub ip_start: usize,
    pub ip_hdr_len: usize,
    pub total_len: usize,
    pub udp_off: usize,
    pub payload_len: usize,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ipv6: bool,
}

#[inline]
fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

#[inline]
fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn put_be16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

#[inline]
#[cfg(test)]
fn put_be32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

fn sum_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

/// RFC 1071 internet checksum: the value to place in the checksum field.
pub fn checksum(data: &[u8]) -> u16 {
    !fold(sum_bytes(0, data))
}

fn pseudo_sum_v4(src: [u8; 4], dst: [u8; 4], proto: u8, len: u16) -> u32 {
    let mut sum = 0u32;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += proto as u32;
    sum += len as u32;
    sum
}

fn pseudo_sum_v6(src: [u8; 16], dst: [u8; 16], proto: u8, len: u32) -> u32 {
    let mut sum = sum_bytes(0, &src);
    sum = sum_bytes(sum, &dst);
    sum += (len >> 16) as u32;
    sum += (len & 0xFFFF) as u32;
    sum += proto as u32;
    sum
}

fn ipv4_addrs(packet: &[u8], ip_start: usize) -> ([u8; 4], [u8; 4]) {
    let mut src = [0u8; 4];
    let mut dst = [0u8; 4];
    src.copy_from_slice(&packet[ip_start + 12..ip_start + 16]);
    dst.copy_from_slice(&packet[ip_start + 16..ip_start + 20]);
    (src, dst)
}

fn ipv6_addrs(packet: &[u8], ip_start: usize) -> ([u8; 16], [u8; 16]) {
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&packet[ip_start + 8..ip_start + 24]);
    dst.copy_from_slice(&packet[ip_start + 24..ip_start + 40]);
    (src, dst)
}

/// Finds the L4 header after IPv6 extension headers; None for non-first fragments.
fn ipv6_l4(packet: &[u8], total_len: usize) -> Option<(u8, usize)> {
    let mut next = packet[6];
    let mut off = 40usize;
    // Bounded walk: a hostile packet cannot loop us.
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                if off + 2 > total_len {
                    return None;
                }
                let len = (packet[off + 1] as usize + 1) * 8;
                if len < 8 || off + len > total_len {
                    return None;
                }
                next = packet[off];
                off += len;
            }
            44 => {
                if off + 8 > total_len {
                    return None;
                }
                let frag = be16(packet, off + 2);
                if frag & 0xFFF8 != 0 {
                    return None;
                }
                next = packet[off];
                off += 8;
            }
            51 => {
                if off + 2 > total_len {
                    return None;
                }
                let len = (packet[off + 1] as usize + 2) * 4;
                if len < 8 || off + len > total_len {
                    return None;
                }
                next = packet[off];
                off += len;
            }
            _ => return Some((next, off)),
        }
    }
    None
}

pub fn parse_tcp(packet: &[u8]) -> Option<TcpView> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    let (ip_hdr_len, total_len, proto, ipv6) = match version {
        4 => {
            let ihl = (packet[0] & 0x0F) as usize * 4;
            if ihl < 20 || ihl > packet.len() {
                return None;
            }
            let total = be16(packet, 2) as usize;
            let total = if total == 0 {
                packet.len()
            } else {
                total.min(packet.len())
            };
            if total < ihl {
                return None;
            }
            let frag = be16(packet, 6);
            if frag & 0x1FFF != 0 {
                return None;
            }
            (ihl, total, packet[9], false)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = be16(packet, 4) as usize;
            let total = (40 + payload_len).min(packet.len());
            let (next, off) = ipv6_l4(packet, total)?;
            (off, total, next, true)
        }
        _ => return None,
    };
    if proto != IPPROTO_TCP {
        return None;
    }
    let tcp_off = ip_hdr_len;
    if tcp_off + 20 > total_len {
        return None;
    }
    let tcp_hdr_len = ((packet[tcp_off + 12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || tcp_off + tcp_hdr_len > total_len {
        return None;
    }
    let payload_off = tcp_off + tcp_hdr_len;
    let payload_len = total_len - payload_off;

    let (src_ip, dst_ip) = if ipv6 {
        let (s, d) = ipv6_addrs(packet, 0);
        (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)))
    } else {
        let (s, d) = ipv4_addrs(packet, 0);
        (IpAddr::V4(Ipv4Addr::from(s)), IpAddr::V4(Ipv4Addr::from(d)))
    };

    Some(TcpView {
        ip_start: 0,
        ip_hdr_len,
        total_len,
        tcp_off,
        tcp_hdr_len,
        payload_off,
        payload_len,
        src_ip,
        dst_ip,
        src_port: be16(packet, tcp_off),
        dst_port: be16(packet, tcp_off + 2),
        seq: be32(packet, tcp_off + 4),
        ack: be32(packet, tcp_off + 8),
        flags: packet[tcp_off + 13],
        ipv6,
    })
}

pub fn parse_udp(packet: &[u8]) -> Option<UdpView> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    let (ip_hdr_len, total_len, proto, ipv6) = match version {
        4 => {
            let ihl = (packet[0] & 0x0F) as usize * 4;
            if ihl < 20 || ihl > packet.len() {
                return None;
            }
            let total = be16(packet, 2) as usize;
            let total = if total == 0 {
                packet.len()
            } else {
                total.min(packet.len())
            };
            if total < ihl {
                return None;
            }
            let frag = be16(packet, 6);
            if frag & 0x1FFF != 0 {
                return None;
            }
            (ihl, total, packet[9], false)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = be16(packet, 4) as usize;
            let total = (40 + payload_len).min(packet.len());
            let (next, off) = ipv6_l4(packet, total)?;
            (off, total, next, true)
        }
        _ => return None,
    };
    if proto != IPPROTO_UDP {
        return None;
    }
    let udp_off = ip_hdr_len;
    if udp_off + 8 > total_len {
        return None;
    }
    let payload_len = total_len - udp_off - 8;

    let (src_ip, dst_ip) = if ipv6 {
        let (s, d) = ipv6_addrs(packet, 0);
        (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)))
    } else {
        let (s, d) = ipv4_addrs(packet, 0);
        (IpAddr::V4(Ipv4Addr::from(s)), IpAddr::V4(Ipv4Addr::from(d)))
    };

    Some(UdpView {
        ip_start: 0,
        ip_hdr_len,
        total_len,
        udp_off,
        payload_len,
        src_ip,
        dst_ip,
        src_port: be16(packet, udp_off),
        dst_port: be16(packet, udp_off + 2),
        ipv6,
    })
}

fn recompute_ipv4_header(packet: &mut [u8], ip_hdr_len: usize) {
    put_be16(packet, 10, 0);
    let sum = sum_bytes(0, &packet[..ip_hdr_len]);
    put_be16(packet, 10, !fold(sum));
}

/// Recomputes the TCP checksum over the (possibly rewritten) segment.
pub fn recompute_tcp_checksum(packet: &mut [u8], view: &TcpView) -> u16 {
    put_be16(packet, view.tcp_off + 16, 0);
    let seg_len = view.total_len - view.tcp_off;
    let sum = if view.ipv6 {
        let (s, d) = ipv6_addrs(packet, 0);
        let mut sum = pseudo_sum_v6(s, d, IPPROTO_TCP, seg_len as u32);
        sum = sum_bytes(sum, &packet[view.tcp_off..view.total_len]);
        sum
    } else {
        let (s, d) = ipv4_addrs(packet, 0);
        let mut sum = pseudo_sum_v4(s, d, IPPROTO_TCP, seg_len as u16);
        sum = sum_bytes(sum, &packet[view.tcp_off..view.total_len]);
        sum
    };
    let cs = !fold(sum);
    put_be16(packet, view.tcp_off + 16, cs);
    cs
}

/// Rewrites the MSS option in a SYN/SYN-ACK; returns (old, new) if changed.
pub fn clamp_mss(packet: &mut [u8], new_mss: u16) -> Option<(u16, u16)> {
    let view = parse_tcp(packet)?;
    if !view.is_syn() {
        return None;
    }
    let mut off = view.tcp_off + 20;
    let end = view.tcp_off + view.tcp_hdr_len;
    let mut found = None;
    while off < end {
        let kind = packet[off];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            off += 1;
            continue;
        }
        if off + 2 > end {
            break;
        }
        let len = packet[off + 1] as usize;
        if len < 2 || off + len > end {
            break;
        }
        if kind == 2 && len == 4 {
            found = Some((off, be16(packet, off + 2)));
            break;
        }
        off += len;
    }
    let (opt_off, old) = found?;
    if old == new_mss {
        return None;
    }
    put_be16(packet, opt_off + 2, new_mss);
    recompute_tcp_checksum(packet, &view);
    if !view.ipv6 {
        recompute_ipv4_header(packet, view.ip_hdr_len);
    }
    Some((old, new_mss))
}

/// A decoy packet built from a captured ClientHello packet.
pub struct FakePacket {
    pub bytes: Vec<u8>,
    /// False when a bad checksum was requested; WinDivert must be told.
    pub tcp_checksum_valid: bool,
}

/// Replaces a TCP payload and TTL, fixes lengths/checksums; keeps seq/ack.
pub fn build_fake(
    packet: &[u8],
    payload: &[u8],
    ttl: u8,
    bad_checksum: bool,
) -> Option<FakePacket> {
    let view = parse_tcp(packet)?;
    let new_total = view.payload_off + payload.len();
    if new_total > 0xFFFF {
        return None;
    }

    let mut out = Vec::with_capacity(new_total);
    out.extend_from_slice(&packet[..view.payload_off]);
    out.extend_from_slice(payload);
    out.resize(new_total, 0);

    if view.ipv6 {
        // Payload Length counts everything after the 40-byte base header,
        // including extension headers. `view.ip_hdr_len` is the L4 offset
        // after those headers, so subtracting it would understate the length.
        put_be16(&mut out, 4, (new_total - IPV6_BASE_HDR_LEN) as u16);
        out[7] = ttl;
    } else {
        put_be16(&mut out, 2, new_total as u16);
        out[8] = ttl;
        recompute_ipv4_header(&mut out, view.ip_hdr_len);
    }

    // Offsets stay valid: the header prefix was copied unchanged.
    let fake_view = TcpView {
        total_len: new_total,
        payload_len: payload.len(),
        ..view
    };
    recompute_tcp_checksum(&mut out, &fake_view);

    if bad_checksum {
        put_be16(&mut out, view.tcp_off + 16, 0xDEAD);
    }

    Some(FakePacket {
        bytes: out,
        tcp_checksum_valid: !bad_checksum,
    })
}

/// True when the TCP payload starts with a TLS ClientHello record.
pub fn is_tls_client_hello(payload: &[u8]) -> bool {
    payload.len() >= 9
        && payload[0] == 0x16
        && payload[1] == 0x03
        && payload[2] <= 0x04
        && payload[5] == 0x01
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal IPv4 + TCP SYN with an MSS option.
    fn syn_packet(mss: u16) -> Vec<u8> {
        // 20-byte IPv4 + 20-byte TCP + 8 bytes of options = 48 bytes.
        let mut p = vec![0u8; 48];
        let total = p.len() as u16;
        p[0] = 0x45;
        put_be16(&mut p, 2, total);
        p[8] = 64;
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[93, 184, 216, 34]);
        let t = 20;
        put_be16(&mut p, t, 50000);
        put_be16(&mut p, t + 2, 443);
        put_be32(&mut p, t + 4, 0x11223344);
        p[t + 12] = 6 << 4;
        p[t + 13] = TCP_FLAG_SYN;
        put_be16(&mut p, t + 14, 64240);
        p[t + 20] = 2;
        p[t + 21] = 4;
        put_be16(&mut p, t + 22, mss);
        p[t + 24] = 1;
        p[t + 25] = 1;
        p[t + 26] = 4;
        p[t + 27] = 2;
        recompute_ipv4_header(&mut p, 20);
        let view = parse_tcp(&p).expect("parse");
        recompute_tcp_checksum(&mut p, &view);
        p
    }

    #[test]
    fn checksum_round_trips_to_zero() {
        let mut data = vec![0u8; 20];
        data[0] = 0x45;
        put_be16(&mut data, 2, 20);
        data[8] = 64;
        data[9] = 6;
        let cs = checksum(&data);
        put_be16(&mut data, 10, cs);
        assert_eq!(checksum(&data), 0);
    }

    #[test]
    fn clamps_mss_and_keeps_checksum_valid() {
        let mut p = syn_packet(1460);
        let (old, new) = clamp_mss(&mut p, 88).expect("mss option present");
        assert_eq!(old, 1460);
        assert_eq!(new, 88);
        let view = parse_tcp(&p).unwrap();
        assert_eq!(be16(&p, view.tcp_off + 20 + 2), 88);
        // A valid TCP checksum sums to zero over the pseudo header + segment.
        let (s, d) = ipv4_addrs(&p, 0);
        let seg = &p[view.tcp_off..view.total_len];
        let sum = sum_bytes(pseudo_sum_v4(s, d, IPPROTO_TCP, seg.len() as u16), seg);
        assert_eq!(!fold(sum), 0);
    }

    #[test]
    fn clamp_is_idempotent() {
        let mut p = syn_packet(1460);
        assert!(clamp_mss(&mut p, 88).is_some());
        assert!(clamp_mss(&mut p, 88).is_none());
    }

    #[test]
    fn builds_fake_with_same_sequence_and_low_ttl() {
        let p = syn_packet(1460);
        let view = parse_tcp(&p).unwrap();
        // Give the SYN a payload so build_fake has something to replace.
        let mut with_payload = p.clone();
        with_payload.extend_from_slice(&[0xAA; 32]);
        let total = with_payload.len() as u16;
        put_be16(&mut with_payload, 2, total);
        let v2 = parse_tcp(&with_payload).unwrap();
        recompute_ipv4_header(&mut with_payload, 20);
        recompute_tcp_checksum(&mut with_payload, &v2);

        let fake = build_fake(&with_payload, &[0x42; 120], 5, false).unwrap();
        let fv = parse_tcp(&fake.bytes).unwrap();
        assert_eq!(fv.seq, view.seq);
        assert_eq!(fv.ack, view.ack);
        assert_eq!(fv.src_port, view.src_port);
        assert_eq!(fv.dst_port, view.dst_port);
        assert_eq!(fake.bytes[8], 5, "TTL must be lowered");
        assert_eq!(fv.payload_len, 120);
        assert_eq!(fake.bytes[view.payload_off..view.payload_off + 120], [0x42; 120]);
        let (s, d) = ipv4_addrs(&fake.bytes, 0);
        let seg = &fake.bytes[fv.tcp_off..fv.total_len];
        let sum = sum_bytes(pseudo_sum_v4(s, d, IPPROTO_TCP, seg.len() as u16), seg);
        assert_eq!(!fold(sum), 0, "fake TCP checksum must be valid");
        assert!(fake.tcp_checksum_valid);
    }

    #[test]
    fn bad_checksum_is_marked_invalid() {
        let mut p = syn_packet(1460);
        p.extend_from_slice(&[0xAA; 16]);
        let total = p.len() as u16;
        put_be16(&mut p, 2, total);
        let v = parse_tcp(&p).unwrap();
        recompute_ipv4_header(&mut p, 20);
        recompute_tcp_checksum(&mut p, &v);
        let fake = build_fake(&p, &[0x42; 16], 8, true).unwrap();
        assert!(!fake.tcp_checksum_valid);
        let fv = parse_tcp(&fake.bytes).unwrap();
        assert_eq!(be16(&fake.bytes, fv.tcp_off + 16), 0xDEAD);
    }

    /// IPv6 base (40) + hop-by-hop (8) + TCP (20) + payload.
    fn syn_v6_packet(payload_len: usize) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_BASE_HDR_LEN + 8 + 20 + payload_len];
        p[0] = 0x60;
        let total = p.len();
        put_be16(&mut p, 4, (total - IPV6_BASE_HDR_LEN) as u16);
        p[6] = 0; // hop-by-hop options header
        p[7] = 64;
        p[8..24].copy_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        p[24..40].copy_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ]);
        // Hop-by-hop: next header TCP, length (0 + 1) * 8 = 8 bytes.
        p[IPV6_BASE_HDR_LEN] = IPPROTO_TCP;
        p[IPV6_BASE_HDR_LEN + 1] = 0;
        let t = IPV6_BASE_HDR_LEN + 8;
        put_be16(&mut p, t, 50000);
        put_be16(&mut p, t + 2, 443);
        put_be32(&mut p, t + 4, 0x11223344);
        p[t + 12] = 5 << 4;
        p[t + 13] = TCP_FLAG_SYN;
        let view = parse_tcp(&p).expect("parse ipv6 tcp");
        recompute_tcp_checksum(&mut p, &view);
        p
    }

    #[test]
    fn builds_fake_ipv6_payload_length_counts_extension_headers() {
        let p = syn_v6_packet(16);
        let view = parse_tcp(&p).unwrap();
        assert!(view.ipv6);
        assert_eq!(
            view.ip_hdr_len,
            IPV6_BASE_HDR_LEN + 8,
            "the L4 offset includes the extension header"
        );

        let fake = build_fake(&p, &[0x42; 120], 5, false).expect("build fake");
        let expected_total = view.payload_off + 120;
        assert_eq!(fake.bytes.len(), expected_total);
        assert_eq!(
            be16(&fake.bytes, 4) as usize,
            expected_total - IPV6_BASE_HDR_LEN,
            "Payload Length covers extension headers too: subtract only the 40-byte base header"
        );
        let fv = parse_tcp(&fake.bytes).unwrap();
        assert_eq!(fv.total_len, expected_total);
        assert_eq!(fv.payload_len, 120);
        assert_eq!(fake.bytes[7], 5, "IPv6 hop limit must be lowered");
        let (s, d) = ipv6_addrs(&fake.bytes, 0);
        let seg = &fake.bytes[fv.tcp_off..fv.total_len];
        let sum = sum_bytes(pseudo_sum_v6(s, d, IPPROTO_TCP, seg.len() as u32), seg);
        assert_eq!(!fold(sum), 0, "fake IPv6 TCP checksum must be valid");
    }

    #[test]
    fn detects_tls_client_hello() {
        let hello = [0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c];
        assert!(is_tls_client_hello(&hello));
        assert!(!is_tls_client_hello(&[0x17, 0x03, 0x03, 0x00]));
        assert!(!is_tls_client_hello(&[]));
    }

    #[test]
    fn parses_udp_ports() {
        let mut p = vec![0u8; 20 + 8 + 4];
        let total = p.len() as u16;
        p[0] = 0x45;
        put_be16(&mut p, 2, total);
        p[9] = IPPROTO_UDP;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[1, 1, 1, 1]);
        put_be16(&mut p, 20, 55555);
        put_be16(&mut p, 22, 443);
        put_be16(&mut p, 24, 12);
        let v = parse_udp(&p).unwrap();
        assert_eq!(v.dst_port, 443);
        assert_eq!(v.payload_len, 4);
    }
}
