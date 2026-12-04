//! WireGuardNT configuration buffers (`wireguard.h`), built and parsed in
//! plain bytes so the layout is tested on every OS. The Windows driver ops
//! (`windows::wireguard`) pass these buffers to `WireGuardSetConfiguration`
//! and read `WireGuardGetConfiguration` back.
//!
//! Layout (all structures 8-byte aligned, little-endian):
//! * `WIREGUARD_INTERFACE` (80 B): Flags u32 @0, ListenPort u16 @4,
//!   PrivateKey [32] @6, PublicKey [32] @38, PeersCount u32 @72.
//! * `WIREGUARD_PEER` (136 B): Flags u32 @0, Reserved u32 @4, PublicKey @8,
//!   PresharedKey @40, PersistentKeepalive u16 @72, Endpoint SOCKADDR_INET
//!   (28 B) @76, TxBytes u64 @104, RxBytes u64 @112, LastHandshake u64 @120
//!   (FILETIME), AllowedIPsCount u32 @128.
//! * `WIREGUARD_ALLOWED_IP` (24 B): Address [16] @0, AddressFamily u16 @16,
//!   Cidr u8 @18, Flags u32 @20 (0 = add; WireGuardNT 1.x).
//!
//! Checked against `wireguard.h` of WireGuardNT 1.1.

use alizy_core::config::WgConfig;
use alizy_core::ipc::TunnelStats;
use alizy_core::keys::PublicKey;
use ipnet::IpNet;
#[cfg(test)]
use std::net::IpAddr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use zeroize::Zeroizing;

pub const IFACE_SIZE: usize = 80;
pub const PEER_SIZE: usize = 136;
pub const ALLOWED_IP_SIZE: usize = 24;

pub const IFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
pub const IFACE_HAS_LISTEN_PORT: u32 = 1 << 2;
pub const IFACE_REPLACE_PEERS: u32 = 1 << 3;

pub const PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
pub const PEER_HAS_PRESHARED_KEY: u32 = 1 << 1;
pub const PEER_HAS_PERSISTENT_KEEPALIVE: u32 = 1 << 2;
pub const PEER_HAS_ENDPOINT: u32 = 1 << 3;
pub const PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;
pub const PEER_UPDATE: u32 = 1 << 7;

/// Windows address families.
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;

/// Seconds between 1601-01-01 (FILETIME) and 1970-01-01.
const FILETIME_UNIX_OFFSET: u64 = 11_644_473_600;

fn put_u16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn get_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn get_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}
fn get_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

/// `SOCKADDR_INET` (28 bytes): family, port in network order, address.
pub fn encode_sockaddr(b: &mut [u8], ep: SocketAddr) {
    match ep {
        SocketAddr::V4(a) => {
            put_u16(b, 0, AF_INET);
            b[2..4].copy_from_slice(&a.port().to_be_bytes());
            b[4..8].copy_from_slice(&a.ip().octets());
        }
        SocketAddr::V6(a) => {
            put_u16(b, 0, AF_INET6);
            b[2..4].copy_from_slice(&a.port().to_be_bytes());
            put_u32(b, 4, a.flowinfo());
            b[8..24].copy_from_slice(&a.ip().octets());
            put_u32(b, 24, a.scope_id());
        }
    }
}

pub fn decode_sockaddr(b: &[u8]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes([b[2], b[3]]);
    match get_u16(b, 0) {
        AF_INET => {
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        AF_INET6 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&b[8..24]).ok()?);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                get_u32(b, 4),
                get_u32(b, 24),
            )))
        }
        _ => None,
    }
}

fn encode_allowed_ip(b: &mut [u8], n: &IpNet) {
    match n.trunc() {
        IpNet::V4(v) => {
            b[0..4].copy_from_slice(&v.addr().octets());
            put_u16(b, 16, AF_INET);
        }
        IpNet::V6(v) => {
            b[0..16].copy_from_slice(&v.addr().octets());
            put_u16(b, 16, AF_INET6);
        }
    }
    b[18] = n.prefix_len();
}

/// The full configuration (interface + peers + allowed IPs), replacing any
/// existing peers. `endpoints` are the resolved addresses, one per peer.
pub fn encode_config(cfg: &WgConfig, endpoints: &[Option<SocketAddr>]) -> Zeroizing<Vec<u8>> {
    let ips: usize = cfg.peers.iter().map(|p| p.allowed_ips.len()).sum();
    let mut b = Zeroizing::new(vec![
        0u8;
        IFACE_SIZE + cfg.peers.len() * PEER_SIZE + ips * ALLOWED_IP_SIZE
    ]);
    let mut flags = IFACE_HAS_PRIVATE_KEY | IFACE_REPLACE_PEERS;
    if let Some(port) = cfg.interface.listen_port {
        flags |= IFACE_HAS_LISTEN_PORT;
        put_u16(&mut b, 4, port);
    }
    put_u32(&mut b, 0, flags);
    b[6..38].copy_from_slice(cfg.interface.private_key.expose_bytes());
    put_u32(&mut b, 72, cfg.peers.len() as u32);
    let mut at = IFACE_SIZE;
    for (i, p) in cfg.peers.iter().enumerate() {
        let mut pf = PEER_HAS_PUBLIC_KEY | PEER_REPLACE_ALLOWED_IPS;
        b[at + 8..at + 40].copy_from_slice(p.public_key.as_bytes());
        if let Some(psk) = &p.preshared_key {
            pf |= PEER_HAS_PRESHARED_KEY;
            b[at + 40..at + 72].copy_from_slice(psk.expose_bytes());
        }
        if let Some(k) = p.persistent_keepalive {
            pf |= PEER_HAS_PERSISTENT_KEEPALIVE;
            put_u16(&mut b, at + 72, k);
        }
        if let Some(Some(ep)) = endpoints.get(i) {
            pf |= PEER_HAS_ENDPOINT;
            encode_sockaddr(&mut b[at + 76..at + 104], *ep);
        }
        put_u32(&mut b, at, pf);
        put_u32(&mut b, at + 128, p.allowed_ips.len() as u32);
        at += PEER_SIZE;
        for n in &p.allowed_ips {
            encode_allowed_ip(&mut b[at..at + ALLOWED_IP_SIZE], n);
            at += ALLOWED_IP_SIZE;
        }
    }
    b
}

/// Point one existing peer at a new endpoint, touching nothing else.
pub fn encode_endpoint_update(peer: &PublicKey, ep: SocketAddr) -> Vec<u8> {
    let mut b = vec![0u8; IFACE_SIZE + PEER_SIZE];
    put_u32(&mut b, 72, 1);
    let at = IFACE_SIZE;
    put_u32(&mut b, at, PEER_HAS_PUBLIC_KEY | PEER_HAS_ENDPOINT | PEER_UPDATE);
    b[at + 8..at + 40].copy_from_slice(peer.as_bytes());
    encode_sockaddr(&mut b[at + 76..at + 104], ep);
    b
}

/// Totals over all peers from a `WireGuardGetConfiguration` buffer. Never
/// returns key material.
pub fn decode_stats(b: &[u8]) -> Option<TunnelStats> {
    if b.len() < IFACE_SIZE {
        return None;
    }
    let peers = get_u32(b, 72) as usize;
    let mut s = TunnelStats {
        rx_bytes: 0,
        tx_bytes: 0,
        last_handshake: 0,
        endpoint: None,
    };
    let mut at = IFACE_SIZE;
    for _ in 0..peers {
        if b.len() < at + PEER_SIZE {
            return None;
        }
        s.tx_bytes += get_u64(b, at + 104);
        s.rx_bytes += get_u64(b, at + 112);
        let ft = get_u64(b, at + 120);
        if ft > 0 {
            let unix = (ft / 10_000_000).saturating_sub(FILETIME_UNIX_OFFSET);
            s.last_handshake = s.last_handshake.max(unix);
        }
        if s.endpoint.is_none() && get_u32(b, at) & PEER_HAS_ENDPOINT != 0 {
            s.endpoint = decode_sockaddr(&b[at + 76..at + 104]);
        }
        let ips = get_u32(b, at + 128) as usize;
        at += PEER_SIZE + ips * ALLOWED_IP_SIZE;
    }
    Some(s)
}

/// The address an allowed-IP entry at `b` describes (tests).
#[cfg(test)]
pub fn decode_allowed_ip(b: &[u8]) -> Option<IpNet> {
    let cidr = b[18];
    let ip = match get_u16(b, 16) {
        AF_INET => IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
        AF_INET6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[0..16]).ok()?)),
        _ => return None,
    };
    IpNet::new(ip, cidr).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alizy_core::config::parse;

    fn cfg() -> WgConfig {
        let text = "[Interface]\nPrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\nAddress = 10.66.0.2/32\nListenPort = 51900\n\n[Peer]\nPublicKey = 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\nPresharedKey = XDnhSwHmuXzMhW9ffSo/KQPg8f8ihQ0p0AeHPd5L6kI=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 203.0.113.5:51820\nPersistentKeepalive = 25\n";
        parse(text).unwrap().config
    }

    #[test]
    fn encode_config_layout() {
        let c = cfg();
        let ep: SocketAddr = "203.0.113.5:51820".parse().unwrap();
        let b = encode_config(&c, &[Some(ep)]);
        assert_eq!(b.len(), IFACE_SIZE + PEER_SIZE + 2 * ALLOWED_IP_SIZE);
        assert_eq!(
            get_u32(&b, 0),
            IFACE_HAS_PRIVATE_KEY | IFACE_REPLACE_PEERS | IFACE_HAS_LISTEN_PORT
        );
        assert_eq!(get_u16(&b, 4), 51900);
        assert_eq!(&b[6..38], c.interface.private_key.expose_bytes());
        assert_eq!(get_u32(&b, 72), 1, "peer count");
        let p = IFACE_SIZE;
        assert_eq!(
            get_u32(&b, p),
            PEER_HAS_PUBLIC_KEY
                | PEER_REPLACE_ALLOWED_IPS
                | PEER_HAS_PRESHARED_KEY
                | PEER_HAS_PERSISTENT_KEEPALIVE
                | PEER_HAS_ENDPOINT
        );
        assert_eq!(&b[p + 8..p + 40], c.peers[0].public_key.as_bytes());
        assert_eq!(get_u16(&b, p + 72), 25);
        assert_eq!(decode_sockaddr(&b[p + 76..p + 104]), Some(ep));
        assert_eq!(&b[p + 78..p + 80], &51820u16.to_be_bytes(), "port in network order");
        assert_eq!(get_u32(&b, p + 128), 2);
        let a = p + PEER_SIZE;
        assert_eq!(decode_allowed_ip(&b[a..]).unwrap().to_string(), "0.0.0.0/0");
        assert_eq!(
            decode_allowed_ip(&b[a + ALLOWED_IP_SIZE..]).unwrap().to_string(),
            "::/0"
        );
    }

    #[test]
    fn v6_endpoint_uses_windows_af_inet6() {
        let ep: SocketAddr = "[2001:db8::5]:51820".parse().unwrap();
        let mut b = [0u8; 28];
        encode_sockaddr(&mut b, ep);
        assert_eq!(get_u16(&b, 0), 23);
        assert_eq!(decode_sockaddr(&b), Some(ep));
    }

    #[test]
    fn stats_sum_peers_and_convert_filetime() {
        let c = cfg();
        let mut b = encode_config(&c, &[Some("203.0.113.5:51820".parse().unwrap())]).to_vec();
        let p = IFACE_SIZE;
        b[p + 104..p + 112].copy_from_slice(&1000u64.to_le_bytes());
        b[p + 112..p + 120].copy_from_slice(&2000u64.to_le_bytes());
        // 2026-01-01T00:00:00Z as FILETIME.
        let ft = (1_767_225_600u64 + FILETIME_UNIX_OFFSET) * 10_000_000;
        b[p + 120..p + 128].copy_from_slice(&ft.to_le_bytes());
        let s = decode_stats(&b).unwrap();
        assert_eq!((s.tx_bytes, s.rx_bytes), (1000, 2000));
        assert_eq!(s.last_handshake, 1_767_225_600);
        assert_eq!(s.endpoint, Some("203.0.113.5:51820".parse().unwrap()));
        assert!(decode_stats(&b[..IFACE_SIZE + 10]).is_none(), "truncated buffer");
    }

    #[test]
    fn endpoint_update_touches_only_the_endpoint() {
        let c = cfg();
        let ep: SocketAddr = "198.51.100.1:51820".parse().unwrap();
        let b = encode_endpoint_update(&c.peers[0].public_key, ep);
        assert_eq!(get_u32(&b, 0), 0, "no interface changes");
        assert_eq!(
            get_u32(&b, IFACE_SIZE),
            PEER_HAS_PUBLIC_KEY | PEER_HAS_ENDPOINT | PEER_UPDATE
        );
        assert_eq!(get_u32(&b, IFACE_SIZE + 128), 0, "allowed IPs untouched");
    }
}
