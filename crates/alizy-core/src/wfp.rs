//! Windows Filtering Platform rule planning for the kill switch, IPv4/IPv6
//! controls, DNS leak protection, split bypass and the proxy guard.
//!
//! Pure: [`filters`] turns the same [`FirewallPlan`] that renders the Linux
//! nftables table into a list of WFP filters for one Alizy sublayer.
//! `alizyd::windows::wfp` installs them in a single WFP transaction.
//!
//! WFP arbitration inside one sublayer: the matching filter with the highest
//! weight decides; no match permits. The weights below mirror the rule order
//! of `FirewallPlan::render` (loopback, endpoints, DHCP/NDP, family block,
//! DNS leak, tunnel, LAN, kill switch). [`decide`] simulates the arbitration
//! so the behaviour is tested without Windows.

use crate::firewall::{lan_nets, FirewallPlan, TunnelRules};
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};

/// `ssh.exe` of the Windows OpenSSH client (lower-cased, as WFP app IDs
/// compare); used when [`TunnelRules::ssh_client_ids`] is empty.
pub const OPENSSH_EXE: &str = r"c:\windows\system32\openssh\ssh.exe";

/// The OpenSSH executables allowed to reach the server; the first is ssh.
fn ssh_clients(t: &TunnelRules) -> Vec<String> {
    if t.ssh_client_ids.is_empty() {
        vec![OPENSSH_EXE.to_string()]
    } else {
        t.ssh_client_ids.iter().map(|s| s.to_ascii_lowercase()).collect()
    }
}

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    /// ALE outbound connect / first outbound UDP packet.
    ConnectV4,
    ConnectV6,
    /// ALE inbound accept.
    AcceptV4,
    AcceptV6,
    /// IP forwarding (Mobile Hotspot/ICS, WSL2 and Hyper-V NAT).
    ForwardV4,
    ForwardV6,
    /// ALE listen (who may own a local port).
    ListenV4,
    ListenV6,
}

impl Layer {
    pub fn is_v6(self) -> bool {
        matches!(
            self,
            Self::ConnectV6 | Self::AcceptV6 | Self::ForwardV6 | Self::ListenV6
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    Loopback,
    /// The Alizy tunnel interface (resolved to its LUID when applied; a filter
    /// with this condition is skipped while no tunnel interface exists).
    TunnelIface,
    NotTunnelIface,
    RemoteNet(IpNet),
    RemoteRange(IpAddr, IpAddr),
    RemotePort(u16),
    LocalPort(u16),
    Proto(u8),
    IcmpType(u8),
    /// Lower-cased full path of the executable.
    AppId(String),
    /// The socket belongs to LocalSystem (the service, its children, kernel sockets).
    UserSystem,
    /// The local address is the tunnel interface's address.
    LocalAddrIsTunnel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub name: &'static str,
    pub layer: Layer,
    pub action: Action,
    pub weight: u8,
    pub conds: Vec<Cond>,
}

// Weight table (higher wins). Changing it changes behaviour: update the tests.
pub const W_SOCKS_PERMIT: u8 = 15;
pub const W_SOCKS_BLOCK: u8 = 14;
pub const W_LOOPBACK: u8 = 13;
pub const W_PROXY_GUARD: u8 = 12;
pub const W_ENDPOINT: u8 = 11;
pub const W_LINK: u8 = 10;
pub const W_FAMILY: u8 = 9;
pub const W_DNS: u8 = 8;
pub const W_SSH_UDP: u8 = 7;
pub const W_TUNNEL: u8 = 6;
pub const W_ALLOW: u8 = 5;
pub const W_KILL: u8 = 0;

const CONNECT: [Layer; 2] = [Layer::ConnectV4, Layer::ConnectV6];

fn fam(v6: bool) -> [Layer; 4] {
    if v6 {
        [Layer::ConnectV6, Layer::AcceptV6, Layer::ForwardV6, Layer::ListenV6]
    } else {
        [Layer::ConnectV4, Layer::AcceptV4, Layer::ForwardV4, Layer::ListenV4]
    }
}

/// Connect, accept and forward layers of one family (not listen).
fn traffic(v6: bool) -> [Layer; 3] {
    let [c, a, f, _] = fam(v6);
    [c, a, f]
}

fn f(name: &'static str, layer: Layer, action: Action, weight: u8, conds: Vec<Cond>) -> Filter {
    Filter {
        name,
        layer,
        action,
        weight,
        conds,
    }
}

fn matches_family(net: &IpNet, layer: Layer) -> bool {
    matches!(net, IpNet::V6(_)) == layer.is_v6()
}

/// The WFP filters for `plan`. Empty when the plan needs no rules.
pub fn filters(plan: &FirewallPlan) -> Vec<Filter> {
    let mut out = Vec::new();
    if !plan.needs_table() {
        return out;
    }
    let t = plan.tunnel.as_ref();
    socks_rules(t, &mut out);
    for v6 in [false, true] {
        for l in fam(v6) {
            out.push(f("loopback", l, Action::Permit, W_LOOPBACK, vec![Cond::Loopback]));
        }
    }
    if plan.proxy_guard.is_some() {
        for l in [Layer::ConnectV4, Layer::ConnectV6] {
            out.push(f(
                "proxy-guard",
                l,
                Action::Block,
                W_PROXY_GUARD,
                vec![Cond::LocalAddrIsTunnel, Cond::NotTunnelIface],
            ));
        }
    }
    if let Some(t) = t {
        endpoint_rules(t, &mut out);
    }
    link_rules(&mut out);
    for (v6, enabled) in [(false, plan.ipv4_enabled), (true, plan.ipv6_enabled)] {
        if !enabled {
            // Traffic layers only: refusing listen() would break dual-stack
            // servers binding [::] (Linux drops packets, never binds).
            for l in traffic(v6) {
                out.push(f("family-disabled", l, Action::Block, W_FAMILY, vec![]));
            }
        }
    }
    if let Some(t) = t {
        if plan.dns_leak_protection {
            for l in CONNECT {
                for proto in [PROTO_UDP, PROTO_TCP] {
                    for port in [53, 853] {
                        out.push(f(
                            "dns-leak",
                            l,
                            Action::Block,
                            W_DNS,
                            vec![Cond::NotTunnelIface, Cond::Proto(proto), Cond::RemotePort(port)],
                        ));
                    }
                }
            }
        }
        if t.block_udp {
            for l in [Layer::ConnectV4, Layer::ConnectV6, Layer::ForwardV4, Layer::ForwardV6] {
                out.push(f(
                    "ssh-udp",
                    l,
                    Action::Block,
                    W_SSH_UDP,
                    vec![Cond::TunnelIface, Cond::Proto(PROTO_UDP)],
                ));
            }
        }
        for v6 in [false, true] {
            for l in traffic(v6) {
                out.push(f("tunnel", l, Action::Permit, W_TUNNEL, vec![Cond::TunnelIface]));
            }
        }
    }
    if plan.kill_switch {
        allow_rules(plan, &mut out);
        for v6 in [false, true] {
            for l in traffic(v6) {
                out.push(f("kill-switch", l, Action::Block, W_KILL, vec![]));
            }
        }
    }
    out
}

/// ssh's SOCKS port on loopback is an open proxy out of the machine: only
/// tun2socks and the service may connect to it, and only ssh may listen on it.
fn socks_rules(t: Option<&TunnelRules>, out: &mut Vec<Filter>) {
    let Some((t, port)) = t.and_then(|t| t.socks_port.map(|p| (t, p))) else {
        return;
    };
    if t.ssh_app_ids.is_empty() {
        return;
    }
    for l in [Layer::ConnectV4, Layer::ConnectV6] {
        for app in &t.ssh_app_ids {
            out.push(f(
                "socks-client",
                l,
                Action::Permit,
                W_SOCKS_PERMIT,
                vec![
                    Cond::Loopback,
                    Cond::Proto(PROTO_TCP),
                    Cond::RemotePort(port),
                    Cond::AppId(app.to_ascii_lowercase()),
                ],
            ));
        }
        out.push(f(
            "socks-client",
            l,
            Action::Block,
            W_SOCKS_BLOCK,
            vec![Cond::Loopback, Cond::Proto(PROTO_TCP), Cond::RemotePort(port)],
        ));
    }
    let ssh = ssh_clients(t).remove(0);
    for l in [Layer::ListenV4, Layer::ListenV6] {
        out.push(f(
            "socks-listener",
            l,
            Action::Permit,
            W_SOCKS_PERMIT,
            vec![Cond::LocalPort(port), Cond::AppId(ssh.clone())],
        ));
        out.push(f(
            "socks-listener",
            l,
            Action::Block,
            W_SOCKS_BLOCK,
            vec![Cond::LocalPort(port)],
        ));
    }
}

fn host(ip: IpAddr) -> IpNet {
    IpNet::from(ip)
}

fn connect_layer(ep: &SocketAddr) -> Layer {
    if ep.is_ipv4() {
        Layer::ConnectV4
    } else {
        Layer::ConnectV6
    }
}

/// WireGuard's UDP (sent by the WireGuardNT kernel driver, i.e. LocalSystem)
/// and ssh's TCP to its server leave outside the tunnel.
fn endpoint_rules(t: &TunnelRules, out: &mut Vec<Filter>) {
    for ep in &t.endpoints {
        out.push(f(
            "wg-endpoint",
            connect_layer(ep),
            Action::Permit,
            W_ENDPOINT,
            vec![
                Cond::Proto(PROTO_UDP),
                Cond::RemoteNet(host(ep.ip())),
                Cond::RemotePort(ep.port()),
                Cond::UserSystem,
            ],
        ));
    }
    for ep in &t.tcp_endpoints {
        for app in ssh_clients(t) {
            out.push(f(
                "ssh-server",
                connect_layer(ep),
                Action::Permit,
                W_ENDPOINT,
                vec![
                    Cond::Proto(PROTO_TCP),
                    Cond::RemoteNet(host(ep.ip())),
                    Cond::RemotePort(ep.port()),
                    Cond::AppId(app),
                    Cond::UserSystem,
                ],
            ));
        }
    }
}

/// DHCP and IPv6 neighbour discovery keep the physical link alive.
fn link_rules(out: &mut Vec<Filter>) {
    for net in lan_nets(false) {
        out.push(f(
            "dhcp",
            Layer::ConnectV4,
            Action::Permit,
            W_LINK,
            vec![
                Cond::Proto(PROTO_UDP),
                Cond::LocalPort(68),
                Cond::RemotePort(67),
                Cond::RemoteNet(net),
            ],
        ));
    }
    out.push(f(
        "dhcp",
        Layer::AcceptV4,
        Action::Permit,
        W_LINK,
        vec![Cond::Proto(PROTO_UDP), Cond::LocalPort(68), Cond::RemotePort(67)],
    ));
    for net in ["ff02::1:2/128", "fe80::/10"] {
        out.push(f(
            "dhcpv6",
            Layer::ConnectV6,
            Action::Permit,
            W_LINK,
            vec![
                Cond::Proto(PROTO_UDP),
                Cond::LocalPort(546),
                Cond::RemotePort(547),
                Cond::RemoteNet(net.parse().expect("static net")),
            ],
        ));
    }
    out.push(f(
        "dhcpv6",
        Layer::AcceptV6,
        Action::Permit,
        W_LINK,
        vec![Cond::Proto(PROTO_UDP), Cond::LocalPort(546), Cond::RemotePort(547)],
    ));
    // Router solicitation, neighbour solicitation/advertisement, MLDv2 report.
    for ty in [133, 135, 136, 143] {
        out.push(f(
            "ndp",
            Layer::ConnectV6,
            Action::Permit,
            W_LINK,
            vec![Cond::Proto(PROTO_ICMPV6), Cond::IcmpType(ty)],
        ));
    }
    // Router advertisement, neighbour solicitation/advertisement, redirect.
    for ty in [134, 135, 136, 137] {
        out.push(f(
            "ndp",
            Layer::AcceptV6,
            Action::Permit,
            W_LINK,
            vec![Cond::Proto(PROTO_ICMPV6), Cond::IcmpType(ty)],
        ));
    }
}

/// Exceptions to the kill switch: LAN proxy replies, split bypass, LAN.
fn allow_rules(plan: &FirewallPlan, out: &mut Vec<Filter>) {
    let mut ports: Vec<(u16, u8)> = Vec::new();
    if let Some(p) = plan.lan_proxy_port {
        ports.push((p, PROTO_TCP));
    }
    if let Some(p) = plan.lan_socks_port {
        ports.push((p, PROTO_TCP));
        ports.push((p, PROTO_UDP));
    }
    for v6 in [false, true] {
        let nets = lan_nets(v6);
        for &(port, proto) in &ports {
            for l in [traffic(v6)[0], traffic(v6)[1]] {
                for net in &nets {
                    out.push(f(
                        "lan-proxy",
                        l,
                        Action::Permit,
                        W_ALLOW,
                        vec![Cond::Proto(proto), Cond::LocalPort(port), Cond::RemoteNet(*net)],
                    ));
                }
            }
        }
        if plan.allow_lan {
            for l in traffic(v6) {
                for net in &nets {
                    out.push(f("lan", l, Action::Permit, W_ALLOW, vec![Cond::RemoteNet(*net)]));
                }
            }
        }
    }
    if !plan.direct.is_empty() && (plan.kill_switch || plan.tunnel.is_some()) {
        let ranges = plan
            .direct
            .v4
            .iter()
            .map(|(a, b)| (IpAddr::V4(*a), IpAddr::V4(*b)))
            .chain(plan.direct.v6.iter().map(|(a, b)| (IpAddr::V6(*a), IpAddr::V6(*b))));
        for (a, b) in ranges {
            for l in traffic(a.is_ipv6()) {
                out.push(f(
                    "split-direct",
                    l,
                    Action::Permit,
                    W_ALLOW,
                    vec![Cond::RemoteRange(a, b)],
                ));
            }
        }
    }
}

/// Minimal block applied by the boot-time filters (before BFE and the
/// service start): everything except loopback and DHCP.
pub fn boot_filters() -> Vec<Filter> {
    let mut out = Vec::new();
    for v6 in [false, true] {
        for l in traffic(v6) {
            out.push(f("boot-loopback", l, Action::Permit, W_LOOPBACK, vec![Cond::Loopback]));
            out.push(f("boot-block", l, Action::Block, W_KILL, vec![]));
        }
    }
    let mut link = Vec::new();
    link_rules(&mut link);
    out.extend(link);
    out
}

/// One connection attempt or packet, as WFP would classify it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub layer: Layer,
    pub loopback: bool,
    pub tunnel: bool,
    pub remote: SocketAddr,
    pub local_port: u16,
    pub proto: u8,
    pub icmp_type: Option<u8>,
    pub app: Option<String>,
    pub system: bool,
    pub local_is_tunnel: bool,
}

fn cond_matches(c: &Cond, p: &Packet) -> bool {
    let ip = p.remote.ip();
    match c {
        Cond::Loopback => p.loopback,
        Cond::TunnelIface => p.tunnel,
        Cond::NotTunnelIface => !p.tunnel,
        Cond::RemoteNet(n) => n.contains(&ip),
        Cond::RemoteRange(a, b) => match (a, b, ip) {
            (IpAddr::V4(a), IpAddr::V4(b), IpAddr::V4(x)) => *a <= x && x <= *b,
            (IpAddr::V6(a), IpAddr::V6(b), IpAddr::V6(x)) => *a <= x && x <= *b,
            _ => false,
        },
        Cond::RemotePort(port) => p.remote.port() == *port,
        Cond::LocalPort(port) => p.local_port == *port,
        Cond::Proto(proto) => p.proto == *proto,
        Cond::IcmpType(t) => p.icmp_type == Some(*t),
        Cond::AppId(a) => p.app.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(a)),
        Cond::UserSystem => p.system,
        Cond::LocalAddrIsTunnel => p.local_is_tunnel,
    }
}

/// WFP arbitration within one sublayer: the highest-weight matching filter
/// decides (a block wins a tie); no match permits.
pub fn decide(filters: &[Filter], p: &Packet) -> Action {
    filters
        .iter()
        .filter(|f| f.layer == p.layer && matches_family_conds(f) && f.conds.iter().all(|c| cond_matches(c, p)))
        .max_by_key(|f| (f.weight, f.action == Action::Block))
        .map(|f| f.action)
        .unwrap_or(Action::Permit)
}

fn matches_family_conds(f: &Filter) -> bool {
    f.conds.iter().all(|c| match c {
        Cond::RemoteNet(n) => matches_family(n, f.layer),
        Cond::RemoteRange(a, _) => a.is_ipv6() == f.layer.is_v6(),
        _ => true,
    })
}

/// Every address-family condition in `filters` matches its layer's family.
pub fn families_consistent(filters: &[Filter]) -> bool {
    filters.iter().all(matches_family_conds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::NetworkPolicy;
    use crate::split::DirectSets;
    use std::net::Ipv4Addr;

    const TUN2SOCKS: &str = r"c:\program files\alizy\tun2socks.exe";
    const ALIZYD: &str = r"c:\program files\alizy\alizyd.exe";

    fn policy(kill_switch: bool) -> NetworkPolicy {
        NetworkPolicy {
            kill_switch,
            allow_lan: false,
            ..NetworkPolicy::default()
        }
    }

    fn wg_rules() -> TunnelRules {
        TunnelRules {
            iface: "Alizy".into(),
            endpoints: vec!["203.0.113.5:51820".parse().unwrap()],
            ..TunnelRules::default()
        }
    }

    fn ssh_rules() -> TunnelRules {
        TunnelRules {
            iface: "Alizy".into(),
            tcp_endpoints: vec!["198.51.100.9:22".parse().unwrap()],
            socks_port: Some(41000),
            block_udp: true,
            ssh_app_ids: vec![TUN2SOCKS.into(), ALIZYD.into()],
            ..TunnelRules::default()
        }
    }

    fn pkt(layer: Layer, remote: &str, proto: u8) -> Packet {
        Packet {
            layer,
            loopback: false,
            tunnel: false,
            remote: remote.parse().unwrap(),
            local_port: 50000,
            proto,
            icmp_type: None,
            app: Some(r"c:\program files\browser\browser.exe".into()),
            system: false,
            local_is_tunnel: false,
        }
    }

    fn via_tunnel(mut p: Packet) -> Packet {
        p.tunnel = true;
        p
    }

    fn plan(kill_switch: bool, t: TunnelRules) -> FirewallPlan {
        FirewallPlan::new(&policy(kill_switch), Some(t))
    }

    #[test]
    fn kill_switch_blocks_physical() {
        let fs = filters(&plan(true, wg_rules()));
        let p = pkt(Layer::ConnectV4, "1.1.1.1:443", PROTO_TCP);
        assert_eq!(decide(&fs, &p), Action::Block);
        assert_eq!(decide(&fs, &via_tunnel(p)), Action::Permit);
        // Inbound from the internet is blocked as well (Linux rejects the replies).
        assert_eq!(
            decide(&fs, &pkt(Layer::AcceptV4, "1.1.1.1:443", PROTO_TCP)),
            Action::Block
        );
    }

    #[test]
    fn no_kill_switch_permits_physical() {
        let fs = filters(&plan(false, wg_rules()));
        assert_eq!(
            decide(&fs, &pkt(Layer::ConnectV4, "1.1.1.1:443", PROTO_TCP)),
            Action::Permit
        );
    }

    #[test]
    fn wg_endpoint_only_for_system() {
        let fs = filters(&plan(true, wg_rules()));
        let mut p = pkt(Layer::ConnectV4, "203.0.113.5:51820", PROTO_UDP);
        p.system = true;
        p.app = None;
        assert_eq!(decide(&fs, &p), Action::Permit);
        p.system = false;
        assert_eq!(decide(&fs, &p), Action::Block);
    }

    #[test]
    fn ssh_server_only_for_ssh_exe() {
        let fs = filters(&plan(true, ssh_rules()));
        let mut p = pkt(Layer::ConnectV4, "198.51.100.9:22", PROTO_TCP);
        p.system = true;
        p.app = Some(OPENSSH_EXE.into());
        assert_eq!(decide(&fs, &p), Action::Permit);
        p.app = Some(r"c:\tools\curl.exe".into());
        assert_eq!(decide(&fs, &p), Action::Block);
    }

    #[test]
    fn bundled_ssh_and_keyscan_reach_the_server() {
        const SSH: &str = r"c:\program files\alizy\openssh\ssh.exe";
        const KEYSCAN: &str = r"c:\program files\alizy\openssh\ssh-keyscan.exe";
        let mut t = ssh_rules();
        t.ssh_client_ids = vec![SSH.into(), KEYSCAN.into()];
        let fs = filters(&plan(true, t));
        let mut p = pkt(Layer::ConnectV4, "198.51.100.9:22", PROTO_TCP);
        p.system = true;
        for app in [SSH, KEYSCAN] {
            p.app = Some(app.into());
            assert_eq!(decide(&fs, &p), Action::Permit, "{app}");
        }
        p.app = Some(OPENSSH_EXE.into());
        assert_eq!(decide(&fs, &p), Action::Block, "the system ssh is not the bundled one");
        let mut listen = pkt(Layer::ListenV4, "0.0.0.0:0", PROTO_TCP);
        listen.local_port = 41000;
        listen.app = Some(SSH.into());
        assert_eq!(decide(&fs, &listen), Action::Permit);
        listen.app = Some(KEYSCAN.into());
        assert_eq!(
            decide(&fs, &listen),
            Action::Block,
            "only ssh listens on the SOCKS port"
        );
    }

    #[test]
    fn socks_port_only_for_tun2socks() {
        let fs = filters(&plan(true, ssh_rules()));
        let mut p = pkt(Layer::ConnectV4, "127.0.0.1:41000", PROTO_TCP);
        p.loopback = true;
        assert_eq!(
            decide(&fs, &p),
            Action::Block,
            "a browser must not use ssh's open proxy"
        );
        p.app = Some(TUN2SOCKS.to_uppercase());
        assert_eq!(decide(&fs, &p), Action::Permit);
        let mut other = pkt(Layer::ConnectV4, "127.0.0.1:8080", PROTO_TCP);
        other.loopback = true;
        assert_eq!(decide(&fs, &other), Action::Permit);
        // Only ssh may listen on the port.
        let mut listen = pkt(Layer::ListenV4, "0.0.0.0:0", PROTO_TCP);
        listen.local_port = 41000;
        assert_eq!(decide(&fs, &listen), Action::Block);
        listen.app = Some(OPENSSH_EXE.into());
        assert_eq!(decide(&fs, &listen), Action::Permit);
    }

    #[test]
    fn dns_leak_blocked() {
        let fs = filters(&plan(false, wg_rules()));
        let p = pkt(Layer::ConnectV4, "8.8.8.8:53", PROTO_UDP);
        assert_eq!(decide(&fs, &p), Action::Block);
        assert_eq!(decide(&fs, &via_tunnel(p)), Action::Permit);
        assert_eq!(
            decide(&fs, &pkt(Layer::ConnectV4, "8.8.8.8:853", PROTO_TCP)),
            Action::Block
        );
        let off = FirewallPlan::new(
            &NetworkPolicy {
                kill_switch: false,
                dns_leak_protection: false,
                ..NetworkPolicy::default()
            },
            Some(wg_rules()),
        );
        assert_eq!(
            decide(&filters(&off), &pkt(Layer::ConnectV4, "8.8.8.8:53", PROTO_UDP)),
            Action::Permit
        );
    }

    #[test]
    fn ssh_server_on_port_53_beats_dns_block() {
        let mut t = ssh_rules();
        t.tcp_endpoints = vec!["198.51.100.9:53".parse().unwrap()];
        let fs = filters(&plan(true, t));
        let mut p = pkt(Layer::ConnectV4, "198.51.100.9:53", PROTO_TCP);
        p.system = true;
        p.app = Some(OPENSSH_EXE.into());
        assert_eq!(decide(&fs, &p), Action::Permit);
    }

    #[test]
    fn ipv6_disabled_blocks_even_tunnel() {
        let pol = NetworkPolicy {
            ipv6_enabled: false,
            ..policy(true)
        };
        let fs = filters(&FirewallPlan::new(&pol, Some(wg_rules())));
        let p = via_tunnel(pkt(Layer::ConnectV6, "[2001:db8::1]:443", PROTO_TCP));
        assert_eq!(decide(&fs, &p), Action::Block);
        let fwd = via_tunnel(pkt(Layer::ForwardV6, "[2001:db8::1]:443", PROTO_TCP));
        assert_eq!(decide(&fs, &fwd), Action::Block);
    }

    #[test]
    fn disabled_family_never_refuses_a_listen() {
        let pol = NetworkPolicy {
            ipv6_enabled: false,
            ..policy(true)
        };
        let fs = filters(&FirewallPlan::new(&pol, Some(wg_rules())));
        let mut listen = pkt(Layer::ListenV6, "[::]:0", PROTO_TCP);
        listen.local_port = 8080;
        assert_eq!(
            decide(&fs, &listen),
            Action::Permit,
            "dual-stack servers bind [::]; Linux only drops packets"
        );
    }

    #[test]
    fn direct_range_bypasses_kill_switch() {
        let direct = DirectSets {
            v4: vec![(Ipv4Addr::new(198, 51, 100, 0), Ipv4Addr::new(198, 51, 100, 255))],
            v6: vec![],
        };
        let fs = filters(&FirewallPlan::with_split(&policy(true), Some(wg_rules()), direct));
        assert_eq!(
            decide(&fs, &pkt(Layer::ConnectV4, "198.51.100.7:443", PROTO_TCP)),
            Action::Permit
        );
        assert_eq!(
            decide(&fs, &pkt(Layer::ConnectV4, "198.51.101.1:443", PROTO_TCP)),
            Action::Block
        );
    }

    #[test]
    fn forward_layer_follows_kill_switch() {
        let fs = filters(&plan(true, wg_rules()));
        let p = pkt(Layer::ForwardV4, "1.1.1.1:443", PROTO_TCP);
        assert_eq!(decide(&fs, &p), Action::Block);
        assert_eq!(decide(&fs, &via_tunnel(p.clone())), Action::Permit);
        assert_eq!(
            decide(&filters(&plan(false, wg_rules())), &p),
            Action::Permit,
            "no kill switch: forwarding untouched"
        );
        let lan_pol = NetworkPolicy {
            allow_lan: true,
            ..policy(true)
        };
        let lan = filters(&FirewallPlan::new(&lan_pol, Some(wg_rules())));
        assert_eq!(
            decide(&lan, &pkt(Layer::ForwardV4, "192.168.1.5:445", PROTO_TCP)),
            Action::Permit
        );
    }

    #[test]
    fn ssh_udp_blocked_on_tunnel() {
        let fs = filters(&plan(true, ssh_rules()));
        assert_eq!(
            decide(&fs, &via_tunnel(pkt(Layer::ConnectV4, "1.1.1.1:443", PROTO_UDP))),
            Action::Block
        );
        assert_eq!(
            decide(&fs, &via_tunnel(pkt(Layer::ForwardV4, "1.1.1.1:443", PROTO_UDP))),
            Action::Block
        );
        assert_eq!(
            decide(&fs, &via_tunnel(pkt(Layer::ConnectV4, "1.1.1.1:443", PROTO_TCP))),
            Action::Permit
        );
    }

    #[test]
    fn proxy_guard_blocks_tunnel_source_off_tunnel() {
        let fs =
            filters(&FirewallPlan::new(&NetworkPolicy::default(), Some(wg_rules())).with_proxy_guard(Some("Alizy")));
        let mut p = pkt(Layer::ConnectV4, "1.1.1.1:443", PROTO_TCP);
        p.local_is_tunnel = true;
        assert_eq!(decide(&fs, &p), Action::Block);
        assert_eq!(decide(&fs, &via_tunnel(p)), Action::Permit);
    }

    #[test]
    fn lan_proxy_reply_passes() {
        let fs = filters(&plan(true, wg_rules()).with_lan_proxy(Some(8080)));
        let mut p = pkt(Layer::AcceptV4, "192.168.1.20:51234", PROTO_TCP);
        p.local_port = 8080;
        assert_eq!(decide(&fs, &p), Action::Permit);
        p.local_port = 8081;
        assert_eq!(decide(&fs, &p), Action::Block);
    }

    #[test]
    fn dhcp_and_loopback_pass_the_kill_switch() {
        let fs = filters(&plan(true, wg_rules()));
        let mut dhcp = pkt(Layer::ConnectV4, "255.255.255.255:67", PROTO_UDP);
        dhcp.local_port = 68;
        assert_eq!(decide(&fs, &dhcp), Action::Permit);
        let mut lo = pkt(Layer::ConnectV4, "127.0.0.1:631", PROTO_TCP);
        lo.loopback = true;
        assert_eq!(decide(&fs, &lo), Action::Permit);
    }

    #[test]
    fn no_rules_without_need() {
        let pol = NetworkPolicy {
            kill_switch: false,
            dns_leak_protection: false,
            ..NetworkPolicy::default()
        };
        assert!(filters(&FirewallPlan::new(&pol, None)).is_empty());
    }

    #[test]
    fn every_filter_matches_its_family() {
        let direct = DirectSets {
            v4: vec![(Ipv4Addr::new(10, 1, 0, 0), Ipv4Addr::new(10, 1, 255, 255))],
            v6: vec![("2001:db8::".parse().unwrap(), "2001:db8::ffff".parse().unwrap())],
        };
        let pol = NetworkPolicy {
            allow_lan: true,
            ..policy(true)
        };
        let p = FirewallPlan::with_split(&pol, Some(ssh_rules()), direct)
            .with_lan_proxy(Some(8080))
            .with_lan_socks(Some(1080));
        assert!(families_consistent(&filters(&p)));
        assert!(families_consistent(&boot_filters()));
    }

    #[test]
    fn boot_filters_block_but_keep_loopback() {
        let fs = boot_filters();
        assert_eq!(
            decide(&fs, &pkt(Layer::ConnectV4, "1.1.1.1:443", PROTO_TCP)),
            Action::Block
        );
        let mut lo = pkt(Layer::ConnectV6, "[::1]:80", PROTO_TCP);
        lo.loopback = true;
        assert_eq!(decide(&fs, &lo), Action::Permit);
    }

    #[test]
    fn linux_tag_unchanged() {
        let json = serde_json::to_string(&wg_rules()).unwrap();
        assert!(!json.contains("ssh_app_ids"), "{json}");
    }
}
