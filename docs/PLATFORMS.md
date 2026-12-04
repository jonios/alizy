# Platform Status

| Feature | Linux | Windows | macOS |
|---|---|---|---|
| Tunnel | **implemented** (kernel WireGuard, `wg setconf` via stdin) | **implemented** (WireGuardNT, `wireguard.dll`) | not implemented |
| SSH tunnel | **implemented** (OpenSSH + badvpn-tun2socks) | **implemented** (bundled Win32-OpenSSH + tun2socks/Wintun) | not implemented |
| Kill switch | **implemented** (nftables `inet alizy`) | **implemented** (WFP provider + sublayer, persistent filters) | not implemented |
| Kill switch for VMs / containers / hotspot | **implemented** (forward chain) | **implemented** (IP-forward layers; WSL2 mirrored mode and Hyper-V external switches: see below) | not implemented |
| IPv4/IPv6 blocking | **implemented** | **implemented** | not implemented |
| DNS protection | **implemented** (resolved / resolvconf / file) | **implemented** (per-interface DNS + WFP port-53/853 block) | not implemented |
| Split tunnel: IP + domain | **implemented** (policy routing) | **implemented** (bypass routes via the physical uplink) | not implemented |
| Split tunnel: per-app | not implemented | not implemented | not implemented |
| Proxy mode | **implemented** (`SO_MARK`) | **implemented** (`IP_UNICAST_IF` bound to the tunnel) | not implemented |
| LAN sharing | **implemented** | **implemented** (+ scoped Defender inbound rules) | not implemented |
| GUI, profiles, tray | **implemented** | **implemented** | builds; "service unavailable" without a daemon |

`alizyd` compiles on other targets to a binary that exits with *"this platform is
not implemented yet"*. No fake adapters are shipped.

## Windows

Design: [superpowers/specs/2026-12-04-windows-support-design.md](superpowers/specs/2026-12-04-windows-support-design.md).

* **Service.** `alizyd.exe` runs as the `alizyd` Windows service (LocalSystem,
  automatic start, depends on BFE, restarts on failure). The GUI talks to it over
  `\\.\pipe\alizyd`, whose DACL admits SYSTEM, Administrators and the local group
  **Alizy Users**; the installer adds the person signed in at the console. A new
  membership applies after signing out and back in, and the app says so.
* **Tunnel.** WireGuardNT through `wireguard.dll` (WireGuard LLC, signed driver),
  loaded only from the install folder. SSH uses the bundled Win32-OpenSSH (Windows
  10 ships 8.1, too old for the one-shot password helper) under a restricted token,
  and tun2socks over Wintun.
* **Kill switch.** One WFP provider and sublayer with fixed GUIDs; every apply is a
  single transaction (no window without rules; errors keep the previous set). The
  filter list is planned in `alizy_core::wfp` from the same `FirewallPlan` that renders
  the Linux nftables table, with a weight table that mirrors the nft rule order.
  While the kill switch is on the filters are persistent (they survive a crash or a
  reboot) and a minimal boot-time set is added where Windows allows it.
* **Routing.** No policy routing on Windows: the tunnel gets the two half-default
  routes; endpoints and split-bypass ranges get more specific routes via the current
  physical uplink, re-pointed when the network changes. Owned routes are recorded in
  `%ProgramData%\Alizy\routes.json` and removed after a crash.
* **Upgrades and uninstall.** Upgrading stops the service while files are replaced
  (filters stay) and starts the new one. Uninstalling removes the service, every WFP
  filter, route and Defender rule. `alizyd --remove-firewall` (as Administrator) does
  the same by hand.

Not covered or not yet validated on real hardware (tracked in
[REAL_SYSTEM_VALIDATION.md](REAL_SYSTEM_VALIDATION.md#windows-checklist)):

* WSL2 in *mirrored* networking mode and Hyper-V *external* switches bypass the host's
  IP-forward layers; the default WSL2 NAT mode and Mobile Hotspot (ICS) are covered.
* Per-application split tunnelling (not offered).
* Windows 10 before 2004 (build 19041) and ARM64 are not supported.

## macOS plan

* Tunnel: **WireGuardKit** inside a **Network Extension Packet Tunnel Provider**
  (system extension, signed with the `com.apple.developer.networking.networkextension`
  entitlement `packet-tunnel-provider`), containing app talks via
  `NETunnelProviderManager`.
* Kill switch: `includeAllNetworks` / `enforceRoutes` on the tunnel
  configuration; IPv4/IPv6 control and bypass via `NEPacketTunnelNetworkSettings`
  `includedRoutes` / `excludedRoutes`, updated dynamically with
  `setTunnelNetworkSettings`.
* DNS: `NEDNSSettings` with `matchDomains = [""]`.
* Per-app VPN is an MDM-managed capability; it will not be advertised for
  consumer installs. No `pf` or routing-table hacks.
* Packaging: notarised DMG; Developer ID + system-extension approval flow.
