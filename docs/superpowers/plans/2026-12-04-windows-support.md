# Windows Support Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Alizy a full Windows VPN client (WireGuard + SSH, WFP kill switch, DNS, split, proxy mode, LAN sharing) that compiles for `x86_64-pc-windows-msvc`, is built and smoke-tested on a Windows CI runner, and ships as an NSIS installer.

**Architecture:** Shared engine, state machine and policy stay in `alizy-core`/`alizyd`. A new `alizyd::windows` module implements the existing `PlatformAdapter`/`Backend`/`WgOps`/`SshOps` seams. Pure Windows planners (WFP filter list, structured routes) live in `alizy-core` and are unit-tested on Linux. The GUI talks to the service over a named pipe.

**Tech Stack:** Rust 1.100, `windows` crate (Win32: WFP, IP Helper, Security, Services, Threading, NetworkManagement), `windows-service`, `libloading` (WireGuardNT), Tauri 2 NSIS bundler, GitHub Actions `windows-2022`, `cargo-xwin` for local cross-checks.

**Spec:** `docs/superpowers/specs/2026-12-04-windows-support-design.md`

## Global Constraints

- Target: `x86_64-pc-windows-msvc`; minimum Windows 10 build 19041 (2004). x86_64 only.
- Never fail open: every apply error leaves the previous (blocking) WFP state in place.
- No fake adapters: `platform::capabilities(Windows)` is flipped to true only in the last task.
- Linux behaviour and Linux firewall plan tags must not change (new serde fields are `skip_serializing_if` empty).
- Fixed GUIDs (never regenerate): provider `{6b1e6f4a-3c1d-4f0b-9a8e-2a7c1d5e0a01}`, sublayer `{6b1e6f4a-3c1d-4f0b-9a8e-2a7c1d5e0a02}`, WireGuardNT tunnel-type `"Alizy"`, adapter GUID `{6b1e6f4a-3c1d-4f0b-9a8e-2a7c1d5e0a03}`.
- Service name `alizyd`; pipe `\\.\pipe\alizyd`; group `Alizy Users`; state dir `%ProgramData%\Alizy`; engine iface name on Windows `Alizy`.
- Bundled binaries load only from the install directory (`LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`).
- Every new UI string gets an entry in `src/i18n/fa.ts` (`scripts/check-i18n.mjs` enforces it).
- No AI co-author trailers in commits.
- After every task: `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` on Linux still pass, and (from Task 1 on) `cargo xwin clippy --target x86_64-pc-windows-msvc --workspace --all-targets -- -D warnings` passes.

## Review Focus

1. Network change while connected (Wi-Fi → Ethernet, sleep/resume): endpoint host routes and split routes must follow the new gateway; the kill switch must stay on throughout. → test `win_routes_follow_new_gateway` (Task 7).
2. Service crash or `taskkill` mid-connection with kill switch on: persistent filters keep blocking; on restart the service adopts them instead of opening. → smoke `apply_is_idempotent_over_existing_sublayer` + `service_restart_adopts_filters` (Task 6 / Task 11).
3. Uninstall while kill switch is on: user must have internet afterwards; upgrade must keep blocking. → smoke `remove_firewall_leaves_zero_filters` (Task 6) + `upgrade_mode_keeps_filters` (Task 12).
4. User not yet signed out after install (group membership not effective): GUI shows "sign out once", not "service not installed". → test `explain_access_denied_when_member_pending` (Task 11).
5. Large split sets (thousands of ranges) and domain rules resolving to many addresses: routes applied in batches, no partial state on failure, IPv6 ranges skipped when IPv6 disabled. → test `ranges_to_cidrs_covers_exactly` (Task 3) and `direct_routes_diff_minimal` (Task 7).

---

### Task 1: Windows cross-check tooling and portable GUI/store

**Files:**
- Modify: `crates/alizy-store/Cargo.toml`, `crates/alizy-store/src/{secrets,manager,db}.rs`
- Modify: `crates/alizy-core/src/ipc.rs`, `crates/alizy-core/src/sysprobe.rs:337-345,578`
- Modify: `src-tauri/Cargo.toml`, `src-tauri/src/daemon_client.rs`, any `nix` use in `src-tauri/src`
- Modify: `.github/workflows/ci.yml`
- Create: `docs/WINDOWS_DEV.md` (how to run the local cross-check)

**Interfaces:**
- Produces: `alizy_core::ipc::PIPE_NAME: &str = r"\\.\pipe\alizyd"`; `DaemonClient` default address is `SOCKET_PATH` on unix, `PIPE_NAME` on Windows (env `ALIZY_SOCKET` overrides both).

- [ ] **Step 1:** Install the cross toolchain locally (ask the user first — it changes their environment): `mise install rust@1.100.0`, `rustup target add x86_64-pc-windows-msvc`, `cargo install cargo-xwin --locked`. Record the commands in `docs/WINDOWS_DEV.md`.
- [ ] **Step 2:** Run `cargo xwin check --target x86_64-pc-windows-msvc -p alizy-core -p alizy-store -p alizy` and note the errors (expected: `std::os::unix`, `nix`, `UnixStream`).
- [ ] **Step 3:** Gate unix permission code with `#[cfg(unix)]`; on Windows rely on the per-user profile ACL. `keyring` features become target-specific: unix keeps `sync-secret-service`+`crypto-rust`; Windows uses `windows-native`. `SecretStore::detect` on Windows never selects the file fallback.
- [ ] **Step 4:** In `daemon_client.rs`, split connect into `#[cfg(unix)] UnixStream::connect` and `#[cfg(windows)] tokio::net::windows::named_pipe::ClientOptions::new().open(PIPE_NAME)` retrying `ERROR_PIPE_BUSY` (231) every 50 ms up to the call timeout. Keep the rest generic over `AsyncRead + AsyncWrite`. Windows `explain_connect_error`: `NotFound` → service not installed/not running (`sc start alizyd` / reinstall); `PermissionDenied` → see Task 11 (placeholder text now: "not in Alizy Users").
- [ ] **Step 5:** Add a unit test `pipe_name_is_local` asserting `PIPE_NAME.starts_with(r"\\.\pipe\")`.
- [ ] **Step 6:** Verify: `cargo xwin clippy --target x86_64-pc-windows-msvc -p alizy-core -p alizy-store -p alizy --all-targets -- -D warnings` passes; Linux `cargo test --workspace` passes.
- [ ] **Step 7:** Add a `windows` job to `ci.yml` on `windows-2022` running `cargo clippy --locked -p alizy-core -p alizy-store -p alizy --all-targets -- -D warnings` and `cargo test --locked -p alizy-core -p alizy-store` (widened to the workspace in Task 12).
- [ ] **Step 8:** Commit `build(windows): portable store and GUI client, Windows CI check`.

### Task 2: Pure WFP planner in alizy-core

**Files:**
- Create: `crates/alizy-core/src/wfp.rs` (+ `pub mod wfp;` in `lib.rs`)
- Modify: `crates/alizy-core/src/firewall.rs` (`TunnelRules.ssh_app_ids`, make `LAN_V4`/`LAN_V6` `pub(crate)` parsed lists)

**Interfaces:**
- Consumes: `FirewallPlan`, `TunnelRules`, `DirectSets`.
- Produces:
  ```rust
  pub enum Layer { ConnectV4, ConnectV6, AcceptV4, AcceptV6, ForwardV4, ForwardV6 }
  pub enum Action { Permit, Block }
  pub enum Cond {
      Loopback, TunnelIface, NotTunnelIface,
      RemoteNet(ipnet::IpNet), RemoteRange(IpAddr, IpAddr),
      RemotePort(u16), LocalPort(u16), Proto(u8),
      AppId(String), UserSystem, LocalAddrIsTunnel,
  }
  pub struct Filter { pub name: &'static str, pub layer: Layer, pub action: Action, pub weight: u8, pub conds: Vec<Cond> }
  pub fn filters(plan: &FirewallPlan) -> Vec<Filter>;
  pub fn boot_filters() -> Vec<Filter>;            // block all v4/v6 except loopback + DHCP
  pub struct Packet { pub layer: Layer, pub loopback: bool, pub tunnel: bool, pub remote: SocketAddr, pub local_port: u16, pub proto: u8, pub app: Option<String>, pub system: bool, pub local_is_tunnel: bool }
  pub fn decide(filters: &[Filter], p: &Packet) -> Action; // highest-weight match wins, no match = Permit
  ```
  `TunnelRules.ssh_app_ids: Vec<String>` (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`).

Weight table (higher wins; mirrors the rule order of `FirewallPlan::render` — loopback, endpoints, DHCP/NDP, family block, DNS leak, tunnel, LAN, kill switch). The implementer must not change it without updating the tests. The same table is emitted for connect, accept and forward layers of each family.

| w | action | filter |
|---|---|---|
| 15 | Permit | loopback TCP to `socks_port` when app ∈ `ssh_app_ids` |
| 14 | Block | loopback TCP to `socks_port` (everyone else) |
| 13 | Permit | loopback |
| 12 | Permit | WG endpoints (UDP, remote addr+port, `UserSystem`); SSH servers (TCP, remote addr+port, `AppId(OPENSSH_EXE)` + `UserSystem`) — above the DNS block so an SSH server on port 53 still works |
| 11 | Permit | DHCPv4 (UDP 68→67), DHCPv6 (546→547), NDP/MLD ICMPv6 types listed in `render` |
| 10 | Permit | LAN proxy / LAN socks reply source ports to LAN ranges |
| 9 | Block | disabled family; proxy guard (`LocalAddrIsTunnel` + `NotTunnelIface`) |
| 8 | Block | UDP/TCP 53 and 853 with `NotTunnelIface` (only if `dns_leak_protection` and a tunnel exists) |
| 7 | Block | UDP via `TunnelIface` when `block_udp` (SSH) |
| 6 | Permit | `TunnelIface` |
| 5 | Permit | `direct` ranges (split); LAN ranges when `allow_lan` (`LAN_V4`/`LAN_V6` lists) |
| 0 | Block | everything (only when `kill_switch`) |

- [ ] **Step 1: Write failing tests** in `wfp.rs` using `decide`:
  - `kill_switch_blocks_physical`: plan with kill switch, tunnel `Alizy`; packet to 1.1.1.1:443 not via tunnel → `Block`; same via tunnel → `Permit`.
  - `no_kill_switch_permits_physical`: → `Permit`.
  - `wg_endpoint_only_for_system`: endpoint 203.0.113.5:51820 UDP, `system: true` → Permit; `system: false` → Block.
  - `ssh_server_only_for_ssh_exe`: TCP to server with `app = Some(OPENSSH_EXE)` + system → Permit; app `curl.exe` → Block.
  - `socks_port_only_for_tun2socks`: loopback TCP to 127.0.0.1:`socks_port` from `chrome.exe` → Block; from `tun2socks.exe` → Permit; other loopback port from chrome → Permit.
  - `dns_leak_blocked`: leak protection on, UDP 53 to 8.8.8.8 not via tunnel → Block; via tunnel → Permit; leak protection off and kill switch off → Permit.
  - `ipv6_disabled_blocks_even_tunnel`: `ipv6_enabled=false`, v6 packet via tunnel → Block.
  - `direct_range_bypasses_kill_switch`: direct 198.51.100.0/24 → Permit off-tunnel; 198.51.101.1 → Block.
  - `forward_layer_follows_kill_switch`: `ForwardV4` packet off-tunnel → Block with kill switch, Permit without; LAN 192.168.1.5 with `allow_lan` → Permit.
  - `ssh_udp_blocked_on_tunnel` (incl. forward layer).
  - `proxy_guard_blocks_tunnel_source_off_tunnel`.
  - `lan_proxy_reply_passes`: TCP from local port 8080 to 192.168.1.20 with `lan_proxy_port=Some(8080)` and kill switch → Permit.
  - `linux_tag_unchanged`: serialise a WireGuard `TunnelRules` and assert no `ssh_app_ids` key (tag stability).
- [ ] **Step 2:** `cargo test -p alizy-core wfp` → FAIL (module missing).
- [ ] **Step 3:** Implement `filters`, `boot_filters`, `decide` per the weight table. App IDs are lower-cased full paths; constants `OPENSSH_EXE = r"c:\windows\system32\openssh\ssh.exe"`; `tun2socks.exe`/`alizyd.exe` paths come from `TunnelRules.ssh_app_ids` (filled by the Windows SSH driver), never hard-coded.
- [ ] **Step 4:** `cargo test -p alizy-core` → PASS.
- [ ] **Step 5:** Commit `feat(core): WFP filter planner for the Windows kill switch`.

### Task 3: Structured routes and CIDR conversion

**Files:**
- Modify: `crates/alizy-core/src/routing.rs`, `crates/alizy-core/src/split.rs`

**Interfaces:**
- Produces:
  ```rust
  // routing.rs
  pub struct WinRoute { pub prefix: IpNet, pub via: RouteVia, pub metric: u32 }
  pub enum RouteVia { Tunnel, Physical }        // Physical = current best non-tunnel gateway, resolved by the adapter
  pub struct WinPlan { pub addresses: Vec<IpNet>, pub mtu: u16, pub routes: Vec<WinRoute> }
  // RoutePlan gains: #[serde(default, skip_serializing_if = "Option::is_none")] pub win: Option<WinPlan>
  pub fn win_plan(cfg: &PublicConfig, policy: &NetworkPolicy) -> WinPlan;
  // split.rs
  pub fn ranges_to_cidrs(d: &DirectSets) -> Vec<IpNet>;
  ```
- `route_plan` sets `win: Some(win_plan(cfg, policy))` only when `cfg!(windows)`; on Linux `win` is `None`, so Linux output and serialisation are byte-identical.

Rules: full tunnel → `0.0.0.0/1`, `128.0.0.0/1` (and `::/1`, `8000::/1` if v6 enabled) via Tunnel metric 5; partial → each AllowedIPs prefix via Tunnel metric 5; proxy mode → only `0.0.0.0/0` (and `::/0`) via Tunnel metric 9999 (for `IP_UNICAST_IF` egress). Endpoint host routes and split routes are not in `WinPlan`: the adapter adds them (Physical) from the `TunnelRules` and `direct` it saw in `apply_firewall` (Task 7).

- [ ] **Step 1: Failing tests:** `win_full_tunnel_uses_split_defaults`, `win_proxy_mode_high_metric_default`, `win_ipv6_disabled_skips_v6`, `linux_route_plan_has_no_win` (on Linux `win.is_none()`), `ranges_to_cidrs_covers_exactly` (10.0.0.0–10.0.0.255 → one /24; 10.0.0.1–10.0.0.6 → [/32 .1, /31 .2, /31 .4, /32 .6]; full v6 range → `::/0`).
- [ ] **Step 2:** Run → FAIL. **Step 3:** Implement. **Step 4:** Run → PASS.
- [ ] **Step 5:** Commit `feat(core): structured Windows route plan and CIDR conversion`.

### Task 4: Windows system probe

**Files:**
- Modify: `crates/alizy-core/src/sysprobe.rs`

**Interfaces:**
- Produces: `pub struct WinFacts { pub build: u32, pub bfe_running: bool, pub has_wireguard_dll: bool, pub has_wintun_dll: bool, pub has_tun2socks: bool, pub has_openssh: bool, pub in_alizy_users: Option<bool> }`; `pub fn analyse_windows(f: &WinFacts) -> Vec<Finding>` (pure); `probe()` on Windows gathers `WinFacts` (registry `CurrentBuildNumber`, SCM query `BFE`, file existence next to `current_exe()` and `%SystemRoot%\System32\OpenSSH\ssh.exe`) and calls it. `DnsBackend` gains `Windows`.
- [ ] **Step 1: Failing tests:** `old_build_is_blocker` (18363 → Blocker mentioning "2004"), `missing_openssh_is_ssh_only_warning` (Warning, fix text `Settings → Apps → Optional features → OpenSSH Client`), `bfe_stopped_is_blocker`, `all_present_no_findings`.
- [ ] **Step 2–4:** fail → implement → pass (pure part on Linux; `probe()` Windows branch compiles under xwin).
- [ ] **Step 5:** Commit `feat(core): Windows system probe`.

### Task 5: Make alizyd's shared modules portable

**Files:**
- Modify: `crates/alizyd/src/main.rs`, `engine.rs`, `server.rs`, `auth.rs`, `persist.rs`, `egress.rs`, `askpass.rs`, `driver/ssh.rs`, `driver/wireguard.rs`, `crates/alizyd/Cargo.toml`
- Create: `crates/alizyd/src/os.rs`, `crates/alizyd/src/windows/mod.rs` (module skeleton only, no adapter yet)

**Interfaces:**
- Produces:
  - `crate::os`: `#[cfg(target_os="linux")] pub use crate::linux::*; pub type Adapter = LinuxAdapter;` and the Windows equivalent (`WindowsAdapter`, defined in Task 7). `Engine<A = os::Adapter>`.
  - `pub trait RouteProbe { async fn route_test_entry(&self, ip: IpAddr, in_plan: bool, plan: Option<&FirewallPlan>) -> (Option<bool>, Option<String>); }` on `Backend` (moves the `nft get element` / `ip route get` code from `engine.rs:1478-1540` into `linux/mod.rs`; fake backend returns `(None, None)`).
  - `driver::ssh::SshUser`: `#[cfg(unix)] pub type SshUser = (u32, u32); #[cfg(windows)] pub struct SshUser;` — replaces every `(u32, u32)` in `SshOps`/`SshEnv`.
  - `server`: `pub trait Conn: AsyncRead + AsyncWrite + Unpin + Send` with `peer: Peer`; `handle<C: Conn>` shared; unix `bind`/`serve` keep their names under `cfg(unix)`.
  - `auth::Peer` gains `#[cfg(windows)] pub sid: String` and loses nothing on Linux; `Authorizer::check(&Peer, &Command)` signature unchanged.
  - `egress::set_mark` becomes `#[cfg(unix)]`; `#[cfg(windows)] fn bind_tunnel(sock, family) -> io::Result<()>` stub returning `Err(Unsupported)` until Task 9.
  - `persist`: 0600 chmod under `cfg(unix)`.
  - `askpass`: transport split `#[cfg(unix)]` (existing) and `#[cfg(windows)]` (Task 9).
  - Cargo: `nix` and `libc` → `[target.'cfg(unix)'.dependencies]`; Windows deps `windows` (features listed in Task 6–10 as needed), `windows-service = "0.8"`, `libloading = "0.8"` under `[target.'cfg(windows)'.dependencies]`.
  - `main.rs`: shared modules gated `cfg(any(target_os="linux", windows))`; Windows `main` still prints "not implemented" until Task 11.
- [ ] **Step 1:** Run the existing alizyd test suite on Linux → PASS (baseline).
- [ ] **Step 2:** Refactor as above, no behaviour change on Linux.
- [ ] **Step 3:** Verify Linux: `cargo test -p alizyd` PASS, `cargo clippy -p alizyd --all-targets -D warnings` PASS. Windows: `cargo xwin clippy -p alizyd --target x86_64-pc-windows-msvc` PASS.
- [ ] **Step 4:** Commit `refactor(alizyd): OS seam for server, auth, egress, askpass and SSH user`.

### Task 6: WFP apply / verify / remove

**Files:**
- Create: `crates/alizyd/src/windows/wfp.rs`
- Create: `crates/alizyd/tests/windows_smoke.rs` (`#![cfg(windows)]`, every test returns early unless `ALIZY_WINDOWS_SMOKE=1`)

**Interfaces:**
- Consumes: `alizy_core::wfp::{filters, boot_filters, Filter, Cond, Layer, Action}`.
- Produces:
  ```rust
  pub struct Luids { pub tunnel: Option<u64> }
  pub fn apply(plan: &FirewallPlan, luids: &Luids) -> Result<Snapshot, String>;   // one FwpmTransaction
  pub fn verify(s: &Snapshot) -> Result<bool, String>;
  pub fn remove_all() -> Result<(), String>;                                      // sublayer + provider + filters, persistent and boot-time
  pub struct Snapshot { pub tag: String, pub filter_ids: Vec<u64>, pub luid: Option<u64> }
  ```
- Behaviour: open engine with `FwpmEngineOpen0` (dynamic=false); transaction: ensure provider+sublayer (persistent flag set), delete all filters in our sublayer (enumerate by sublayer key), add filters; `Cond::TunnelIface` with `luids.tunnel == None` → filter skipped (fail closed); persistent flag on filters iff `plan.kill_switch`; boot-time filters added iff `plan.kill_switch`, removed otherwise. Tag stored in provider data. Any error → `FwpmTransactionAbort0`.
- [ ] **Step 1: Smoke tests** (run on CI Windows only): `apply_kill_switch_blocks_tcp` (apply kill switch, `TcpStream::connect("1.1.1.1:443")` fails with access denied/timeout within 3 s; `remove_all` then connect attempt is not blocked by WFP — assert error kind differs or succeeds), `apply_is_idempotent_over_existing_sublayer` (apply twice, filter count equal), `verify_detects_tamper` (delete one filter by id via raw API → `verify` false), `remove_firewall_leaves_zero_filters`.
- [ ] **Step 2:** Implement; xwin clippy passes.
- [ ] **Step 3:** Commit `feat(windows): WFP kill switch apply, verify and removal`.

### Task 7: Windows adapter (routes, DNS, netmon) and engine wiring

**Files:**
- Create: `crates/alizyd/src/windows/{route.rs,dns.rs,netmon.rs,iface.rs}`; complete `windows/mod.rs` with `WindowsAdapter`.

**Interfaces:**
- Produces:
  - `iface::luid_by_alias(&str) -> Option<u64>`, `iface::index_by_luid(u64) -> Option<u32>`, `iface::best_physical_route(dest: IpAddr, exclude: u64) -> Option<(u64 /*luid*/, IpAddr /*next hop*/)>` (`GetBestRoute2` with tunnel excluded by temporarily filtering candidate routes from `GetIpForwardTable2`).
  - `route::Owned` — the set of routes Alizy added; `route::apply(win: &WinPlan, tunnel_luid: u64, endpoints: &[IpAddr], direct: &[IpNet], owned: &mut Owned) -> Result<(), String>` (adds missing, deletes stale, batches of 256); `route::remove_all(owned)`; `route::diff(current: &Owned, want: &[(IpNet, RouteVia)]) -> (Vec<..>, Vec<..>)` (pure, unit-tested on Linux).
  - `dns::apply(luid, &DnsPlan)` via `SetInterfaceDnsSettings` (servers + search list), `dns::revert(luid)`; `dns::reassert(luid, &DnsPlan) -> Result<bool,String>`.
  - `netmon::spawn(iface: String) -> mpsc::Receiver<String>` (same contract as Linux netmon) using `NotifyIpInterfaceChange`, `NotifyRouteChange2`, `NotifyUnicastIpAddressChange`, debounced 500 ms.
  - `WindowsAdapter::new(state_dir: &Path) -> Self` implementing `PlatformAdapter` + `Backend`:
    - `apply_firewall`: remember plan + `TunnelRules` endpoints + `direct`; `wfp::apply` with current tunnel LUID (maybe None); then if a tunnel LUID exists, `route::apply` for endpoints and split ranges (split bypass is done here, `set_split_rule` is a no-op returning `vec![]`).
    - `network_up`: resolve LUID of `iface` (error "interface disappeared during bring-up" if None), set addresses/MTU/interface metric 5, `route::apply`, DNS if `Some`, **re-apply the last plan with the LUID** so tunnel-permit filters exist, record ifindex for egress (`egress::set_tunnel_index`).
    - `tunnel_down`: DNS revert, `route::remove_all`, re-apply the plan with LUID None, clear egress index.
    - `dns_backend` → `Some(DnsBackend::Windows)`; `restore_dns_backup` → `Ok(())`; `iface_exists` → `luid_by_alias(iface).is_some()`; `route_test_entry` via `GetBestRoute2`.
  - Persist owned routes in `%ProgramData%\Alizy\routes.json`; on start, delete leftovers.
- [ ] **Step 1: Failing unit tests (Linux, pure):** `direct_routes_diff_minimal` (current {A,B}, want {B,C} → add [C], del [A]), `diff_is_empty_when_equal`, `win_routes_follow_new_gateway` (same want set but physical next hop changed → all Physical routes re-added, Tunnel routes untouched).
- [ ] **Step 2:** fail → implement → pass; xwin clippy passes.
- [ ] **Step 3:** Smoke test `routes_added_and_removed` (create a loopback-style test: add a /32 Physical route for 192.0.2.1 through `route::apply` with a fake WinPlan, assert present in `GetIpForwardTable2`, `remove_all`, assert absent).
- [ ] **Step 4:** Commit `feat(windows): routing, DNS, network monitor and platform adapter`.

### Task 8: WireGuardNT driver ops

**Files:**
- Create: `crates/alizyd/src/windows/wireguard.rs`

**Interfaces:**
- Consumes: `WgOps` (`create`, `set_endpoint`, `stats`), `alizy_core::config::WgConfig`.
- Produces: `pub struct WinWg { lib: Arc<WgNt> }`, `WinWg::load() -> Result<Self, String>` (loads `wireguard.dll` next to `current_exe()` with the Global Constraints flags; error text "wireguard.dll is missing; reinstall Alizy"). `WgNt` holds function pointers for `WireGuardCreateAdapter`, `WireGuardOpenAdapter`, `WireGuardCloseAdapter`, `WireGuardGetAdapterLUID`, `WireGuardSetConfiguration`, `WireGuardGetConfiguration`, `WireGuardSetAdapterState`, `WireGuardSetLogger`. Config is serialised into the `WIREGUARD_INTERFACE` + `WIREGUARD_PEER` + `WIREGUARD_ALLOWED_IP` packed buffer in a `Zeroizing<Vec<u8>>`.
- Pure helper `fn encode_config(cfg: &WgConfig, endpoints: &[Option<SocketAddr>]) -> Zeroizing<Vec<u8>>` with unit test `encode_config_layout` (cross-platform: checks struct sizes/offsets — interface 80 bytes, peer 136, allowed-ip 24 per the WireGuardNT header — peer count and that the private key bytes sit at the documented offset).
- `create` = open-or-create adapter (alias = iface, tunnel type "Alizy", fixed GUID), set configuration with `WIREGUARD_INTERFACE_REPLACE_PEERS`, state UP. Adapter is closed (removed) by `WindowsAdapter::tunnel_down` via a `remove(iface)` fn exported here.
- [ ] **Step 1:** `encode_config_layout` failing → implement encoder → pass.
- [ ] **Step 2:** Implement FFI; xwin clippy passes.
- [ ] **Step 3:** Smoke test `wireguardnt_adapter_lifecycle` (create with a generated key and no peers, `luid_by_alias("AlizySmoke")` is Some, stats returns zero counters, remove → None). CI fetches `wireguard.dll` (Task 12 script) before smoke tests.
- [ ] **Step 4:** Commit `feat(windows): WireGuardNT tunnel driver`.

### Task 9: SSH on Windows and proxy-mode egress

**Files:**
- Create: `crates/alizyd/src/windows/{ssh.rs,token.rs}`
- Modify: `crates/alizyd/src/askpass.rs` (Windows transport), `crates/alizyd/src/egress.rs` (Windows `bind_tunnel`), `crates/alizyd/src/driver/ssh.rs` (fill `ssh_app_ids`)

**Interfaces:**
- Produces:
  - `token::restricted_child(cmd: &Path, args: &[String], env: &[(String,String)]) -> io::Result<(tokio::process::Child, JobHandle)>`: `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE, deny Administrators, restricting SIDs = [RESTRICTED S-1-5-12, Everyone])`, `CreateProcessAsUserW` with `CREATE_SUSPENDED`, assign to a Job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, resume.
  - `WinSsh` implementing `SshOps` (`type Tunnel = WinSshTunnel`): ssh argv from `linux::ssh::ssh_argv` moved to a shared `driver::ssh::argv` module (paths swapped to `%ProgramData%\Alizy\ssh\known_hosts\…`); tun2socks argv `["-device", "wintun://<iface>", "-proxy", "socks5://127.0.0.1:<port>", "-loglevel", "warning"]`; keyscan via `ssh-keyscan.exe`; `missing()` from `sysprobe` facts.
  - Askpass Windows transport: named pipe `\\.\pipe\alizy-askpass-<uuid>` with DACL `D:P(A;;GA;;;SY)(A;;GRGW;;;RC)` (SYSTEM + RESTRICTED), first-instance flag, same token protocol; `invoked_as_client` on Windows = one arg + `ALIZY_ASKPASS_PIPE` set.
  - `SshDriver::firewall_rules` on Windows fills `ssh_app_ids = [current_exe dir\\tun2socks.exe, current_exe]` lower-cased.
  - `egress::set_tunnel_index(Option<u32>)` (global `AtomicU32`, 0 = none) and Windows `bind_tunnel`: `setsockopt(IPPROTO_IP, IP_UNICAST_IF, htonl(index))` / `IPV6_UNICAST_IF` (host order); index 0 → `Err(blocked())`.
- [ ] **Step 1: Failing tests (cross-platform pure):** `windows_tun2socks_argv`, `askpass_pipe_name_is_random_and_local`, `ssh_rules_list_app_ids_lowercase`.
- [ ] **Step 2:** fail → implement → pass; xwin clippy passes.
- [ ] **Step 3:** Smoke test `restricted_child_cannot_write_programdata` (spawn `cmd /c echo x > %ProgramData%\Alizy\probe.txt` via `restricted_child` → non-zero exit / file absent) and `tun2socks_opens_wintun_under_restricted_token` (start tun2socks against a dummy SOCKS listener, assert adapter alias appears within 5 s; if this fails, switch to daemon-created adapter per spec and note it in the PR).
- [ ] **Step 4:** Commit `feat(windows): SSH tunnels with restricted children, askpass pipe, proxy egress`.

### Task 10: LAN sharing Defender rules

**Files:**
- Create: `crates/alizyd/src/windows/defender.rs`; Modify: `crates/alizyd/src/engine.rs` call site of `set_lan_proxy` via a new `Backend::lan_firewall(&self, ports: &[(u16, Proto)]) -> Vec<String>` (Linux: no-op `vec![]`).

**Interfaces:**
- Produces: `defender::sync(ports: &[(u16, u8)]) -> Result<(), String>` via `INetFwPolicy2` COM: rules named `Alizy LAN proxy <port>/<tcp|udp>`, inbound, allow, application = `current_exe()`, `RemoteAddresses = "LocalSubnet"`, all profiles; removes Alizy rules not in `ports`. `defender::remove_all()` used by uninstall.
- [ ] **Step 1:** Unit test (fake backend) `lan_proxy_enable_calls_lan_firewall` in engine tests: enabling LAN proxy on port 8080 records `[(8080, TCP)]`; disabling records `[]`.
- [ ] **Step 2:** fail → implement → pass. **Step 3:** Smoke `defender_rules_added_and_removed`. **Step 4:** Commit `feat(windows): scoped Defender inbound rules for LAN sharing`.

### Task 11: Service, pipe server, authorisation, CLI

**Files:**
- Create: `crates/alizyd/src/windows/{service.rs,pipe.rs,auth.rs}`; Modify: `crates/alizyd/src/main.rs` (Windows main)

**Interfaces:**
- Produces:
  - CLI on Windows: `alizyd.exe --service` (SCM entry), `--install-service`, `--uninstall-service`, `--remove-firewall` (WFP `remove_all` + routes + Defender + WireGuardNT/Wintun adapters named `Alizy`), `--add-user <DOMAIN\name>` (creates `Alizy Users` if missing, `NetLocalGroupAddMembers`), `--check`, `--probe`, `--version`. Askpass client mode first, as on Linux.
  - `service.rs`: `windows_service` dispatcher; start = same sequence as `linux_main::run` (persist → adapter → drivers `[WireGuardDriver::new(WinWg::load()?), SshDriver::new(WinSsh, ssh_env())]` → `Engine::start` → pipe server → supervisor/split/netmon loops); report `Running` only after `Engine::start` (protection applied). Stop → `engine.shutdown()`. Logging to `%ProgramData%\Alizy\alizyd.log` (rotating 5 × 1 MB) via `tracing-subscriber`.
  - `pipe.rs`: `ServerOptions` with security attributes from SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;<Alizy Users SID>)`, `reject_remote_clients(true)`, `max_instances(64)`; each connection → `Peer { sid, pid }` via `GetNamedPipeClientProcessId` + `ImpersonateNamedPipeClient`/`OpenThreadToken`/`CheckTokenMembership(Alizy Users)`; then the shared `server::handle`.
  - `auth.rs`: `Authorizer::check` on Windows = member of `Alizy Users` or Administrators (any command).
  - GUI (`daemon_client.rs`): `explain_connect_error` Windows `PermissionDenied` → if `whoami /groups`-equivalent (`NetUserGetLocalGroups` for current user) lists `Alizy Users` → "sign out and back in once" message, else "not in Alizy Users; run the installer again or ask an administrator: `alizyd --add-user`".
- [ ] **Step 1: Failing test** `explain_access_denied_when_member_pending` (pure fn `explain_denied(member: bool) -> String`; `true` mentions "sign out", `false` mentions "Alizy Users").
- [ ] **Step 2:** fail → implement → pass; xwin clippy passes for the whole workspace.
- [ ] **Step 3:** Smoke `service_install_start_stop_uninstall` and `service_restart_adopts_filters` (kill switch on, `taskkill /F` the service, a TCP connect to 1.1.1.1:443 is still blocked, SCM restarts it, `Status` reports `Protected`) (install with `--install-service`, start, open pipe as runner admin, send `Status`, get `Ok`, stop, uninstall).
- [ ] **Step 4:** Commit `feat(windows): alizyd Windows service, named-pipe IPC and group authorisation`.

### Task 12: GUI texts, packaging, CI and release

**Files:**
- Modify: `src/screens/map/DaemonBanner.tsx`, `src/screens/network/NetworkSettings.tsx`, `src/i18n/fa.ts` (+ English source strings), `src/lib/api.ts` (new `platform(): Promise<"linux" | "windows">` backed by a `platform` Tauri command in `src-tauri/src/commands.rs` returning `std::env::consts::OS`; banner/settings pick Windows texts when it is `"windows"`).
- Modify: `src-tauri/tauri.conf.json` (`bundle.targets` add `nsis`; `bundle.windows.nsis`: `installMode: "perMachine"`, `installerHooks: "windows/installer.nsh"`; `bundle.resources` (Windows only via `tauri.windows.conf.json`): `alizyd.exe`, `wireguard.dll`, `wintun.dll`, `tun2socks.exe`, `LICENSES/`).
- Create: `src-tauri/tauri.windows.conf.json`, `src-tauri/windows/installer.nsh`, `scripts/release/windows/fetch-deps.ps1`, `scripts/release/windows/deps.lock` (name, version, url, sha256 for WireGuardNT, Wintun, tun2socks).
- Modify: `.github/workflows/ci.yml` (Windows job → whole workspace + `fetch-deps.ps1` + `ALIZY_WINDOWS_SMOKE=1 cargo test -p alizyd --test windows_smoke -- --test-threads=1`), `.github/workflows/release.yml` (`windows-x86_64` job: fetch deps, `npm ci`, `npx tauri build --bundles nsis`, `SHA256SUMS-windows`, optional `signtool` when `secrets.WINDOWS_CERT_PFX` exists, upload to the same draft release).

installer.nsh hooks:
- `NSIS_HOOK_POSTINSTALL`: `alizyd.exe --add-user` with the console-session user (resolve via a small `alizyd.exe --console-user` that prints `DOMAIN\name` from `WTSGetActiveConsoleSessionId` + `WTSQuerySessionInformationW(WTSUserName/WTSDomainName)`), then `--install-service`, `sc start alizyd`.
- `NSIS_HOOK_PREUNINSTALL`: `sc stop alizyd`; if `$UpdateMode` = 1 → stop only; else `--remove-firewall` and `--uninstall-service`.

- [ ] **Step 1:** Failing UI check: add Windows strings; `npm run build` fails on missing `fa.ts` keys → add Persian → passes.
- [ ] **Step 2:** `fetch-deps.ps1` verifies SHA-256 and fails on mismatch; test locally with `pwsh` if available, otherwise CI.
- [ ] **Step 3:** Smoke `upgrade_mode_keeps_filters` (CI: install built NSIS silently `/S`, enable kill switch via pipe, run installer again `/S` (upgrade) → WFP filters still present; run uninstaller `/S` → zero filters, service gone, `Alizy Users` kept).
- [ ] **Step 4:** Push a branch, confirm both Windows CI jobs are green (user pushes or approves the push).
- [ ] **Step 5:** Commit `build(windows): NSIS installer, dependency fetch, Windows CI and release jobs`.

### Task 13: Capabilities, docs, release notes

**Files:**
- Modify: `crates/alizy-core/src/platform.rs` (Windows capabilities true), `docs/PLATFORMS.md`, `docs/INSTALLATION.md`, `docs/REAL_SYSTEM_VALIDATION.md` (Windows checklist: kill switch across reboot, service kill, network switch Wi-Fi↔Ethernet, sleep/resume, DNS leak test, IPv6 off, split by domain, SSH TOFU + password, proxy mode, LAN sharing from a phone, WSL2/Hyper-V/Hotspot under kill switch, upgrade keeps blocking, uninstall restores internet), `README.md`, `README.fa.md`, `CHANGELOG.md`, `ARCHITECTURE.md` (Windows column), `docs/RELEASING.md`.
- [ ] **Step 1:** Update test `capabilities_windows` → true for all four.
- [ ] **Step 2:** Docs.
- [ ] **Step 3:** Full verification: Linux `cargo fmt --check`, clippy, test, `npm run build`; `cargo xwin clippy --workspace --target x86_64-pc-windows-msvc`.
- [ ] **Step 4:** Commit `docs(windows): platform status, install guide and validation checklist`.
