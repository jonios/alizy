# Windows support — design

Status: draft for approval · 2026-12-04

## Intent

Ship Alizy on Windows as a full VPN client with the same promises the Linux
build makes: WireGuard and SSH tunnels, a kill switch that fails closed,
IPv4/IPv6 controls, DNS leak protection, split tunnelling (IP and domain),
proxy mode, and LAN sharing. The maintainer has no Windows machine in the
development loop. The goal of this work is that **everything is written and
compiles for `x86_64-pc-windows-msvc`, CI builds and tests it on a Windows
runner, and produces an installer**; the remaining step for the maintainer is to
run the build on Windows and validate it on a real machine.

## Goals

- `alizyd.exe` runs as a Windows service (LocalSystem) and implements the
  existing `PlatformAdapter` / `Backend` / `TunnelDriver` seams. No changes to
  the security policy in `alizy-core`: the engine, state machine, firewall
  *policy*, split-tunnel compiler and IPC protocol stay shared.
- WireGuard through **WireGuardNT** (`wireguard.dll`, signed by WireGuard LLC).
- SSH through the built-in Windows OpenSSH client (`ssh.exe`, `ssh-keyscan.exe`)
  plus **tun2socks** over **Wintun**, with the same host-key pinning, askpass
  and DNS-over-SOCKS forwarder as Linux.
- Kill switch, family blocking, DNS leak protection, split bypass, proxy guard
  and LAN-proxy exceptions through the **Windows Filtering Platform** (WFP),
  owned by one Alizy provider and sublayer.
- The GUI (`src-tauri`) and `alizy-store` build and run on Windows.
- An NSIS installer (Tauri bundler) that installs the GUI, the service and the
  bundled DLLs/binaries, creates the access group, and on uninstall removes the
  service and **every** WFP object Alizy owns.
- CI: a Windows job (fmt/clippy/test/build) and a Windows release job that
  attaches the installer to the draft release.

## Non-goals

- macOS.
- Per-application split tunnelling (not on Linux either).
- Code-signing certificates. The release job gets an optional `signtool` step
  driven by secrets; unsigned builds work but trigger SmartScreen.
- ARM64 Windows (x86_64 only for the first release).
- Windows versions older than Windows 10 2004 (build 19041), needed for
  `SetInterfaceDnsSettings`. `alizyd --check` reports older builds as a blocker.

## Anti-goals (failure even if it "works")

- Failing open: any error while applying the kill switch must leave traffic
  blocked, as on Linux.
- WFP filters left behind after uninstall, or a kill switch the user cannot
  turn off without reinstalling.
- Fake or partial adapters reported as working: capabilities stay honest; the
  UI keeps showing what is not available.
- Running `ssh.exe`/`tun2socks.exe` with the service's full privileges.
- Forking the engine: Windows must not get its own copy of the connection
  lifecycle.

## Approaches considered

1. **WireGuardNT + WFP + named-pipe service (chosen).** Kernel WireGuard via
   the signed `wireguard.dll`, no driver signing on our side, best throughput,
   WFP is the only Windows mechanism where a block can't be overridden by
   another allow rule. Fits the existing adapter seam one-to-one.
2. Wintun + boringtun (userspace WireGuard in Rust). Pure Rust, but slower, more
   of our own data-plane code to keep correct, and still needs WFP.
3. WireGuard's embeddable `tunnel.dll` service (Go). One Windows service per
   tunnel; it owns routes/DNS itself and clashes with our single lifecycle,
   split tunnelling and proxy mode.

The maintainer picked (1) and asked for WireGuard and SSH together.

## Architecture on Windows

```
GUI (alizy.exe, user)  ──named pipe \\.\pipe\alizyd──►  alizyd.exe (service, LocalSystem)
                                                          engine (shared)
                                                          driver::wireguard → WinWg (wireguard.dll)
                                                          driver::ssh       → WinSsh (ssh.exe + tun2socks.exe + wintun.dll)
                                                          windows::{wfp, route, dns, netmon, iface}
                                                          state: %ProgramData%\Alizy\state.json
```

### Code layout

- `crates/alizyd/src/windows/` mirrors `linux/`: `mod.rs` (`WindowsAdapter`
  implementing `PlatformAdapter` + `Backend`), `wfp.rs`, `route.rs`, `dns.rs`,
  `netmon.rs`, `wireguard.rs` (WireGuardNT FFI), `ssh.rs`, `service.rs`
  (SCM integration, `--install-service` / `--uninstall-service`), `pipe.rs`.
- `main.rs`: the module list moves from `cfg(target_os = "linux")` to
  `cfg(any(linux, windows))` for the shared modules; OS modules stay gated.
  A `crate::os` alias (`linux` or `windows`) replaces direct `crate::linux`
  imports in `engine.rs` (`Engine<A = os::Adapter>`, route-test diagnostics).
- Pure Windows planning lives in `alizy-core` so it is unit-tested on Linux:
  - `alizy_core::wfp` — `FirewallPlan` → `Vec<WfpFilter>` (layer, action,
    weight, conditions), mirroring `FirewallPlan::render()` for nft. The plan's
    `tag()` is stored in the provider data so `verify_firewall` can compare.
  - `alizy_core::routing::win_route_plan` — structured routes (prefix, next
    hop, interface, metric) instead of `ip` argv vectors.
  - `TunnelRules` gains an optional `ssh_app_ids` (paths) used instead of
    `ssh_uid` on Windows; the field is skipped when empty so Linux plan tags do
    not change.

### Service and IPC

- `windows-service` crate; service name `alizyd`, start type automatic,
  recovery: restart on failure.
- Named pipe `\\.\pipe\alizyd`, created with a DACL from SDDL granting full
  access to SYSTEM and Administrators and read/write to a local group
  **`Alizy Users`** (parity with the Linux `alizy` group). The installer
  creates the group and adds the installing user.
- Per-request authorisation (Linux: polkit for `is_privileged` commands): the
  daemon gets the client PID (`GetNamedPipeClientProcessId`), impersonates the
  client and checks group membership of the token. Members of `Alizy Users`
  may run all commands — no per-request UAC prompt (UAC cannot be raised from a
  service). This is a deliberate parity call: group membership on Windows plays
  the role of "in `alizy` group + polkit allow_active".
- Same newline-delimited JSON protocol and `MAX_MESSAGE_BYTES` as the Unix
  socket; the server loop is shared, only accept/peer-identity differ.
- `alizy_core::ipc` gets `PIPE_NAME` next to `SOCKET_PATH`; the GUI's
  `daemon_client` uses `tokio::net::windows::named_pipe::ClientOptions`
  (retry on `ERROR_PIPE_BUSY`) and Windows-specific error explanations.

### WireGuard (WireGuardNT)

- Load `wireguard.dll` from the install directory only (`LoadLibraryExW` with
  `LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`), never
  the search path. Thin FFI with `libloading`/`windows` (builder's call whether
  to use the `wireguard-nt` crate; a pinned in-tree binding is preferred).
- Adapter name `Alizy`, fixed tunnel type GUID so reinstalls reuse it.
- `WgOps` implementation: `create` = create adapter + `WireGuardSetConfiguration`
  (keys passed in memory, zeroized) + set adapter state up + assign addresses
  (`CreateUnicastIpAddressEntry`); `set_endpoint` = reconfigure the peer;
  `stats` = `WireGuardGetConfiguration` (rx/tx, last handshake).
- Interface identity: on Windows the engine's `iface` string is the adapter
  alias; the adapter resolves it to LUID/index internally.

### Routing

- Full tunnel: `0.0.0.0/1` + `128.0.0.0/1` (and `::/1` + `8000::/1`) on the
  tunnel interface, low metric. Endpoints get host routes via the current best
  non-tunnel route (`GetBestRoute2` excluding the tunnel LUID), refreshed on
  network change. (WireGuardNT may avoid loops itself; explicit host routes
  make it independent of that.)
- Split bypass (`DirectSets`): ranges converted to CIDRs and routed via the
  physical default gateway; domain-driven additions/removals from the resolver
  add/remove the same routes. Large sets are applied in batches.
- Family disabled: routes for that family are not installed and WFP blocks it.
- All routes Alizy adds are recorded (in memory and `state.json`) and removed
  on teardown; stale ones are swept at service start.
- Route-test diagnostics use `GetBestRoute2` instead of `ip route get`.

### DNS

- `SetInterfaceDnsSettings` on the tunnel interface (servers + search
  domains); interface metric on the tunnel set low so Windows prefers it.
- Leak protection in WFP: block outbound UDP/TCP 53 (and 853) on all interfaces
  except to the plan's DNS servers via the tunnel interface. This also neuters
  Windows' parallel multi-homed resolution.
- Proxy mode leaves system DNS untouched (`dns = None`), as on Linux.
- `dns_backend()` reports a single `Windows` backend; `reassert_dns`
  re-applies settings when netmon reports a change.

### WFP (kill switch and friends)

- One provider and one sublayer with fixed GUIDs and high weight; all filters
  live in that sublayer. Apply = one WFP transaction: delete all filters in the
  sublayer, add the new set, commit (atomic like `nft -f`). Errors abort the
  transaction, leaving the previous (blocking) set in place.
- Filter set derived from `FirewallPlan` (pure function in `alizy-core::wfp`):
  - permit loopback; permit DHCP/NDP essentials; permit LAN ranges when
    `allow_lan`; permit tunnel interface; permit WireGuard endpoints (UDP) and
    SSH servers (TCP) only for `alizyd.exe` / `ssh.exe` app IDs; permit LAN
    proxy reply ports; permit `direct` ranges when split is active;
  - block everything else (v4 and v6) when the kill switch is on; block a
    disabled family always; DNS rules above.
  - SOCKS port of `ssh -D` on loopback: only `tun2socks.exe` and `alizyd.exe`
    app IDs may connect (replaces the `skuid` rule).
  - proxy guard: block traffic whose local address is the tunnel address but
    which leaves any other interface.
  - **forwarded traffic** (parity with `FirewallPlan::render_forward`, decided
    by the maintainer): filters at the IP-forward layers
    (`FWPM_LAYER_IPFORWARD_V4/V6`) apply the kill switch, disabled-family block
    and SSH UDP block to traffic routed through the host (Mobile Hotspot/ICS,
    WSL2 and Hyper-V NAT via WinNAT). Whether WSL2 mirrored-networking and
    Hyper-V external-switch traffic is visible at these layers must be
    checked on real Windows; anything not covered is listed honestly in
    `PLATFORMS.md` and the UI.
- Kill switch across reboot: when the persisted policy has the kill switch on,
  filters are added with `FWPM_FILTER_FLAG_PERSISTENT`; a minimal boot-time
  block (`FWPM_FILTER_FLAG_BOOTTIME`) covers the window before BFE/our service
  start. Turning the kill switch off removes them.
- `verify_firewall` enumerates filters in our sublayer and compares the stored
  plan tag and count.
- `alizyd --remove-firewall` deletes the sublayer, provider and all their
  filters (used by uninstall and by users who are locked out).

### Proxy mode egress (replaces `SO_MARK`)

`Egress::Marked` becomes OS-specific in how sockets are made: on Windows the
proxy binds its sockets to the tunnel interface (`IP_UNICAST_IF` /
`IPV6_UNICAST_IF`) and to the tunnel's local address; the tunnel interface
keeps a high-metric default route so these sockets have a path while system
traffic does not prefer it. Failure to bind refuses the connection (never
falls back to direct). The WFP proxy guard above backs this up.

### SSH tunnels

- `ssh.exe` / `ssh-keyscan.exe` from `%SystemRoot%\System32\OpenSSH\` (built
  into Windows 10 1809+; `--check` reports if the optional feature is missing).
- `tun2socks.exe` (xjasonlyu/tun2socks, GPL-3.0, pinned release and SHA-256)
  with `wintun.dll` next to it; device name `Alizy`.
- Least privilege: children run under a **restricted token** derived from the
  service token (`CreateRestrictedToken` with `DISABLE_MAX_PRIVILEGE`, deny
  Administrators, restricted SIDs) in a Job Object with
  `KILL_ON_JOB_CLOSE`, so they die with the service. tun2socks needs to open
  the Wintun adapter, which the builder must confirm works under the restricted
  token; if not, the daemon creates the Wintun adapter itself and tun2socks
  attaches to it.
- Askpass: same one-shot design; transport is a per-attempt named pipe whose
  DACL allows only the restricted child token's logon SID, plus the 256-bit
  token check. `SSH_ASKPASS_REQUIRE=force` works on Win32-OpenSSH.
- known_hosts and runtime dir under `%ProgramData%\Alizy\ssh\` with an ACL
  for SYSTEM and the restricted SID.
- The `SshOps` trait's `user: (u32, u32)` parameter becomes an OS-specific
  `SshUser` type (uid/gid on Linux, nothing/handle on Windows).

### Network monitor

`NotifyIpInterfaceChange`, `NotifyRouteChange2`,
`NotifyUnicastIpAddressChange` feed the same change channel `netmon` feeds on
Linux (endpoint re-resolve, route refresh, DNS reassert, integrity checks).

### System probe

`sysprobe` gains a Windows branch: build number, BFE service running,
`wireguard.dll` / `wintun.dll` / `tun2socks.exe` present and signed where
applicable, OpenSSH client present, `Alizy Users` membership. `platform::
capabilities(Windows)` becomes all `true` once the adapter lands.

### alizy-store and GUI

- Unix permission calls are `cfg(unix)`; on Windows data lives in
  `%APPDATA%\Alizy` (per-user profile ACLs). Secret store: `keyring` with the
  `windows-native` feature (Credential Manager); the file fallback is not used
  on Windows.
- `DaemonBanner` / Network settings texts that mention `systemctl`, `sudo`,
  nftables get Windows variants, with `fa.ts` entries (Persian UI).
- Tray, autostart, notifications: Tauri plugins already support Windows.

### Packaging and release

- `tauri.conf.json`: add `nsis` target (per-machine install), resources:
  `alizyd.exe`, `wireguard.dll`, `wintun.dll`, `tun2socks.exe`, licences.
  NSIS hooks (`installer.nsh`): post-install creates `Alizy Users`, adds the
  **interactive (console-session) user** — found from the active session
  (`WTSGetActiveConsoleSessionId` + `WTSQuerySessionInformation`), not the
  elevated account that may have typed the UAC password — runs
  `alizyd.exe --install-service` and starts it. `alizyd --add-user <name>`
  exists for adding more users later. Group membership applies after sign-out:
  the GUI detects "pipe access denied but user is in the group" and shows a
  specific "sign out and back in once" state (with `fa.ts` text).
- **Upgrade vs uninstall**: Tauri's NSIS runs the old uninstaller on upgrade.
  The pre-uninstall hook checks the update flag (`$UpdateMode`) and on upgrade
  only stops and re-registers the service, leaving WFP filters in place;
  provider/sublayer/filter GUIDs are fixed across versions so the new service
  adopts them. Only a real uninstall runs `--remove-firewall` and
  `--uninstall-service`.
- **LAN sharing and Defender Firewall**: WFP permits don't override Defender's
  inbound block. When the user turns LAN sharing on, the service adds inbound
  Defender rules (via `INetFwPolicy2`) named `Alizy LAN proxy`, scoped to
  `alizyd.exe`, the proxy ports and `LocalSubnet`; it removes them when
  sharing is turned off and on uninstall.
- `scripts/release/windows/fetch-deps.ps1` downloads WireGuardNT, Wintun and
  tun2socks at pinned versions and verifies SHA-256.
- CI `ci.yml`: `windows-2022` job running clippy, tests and `cargo build` for
  the workspace. `release.yml`: `windows-x86_64` job building the NSIS
  installer and attaching it (plus checksums) to the draft release; optional
  `signtool` step when signing secrets exist.
- Docs: `docs/PLATFORMS.md`, `docs/INSTALLATION.md` (Windows section),
  README/README.fa, CHANGELOG.

## Testing

- Pure planners (`wfp`, `win_route_plan`, SSH argv/app IDs) get unit tests that
  run on Linux CI.
- Engine tests keep using the fake backend; they run on both OSes.
- Locally: `cargo clippy --target x86_64-pc-windows-msvc` via `cargo-xwin`
  to catch Windows compile errors without a Windows machine.
- **Privileged smoke tests on the CI Windows runner** (admin rights): install
  the service, apply and verify a kill-switch plan, create and remove a
  WireGuardNT adapter, check that `--remove-firewall` leaves zero filters in
  the sublayer, and that an upgrade-mode uninstall keeps them. These are the
  only real-Windows checks before the maintainer's first run, so they are
  part of the work, not optional. Gated behind an `ALIZY_WINDOWS_SMOKE=1`
  env var so they never run on developer machines by accident.
- `docs/REAL_SYSTEM_VALIDATION.md` gets a Windows checklist (kill switch on
  reboot, uninstall leaves no filters, DNS leak test, SSH TOFU, proxy mode) for
  the maintainer's first run on real hardware.

## Calls made by the designer (check these)

- Group-membership authorisation instead of per-request elevation.
- Restricted-token children instead of a dedicated Windows user account.
- tun2socks from xjasonlyu (Go binary) rather than writing our own.
- Minimum Windows 10 2004 (build 19041), x86_64 only.
- Persistent + boot-time WFP filters only while the kill switch is on.
- Upgrades keep the kill switch filters; only uninstall removes them.
- The installer adds the console-session user to `Alizy Users`.
- The service adds scoped Defender inbound rules only while LAN sharing is on.
- Privileged smoke tests run on the Windows CI runner.

## Left to the builder

- Exact WFP layers/weights per filter and the boot-time filter set.
- Whether to bind WireGuardNT by hand or via a crate.
- Batching strategy for large split-route sets.
- Wintun adapter ownership between daemon and tun2socks under the restricted
  token.

## Implementation notes (decided while building)

* **OpenSSH is bundled** (Win32-OpenSSH in the install folder's `openssh\`), not the
  built-in client: Windows 10 ships OpenSSH 8.1, older than the 8.4 needed for
  `SSH_ASKPASS_REQUIRE=force`. `TunnelRules.ssh_client_ids` lets both `ssh.exe` and
  `ssh-keyscan.exe` reach the server under the kill switch.
* **tun2socks is MIT**, not GPL (v2.7.0). It runs with the service's token in a
  kill-on-close job (creating the Wintun adapter needs it); ssh and ssh-keyscan run
  under the restricted token.
* WireGuardNT **1.1** (layout checked against its `wireguard.h`), Wintun 0.14.1.
* The daemon's resolver takes DNS servers from the adapters on Windows (no
  resolv.conf); salts and DNS IDs use the OS CSPRNG on every platform.
* The installer is English-only (Tauri's NSIS translations may lack Farsi).

