# Alizy — Architecture

Alizy is a VPN desktop client (WireGuard and SSH tunnels today) split into **two
processes with different privilege levels** plus a set of platform-neutral Rust
crates. Protocols plug in as drivers behind one connection lifecycle; see
[docs/MULTI_PROTOCOL.md](docs/MULTI_PROTOCOL.md).

```
┌──────────────────────────── user session (unprivileged) ───────────────────────────┐
│  React/TS UI (Vite, Tailwind, Radix, Zustand)                                       │
│        │  Tauri invoke() — typed, allow-listed commands only                        │
│  alizy (Tauri 2 shell, src-tauri/)                                                  │
│    commands.rs ── profile_manager / settings_manager / statistics / logging         │
│        │                    │                                                       │
│        │            alizy-store (SQLx + SQLite, migrations, secret store)           │
│        │                                                                            │
│    daemon_client.rs ── newline-delimited JSON over a Unix socket                    │
└────────┼────────────────────────────────────────────────────────────────────────────┘
         │  /run/alizy/alizyd.sock  (0660 root:alizy, SO_PEERCRED + polkit check)
┌────────┼──────────────────────────── root (systemd service) ───────────────────────┐
│  alizyd (crates/alizyd)                                                              │
│    system_service ── socket server, authorization, request validation               │
│    connection_manager ── one lifecycle for all protocols, supervisor, reconnect      │
│    driver::{wireguard, ssh} ── protocol adapters (TunnelDriver)                     │
│      wireguard_engine  (ip link / wg setconf via stdin, no temp files)              │
│    platform::linux                                                                  │
│      routing_manager   (iproute2, policy routing with owned rule priorities)        │
│      dns_manager       (systemd-resolved per-link DNS; resolv.conf fallback+backup) │
│      firewall_manager  (nftables: one owned table `inet alizy`, atomic replace)     │
│      kill_switch       (policy → firewall plan, verification, persistence)          │
│      network_manager   (`ip monitor` change detection, integrity re-checks)         │
│    state persistence  /var/lib/alizy/state.json (no secrets)                        │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

### Windows

The same two-process split, with Windows mechanisms behind the same seams
(`PlatformAdapter`/`Backend`, `WgOps`, `SshOps`): `alizyd.exe` is a LocalSystem
service reached over `\\.\pipe\alizyd` (DACL: SYSTEM, Administrators, `Alizy Users`);
`alizyd::windows` implements WFP (`wfp.rs`, filters planned by `alizy_core::wfp`), IP
Helper routes/DNS/notifications (`route.rs`, `dns.rs`, `netmon.rs`, `iface.rs`),
WireGuardNT (`wireguard.rs`, buffers in `wgnt.rs`), SSH children under a restricted
token (`ssh.rs`, `token.rs`, `askpass.rs`), Defender rules for LAN sharing
(`defender.rs`) and the service/CLI (`service.rs`, `pipe.rs`, `accounts.rs`). See
[docs/PLATFORMS.md](docs/PLATFORMS.md#windows).

## Crates

| Crate | Purpose | Depends on Tauri? | OS-specific? |
|---|---|---|---|
| `crates/alizy-core` | Config parser/validator/sanitiser, key types (zeroized, redacted `Debug`), profile fingerprints, connection state machine, firewall **ruleset renderer**, routing/DNS **plans**, split-tunnel engine, DNS wire codec, system probe, IPC protocol, platform trait | no | no (probe reads Linux files) |
| `crates/alizy-store` | SQLite schema + migrations, profile manager (import/edit/export/backup), settings/history/log repositories, OS keyring secret store with 0600-file fallback | no | no |
| `crates/alizyd` | Privileged daemon; the Linux and Windows adapters execute the plans produced by `alizy-core` | no | Linux and Windows implementations; other OSes compile to an explicit "unsupported" binary |
| `src-tauri` | GUI shell, tray, Tauri commands, daemon client, status poller | yes | no |

Business logic (what rules to install, what routes to add, which transitions are
legal) lives in `alizy-core` as **pure functions** that return data
(`FirewallPlan` → nft script, `RoutePlan` → argv vectors). The daemon only
executes those plans. This keeps the security-critical logic unit-testable
without root and without Tauri.

## Logical module map

| Spec module | Location |
|---|---|
| profile_manager | `alizy-core::config`, `alizy-core::profile`, `alizy-store::profiles`, `src-tauri/src/commands/profiles.rs` |
| connection_manager | `alizy-core::state`, `alizyd::engine` |
| protocol registry (config model, pure per-protocol planning) | `alizy-core::protocol` |
| protocol adapters | `alizyd::driver` (`TunnelDriver`), `alizyd::driver::{wireguard, ssh}` |
| wireguard_engine | `alizyd::driver::wireguard`, `alizyd::linux::wireguard` |
| network_manager | `alizyd::linux::netmon` |
| firewall_manager | `alizy-core::firewall` (render), `alizyd::linux::firewall` (apply/verify) |
| kill_switch | `alizyd::engine` (policy → plan), persisted in `alizyd::persist` |
| dns_manager | `alizy-core::dns`, `alizyd::linux::dns` |
| routing_manager | `alizy-core::routing`, `alizyd::linux::routing` |
| platform_adapter (firewall, routes, DNS for any tunnel) | `alizy-core::platform` trait, `alizyd::engine::Backend`, `alizyd::linux` impl |
| system_service | `alizyd::server`, `alizyd::auth`, packaging/linux |
| settings_manager | `alizy-store::settings`, `src-tauri/src/commands/settings.rs` |
| statistics_manager | `alizy-store::history`, `src-tauri/src/poller.rs` |
| logging_manager | `tracing` in both processes, `alizy-store::db` events table (redacted), Logs screen |
| split tunnelling (rules, precedence, compile) | `alizy-core::split` |
| LAN forward proxy (share the tunnel with other devices) | `alizy-core::ipc` (config/status), `alizy-core::firewall` (`lan_proxy_port` reply rule), `alizyd::lan_proxy` (listener), `alizyd::engine` (`set_lan_proxy`), `src-tauri` `lan_proxy_get`/`lan_proxy_set`, Settings → Network |
| domain resolution engine | `alizy-core::dnswire` (codec), `alizyd::resolver` (I/O, TTL cache) |
| Linux distribution / capability detection | `alizy-core::sysprobe` (`alizyd --probe`, Settings → System Check) |

## Connection state machine

```
             connect                 tunnel up
Disconnected ───────► Connecting ───────────────► Connected
   ▲   ▲                 │ fail (KS on → Protected, off → Error)   │ handshake stale / link lost
   │   │                 ▼                                         ▼ (auto-reconnect)
   │   └────────── Disconnecting ◄──── disconnect ──────────── Reconnecting
   │                     │ (KS on)                                  │ fail
   │                     ▼                                          ▼
   └── KS off ───── Protected ◄─────────────────────────────────  Error
```

`Protected` means *no tunnel, kill switch blocking*. Legal transitions are
encoded in `alizy-core::state::transition` and covered by unit tests; the daemon
refuses to move along an illegal edge.

## Profile switching (atomic)

1. Resolve the new endpoint(s).
2. Render the firewall plan for the **new** tunnel and apply it in a single nft
   transaction (`table`/`delete table`/`table {…}` in one `nft -f -` run). The
   kill-switch drop rule is never removed — only the endpoint allow-rule changes.
3. Tear down the old interface (traffic is now dropped, not leaked).
4. Bring up the new interface, routes, DNS.
5. On any failure the rules from step 2 remain → fail closed.

## SSH tunnel backend

SSH profiles use the same `alizy0` interface, state machine, kill switch and
routing plans as WireGuard; only the tunnel itself differs.

| Component | Location | Runs as |
|---|---|---|
| Profile model, validation, fingerprint | `alizy-core::ssh` | — |
| Firewall: server TCP exception, SOCKS-port `skuid` rules, UDP reject | `alizy-core::firewall` (`TunnelRules`) | — |
| Forwarder upstreams, `127.77.0.1` DNS plan | `alizy-core::routing` | — |
| Protocol driver (host-key decision, DNS upstreams, firewall exceptions) | `alizyd::driver::ssh` | root (in-daemon) |
| `ssh -N -D 127.0.0.1:<port>` (password auth, pinned host key) | `alizyd::linux::ssh` | alizy-ssh |
| `ssh-keyscan` (trust on first use) | `alizyd::linux::ssh::keyscan` | alizy-ssh |
| `badvpn-tun2socks` (TUN `alizy0` ↔ SOCKS) | `alizyd::linux::ssh` | alizy-ssh |
| One-shot password helper (`SSH_ASKPASS` = alizyd itself) | `alizyd::askpass` | root (server), alizy-ssh (client) |
| DNS forwarder on `127.77.0.1:53` (DNS-over-TCP via SOCKS) | `alizyd::socks_dns` | root (in-daemon) |
| Bring-up cancellation (lock-free; fired by disconnect/connect) | `alizyd::cancel` | — |
| Password storage | `alizy-store` (keyring / 0600 file, never SQLite) | user |

Bring-up order (the generic lifecycle in docs/MULTI_PROTOCOL.md §3): firewall
for the new tunnel → (unknown key: keyscan, stop and ask the user) → known_hosts → TUN owned by alizy-ssh → askpass → ssh →
readiness (a SOCKS5 greeting answered by a listener owned by alizy-ssh) →
tun2socks → DNS forwarder → routes → system DNS. The bring-up holds the engine
lock; `disconnect`/`connect` cancel it through `alizyd::cancel` before waiting
for the lock, so they complete within about a second. Status reads never wait.

## Data locations

| Data | Location | Permissions |
|---|---|---|
| Profiles, settings, history, logs | `$XDG_DATA_HOME/io.alizy.app/alizy.db` | dir 0700, file 0600 |
| Split rules + DNS cache | `/var/lib/alizy/state.json` (daemon-owned so protection works before login) | 0600 root |
| Private keys / PSKs | Secret Service (libsecret/KWallet) via `keyring`; fallback `$XDG_DATA_HOME/io.alizy.app/secrets/<id>.json` | 0600, dir 0700 |
| Daemon state (policy, kill-switch flag) | same file | 0600 root |
| resolv.conf backup (non-resolved systems only) | `/var/lib/alizy/resolv.conf.backup` | 0600 root |
| IPC socket | `/run/alizy/alizyd.sock` | 0660 root:alizy |

## Platform adapters

The `PlatformAdapter` trait in `alizy-core::platform` describes capabilities
(firewall apply/verify, routes and DNS for a tunnel interface, teardown); it is
protocol-neutral. Only Linux is implemented.
Windows (WireGuardNT + embeddable service + WFP) and macOS (WireGuardKit +
NEPacketTunnelProvider) are **documented, not implemented** — see
`docs/PLATFORMS.md`. The daemon binary on those targets exits with an explicit
"unsupported platform" error rather than pretending to work.

## Distribution

| Artifact | Built by | Installs |
|---|---|---|
| `Alizy-x86_64.AppImage` | `tauri build --bundles appimage` on Ubuntu 22.04 | nothing; runs from any path as the user (`~/Applications` when added by the installer) |
| `alizy-installer-x86_64` | `scripts/release/build.sh` | `alizyd` → `/usr/local/bin`, unit → `/usr/local/lib/systemd/system`, sysusers → `/usr/local/lib/sysusers.d`, polkit action → `/usr/share/polkit-1/actions`, manifest and a copy of itself → `/usr/local/lib/alizy` |
| optional pacman packages | `packaging/aur/PKGBUILD`, `packaging/arch/PKGBUILD` | the same files under `/usr` |

The installer (`packaging/installer/alizy-installer.sh` + a tar payload) refuses to
manage a package-installed service, upgrades with rollback, and on uninstall removes
Alizy's firewall/routing/DNS state before its files. Release process:
[docs/RELEASING.md](docs/RELEASING.md); tests: [docs/TESTING.md](docs/TESTING.md).
