# Windows development from Linux

Alizy's Windows code (`cfg(windows)`) can be type-checked and linted on Linux
without a Windows machine. Real behaviour is only exercised on Windows (CI's
`windows` job and the privileged smoke tests).

## One-time setup

```bash
mise install rust@1.100.0          # rustup-managed toolchain in ~/.cargo
rustup target add --toolchain 1.100.0 x86_64-pc-windows-msvc
cargo +1.100.0 install cargo-xwin --locked
```

`cargo-xwin` downloads the Microsoft CRT and Windows SDK headers/libraries on
first use (about 1 GB, under `~/.cache/cargo-xwin`) and accepts the Microsoft
licence for them (`XWIN_ACCEPT_LICENSE=1`). `clang`, `lld-link` and `llvm-lib`
must be installed (Arch: `clang lld llvm`).

## Checking

```bash
export PATH=$HOME/.cargo/bin:$PATH RUSTUP_TOOLCHAIN=1.100.0 XWIN_ACCEPT_LICENSE=1
export CARGO_TARGET_DIR=target/xwin   # keep Windows artefacts apart from Linux ones
eval "$(cargo xwin env --target x86_64-pc-windows-msvc)"
cargo clippy --target x86_64-pc-windows-msvc --workspace --all-targets -- -D warnings
```

Use `cargo xwin env` + plain `cargo clippy` rather than `cargo xwin clippy`:
the latter mixes host and target metadata for build-script dependencies.
