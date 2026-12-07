# Changelog

All notable changes to this project are documented here. This file is the
single source of truth for release tag bodies.

## Unreleased

_Nothing yet._

## v0.2.0 — 2026-12-07

The first stable v0.2 release. **No prebuilt artifacts are attached** — build
from source (see below).

### Added

- **Parallel incremental sync** — v0.2 completes pure Rust core work: Vault /
  Scope / Collection / Policy / Layer / LocalStore split out of the old
  monolithic design.
- **Durable locking** — advisory file locks (`File::lock`, blocking exclusive)
  held across process restarts.
- **Go SDK v0.2** — `stow` / `driver` / `crypto` / `onboard` / `profile`
  packages with a frozen public API.
- **stowd v2** — companion daemon, source-only for now (prebuilt binaries are a
  separate decision).

### Fixed

- **Go SDK now builds and vets on Windows, Linux, and js/wasm.** The locking
  primitives were split behind build tags instead of calling `syscall.Flock`
  unconditionally:
  - `lock_unix.go` — `syscall.Flock` (semantics unchanged)
  - `lock_windows.go` — `windows.LockFileEx` / `UnlockFileEx` (`x/sys`, now a
    direct dependency; `go mod tidy` is clean)
  - `lock_other.go` — no-op for `js` / `wasip1` / `plan9`

### Build requirements

- **Rust 1.89+** — declared as `rust-version = 1.89` in the workspace. The core
  uses `File::lock()`, stabilized in `1.89.0`.
- **Go 1.2x** — standard toolchain; `x/sys` is a direct dependency.

### Verification performed for this tag

Gates re-run on `8a9eff7` in a detached worktree:

- Go: `build` / `vet` / `test` on darwin; `GOOS=windows|linux|js/wasm` build;
  `GOOS=windows` vet and `go test -c`; `go mod tidy -diff` empty.
- Rust: `cargo fmt --all --check`, `clippy --workspace --all-targets -D
  warnings`, `test --workspace` all green.
- MSRV checked with a real `rustc 1.89.0` toolchain, not inferred from a newer
  one.
- Linux cross-build (documented after the tag, in `e1ac774`): `cargo zigbuild
  --target x86_64-unknown-linux-gnu|musl --workspace --all-targets` links both
  targets green once `rustup target add` has run and zig + `cargo-zigbuild` are
  on `PATH`. Plain `cargo build --target ...-linux-gnu` fails on a macOS host
  for two independent reasons, in this order:
  1. **Missing target std** — `rustup target add x86_64-unknown-linux-gnu`;
     without it cargo reports `can't find crate for 'core'` / "the target may
     not be installed".
  2. **No cross C compiler** — once std is present, whatever crypto backend
     `rustls` selects still fails: `cargo` reports `failed to run custom build
     command for <backend>` with `ToolNotFound: failed to find tool
     "x86_64-linux-gnu-gcc"`. The backend depends on how the dependency graph
     resolves (`Cargo.lock` is gitignored): `ring` with `ureq 3.5.x`, or
     `aws-lc-sys` via `aws-lc-rs` with `ureq 3.6.x`. Both failure modes were
     reproduced — one with a stale local lock, one from a fresh
     `cargo generate-lockfile`. zig supplies the CC either way.
  Neither is a repo defect.
- Not yet run: the linux test binaries cannot be executed on macOS. Running
  `cargo test --target x86_64-unknown-linux-gnu -p stow` needs a Linux host or a
  container runtime.
