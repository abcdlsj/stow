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
- Known environment gap: `--target x86_64-unknown-linux-gnu` cross-build could
  not run on the release host (missing prebuilt std, `subtle` / `typenum` fail
  to compile). Local toolchain limitation, not a repo defect.
