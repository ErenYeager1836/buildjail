# Changelog

## Unreleased

### Added

- `--audit FILE`: record every access the jail refused, with the package that
  tried it, flag credential paths, and suggest a policy for the rest. The jail
  stays fully enforced (seccomp user notification; see docs/DESIGN.md § 6).
- A GitHub Action (`action.yml`) that runs a build in the jail, writes the
  refusals and a suggested policy to the job summary, and fails on any attempt
  to read a credential location.
- `pep517 wheel --cargo-fetch` for Rust-backed packages (maturin,
  setuptools-rust): fetch crates outside the jail, build offline inside.
- `pep517 wheel` puts the build environment's scripts on `PATH` and lets the
  build run the Rust toolchain, so maturin, meson-python and Cython builds work.
- `pep517 wheel` applies `[package.<name>]` policy using the sdist's normalized
  project name, and stops Python writing bytecode caches inside the jail.
- `--cargo-fetch` falls back to an unlocked fetch when an sdist ships a stale
  `Cargo.lock` or none, and finds manifests when the lock is missing.
- `scan/`: scripts that build the most-downloaded crates and PyPI sdists with
  and without the jail, and the results (see SCAN.md).

### Fixed

- `--allow-network` and `network = true` could not open connections on kernels
  without Landlock ABI 9 (before Linux 7.1), because seccomp refused every
  `connect()`. With the network allowed, seccomp now refuses to create Unix
  sockets instead, so local agents and daemons stay out of reach.

## 0.1.0 (unreleased)

First release. Linux only.

- `buildjail run`, with `--cargo` for whole `cargo build --offline` runs.
- `buildjail cargo-runner` for Cargo's experimental `[host] runner` (cargo#16591).
- `RUSTC_WRAPPER=buildjail` to jail rustc and the proc macros it loads.
- `buildjail pep517 wheel` and `buildjail pep517 requires` for Python sdists.
- `buildjail doctor` and `--report` to show what is enforced.
- Layers: Landlock (filesystem, network, scoping, Unix sockets), seccomp-bpf,
  capability drop, opportunistic network namespace, environment scrubbing, fd
  hygiene and a subreaper.
- Escape tests for every enforced row of the threat model, each layer also tested alone.
