# Changelog

## Unreleased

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
