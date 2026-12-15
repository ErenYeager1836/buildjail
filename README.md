# buildjail

[![CI](https://github.com/ErenYeager1836/buildjail/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/buildjail/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey.svg)

**Run package build scripts with no network and no access to your secrets.**

Building a Rust crate or a Python sdist runs code written by every dependency:
`build.rs`, proc macros, `setup.py`, PEP 517 backends. That code runs as you,
next to your SSH keys, cloud credentials, registry tokens and an open network.
One compromised package is enough to steal all of them.

npm fixed this in 2026 by turning install scripts off. Rust and Python can't, because
real packages have to compile C, generate code and probe the system at build time.
buildjail lets that code run and takes away what an attacker wants.

```console
$ buildjail run --cargo -- cargo build --offline
```

![Demo: a real run, recorded from docs/demo/demo.sh](docs/demo.gif)

Inside the jail, a build step:

| can | cannot |
|-----|--------|
| read the system, its own sources and the toolchain | read `~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.cargo/credentials.toml`, … |
| run compilers, `pkg-config`, `make`, `cmake` | open any TCP or UDP socket, or resolve DNS |
| write its own output dir and a private temp dir | write your source tree, shell rc files or other crates' outputs |
| use the jobserver Cargo gives it | see `GITHUB_TOKEN`, `AWS_*`, `CARGO_REGISTRY_TOKEN`, `SSH_AUTH_SOCK`, … |
| | talk to ssh-agent, gpg-agent, D-Bus or the Docker socket |
| | read its parent's environment or memory, ptrace, or signal it |
| | leave a daemon running after the build |

It needs no root, no container runtime, no setuid helper and no daemon. It is a
single binary using Linux [Landlock](https://docs.kernel.org/userspace-api/landlock.html),
seccomp-bpf and, where the kernel allows, namespaces.

## Status

v0.1, Linux only. Every enforced control has an escape test (see
[Threat model](docs/THREAT_MODEL.md)). macOS and Windows have a written design but no
code yet. This is new security software: please read the threat model before relying
on it, and report bypasses as described in [SECURITY.md](SECURITY.md).

Tested on real packages: every one of the 496 top crates that builds normally also
built in the jail, and so did 283 of the 285 top PyPI sdists that build normally.
See [SCAN.md](SCAN.md) for the method, the two failures and what was refused.

## Install

```console
$ cargo install --git https://github.com/ErenYeager1836/buildjail
$ buildjail doctor
kernel                    6.18.44
landlock ABI              7
  filesystem rules        yes
  TCP rules (ABI 4)       yes
  signal/socket scoping   yes
  Unix connect (ABI 9)    no
seccomp                   yes
network namespace         yes

buildjail can enforce its default (strict) policy on this machine.
```

Requirements: Linux 5.13+ with Landlock enabled (the default on Ubuntu 22.04+,
Debian 12+, Fedora 35+, Arch) and seccomp. Newer kernels add layers: TCP rules from
6.7, signal and abstract-socket scoping from 6.12, Unix-socket rules from 7.1.
If Landlock or seccomp is missing, buildjail refuses to run unless you pass
`--allow-weaker`.

Running as root works, but the jailed step keeps no capabilities. It can open only
files that uid 0 owns or that are world-accessible, so keep toolchains and sources
out of other users' private home directories.

## Use it

Dependencies are always downloaded first, outside the jail. The jailed phase is offline.

### Rust: whole build (stable Cargo)

```console
$ cargo fetch
$ buildjail run --cargo -- cargo build --offline
```

Covers every build script and proc macro. Cargo gets a shadow `CARGO_HOME` that
links to your registry cache but not to `credentials.toml`.

### Rust: one jail per build script (nightly Cargo)

Cargo's experimental [`[host] runner`](https://github.com/rust-lang/cargo/issues/16591)
calls a wrapper for each build script. buildjail then lets each script write only its
own `OUT_DIR`:

```console
$ cargo +nightly build -Zhost-config -Ztarget-applies-to-host \
    --config 'host.runner=["buildjail", "cargo-runner", "--"]'
```

### Rust: proc macros (stable Cargo)

Proc macros run inside `rustc`, which Cargo's runner cannot wrap. Use buildjail as
the rustc wrapper:

```console
$ RUSTC_WRAPPER=buildjail cargo build
```

Each `rustc` may read the paths its own flags name and write its output dirs.
Combine it with the host runner on nightly to jail both build scripts and proc macros.

### Python: build a wheel from an sdist

```console
$ pip download --no-deps --no-binary :all: somepkg==1.2.3 -d sdists
$ tar xzf sdists/somepkg-1.2.3.tar.gz
$ buildjail pep517 requires somepkg-1.2.3          # [build-system].requires
setuptools>=61
$ python -m venv .build-venv && .build-venv/bin/pip install 'setuptools>=61'
$ buildjail pep517 wheel --python .build-venv/bin/python --out dist sdists/somepkg-1.2.3.tar.gz
```

buildjail acts as the PEP 517 frontend: it unpacks the sdist in a private temp dir,
imports the backend and calls `build_wheel`. The source tree stays read-only, and
the build environment's scripts (`maturin`, `meson`, `cython`) are on `PATH`.
Python does not write bytecode caches into the jail, and `[package.<name>]` in your
policy applies to the sdist's project name (normalized as in PEP 503).

Rust-backed packages (maturin, setuptools-rust) also need their crates. Add
`--cargo-fetch`: buildjail runs `cargo fetch --locked` for the sdist's Cargo
manifests outside the jail (from `/`, so no config shipped in the sdist applies,
and no build script runs), then builds offline with a `CARGO_HOME` that has no
credentials. When an sdist has a stale `Cargo.lock`, or none, buildjail falls back
to an unlocked fetch and says so:

```console
$ buildjail pep517 wheel --cargo-fetch --python .build-venv/bin/python --out dist sdists/rpds_py-0.30.0.tar.gz
```

### Anything else

```console
$ buildjail run --write ./out -- make
$ buildjail run --report - -- ./configure     # print what was enforced
```

## See why a build was refused

Add `--audit FILE` to any mode. The jail stays fully enforced; buildjail records
each access it refused, names the package that tried it, and suggests a policy for
the legitimate ones:

```console
$ buildjail run --cargo --audit audit.json -- cargo build --offline
buildjail audit: 2 accesses were refused (2 distinct)
  1 touched credential locations. Treat the package as suspicious.
  read        /home/you/.ssh/id_ed25519  [sneaky-sys build script]  CREDENTIAL
  socket      AF_INET stream (TCP)  [sneaky-sys build script]

If these accesses are legitimate, this policy would allow them (review first):

  [package.sneaky-sys]
  # review: lets this step reach the network
  network = true
```

Credential paths are never suggested. `audit.json` has every refusal with counts.
How it works: [docs/DESIGN.md § 6](docs/DESIGN.md#6-audit-mode).

## In GitHub Actions

```yaml
- uses: ErenYeager1836/buildjail@main  # pin a commit SHA in real use
  with:
    run: cargo build --offline --locked
```

The action builds buildjail (cached), runs `cargo fetch --locked` outside the jail,
then runs your command with every build script and proc macro jailed. The job
summary lists what was refused, with a suggested policy, and the step fails if
anything tried to read a credential location even when the build passed. Inputs:
`run`, `mode` (`cargo` or `plain`), `fetch`, `working-directory`, `args` (extra
`buildjail run` flags such as `--policy .github/buildjail.toml`) and
`fail-on-credential-access`. Outputs: `audit-file`, `refused`, `credential`.
See [action.yml](action.yml).

## When a build needs more

Grant it narrowly, per package, in `~/.config/buildjail/config.toml` (or a file
passed with `--policy`):

```toml
[package.openssl-sys]
read = ["/usr/include/openssl"]

[package.sqlx-macros]
network = true     # compile-time query checks need the database
```

Policy is never read from a dependency's source tree, so a crate cannot grant itself
more. Grants that would expose a credential path (`~`, `~/.cargo`, `~/.ssh`, …) are
refused.

## How it works

| Layer | What it stops | Kernel |
|-------|---------------|--------|
| Landlock filesystem allowlist | reading secrets, writing outside outputs | 5.13+ |
| Landlock network rules | TCP (and UDP from ABI 10) | 6.7+ |
| Landlock scoping | abstract Unix sockets, signals to outside processes | 6.12+ |
| Landlock `RESOLVE_UNIX` | connecting to agent and Docker sockets | 7.1+ |
| seccomp-bpf | non-Unix sockets, `connect()` on older kernels, ptrace, namespaces, mount, BPF, io_uring, x32 syscalls | any |
| capability drop + `SECBIT_NOROOT` | root's `CAP_SYS_PTRACE` reading `/proc/<parent>/environ` | any |
| network namespace (opportunistic) | everything network, again | where unprivileged userns is allowed |
| environment allowlist + secret scrub | tokens in environment variables | any |
| fd hygiene, subreaper, `PDEATHSIG` | leaked file descriptors, leftover daemons | any |

Each network and socket control is tested with the other layers switched off, so the
jail does not quietly depend on the namespace that Ubuntu 24.04 CI runners refuse.
Details in [docs/DESIGN.md](docs/DESIGN.md).

## Benchmarks

Measured on a 4 vCPU Linux 6.18 VM; reproduce with `cargo bench --bench overhead`
and `benches/build.sh <project>`. Full numbers in [BENCHMARKS.md](BENCHMARKS.md).

| | time |
|---|---|
| process start, `/bin/true` vs `buildjail run -- /bin/true` | 1.5 ms vs 4.9 ms (+3.3 ms) |
| clean debug build of ripgrep, plain vs whole-command jail | 11.0 s vs 10.7 s (within noise) |
| same with every build script jailed via `[host] runner` (nightly) | 9.0 s vs 9.2 s |
| same, whole-command jail with `--audit` (15,043 calls checked) | 10.0 s vs 10.5 s |

## Not protected

- Code that runs later from what you built (your crate's library code, a wheel's
  `.pth` file). buildjail protects the build, not the artifact.
- Secrets passed as command-line arguments to other processes (`/proc/<pid>/cmdline`)
  until the PID namespace lands.
- Builds you run inside a malicious *project*: its own `.cargo/config.toml` can
  replace the runner or rustc wrapper.
- Kernel bugs.

## Roadmap

- Mount and PID namespaces where available.
- A scan of the top 5,000 crates and sdists under the default policy.
- macOS (Seatbelt) and Windows (AppContainer) backends, designed in
  [docs/DESIGN.md](docs/DESIGN.md#10-macos-and-windows-design-only-not-in-the-mvp).
- Upstream integration: drafts for [Cargo](docs/upstream/cargo-host-runner.md) and
  [uv / pip](docs/upstream/python-build-runner.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
