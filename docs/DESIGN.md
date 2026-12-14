# buildjail: design

Status: implemented as the v0.1 MVP, 13 Dec 2026. Sections marked *(planned)* are not built yet.

## 1. Problem

Installing a Python sdist or building a Rust crate runs code that every dependency
author wrote: `setup.py` and PEP 517 backends, `build.rs`, and proc macros. That code
runs as the developer, with their SSH keys, cloud credentials, tokens in the
environment and open network. One malicious or compromised package is enough to
steal all of them, and CI jobs are worse because they hold deploy tokens.

npm solved this in 2026 by turning install scripts off. Python and Rust cannot,
because a large share of real packages must compile C, generate code or probe the
system at build time. What they need is to let that code run but take away what an
attacker wants: the network, the secrets and the ability to write outside the build.

## 2. Goals and non-goals

Goals:

1. A build step can do its legitimate job (read sources and the toolchain, run
   compilers, write its outputs) and nothing an attacker needs.
2. No root, no setuid helper, no daemon, no container runtime. One static Rust binary.
3. Works on a stock CI runner (GitHub Actions `ubuntu-24.04`) and a stock developer
   laptop, degrading to the strongest isolation the kernel allows and saying so.
4. One policy model across ecosystems, stored in a reviewable file.
5. Fail closed: if the requested isolation cannot be applied, refuse to run unless
   the user explicitly lowers the bar.
6. Audit mode that shows what a build tried to touch, so policy can be widened by
   evidence rather than guessing.
7. Small enough to be embedded upstream (Cargo, uv, pip) rather than installed as an app.

Non-goals:

- Protecting against malicious code in the *artifact* (a crate's library code, a
  wheel's `.pth` file, a post-install import). That code runs later, as your program.
  buildjail protects the build, not the result.
- Protecting against kernel exploits. We rely on the kernel's own security boundaries.
- Reproducible or hermetic builds. Isolation helps, but bit-for-bit reproducibility
  is Nix's or Bazel's job.
- Fetching dependencies. Downloads stay with the package manager, outside the sandbox.

## 3. Integration modes

The sandbox is one engine with four front ends. Each picks a policy profile.

| Mode | Command | Covers | Available | Grain |
|------|---------|--------|-----------|-------|
| Whole command | `buildjail run --cargo -- cargo build --offline` | build.rs, proc macros, rustc, linkers, setup.py | Stable today, any tool | Coarse: one policy for the whole build |
| Cargo host runner | `[host] runner = ["buildjail", "cargo-runner", "--"]` | Each build script, separately | Cargo nightly with `-Zhost-config -Ztarget-applies-to-host` (verified on nightly 2026-12-11) | Fine: script writes only its own `OUT_DIR` |
| rustc wrapper | `RUSTC_WRAPPER=buildjail` | Proc macros (run inside rustc) | Stable today | Per crate compile |
| PEP 517 | `buildjail pep517 wheel <sdist>` | `setup.py`, any PEP 517 backend | Today, with pip, uv or `build` | Per package |

Why four: proc macros run inside `rustc`, so Cargo's runner hook cannot reach them
(cargo#16591 says so). Build scripts on stable Cargo have no hook at all, so the
whole-command mode is the only option there until the hook stabilises.

Whole-command mode with `--cargo` gives Cargo a *shadow* `CARGO_HOME` inside the
private temp dir. It links back to the real `registry/`, `git/`, `bin/` and
`config.toml`, but not to `credentials.toml`. Cargo needs to create lock and
cache-tracking files at the top of `CARGO_HOME`, and granting that directory would
also expose the credentials file next to them. Python has no hook, so
we act as the PEP 517 frontend for the build step only.

The download phase always runs outside: `cargo fetch`, or `pip download` / `uv` for
the sdist and its build requirements into a local wheelhouse. The sandboxed phase
then runs fully offline (`--offline`, `--no-index --find-links`).

## 4. Isolation layers (Linux)

Each layer is independent. If one is missing on a kernel, the others still hold, and
the run report states which layers were active.

### 4.1 Always applied (no privileges needed)

1. **`PR_SET_NO_NEW_PRIVS`.** Required for the rest; also stops setuid escalation.
2. **Landlock filesystem rules (ABI 1+, kernel 5.13+).** Landlock is an allowlist, so
   the home directory is invisible unless a path in it is granted. Default grants:
   - read + execute: `/usr`, `/lib*`, `/bin`, `/sbin`, `/etc` (minus a denylist we
     cannot express, see threat model), `/opt`, `/nix/store`, toolchain dirs
     (`~/.rustup/toolchains`, the active Python prefix and venv);
   - read: the package source dir; for Cargo, `~/.cargo/registry/src` and
     `~/.cargo/git/checkouts` only, never `~/.cargo` itself, because
     `~/.cargo/credentials.toml` lives there;
   - read + write: the step's output dir (`OUT_DIR`, the wheel dir) and a fresh
     private `TMPDIR`. Not all of `/tmp`, which holds other programs' sockets.
   - `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/tty` style nodes; `/proc` and `/sys` read.
3. **Landlock network rules (ABI 4+, kernel 6.7+).** Deny TCP bind and connect (and UDP from ABI 10).
4. **Landlock scoping (ABI 6+, kernel 6.12+).** Deny connecting to abstract Unix
   sockets and sending signals outside the sandbox.
5. **seccomp-bpf filter.** Deny `socket()` for every family except `AF_UNIX` (this
   covers UDP, raw, netlink and packet sockets that Landlock does not), deny
   `connect()` on Unix sockets in fallback mode (see 4.3), and deny `io_uring_setup`,
   `ptrace`, `process_vm_readv/writev`, `bpf`, `perf_event_open`, `keyctl`,
   `add_key`, `request_key`, `userfaultfd`, `mount`, `unshare(CLONE_NEWUSER)` and
   kernel module calls. Default action for listed calls is `EPERM`, not kill, so
   well-behaved builds that probe for a feature see a normal error.
6. **Environment scrubbing.** Start from an allowlist (`PATH`, `HOME`, locale, `CC`,
   `CFLAGS` family, `CARGO_*` set by Cargo, `RUST*`, `PYTHON*`, `PKG_CONFIG*`, `TARGET`,
   `HOST`, `OUT_DIR`, `NUM_JOBS`, `PROFILE`, `DEBUG`, `OPT_LEVEL`, `MAKEFLAGS`,
   `CARGO_MAKEFLAGS`), then drop anything matching secret patterns even if allowed:
   `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*_KEY`, `AWS_*`, `GOOGLE_*`, `AZURE_*`,
   `SSH_AUTH_SOCK`, `GPG_AGENT_INFO`, `DBUS_SESSION_BUS_ADDRESS`, `CARGO_REGISTRY_TOKEN`,
   `TWINE_*`, `PYPI_*`, `NPM_TOKEN`, `GH_*`, `GITHUB_TOKEN`, `ACTIONS_*`.
7. **File descriptor hygiene.** Close every inherited fd except stdio and the
   jobserver fds named in `MAKEFLAGS`/`CARGO_MAKEFLAGS`.
8. **Capabilities.** Drop the bounding, ambient, effective, permitted and
   inheritable sets and lock `SECBIT_NOROOT`, so a step started as root (common in
   CI containers) holds no capabilities and cannot regain them at `execve`. This
   came out of testing: with `CAP_SYS_PTRACE`, root could read
   `/proc/<parent>/environ` even under Landlock.
9. **Process lifetime.** Become a child subreaper; when the step exits, kill every
   remaining descendant, so a double-forked daemon cannot outlive the build.

### 4.2 Added when unprivileged user namespaces work

Ubuntu 23.10+ restricts unprivileged user namespaces through AppArmor, so this
layer is opportunistic, never required. The test suite proves each network control
holds with this layer switched off.

- **Network namespace (built):** an empty netns. Belt and braces with 4.1.
- **Mount namespace *(planned)*:** private tmpfs over `/tmp`, `/run/user/$UID`, `/dev/shm` and
  `$HOME`, then bind back only the granted paths. Hides socket files and secrets
  even from path-based tricks Landlock cannot see.
- **PID namespace *(planned)*** with a fresh `/proc`: the step cannot see other processes at all,
  and killing the namespace's init kills everything left over.
- **IPC and UTS namespaces *(planned)*.**

### 4.3 Fallback when user namespaces are blocked

Landlock controls `connect()` on named Unix sockets only from ABI 9 (Linux 7.1,
`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`). On ABI 9+ buildjail relies on that and leaves
`connect()` alone. On older kernels, without a mount namespace to hide `/run/user/$UID/*` (ssh-agent, gpg-agent,
D-Bus, the Docker socket), buildjail denies `connect()` on `AF_UNIX` sockets with
seccomp. `socketpair()` still works, so pipes and jobserver-style IPC are fine. A
build that legitimately talks to a local daemon must opt in with a policy entry.

seccomp cannot read `connect()`'s address, so it cannot let a TCP connect through
while refusing a Unix one. When a policy allows the network on such a kernel,
buildjail refuses to *create* `AF_UNIX` sockets instead and leaves `connect()`
alone. glibc's resolver then falls back from nss-resolve and nscd to plain DNS.
(v0.1 refused `connect()` regardless, so `network = true` could not connect on
any kernel older than 7.1; `t05_allow_network_really_allows_tcp` guards this.)

### 4.4 Capability detection and the run report

At start, buildjail probes the Landlock ABI with `landlock_create_ruleset(NULL, 0,
LANDLOCK_CREATE_RULESET_VERSION)` and checks seccomp support. Namespace support is
read from sysctls on every run (a fork-based probe cost about 1 ms per run) and
tested for real by `buildjail doctor`. `--report FILE` writes JSON:

```json
{"landlock_abi": 7, "filesystem": "landlock",
 "network": "denied: landlock + seccomp (+ netns where permitted)",
 "unix_sockets": "connect denied: seccomp", "signals": "scoped: landlock",
 "env_dropped_secrets": ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY"], "exit_code": 0}
```

By default buildjail refuses to run unless Landlock (any ABI) and seccomp are both
available. `--allow-weaker` is the explicit opt-out.

## 5. Policy file

TOML, layered in this order: the built-in profile for the mode, then
`~/.config/buildjail/config.toml`, then `$BUILDJAIL_POLICY`, then `--policy FILE`,
then command-line flags. A `[default]` table applies to every step; a
`[package.<name>]` table applies only when Cargo reports that package
(`CARGO_PKG_NAME`), so widening stays narrow. Unknown keys are errors, so a typo
cannot silently weaken or strengthen a policy.

A file inside a dependency's source tree is never read: otherwise a malicious
crate could ship a policy that grants itself the network (threat T22).

```toml
# ~/.config/buildjail/config.toml
[default]
env = ["SOURCE_DATE_EPOCH"]

[package.openssl-sys]
read = ["/usr/include/openssl", "/usr/lib/x86_64-linux-gnu/pkgconfig"]

[package.sqlx-macros]
network = true          # compile-time query checks talk to a database

[package.some-crate]
read-exec = ["/opt/custom-toolchain"]
write = ["/var/cache/some-crate"]
unix-connect = false
```

Policy is data, not code, so it can be shared, reviewed in a PR, and later
published as a community allowlist. Grants that would expose a known credential
path (`~`, `~/.cargo`, `~/.ssh`, ...) are refused outright.

## 6. Audit mode

`--audit FILE` (on every mode; a directory collects one file per step, and
`RUSTC_WRAPPER=buildjail` reads it from `$BUILDJAIL_AUDIT`) keeps
the jail fully enforced and records every access it refused, so a failed build says
why it failed:

```console
$ buildjail run --cargo --audit audit.json -- cargo build --offline
buildjail audit: 2 accesses were refused (2 distinct)
  1 touched credential locations. Treat the package as suspicious.
  read        /home/you/.ssh/id_ed25519  [sneaky-sys build script]  CREDENTIAL
  socket      AF_INET stream (TCP)  [sneaky-sys build script]
```

followed by a policy file that would allow the non-credential ones. An earlier plan
was an "observe, don't deny" mode; enforcing while recording is safer, because
audit mode is then safe to run on code you do not trust, which is exactly when
you want to know what it tried.

Landlock reports its own denials only to the kernel audit log, which needs root. So
buildjail adds a third seccomp filter that returns `SECCOMP_RET_USER_NOTIF` for the
file-creating and file-opening calls (`openat`, `openat2`, `execve`, `execveat`,
`mkdirat`, `unlinkat`, `renameat2`, `linkat`, `symlinkat`, `mknodat`, `truncate`
and their legacy x86-64 forms) and for `socket` and `connect`. The child installs it
after Landlock and passes the listener fd to a supervisor thread in buildjail over
a socket pair before `execve`.

- **File calls** are answered with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`: the kernel
  runs them unchanged and Landlock still decides. The supervisor reads the path from
  the step's memory (`process_vm_readv`), resolves it against the step's cwd or
  dirfd (and `/proc/self` against the step, not itself), and checks it against the
  same rules Landlock was given. If Landlock will refuse it, it is recorded. The
  step can race the path read, which can only make the *log* wrong, never the
  decision. Missing files are skipped: they fail with `ENOENT` before Landlock is
  asked, and `PATH` lookups try many.
- **socket and connect** are removed from the main seccomp filter in audit mode and
  decided by the supervisor with the same rules (`socket`'s domain and type are
  registers, so there is no race). Addresses read from memory are only logged.
- **Fail closed.** If the supervisor stops answering, the kernel fails every
  notified call with `ENOSYS`.
- **Attribution.** The supervisor reads `CARGO_PKG_NAME` and the executable of the
  calling process, so whole-build mode still says which package's build script or
  rustc run (and so which proc macros) did it.
- **Suggestions** group refused reads by directory, per package, and never suggest
  a grant that `check_sensitive` would refuse. Credential paths are listed as such
  and never suggested.

Cost: one round trip per watched call. See [BENCHMARKS.md](../BENCHMARKS.md).

## 7. Architecture

```
src/
├── audit.rs            audit mode: notification filter, supervisor, suggestions
├── main.rs             CLI: run, cargo-runner, rustc-wrapper (also auto-detected), pep517, doctor
├── modes.rs            the policy for each entry point; PEP 517 frontend
├── policy.rs           Policy, buildjail.toml schema, merge, sensitive-path guard
├── env.rs              environment allowlist and secret scrubbing
├── probe.rs            kernel capability detection
├── sandbox/
│   ├── mod.rs            spawn, fd hygiene, netns, capability drop, reaper, report
│   ├── landlock_rules.rs filesystem, network and scope rules (landlock crate)
│   └── seccomp.rs        BPF filters (seccompiler crate, no libseccomp C dependency)
└── bin/buildjail-probe.rs  escape-test helper, built only with --features probe
```

Spawn order inside the child, between `fork` and `execve`: mark inherited fds
close-on-exec (keeping jobserver fds), `PR_SET_PDEATHSIG`, enter a network
namespace if permitted, drop capabilities, Landlock `restrict_self` (which also sets
`no_new_privs`), seccomp load (last, because earlier steps use calls it denies),
`execve`. The Landlock ruleset and BPF programs are built in the parent, so the
child only makes syscalls. The parent stays outside the sandbox to reap and report.

Dependencies are kept small: `landlock`, `seccompiler`, `libc`, `serde`, `toml`,
`clap`, `anyhow`. `cargo-deny` runs in CI.

## 8. Testing

- **Unit tests** for policy merge, env scrubbing and path expansion.
- **Escape tests** (the core of the suite): small hostile programs run under the
  sandbox and must fail. Read `~/.ssh/id_ed25519`, read `~/.cargo/credentials.toml`,
  read `/proc/$PPID/environ`, open TCP and UDP sockets, resolve DNS, connect to a
  Unix socket in `/run/user`, write outside `OUT_DIR`, signal the parent, ptrace the
  parent, survive past the step via double fork, create a user namespace to shed
  the filter, use `io_uring` to open a socket.
- **Compatibility tests:** real crates (`openssl-sys`, `ring`, `libz-sys`, `cc`,
  `bindgen`, `serde_derive`) and sdists (`pyyaml`, `psutil`, `numpy` source build)
  must still build under the default profile.
- **Matrix CI:** GitHub Actions `ubuntu-24.04` (userns restricted, fallback path) and
  `ubuntu-22.04` (userns allowed), plus a kernel matrix in VMs via `virtme-ng` for
  Landlock ABI 1, 4 and 6 behaviour.

## 9. Benchmarks

- Sandbox setup cost per spawn (target: under 2 ms), measured with `hyperfine` on
  `buildjail run -- /bin/true` against plain `/bin/true`.
- End-to-end: clean `cargo build` of three real projects (ripgrep, a crate with many
  build scripts such as `tokio` + `openssl`, and one heavy proc-macro user) and a
  `pip wheel` of five sdists, with and without the sandbox. Target: under 3% overhead.
- Published in `BENCHMARKS.md` with the exact machine and commands, regenerated in CI.

## 10. macOS and Windows (design only, not in the MVP)

**macOS.** Use the Seatbelt sandbox through `sandbox_init` with a generated SBPL
profile: `(deny default)`, allow `file-read*` on system and toolchain paths,
`file-write*` on the output and temp dirs, `(deny network*)`, and no `mach-lookup`
except what compilers need. `sandbox-exec` is deprecated in name but is what
Chromium, Bazel and several agent sandboxes rely on today. Gaps: no per-process
env hiding beyond scrubbing; Keychain access is via mach services, which the
profile must deny.

**Windows.** Run the step in an AppContainer with no `internetClient` capability
(blocks network), grant the AppContainer SID ACLs only on the output and temp dirs,
and put it in a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` for cleanup.
Gaps: AppContainer cannot read most of the user profile by default, which is what
we want, but MSVC toolchain paths need explicit grants; Credential Manager access
must be checked.

## 11. Upstream path

1. Ship `buildjail run` and `pep517` modes, publish a scan of the top crates and
   sdists under the default profile.
2. Implement the `cargo-runner` mode against cargo#16591's proposed `[host] runner`
   interface (`runner args… <build-script> <args…>`), test on nightly once it lands,
   and report results on the issue.
3. Propose an equivalent `build-runner` setting to uv and pip (draft in
   `docs/upstream/uv-build-runner.md`), using the same argv contract so one tool
   serves every ecosystem.

## 12. Open questions

1. Name: `buildjail` is free on crates.io, PyPI and GitHub. Alternatives: `sandbuild`, `buildfence`.
2. Licence: Apache-2.0 OR MIT (Rust ecosystem default, easiest for Cargo/uv to embed).
3. Should the default profile allow reading all of `/etc`? Some builds need
   `/etc/ssl` and `ld.so.conf`; `/etc` can contain secrets on misconfigured hosts.
   Current choice: allow, minus a short denylist enforced only when a mount namespace exists.

## 13. What building the MVP taught us

1. **Root defeats Landlock's ptrace check.** As root, a jailed step could read
   `/proc/<buildjail>/environ`, and with it every secret buildjail had just
   scrubbed. The cause is `CAP_SYS_PTRACE`. The fix is to drop all capabilities
   (section 4.1, item 8). It is covered by `t04_read_parent_environ_landlock_alone`
   and `t15_capabilities_are_dropped`. A side effect: root inside the jail has
   no `CAP_DAC_OVERRIDE`, so it can only open what uid 0 owns or what is
   world-accessible. CI found this when root could not reach a toolchain under
   another user's `0750` home directory.
2. **rustc needs exactly what its flags name.** Proc macros are loaded from
   `--extern` paths and `-L dependency=` dirs. Granting the paths those flags name,
   rather than guessing from `--out-dir`, made ripgrep build under the wrapper.
3. **Cargo rewrites `Cargo.lock` on every build.** The cargo profile grants the
   lock file itself, never the project directory, so `cargo fetch` must run first.
4. **Cargo's `[host] runner` works today on nightly** with `-Zhost-config
   -Ztarget-applies-to-host`. Cargo calls the runner as
   `runner args… <build-script> <args…>`, with `OUT_DIR`, `CARGO_MANIFEST_DIR`,
   `CARGO_PKG_NAME` and the jobserver in `CARGO_MAKEFLAGS`.
5. **Distro Python packages are not a PEP 517 baseline.** Debian's patched
   setuptools failed with a stock CPython. The PEP 517 mode expects a venv with the
   build requirements installed from PyPI (`buildjail pep517 requires`).
