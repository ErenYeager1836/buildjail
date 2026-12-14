# buildjail: threat model

Status: v0.1, 13 Dec 2026. Rows marked *planned* are not enforced yet.

## Assets

| Asset | Where it lives | Why an attacker wants it |
|-------|----------------|--------------------------|
| SSH keys | `~/.ssh` | Push to repos, reach servers |
| Cloud credentials | `~/.aws`, `~/.config/gcloud`, `~/.azure`, `~/.kube` | Cloud takeover |
| Registry tokens | `~/.cargo/credentials.toml`, `~/.pypirc`, `~/.npmrc`, `~/.config/gh` | Publish poisoned packages (worm spread) |
| CI secrets | Environment (`GITHUB_TOKEN`, `ACTIONS_*`, `AWS_*`) | Release and deploy rights |
| Agent sockets | `SSH_AUTH_SOCK`, gpg-agent, D-Bus keyring, Docker socket | Sign as the user, root via Docker |
| Parent process memory and env | `/proc/<pid>/environ`, `/proc/<pid>/mem` | Same secrets, read from Cargo or pip |
| Source tree and other build outputs | Project dir, `target/`, registry cache | Persistent backdoor in what gets shipped |
| Shell and editor config | `~/.bashrc`, `~/.profile`, `~/.config/*/autostart` | Persistence on the developer machine |

## Attacker

A dependency author, or someone who compromised one, controls the code of a
`build.rs`, a proc macro, a `setup.py` or a PEP 517 backend in the dependency graph.
They know buildjail exists and will try to evade it. They do not control the
package manager, the kernel or the project's own config files.

Out of scope: a malicious project you chose to build (it controls `.cargo/config.toml`
and can point `rustc-wrapper` anywhere, as the Rust Internals "bypass for sandboxing"
thread shows); kernel 0-days; code that runs later from the built artifact.

## Threats and controls

| # | Threat | Control | Residual risk |
|---|--------|---------|---------------|
| T1 | Read SSH keys or cloud creds from `$HOME` | Landlock allowlist: home not granted, only `~/.rustup/toolchains`, `~/.cargo/registry/src`, `~/.cargo/git/checkouts` | None for files; mount ns adds a second layer when available |
| T2 | Read registry token in `~/.cargo/credentials.toml` | Grant specific `~/.cargo` subdirs, never `~/.cargo` | Users who widen policy to `~/.cargo` lose this; `doctor` warns |
| T3 | Read secrets from environment | Allowlist plus secret-pattern scrub | A secret under an innocent name (e.g. `FOO=ghp_...`) survives if the name is allowlisted; value-pattern scan (`ghp_`, `AKIA`, `xox`) added as a second pass |
| T4 | Read parent env or memory via `/proc/<ppid>` | Landlock denies ptrace-mode access to processes outside the domain; seccomp denies `ptrace` and `process_vm_readv`; pid ns hides them when available | Verified by escape test, not assumed |
| T5 | Exfiltrate over TCP | netns (if available) + Landlock net (ABI 4+) + seccomp `socket()` family filter | None while seccomp holds |
| T6 | Exfiltrate over UDP or DNS | seccomp denies `AF_INET`/`AF_INET6` sockets of any type | DNS via a local Unix-socket resolver (`systemd-resolved` varlink) blocked by T7 |
| T7 | Use ssh-agent, gpg-agent, D-Bus keyring or Docker socket | Landlock ABI 9 `RESOLVE_UNIX`; otherwise seccomp denies `connect()` and datagram Unix sockets (or, when the network is allowed, all Unix socket creation); mount ns (*planned*) hides `/run/user`, `/tmp`; `SSH_AUTH_SOCK` and friends scrubbed; Landlock ABI 6 scopes abstract sockets | On ABI < 6 without userns, abstract sockets are reachable only by `connect()`, which the fallback also denies |
| T8 | Exfiltrate through a sibling process (write to a file another tool uploads) | Writes allowed only in the step's own output dir and private temp | Output dir content is still shipped: that is the artifact, out of scope |
| T9 | Tamper with other crates' sources in `~/.cargo/registry/src` or other `OUT_DIR`s | Read-only grant on registry; host-runner mode grants write to own `OUT_DIR` only | Whole-command mode must grant `target/` write: documented as weaker |
| T10 | Persist via `~/.bashrc`, autostart, git hooks | Home and `.git` not writable | None |
| T11 | Outlive the build (double fork daemon, wait for secrets later) | Subreaper kills descendants; pid ns (*planned*) | A daemon cannot gain anything it did not have, but it is killed anyway |
| T12 | Shed the sandbox | `no_new_privs`; seccomp denies `unshare(CLONE_NEWUSER)`, `mount`, `bpf`, `ptrace`; Landlock and seccomp are inherited by all children and cannot be removed | Kernel bugs |
| T13 | Bypass seccomp via `io_uring` | Deny `io_uring_setup`, `io_uring_enter`, `io_uring_register` | None |
| T14 | Signal or kill the parent package manager | Landlock ABI 6 signal scoping; pid ns | On older kernels without userns, a build can signal same-uid processes; impact is denial of service only |
| T15 | Exploit setuid binaries | `no_new_privs` makes setuid a no-op | None |
| T16 | Inherited fds leak a socket or file | Close every fd except stdio and jobserver | Jobserver pipes are by design shared |
| T17 | Downgrade: run on a kernel without Landlock and hope buildjail runs anyway | Fail closed unless `--allow-weaker`; report states active layers | User choice |
| T18 | Abuse audit mode as an escape | Audit mode stays fully enforced: file calls continue to Landlock unchanged; `socket`/`connect` are decided by the supervisor with the same rules, on register arguments only; if the supervisor stops answering, notified calls fail with `ENOSYS` | The step can race the supervisor's path read, which can falsify the *log*, never a decision |
| T19 | Fill disk or fork-bomb (DoS) | `RLIMIT_NPROC`, `RLIMIT_FSIZE` optional limits; cgroup limits are future work | Availability only |
| T20 | Side channels, timing, CPU-level leaks | Not addressed | Out of scope |
| T21 | Read secrets from other processes' command lines (`/proc/<pid>/cmdline`) | Not ptrace-protected, so Landlock does not stop it | Open until the PID namespace (*planned*) lands; do not pass secrets as arguments |
| T22 | A dependency ships a `buildjail.toml` granting itself more | Policy is read only from the user's config, `$BUILDJAIL_POLICY` and `--policy`, never from a package's source tree | None |
| T23 | Step runs as root and uses capabilities (`CAP_SYS_PTRACE`, `CAP_DAC_OVERRIDE`) | All capability sets and the bounding set dropped, `SECBIT_NOROOT` locked | Found by the test suite; see DESIGN section 13 |
| T24 | Over-broad policy (`read = ["~"]`) exposes secrets by mistake | buildjail refuses any grant that contains a known credential path | Unknown credential locations are not covered |

## Assumptions

1. The kernel's Landlock, seccomp and namespace implementations are correct.
2. buildjail itself and its config come from a trusted source (the user installed it,
   the project's `buildjail.toml` is reviewed like any other config).
3. The package manager is trusted and runs outside the sandbox.
4. Dependencies are downloaded before the sandboxed phase; nothing in the sandbox
   needs the network.

## How each control is verified

Escape tests live in `tests/escape.rs`, named after their row (`t01_read_ssh_key`,
`t05_tcp_connect`, …). Each one runs the hostile action outside the jail first, to
prove the test can see a real escape, then inside the jail. Network, Unix-socket,
ptrace and capability tests also run with layers switched off one at a time
(`BUILDJAIL_TEST_DISABLE_LAYERS`, honoured only by debug builds) to show each layer
holds alone.

Verified today: T1–T7, T9–T15, T17, T18, T22–T24. Not yet covered by a test: T8 (by
design), T16, T18 (no audit mode yet), T19, T21.
