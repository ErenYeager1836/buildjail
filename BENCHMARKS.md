# Benchmarks

Machine: cloud VM, 4 vCPU, Linux 6.18 (Landlock ABI 7), 13 Dec 2026.
Rust 1.97.0 stable and nightly 2026-12-11.

## Spawn overhead

`cargo bench --bench overhead` (300 iterations each):

| case | mean (ms) | p50 (ms) | p95 (ms) |
|------|-----------|----------|----------|
| `/bin/true` | 1.52 | 1.45 | 2.34 |
| `buildjail run -- /bin/true` | 4.85 | 4.64 | 6.69 |

About 3.3 ms per jailed step. Most of it is starting a second process, building the
Landlock ruleset (one `open` per granted path) and compiling the seccomp filter.
Two optimisations came out of profiling: namespace support is read from sysctls
instead of a fork-based probe (saved about 1 ms), and leftover processes are found
through `/proc/self/task/<tid>/children` instead of scanning `/proc` (about 0.6 ms).

## Real builds

`benches/build.sh /path/to/ripgrep 3`: clean debug build of
[ripgrep](https://github.com/BurntSushi/ripgrep) at `3e85c6c`, dependencies fetched
beforehand, mean of 3 runs.

| mode | seconds |
|------|---------|
| plain `cargo build` | 11.01 |
| `buildjail run --cargo -- cargo build` | 10.70 |
| `RUSTC_WRAPPER=buildjail` (every rustc jailed) | 10.37 |
| plain, nightly | 9.01 |
| `[host] runner` (nightly, every build script jailed) | 9.20 |

The differences are within run-to-run noise. The per-step cost is small next to
compile time, even when every one of ripgrep's rustc invocations goes through the
jail.

### Audit mode

Same build, 2 runs each, in a later session (so compare within this table only):

| mode | run 1 | run 2 |
|------|-------|-------|
| plain `cargo build` | 10.3 | 9.7 |
| `buildjail run --cargo -- cargo build` | 11.7 | 9.1 |
| same with `--audit` (15,043 file and socket calls checked) | 10.7 | 10.2 |

Audit mode sends each watched call to a supervisor thread, which costs a few
microseconds per call. On a compile-bound build that is lost in the noise. The
package scan (see [SCAN.md](SCAN.md)) took 2,458 s for 285 PyPI builds without
the jail and 2,594 s with the jail and audit on, about 5% more.
