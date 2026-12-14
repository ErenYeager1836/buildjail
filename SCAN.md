# Package scan: does the default jail break real builds?

**Short answer: almost never.** Under buildjail's default policy (no network, no
home directory, writes only to the build's own output), every one of the top 500
crates that builds normally also built in the jail, and 283 of the top 285
buildable PyPI sdists did. One of the two Python failures builds after the
one-line grant that `--audit` suggested. The other downloads and runs an
executable at build time, which is exactly what the jail is meant to stop.

Scanned 14 December 2026 on Linux 6.18 (Landlock ABI 7), x86-64, Rust 1.97,
Python 3.13. Raw results: [scan/results/](scan/results/). Scripts:
[scan/](scan/).

## Results

| | Rust crates | PyPI sdists |
|---|---:|---:|
| Scanned (most downloaded) | 500 | 300 |
| Excluded: no sdist | | 2 |
| Excluded: fails to build even without the jail | 4 | 13 |
| **Build without the jail** | **496** | **285** |
| Build in the jail, default policy | **496 (100%)** | **283 (99.3%)** |
| Fail only in the jail | 0 | 2 |
| Build scripts / proc macros that ran in the jail | 91 / 41 distinct packages | 12 Rust-backed (maturin, setuptools-rust) |

The crates include the heavy native ones: `aws-lc-sys`, `ring`, `openssl-sys`,
`libsqlite3-sys`, `zstd-sys`, `bindgen` + `clang-sys`, `pyo3`. The sdists span
setuptools (159), hatchling (62), flit (30), maturin (9), meson-python (4),
scikit-build-core, poetry, pdm and uv_build backends, and include numpy, pandas,
scikit-learn, cryptography, pydantic-core and tokenizers.

### The two Python packages that fail only in the jail

| Package | What `--audit` showed | Verdict |
|---|---|---|
| grpcio-tools 1.86.0 | `create /dev/shm/sem.*` by its build (a POSIX semaphore from `multiprocessing`) | Legitimate. `--audit` suggested `[package.grpcio-tools] write = ["/dev/shm"]`; with that grant it builds (4 min, nothing else refused). A private `/dev/shm` is planned with the mount namespace. |
| snowflake-connector-python 5.4.0 | `exec ~/.cache/protoc/v32.1/bin/protoc` by its `proto_generator` build tool | Its build downloads a `protoc` binary from GitHub into `~/.cache` and runs it, unless `PROTOC` is set. In the jail the download is refused, so the build stops. A likely workaround, not yet tested: install `protoc` and pass `--env PROTOC`. |

### What builds tried that the jail refused, even when they passed

| Refused | By | Seen in | Meaning |
|---|---|---|---|
| read `~/.gitconfig` | cargo itself; `git` run by `wasm-bindgen-shared`'s build script | all crate builds; wasm-bindgen family | Harmless here, but `~/.gitconfig` can hold credentials in `url.*.insteadOf`, so it stays closed |
| read `~/.local/lib/python3.13/site-packages` | python run by `pyo3-ffi`'s build script | pyo3 | Probing for a Python install; falls back fine |
| `socket(AF_INET, UDP)`, `connect /var/run/nscd/socket` | python in `reportlab`'s build; `tar` in `pynacl`'s | 2 sdists | Name lookups during the build, refused, build continued |
| read `/`, `/tmp` (directory listing) | python | most sdists | Interpreter start-up probing |

No build in either scan tried to read a credential file (`~/.ssh`, `~/.aws`,
`~/.cargo/credentials.toml`, ...).

## What the scan changed in buildjail

The scan found five problems, all fixed in the same release:

1. `--allow-network` could not connect on any kernel before Linux 7.1 (seccomp
   refused every `connect()`).
2. `pep517 wheel` did not put the build environment's scripts on `PATH`, so maturin,
   meson-python and Cython builds could not find their tools.
3. Rust-backed sdists need their crates fetched first: `--cargo-fetch` does that
   outside the jail and builds offline (12 packages, including cryptography,
   pydantic-core, tokenizers and orjson; it also handles sdists whose `Cargo.lock`
   is stale or missing).
4. `[package.<name>]` policy tables did not apply to `pep517 wheel`.
5. Python tried to write bytecode caches into the read-only build environment,
   which made audits noisy.

## Cost

`buildjail run --cargo` adds no measurable time to a clean ripgrep debug build
(9.7–10.3 s plain, 9.1–11.7 s jailed, two runs each). `--audit` adds about 5%
(10.2–10.7 s; 15,000 calls checked). Across the PyPI scan, audited jailed builds
took 2,594 s against 2,458 s for the baselines.

## Method

- **Crates:** the 500 most-downloaded crates on crates.io (by all-time downloads),
  each built as the only dependency of an empty library crate, default features,
  `cargo fetch` outside the jail, then `cargo build --offline` plain and under
  `buildjail run --cargo --audit`. Each side shares one target directory, so a
  dependency's build script runs in the jail once, in the first top crate that
  pulls it in.
- **PyPI:** the 300 most-downloaded projects (hugovk/top-pypi-packages, 30 days).
  For each project's latest sdist: install its static and dynamic
  (`get_requires_for_build_wheel`) build requirements into a fresh venv outside
  the jail, then build a wheel with buildjail's own PEP 517 frontend, once
  directly and once with `buildjail pep517 wheel --audit` (adding `--cargo-fetch`
  when the sdist contains a `Cargo.toml`).
- **Excluded** are packages that fail without the jail too: missing system
  libraries (Pillow, lxml, pyarrow, psycopg2), a Fortran compiler (scipy),
  downloads blocked by the scan machine's network policy (matplotlib, pymupdf,
  pyzmq, pypdfium2), and a few that need unusual setups (ruff, uv, grpcio,
  litellm; crates `derive_more`, `tiny-keccak` need features, `bincode` 3 is a
  deliberate `compile_error!`, `clang-sys` needs libclang).
- The scan ran as root in a container. Root keeps no capabilities in the jail,
  so this is the stricter case.

## Reproduce

```console
$ cargo install --path .
$ python3 scan/crates.py --top 500 --out scan/results/crates.jsonl
$ python3 scan/pypi.py --top 300 --out scan/results/pypi.jsonl   # needs uv
$ python3 scan/report.py scan/results/crates.jsonl scan/results/pypi.jsonl
```

Both scripts resume where they stopped and take `--skip` for sharding.
