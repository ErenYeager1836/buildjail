# Draft: field report for cargo#16591 (`[host] runner`)

Status: draft, not posted. To be posted on
[rust-lang/cargo#16591](https://github.com/rust-lang/cargo/issues/16591) once
buildjail has a tagged release.

---

We built a sandbox runner against `[host] runner` and want to report how it went,
since the issue asked for experimentation before any design is committed.

**What we built.** [buildjail](https://github.com/ErenYeager1836/buildjail) runs each
build script under Landlock and seccomp: no network, no access to `$HOME`
(so no `~/.ssh` or `~/.cargo/credentials.toml`), a scrubbed environment, and writes
limited to the script's own `OUT_DIR`. Configured as:

```toml
[host]
runner = ["buildjail", "cargo-runner", "--"]
```

with `cargo +nightly build -Zhost-config -Ztarget-applies-to-host`. It works today on
nightly (tested with `cargo 1.102.0-nightly (7eba9fe95 2026-12-11)`), and builds
ripgrep with every build script jailed with no measurable slowdown (9.0 s vs 9.2 s
clean debug build, 4 vCPU).

**What a sandboxing runner needs from Cargo**, all of which it already gets:

1. argv: `runner args… <build-script-exe> <args…>`. Good: the runner can find the
   executable without parsing anything.
2. `OUT_DIR`, `CARGO_MANIFEST_DIR`, `CARGO_PKG_NAME`: enough to build a per-package
   policy (read the manifest dir, write `OUT_DIR`).
3. The jobserver as fds in `CARGO_MAKEFLAGS`: a runner must keep those fds open
   when it closes everything else.

**Things we had to guess**, which would be worth documenting as the contract if the
feature moves forward:

1. *Where dependency outputs live.* `links` metadata (`DEP_FOO_INCLUDE`) points into
   other packages' `OUT_DIR`s. We grant read access to the profile directory
   (`<target>/<profile>`), derived by walking up from `OUT_DIR` to the `build`
   directory. A variable naming the readable build-output root, or the list of
   dependency `OUT_DIR`s, would remove the guess, especially with the new
   `build-dir` layout.
2. *The runner must not be configurable by dependencies.* It isn't today
   (`.cargo/config.toml` of a dependency is not read), and it would help to state
   this as a guarantee, because the security of any sandboxing runner rests on it.
3. *Which flag gates the feature.* Needing both `-Zhost-config` and
   `-Ztarget-applies-to-host` was not obvious from the issue.

**Proc macros.** As the issue says, they run inside rustc and cannot be wrapped
here. Using buildjail as `RUSTC_WRAPPER` jails the whole rustc process instead,
granting the paths named by `--out-dir`, `-L` and `--extern`. That works on stable
today and covers proc macros, but it is coarser than a per-macro runner. If rustc
grows a proc-macro execution hook, the same runner contract (argv prefix plus a few
environment variables) would let one tool cover both.

Happy to turn any of this into tests for Cargo's test suite if that is useful.
