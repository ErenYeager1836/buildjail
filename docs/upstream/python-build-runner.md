# Draft: a "build runner" hook for Python build frontends (uv, pip)

Status: draft proposal, not posted. Intended for a discussion on
[discuss.python.org](https://discuss.python.org/c/packaging/14) first, then issues on
uv and pip.

## Problem

Building an sdist runs the project's PEP 517 backend and its `setup.py` with the
user's full rights: network, `~/.ssh`, cloud credentials, `~/.pypirc`, and every
token in the environment. "Build isolation" isolates *dependencies*, not the
process. The 2026 LiteLLM incident and the `.pth` discussion on this forum show
the gap is being exploited.

Frontends cannot simply sandbox builds themselves: sandboxing is OS-specific and
policy is site-specific (a build farm, a laptop and a CI job want different rules).
Cargo is trying the same split with an experimental `[host] runner` setting
(rust-lang/cargo#16591), which lets an external tool wrap each build script.

## Proposal

Add one setting to frontends: a command prefix used when the frontend spawns the
PEP 517 hook subprocess.

```toml
# uv.toml / pyproject [tool.uv]
build-runner = ["buildjail", "pep517-runner", "--"]   # pep517-runner: planned
```

```ini
# pip.conf
[global]
build-runner = buildjail pep517-runner --
```

Environment-variable forms: `UV_BUILD_RUNNER`, `PIP_BUILD_RUNNER`.

pip already routes hook subprocesses through `pyproject_hooks`, whose
`BuildBackendHookCaller` takes a `runner` callable. The change there is small: wrap
the default runner so the command is prefixed. uv spawns the backend itself and
would prefix the command in the same place.

### Contract

The runner is invoked as `runner args… <python> <hook-script> <hook-name> <control-dir>`
and must exec the rest of argv. The frontend sets:

| Variable | Meaning |
|----------|---------|
| `PEP517_BUILD_SOURCE_DIR` | The source tree being built (writable: it is the frontend's unpacked copy, or the user's tree for in-tree builds) |
| `PEP517_BUILD_CONTROL_DIR` | The hook's control directory (writable) |
| `PEP517_BUILD_OUTPUT_DIR` | Where the wheel or metadata will be written (writable) |
| `PEP517_BUILD_ENV_PREFIX` | The isolated build environment's prefix (read and execute) |

That is everything a sandbox needs to grant: read and execute on the interpreter and
build environment, write on three directories, nothing else. Downloads of build
requirements stay in the frontend, outside the runner, so builds can run offline.

### What it does not do

- It does not define a sandbox or a policy format. Tools compete on that.
- It changes nothing when unset.
- It does not cover install-time code (`.pth` files), which is a separate discussion.

## Prior art

- buildjail implements the runner side today as `buildjail pep517 wheel`, acting as
  its own minimal frontend; with this hook it could wrap pip and uv instead.
- Cargo's `[host] runner` (rust-lang/cargo#16591), same shape.
- Nix and Bazel sandbox builds, but only for builds they drive.
