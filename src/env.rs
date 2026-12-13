//! Environment scrubbing.
//!
//! A build step starts from an allowlist of variable names. Anything that looks
//! like a credential is then dropped even if its name was allowed, and values that
//! look like well-known token formats are dropped whatever their name.

use std::ffi::OsString;

/// Exact names always passed through (unless they look secret).
const ALLOW_EXACT: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "LANG",
    "LANGUAGE",
    "TZ",
    "SOURCE_DATE_EPOCH",
    "CC",
    "CXX",
    "AR",
    "LD",
    "RANLIB",
    "NM",
    "STRIP",
    "CPP",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "LIBS",
    "MAKEFLAGS",
    "MFLAGS",
    "MAKELEVEL",
    "PKG_CONFIG",
    "PKG_CONFIG_PATH",
    "PKG_CONFIG_LIBDIR",
    "PKG_CONFIG_SYSROOT_DIR",
    "OUT_DIR",
    "TARGET",
    "HOST",
    "NUM_JOBS",
    "OPT_LEVEL",
    "DEBUG",
    "PROFILE",
    "CARGO",
    "RUSTC",
    "RUSTDOC",
    "RUSTC_LINKER",
    "RUSTC_WORKSPACE_WRAPPER",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "SDKROOT",
    "MACOSX_DEPLOYMENT_TARGET",
    "NIX_CFLAGS_COMPILE",
    "NIX_LDFLAGS",
    "CI",
];

/// Name prefixes passed through (unless they look secret).
const ALLOW_PREFIX: &[&str] = &[
    "LC_",
    "CARGO_",
    "RUST",
    "DEP_",
    "PYTHON",
    "PIP_",
    "SETUPTOOLS_",
    "UV_",
    "MATURIN_",
    "CMAKE_",
    "MESON",
    "NINJA",
    "CCACHE_",
    "SCCACHE_",
    "BUILDJAIL_",
];

/// Names that are never passed, whatever the allowlist says.
const DENY_EXACT: &[&str] = &[
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GPG_AGENT_INFO",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "KUBECONFIG",
    "CARGO_REGISTRY_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "NPM_TOKEN",
    "TWINE_PASSWORD",
    "TWINE_USERNAME",
    "UV_PUBLISH_TOKEN",
    "UV_PUBLISH_PASSWORD",
    "PIP_INDEX_URL",
    "PIP_EXTRA_INDEX_URL",
    "UV_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "UV_INDEX",
];

/// Substrings (upper-cased) that mark a name as secret.
const DENY_SUBSTR: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE_KEY",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "SESSION_KEY",
];

/// Whole `_`-separated words that mark a name as secret. Matched as words so that
/// `CARGO_PKG_AUTHORS` is not mistaken for an `AUTH` variable.
const DENY_WORD: &[&str] = &["AUTH", "PAT", "PASS", "PWD", "KEY"];

/// Prefixes that mark a name as secret.
const DENY_PREFIX: &[&str] = &[
    "AWS_",
    "AZURE_",
    "GOOGLE_",
    "GCP_",
    "GCLOUD_",
    "CLOUDSDK_",
    "ACTIONS_",
    "GITHUB_",
    "GH_",
    "GITLAB_",
    "CI_JOB_",
    "PYPI_",
    "TWINE_",
    "VAULT_",
    "HF_",
    "OPENAI_",
    "ANTHROPIC_",
    "CARGO_REGISTRIES_",
];

/// Value prefixes of well-known token formats.
const DENY_VALUE_PREFIX: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "pypi-",
    "npm_",
    "sk-",
    "hf_",
    "cio",
];

/// Why a variable was dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropReason {
    NotAllowed,
    SecretName,
    SecretValue,
}

pub struct Scrubbed {
    pub kept: Vec<(OsString, OsString)>,
    pub dropped: Vec<(String, DropReason)>,
}

fn name_is_secret(upper: &str) -> bool {
    DENY_EXACT.contains(&upper)
        || DENY_PREFIX.iter().any(|p| upper.starts_with(p))
        // `CARGO_*` variables set by Cargo itself never contain these words, so the
        // substring check is safe to apply after the allowlist.
        || DENY_SUBSTR.iter().any(|s| upper.contains(s))
        || upper.split('_').any(|w| DENY_WORD.contains(&w))
}

fn value_is_secret(value: &str) -> bool {
    // "cio" alone is too short to be a useful signal; only treat it as a token
    // prefix when followed by a long run of token characters (CircleCI style).
    DENY_VALUE_PREFIX
        .iter()
        .any(|p| value.starts_with(p) && (*p != "cio" || value.len() >= 40))
        && value.len() >= 16
        && !value.contains(' ')
        && !value.contains('/')
}

fn name_is_allowed(name: &str, extra: &[String]) -> bool {
    ALLOW_EXACT.contains(&name)
        || ALLOW_PREFIX.iter().any(|p| name.starts_with(p))
        || extra.iter().any(|e| e == name)
}

/// Scrub an environment. `extra_allow` comes from policy and only widens the
/// name allowlist; it can never re-admit a secret-looking name.
pub fn scrub<I>(vars: I, extra_allow: &[String]) -> Scrubbed
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for (k, v) in vars {
        let name = k.to_string_lossy().into_owned();
        let upper = name.to_ascii_uppercase();
        // Secret checks come first so the report names every credential that
        // was withheld, not only those that were on the allowlist.
        if name_is_secret(&upper) {
            dropped.push((name, DropReason::SecretName));
        } else if !name_is_allowed(&name, extra_allow) {
            dropped.push((name, DropReason::NotAllowed));
        } else if value_is_secret(&v.to_string_lossy()) {
            dropped.push((name, DropReason::SecretValue));
        } else {
            kept.push((k, v));
        }
    }
    Scrubbed { kept, dropped }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(vars: &[(&str, &str)]) -> Scrubbed {
        scrub(
            vars.iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v))),
            &[],
        )
    }

    fn kept(s: &Scrubbed) -> Vec<String> {
        s.kept
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn keeps_build_variables() {
        let s = run(&[
            ("PATH", "/usr/bin"),
            ("CARGO_PKG_NAME", "foo"),
            ("CARGO_MANIFEST_DIR", "/src/foo"),
            ("OUT_DIR", "/t/out"),
            ("RUSTFLAGS", "-Copt-level=3"),
            ("DEP_Z_INCLUDE", "/t/z/include"),
            ("LC_ALL", "C"),
            ("CARGO_PKG_AUTHORS", "A <a@example.com>"),
            ("CARGO_CFG_TARGET_FEATURE", "sse2"),
        ]);
        assert_eq!(s.dropped, vec![]);
        assert_eq!(kept(&s).len(), 9);
    }

    #[test]
    fn drops_credentials_by_name() {
        let s = run(&[
            ("GITHUB_TOKEN", "x"),
            ("CARGO_REGISTRY_TOKEN", "x"),
            ("CARGO_REGISTRIES_MY_TOKEN", "x"),
            ("AWS_SECRET_ACCESS_KEY", "x"),
            ("SSH_AUTH_SOCK", "/run/user/1000/ssh"),
            ("PIP_INDEX_URL", "https://user:pw@example.com/simple"),
        ]);
        assert!(kept(&s).is_empty(), "kept {:?}", kept(&s));
    }

    #[test]
    fn allowed_prefix_cannot_smuggle_secret_name() {
        let s = run(&[("CARGO_HTTP_AUTH_TOKEN", "x"), ("RUST_API_KEY", "x")]);
        assert!(kept(&s).is_empty());
        assert!(s.dropped.iter().all(|(_, r)| *r == DropReason::SecretName));
    }

    #[test]
    fn drops_token_shaped_values_under_innocent_names() {
        let s = run(&[("CFLAGS", "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]);
        assert_eq!(s.dropped[0].1, DropReason::SecretValue);
        // Ordinary values that merely start with a prefix are kept.
        let s = run(&[("CFLAGS", "sk-ip some flags"), ("CC", "cio")]);
        assert_eq!(kept(&s).len(), 2);
    }

    #[test]
    fn unknown_names_are_dropped() {
        let s = run(&[("MY_APP_SETTING", "1")]);
        assert_eq!(s.dropped[0].1, DropReason::NotAllowed);
    }

    #[test]
    fn policy_can_widen_names_but_not_readmit_secrets() {
        let s = scrub(
            [("ZMQ_PREFIX", "/opt/zmq"), ("MY_TOKEN", "x")]
                .into_iter()
                .map(|(k, v)| (OsString::from(k), OsString::from(v))),
            &["ZMQ_PREFIX".into(), "MY_TOKEN".into()],
        );
        assert_eq!(kept(&s), vec!["ZMQ_PREFIX"]);
    }
}
