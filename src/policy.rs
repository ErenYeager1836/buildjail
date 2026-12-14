//! What a sandboxed build step may touch.
//!
//! A [`Policy`] is built from a profile (the defaults for one kind of build step),
//! then widened by a policy file and by command-line flags. Widening is always
//! explicit; nothing a dependency ships can widen its own policy, because policy
//! files are only read from locations the user controls (see [`PolicyFile::load`]).

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// How much isolation must be in place before a step is allowed to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Require {
    /// Landlock filesystem rules and seccomp must both be enforced.
    Strict,
    /// Run with whatever the kernel offers, and say so in the report.
    BestEffort,
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Read and execute (toolchains, system directories).
    pub read_exec: Vec<PathBuf>,
    /// Read only (sources, registry caches).
    pub read: Vec<PathBuf>,
    /// Read, write, create and delete (outputs, private temp dir).
    pub write: Vec<PathBuf>,
    /// Device nodes that may be opened read-write (`/dev/null` and friends).
    pub devices: Vec<PathBuf>,
    /// Extra environment variable names to pass through.
    pub env_allow: Vec<String>,
    /// Allow outbound network. Off in every built-in profile.
    pub network: bool,
    /// Allow `connect()` to named Unix sockets (agents, D-Bus, Docker).
    pub unix_connect: bool,
}

impl Policy {
    /// The base every profile starts from: the system, read-only.
    pub fn base() -> Self {
        let mut p = Policy::default();
        for d in [
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib32",
            "/lib64",
            "/libx32",
            "/opt",
            "/nix/store",
            "/run/current-system",
            "/gnu/store",
        ] {
            p.read_exec.push(d.into());
        }
        for d in ["/etc", "/proc", "/sys", "/dev/urandom", "/dev/random"] {
            p.read.push(d.into());
        }
        for d in ["/dev/null", "/dev/zero", "/dev/full", "/dev/tty"] {
            p.devices.push(d.into());
        }
        p
    }

    /// Grant read+exec on the Rust toolchain, without exposing `~/.cargo` itself
    /// (which holds `credentials.toml`).
    pub fn add_rust_toolchain(&mut self, home: &Toolchain) {
        self.read_exec.push(home.rustup_home.join("toolchains"));
        self.read_exec.push(home.cargo_home.join("bin"));
        // rustup proxies read settings.toml to pick the toolchain.
        self.read.push(home.rustup_home.join("settings.toml"));
        self.read.push(home.rustup_home.join("update-hashes"));
        self.read.push(home.cargo_home.join("registry/src"));
        self.read.push(home.cargo_home.join("git/checkouts"));
    }

    pub fn merge(&mut self, other: &PolicyEntry) {
        self.read.extend(other.read.iter().map(expand));
        self.read_exec.extend(other.read_exec.iter().map(expand));
        self.write.extend(other.write.iter().map(expand));
        self.env_allow.extend(other.env.iter().cloned());
        if other.network == Some(true) {
            self.network = true;
        }
        if other.unix_connect == Some(true) {
            self.unix_connect = true;
        }
    }

    /// Paths that are never granted, even if a profile or policy asks for them.
    /// This guards against an over-broad grant such as `read = ["~"]`.
    pub fn check_sensitive(&self, toolchain: &Toolchain) -> Result<()> {
        let forbidden = Self::sensitive_paths(toolchain);
        for granted in self.read.iter().chain(&self.read_exec).chain(&self.write) {
            for f in &forbidden {
                if f.starts_with(granted) {
                    bail!(
                        "policy grants {} which would expose {}; grant narrower paths instead",
                        granted.display(),
                        f.display()
                    );
                }
            }
        }
        Ok(())
    }

    /// Credential locations no policy may grant.
    pub fn sensitive_paths(toolchain: &Toolchain) -> Vec<PathBuf> {
        let home = &toolchain.home;
        [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".docker",
            ".azure",
            ".config/gcloud",
            ".config/gh",
            ".netrc",
            ".pypirc",
            ".npmrc",
            ".git-credentials",
        ]
        .iter()
        .map(|p| home.join(p))
        .chain([
            toolchain.cargo_home.join("credentials.toml"),
            toolchain.cargo_home.join("credentials"),
        ])
        .collect()
    }
}

/// Where the user's toolchains live.
#[derive(Debug, Clone)]
pub struct Toolchain {
    pub home: PathBuf,
    pub cargo_home: PathBuf,
    pub rustup_home: PathBuf,
}

impl Toolchain {
    pub fn from_env() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| "/root".into());
        let cargo_home = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".cargo"));
        let rustup_home = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".rustup"));
        Toolchain {
            home,
            cargo_home,
            rustup_home,
        }
    }
}

fn expand(p: &String) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(h) = std::env::var_os("HOME") {
            return Path::new(&h).join(rest);
        }
    }
    PathBuf::from(p)
}

/// One `[default]` or `[package.<name>]` table of a policy file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEntry {
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default, rename = "read-exec")]
    pub read_exec: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    pub network: Option<bool>,
    #[serde(rename = "unix-connect")]
    pub unix_connect: Option<bool>,
}

/// `buildjail.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    #[serde(default)]
    pub default: PolicyEntry,
    #[serde(default)]
    pub package: BTreeMap<String, PolicyEntry>,
}

impl PolicyFile {
    pub fn parse(text: &str) -> Result<Self> {
        Ok(toml::from_str(text)?)
    }

    /// Load the policy from user-controlled locations only, in order: the user
    /// config file, then `BUILDJAIL_POLICY`, then an explicit `--policy` path.
    /// A file inside a dependency's source tree is never read.
    pub fn load(explicit: Option<&Path>) -> Result<Self> {
        let mut merged = PolicyFile::default();
        let mut paths: Vec<PathBuf> = Vec::new();
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
        if let Some(c) = config {
            paths.push(c.join("buildjail/config.toml"));
        }
        if let Some(p) = std::env::var_os("BUILDJAIL_POLICY") {
            paths.push(p.into());
        }
        if let Some(p) = explicit {
            paths.push(p.to_path_buf());
        }
        for p in paths {
            if !p.exists() {
                continue;
            }
            let text = std::fs::read_to_string(&p)
                .with_context(|| format!("reading policy file {}", p.display()))?;
            let f = Self::parse(&text).with_context(|| format!("parsing {}", p.display()))?;
            merged.default = concat(merged.default, f.default);
            for (k, v) in f.package {
                let prev = merged.package.remove(&k).unwrap_or_default();
                merged.package.insert(k, concat(prev, v));
            }
        }
        Ok(merged)
    }

    /// The entries that apply to a package (the default table, then its own).
    pub fn apply(&self, policy: &mut Policy, package: Option<&str>) {
        policy.merge(&self.default);
        if let Some(pkg) = package {
            if let Some(e) = self.package.get(pkg) {
                policy.merge(e);
            }
        }
    }
}

fn concat(mut a: PolicyEntry, b: PolicyEntry) -> PolicyEntry {
    a.read.extend(b.read);
    a.read_exec.extend(b.read_exec);
    a.write.extend(b.write);
    a.env.extend(b.env);
    a.network = b.network.or(a.network);
    a.unix_connect = b.unix_connect.or(a.unix_connect);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tc() -> Toolchain {
        Toolchain {
            home: "/home/u".into(),
            cargo_home: "/home/u/.cargo".into(),
            rustup_home: "/home/u/.rustup".into(),
        }
    }

    #[test]
    fn toolchain_grant_never_exposes_cargo_credentials() {
        let mut p = Policy::base();
        p.add_rust_toolchain(&tc());
        p.check_sensitive(&tc()).unwrap();
        assert!(
            !p.read
                .iter()
                .chain(&p.read_exec)
                .any(|g| g == Path::new("/home/u/.cargo"))
        );
    }

    #[test]
    fn broad_grants_are_refused() {
        for bad in ["/home/u", "/home/u/.cargo", "/", "/home"] {
            let mut p = Policy::base();
            p.read.push(bad.into());
            assert!(p.check_sensitive(&tc()).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn parses_and_applies_package_tables() {
        let f = PolicyFile::parse(
            r#"
            [default]
            env = ["ZMQ_PREFIX"]
            [package.openssl-sys]
            read = ["/usr/include/openssl"]
            [package.sqlx-macros]
            network = true
            "#,
        )
        .unwrap();
        let mut p = Policy::base();
        f.apply(&mut p, Some("openssl-sys"));
        assert!(p.read.contains(&PathBuf::from("/usr/include/openssl")));
        assert!(p.env_allow.contains(&"ZMQ_PREFIX".to_string()));
        assert!(!p.network);
        let mut q = Policy::base();
        f.apply(&mut q, Some("sqlx-macros"));
        assert!(q.network);
    }

    #[test]
    fn unknown_keys_are_errors() {
        assert!(PolicyFile::parse("[default]\nnetwrok = true\n").is_err());
    }
}
