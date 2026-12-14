//! The policy for each way buildjail is invoked.

use crate::policy::{Policy, PolicyFile, Toolchain};
use anyhow::{Context, Result, bail};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Flags shared by every mode.
#[derive(Debug, Clone, Default)]
pub struct Grants {
    pub read: Vec<PathBuf>,
    pub read_exec: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub env: Vec<String>,
    pub network: bool,
    pub unix_connect: bool,
    pub policy_file: Option<PathBuf>,
}

fn finish(mut p: Policy, g: &Grants, package: Option<&str>, tc: &Toolchain) -> Result<Policy> {
    let file = PolicyFile::load(g.policy_file.as_deref())?;
    file.apply(&mut p, package);
    p.read.extend(g.read.iter().cloned());
    p.read_exec.extend(g.read_exec.iter().cloned());
    p.write.extend(g.write.iter().cloned());
    p.env_allow.extend(g.env.iter().cloned());
    p.network |= g.network;
    p.unix_connect |= g.unix_connect;
    p.check_sensitive(tc)?;
    Ok(p)
}

/// `buildjail run`: one policy for a whole command. The current directory is
/// readable; nothing is writable unless granted, except the private TMPDIR.
pub fn run_policy(g: &Grants, tc: &Toolchain) -> Result<Policy> {
    let mut p = Policy::base();
    p.add_rust_toolchain(tc);
    p.read.push(std::env::current_dir()?);
    finish(p, g, None, tc)
}

/// `buildjail run --cargo`: whole-command mode tuned for `cargo build --offline`.
///
/// Cargo writes lock and cache-tracking files in `$CARGO_HOME` itself, next to
/// `credentials.toml`. Rather than grant that directory, we give Cargo a shadow
/// `CARGO_HOME` inside the private temp dir that links back to the real
/// registry, git checkouts, binaries and `config.toml`, but not to credentials.
pub fn cargo_run_policy(g: &Grants, tc: &Toolchain, shadow: &Path) -> Result<Policy> {
    let mut p = run_policy(g, tc)?;
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default().join("target"));
    std::fs::create_dir_all(&target).ok();
    p.write.push(target);
    // Cargo rewrites Cargo.lock even when nothing changed. Grant the file, not
    // the directory: run `cargo fetch` first, which creates it.
    let lock = std::env::current_dir()?.join("Cargo.lock");
    if lock.exists() {
        p.write.push(lock);
    }
    // Extracting .crate files into registry/src needs write access there. This
    // is the documented weak spot of whole-command mode (threat T9).
    p.write.push(tc.cargo_home.join("registry"));
    p.write.push(tc.cargo_home.join("git"));
    p.read.push(tc.cargo_home.join("config.toml"));
    p.read.push(tc.cargo_home.join("config"));
    p.write.push(shadow.to_path_buf());
    p.check_sensitive(tc)?;
    Ok(p)
}

/// Let an offline Cargo run inside a PEP 517 build: the shadow `CARGO_HOME`
/// and the registry it links to (Cargo extracts `.crate` files there).
pub fn grant_offline_cargo(p: &mut Policy, tc: &Toolchain, shadow: &Path) -> Result<()> {
    p.write.push(tc.cargo_home.join("registry"));
    p.write.push(tc.cargo_home.join("git"));
    p.read.push(tc.cargo_home.join("config.toml"));
    p.read.push(tc.cargo_home.join("config"));
    p.write.push(shadow.to_path_buf());
    p.check_sensitive(tc)
}

/// Fetch the crates a Python source's Cargo manifests need, outside the jail,
/// so the jailed build can run offline. Cargo runs from `/` with
/// `--manifest-path`, so no `.cargo/config.toml` shipped in the source applies,
/// and `cargo fetch` runs no build scripts.
pub fn cargo_fetch_source(src: &Path) -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("buildjail-fetch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let root = if src.is_file() {
        std::fs::create_dir_all(&tmp)?;
        let name = src.to_string_lossy();
        let status = if name.ends_with(".zip") {
            std::process::Command::new("unzip")
                .args(["-q", "-d"])
                .arg(&tmp)
                .arg(src)
                .status()
        } else {
            std::process::Command::new("tar")
                .arg("-xf")
                .arg(src)
                .arg("-C")
                .arg(&tmp)
                .status()
        }
        .context("unpacking the sdist")?;
        if !status.success() {
            bail!("could not unpack {}", src.display());
        }
        tmp.clone()
    } else {
        src.to_path_buf()
    };
    let mut manifests = Vec::new();
    find_files(&root, "Cargo.lock", 4, &mut manifests);
    let mut fetched = 0;
    for lock in manifests {
        let manifest = lock.with_file_name("Cargo.toml");
        if !manifest.exists() {
            continue;
        }
        let status = std::process::Command::new("cargo")
            .current_dir("/")
            .args(["fetch", "--locked", "--manifest-path"])
            .arg(&manifest)
            .status()
            .context("running cargo fetch")?;
        if !status.success() {
            bail!("cargo fetch failed for {}", manifest.display());
        }
        fetched += 1;
    }
    let _ = std::fs::remove_dir_all(&tmp);
    if fetched == 0 {
        bail!("--cargo-fetch: no Cargo.lock with a Cargo.toml found in the source");
    }
    Ok(())
}

fn find_files(dir: &Path, name: &str, depth: u32, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() && depth > 0 {
            find_files(&p, name, depth - 1, out);
        } else if ft.is_file() && e.file_name() == name {
            out.push(p);
        }
    }
}

/// Build the shadow `CARGO_HOME` described in [`cargo_run_policy`].
pub fn make_shadow_cargo_home(tc: &Toolchain, shadow: &Path) -> Result<()> {
    std::fs::create_dir_all(shadow)?;
    for name in ["registry", "git", "bin", "config.toml", "config"] {
        let real = tc.cargo_home.join(name);
        if real.exists() {
            std::os::unix::fs::symlink(&real, shadow.join(name))
                .with_context(|| format!("linking {}", real.display()))?;
        }
    }
    Ok(())
}

/// `buildjail cargo-runner`: one build script, run by Cargo's `[host] runner`
/// (cargo#16591). The script may read its own package and the build outputs
/// of its dependencies, and write only its own `OUT_DIR`.
pub fn cargo_runner_policy(script: &Path, g: &Grants, tc: &Toolchain) -> Result<Policy> {
    let out_dir = std::env::var_os("OUT_DIR")
        .map(PathBuf::from)
        .context("OUT_DIR is not set; cargo-runner must be invoked by Cargo")?;
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .context("CARGO_MANIFEST_DIR is not set")?;
    let mut p = Policy::base();
    p.add_rust_toolchain(tc);
    p.read.push(manifest);
    // <target>/<profile>/build/<pkg>-<hash>/out: read the whole profile dir so
    // `links` metadata (DEP_*_INCLUDE) pointing at other OUT_DIRs resolves.
    if let Some(profile_dir) = ancestor_named(&out_dir, "build").and_then(|b| b.parent()) {
        p.read.push(profile_dir.to_path_buf());
    }
    if let Some(dir) = script.parent() {
        p.read_exec.push(dir.to_path_buf());
    }
    p.write.push(out_dir);
    let pkg = std::env::var("CARGO_PKG_NAME").ok();
    finish(p, g, pkg.as_deref(), tc)
}

fn ancestor_named<'a>(p: &'a Path, name: &str) -> Option<&'a Path> {
    p.ancestors()
        .find(|a| a.file_name().is_some_and(|n| n == name))
}

/// `RUSTC_WRAPPER=buildjail`: one rustc invocation, which is where proc macros
/// run. rustc may read sources and dependencies and write its output dirs.
pub fn rustc_wrapper_policy(args: &[OsString], g: &Grants, tc: &Toolchain) -> Result<Policy> {
    let mut p = Policy::base();
    p.add_rust_toolchain(tc);
    p.read.push(std::env::current_dir()?);
    if let Some(m) = std::env::var_os("CARGO_MANIFEST_DIR") {
        p.read.push(m.into());
    }
    let mut it = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .peekable();
    while let Some(a) = it.next() {
        let value = |flag: &str, it: &mut std::iter::Peekable<_>| -> Option<String> {
            if a == flag {
                it.next()
            } else if flag.len() == 2 {
                // Short flags also take an attached value: -Lpath, -Cfoo=bar.
                a.strip_prefix(flag)
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
            } else {
                a.strip_prefix(&format!("{flag}=")).map(str::to_string)
            }
        };
        if let Some(dir) = value("--out-dir", &mut it) {
            let dir = PathBuf::from(dir);
            // .../target/<profile>/deps: the profile dir holds every
            // dependency's rlib and OUT_DIR, which include!() may read.
            if let Some(profile) = dir.parent() {
                p.read.push(profile.to_path_buf());
            }
            p.write.push(dir);
        } else if let Some(l) = value("-L", &mut it) {
            // -L [KIND=]PATH: dependency and native library search paths.
            let path = l.split_once('=').map_or(l.as_str(), |(_, p)| p);
            p.read.push(PathBuf::from(path));
        } else if let Some(e) = value("--extern", &mut it) {
            // --extern NAME=PATH (proc-macro .so files and rlibs).
            if let Some((_, path)) = e.split_once('=') {
                p.read.push(PathBuf::from(path));
            }
        } else if let Some(c) = value("-C", &mut it) {
            if let Some(inc) = c.strip_prefix("incremental=") {
                std::fs::create_dir_all(inc).ok();
                p.write.push(inc.into());
            }
        }
    }
    let pkg = std::env::var("CARGO_PKG_NAME").ok();
    finish(p, g, pkg.as_deref(), tc)
}

/// The interpreter's install prefix (and, for a venv, its base), derived
/// without running the interpreter outside the sandbox.
pub fn python_prefixes(python: &Path) -> Result<Vec<PathBuf>> {
    let exe = which(python).with_context(|| format!("{} not found on PATH", python.display()))?;
    let mut out = Vec::new();
    // <prefix>/bin/python3 -> <prefix>
    let unresolved_prefix = exe.parent().and_then(Path::parent).map(Path::to_path_buf);
    if let Some(prefix) = &unresolved_prefix {
        let cfg = prefix.join("pyvenv.cfg");
        if let Ok(text) = std::fs::read_to_string(&cfg) {
            out.push(prefix.clone());
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim() == "home" {
                        if let Some(base) = Path::new(v.trim()).parent() {
                            out.push(base.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    let real = std::fs::canonicalize(&exe)?;
    if let Some(prefix) = real.parent().and_then(Path::parent) {
        out.push(prefix.to_path_buf());
    }
    if out.iter().any(|p| p == Path::new("/")) {
        bail!("refusing to grant / as a Python prefix");
    }
    Ok(out)
}

fn which(p: &Path) -> Option<PathBuf> {
    if p.components().count() > 1 {
        return Some(p.to_path_buf());
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|d| d.join(p))
            .find(|c| c.is_file())
    })
}

/// `buildjail pep517 wheel`: build one sdist or source tree into a wheel.
pub fn pep517_policy(
    src: &Path,
    out: &Path,
    python: &Path,
    g: &Grants,
    tc: &Toolchain,
) -> Result<Policy> {
    let mut p = Policy::base();
    p.read_exec.extend(python_prefixes(python)?);
    // Rust-backed packages (maturin, setuptools-rust) run cargo and rustc.
    p.add_rust_toolchain(tc);
    p.read.push(std::fs::canonicalize(src)?);
    std::fs::create_dir_all(out)?;
    p.write.push(std::fs::canonicalize(out)?);
    finish(p, g, None, tc)
}

/// The PEP 517 frontend run inside the sandbox. It unpacks or copies the
/// source into the private TMPDIR (the source itself is read-only), imports the
/// build backend and calls `build_wheel`.
pub const PEP517_FRONTEND: &str = r#"
import importlib, json, os, shutil, sys, sysconfig, tarfile, zipfile
try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None
src, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
work = os.path.join(os.environ["TMPDIR"], "src")
if os.path.isfile(src):
    if src.endswith(".zip"):
        zipfile.ZipFile(src).extractall(work)
    else:
        with tarfile.open(src) as t:
            t.extractall(work, filter="data")
    entries = os.listdir(work)
    if len(entries) == 1 and os.path.isdir(os.path.join(work, entries[0])):
        work = os.path.join(work, entries[0])
else:
    shutil.copytree(src, work, symlinks=True)
os.chdir(work)
# Backends run tools installed next to them (maturin, meson, cython), as they
# do under pip and build, which put the build environment's scripts on PATH.
os.environ["PATH"] = sysconfig.get_path("scripts") + os.pathsep + os.environ.get("PATH", "")
cfg = {}
if os.path.exists("pyproject.toml") and tomllib:
    with open("pyproject.toml", "rb") as f:
        cfg = tomllib.load(f).get("build-system", {})
backend = cfg.get("build-backend", "setuptools.build_meta:__legacy__")
for p in reversed(cfg.get("backend-path", [])):
    sys.path.insert(0, os.path.abspath(p))
mod_name, _, attr = backend.partition(":")
obj = importlib.import_module(mod_name)
for part in filter(None, attr.split(".")):
    obj = getattr(obj, part)
name = obj.build_wheel(out)
print(json.dumps({"wheel": os.path.join(out, name), "backend": backend}))
"#;

/// Read `[build-system].requires` from a source tree, without running it.
pub fn pep517_requires(src: &Path) -> Result<Vec<String>> {
    let path = src.join("pyproject.toml");
    let Ok(text) = std::fs::read_to_string(&path) else {
        // PEP 517 fallback for projects without pyproject.toml.
        return Ok(vec!["setuptools>=40.8.0".into(), "wheel".into()]);
    };
    let doc: toml::Value =
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let reqs = doc
        .get("build-system")
        .and_then(|b| b.get("requires"))
        .and_then(|r| r.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_else(|| vec!["setuptools>=40.8.0".into(), "wheel".into()]);
    Ok(reqs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_build_dir_ancestor() {
        let out = Path::new("/w/target/x86_64-unknown-linux-gnu/debug/build/foo-1234/out");
        assert_eq!(
            ancestor_named(out, "build").and_then(|b| b.parent()),
            Some(Path::new("/w/target/x86_64-unknown-linux-gnu/debug"))
        );
    }

    #[test]
    fn rustc_wrapper_grants_out_dir_and_incremental() {
        let tc = Toolchain {
            home: "/nonexistent-home".into(),
            cargo_home: "/nonexistent-home/.cargo".into(),
            rustup_home: "/nonexistent-home/.rustup".into(),
        };
        let args: Vec<OsString> = [
            "--crate-name",
            "foo",
            "src/lib.rs",
            "--out-dir",
            "/w/target/debug/deps",
            "-C",
            "incremental=/w/target/debug/incremental-test-buildjail",
            "-L",
            "dependency=/w/target/debug/deps",
            "-L/opt/native",
            "--extern",
            "rustversion=/w/target/debug/deps/librustversion-1.so",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        let p = rustc_wrapper_policy(&args, &Grants::default(), &tc).unwrap();
        assert!(p.write.contains(&PathBuf::from("/w/target/debug/deps")));
        assert!(p.read.contains(&PathBuf::from("/w/target/debug")));
        assert!(
            p.write
                .contains(&PathBuf::from("/w/target/debug/incremental-test-buildjail"))
        );
        assert!(p.read.contains(&PathBuf::from("/w/target/debug/deps")));
        assert!(p.read.contains(&PathBuf::from("/opt/native")));
        assert!(
            p.read
                .contains(&PathBuf::from("/w/target/debug/deps/librustversion-1.so"))
        );
        let _ = std::fs::remove_dir_all("/w");
    }

    #[test]
    fn reads_build_requires() {
        let d = std::env::temp_dir().join(format!("bj-req-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("pyproject.toml"),
            "[build-system]\nrequires = [\"hatchling>=1.20\"]\nbuild-backend = \"hatchling.build\"\n",
        )
        .unwrap();
        assert_eq!(pep517_requires(&d).unwrap(), vec!["hatchling>=1.20"]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
