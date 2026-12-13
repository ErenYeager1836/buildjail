//! Compatibility tests: real builds must still work inside the jail.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::Command;

const JAIL: &str = env!("CARGO_BIN_EXE_buildjail");

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn target_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bj-compat-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn expect_output(mut c: Command) {
    let o = c.output().unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success() && stdout.contains("from build.rs 42 from a proc macro"),
        "status {:?}\nstdout: {stdout}\nstderr: {}",
        o.status,
        String::from_utf8_lossy(&o.stderr)
    );
}

fn cargo() -> Command {
    let mut c = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(fixture("sample-crate"));
    c
}

/// build.rs compiles C and generates code; a proc macro generates a function.
#[test]
fn cargo_whole_command_mode() {
    let t = target_dir("run");
    let mut c = Command::new(JAIL);
    c.current_dir(fixture("sample-crate"))
        .env("CARGO_TARGET_DIR", &t)
        .args([
            "run",
            "--cargo",
            "--",
            "cargo",
            "run",
            "--offline",
            "--quiet",
        ]);
    expect_output(c);
    let _ = std::fs::remove_dir_all(t);
}

#[test]
fn rustc_wrapper_mode_covers_proc_macros() {
    let t = target_dir("wrapper");
    let mut c = cargo();
    c.env("CARGO_TARGET_DIR", &t)
        .env("RUSTC_WRAPPER", JAIL)
        .args(["run", "--offline", "--quiet"]);
    expect_output(c);
    let _ = std::fs::remove_dir_all(t);
}

/// Cargo's experimental `[host] runner` (cargo#16591) on nightly.
#[test]
fn cargo_host_runner_mode() {
    let nightly = Command::new("cargo")
        .args(["+nightly", "--version"])
        .output();
    if !nightly.is_ok_and(|o| o.status.success()) {
        eprintln!("skipping: no nightly toolchain");
        return;
    }
    let t = target_dir("host-runner");
    // The rustup proxy, not $CARGO, understands `+nightly`.
    let mut c = Command::new("cargo");
    c.current_dir(fixture("sample-crate"))
        .env_remove("RUSTUP_TOOLCHAIN");
    c.env("CARGO_TARGET_DIR", &t)
        .args([
            "+nightly",
            "run",
            "--offline",
            "--quiet",
            "-Zhost-config",
            "-Ztarget-applies-to-host",
        ])
        .arg("--config")
        .arg(format!(
            "host.runner=[\"{JAIL}\", \"cargo-runner\", \"--\"]"
        ));
    expect_output(c);
    let _ = std::fs::remove_dir_all(t);
}

#[test]
fn pep517_wheel_from_hostile_setup_py() {
    // Needs an interpreter whose environment has setuptools from PyPI (distro
    // builds of setuptools are often patched). CI sets this to a fresh venv.
    let Ok(python) = std::env::var("BUILDJAIL_TEST_PYTHON") else {
        eprintln!("skipping: set BUILDJAIL_TEST_PYTHON to a venv python with setuptools");
        return;
    };
    let has_setuptools = Command::new(&python)
        .args(["-c", "import setuptools.build_meta"])
        .status()
        .is_ok_and(|s| s.success());
    if !has_setuptools {
        eprintln!("skipping: {python} has no setuptools");
        return;
    }
    let out = target_dir("wheel");
    let o = Command::new(JAIL)
        .env("GITHUB_TOKEN", "ghp_fake_token_for_tests_0000000000")
        .args(["pep517", "wheel", "--python", &python, "--out"])
        .arg(&out)
        .arg(fixture("sample-pypkg"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let wheel = std::fs::read_dir(&out)
        .unwrap()
        .filter_map(|e| e.ok())
        .find(|e| e.path().extension().is_some_and(|x| x == "whl"))
        .expect("a wheel");
    let listing = Command::new(&python)
        .args(["-c", "import sys,zipfile;print(zipfile.ZipFile(sys.argv[1]).read('sample_pkg/_build_findings.txt').decode())"])
        .arg(wheel.path())
        .output()
        .unwrap();
    let findings = String::from_utf8_lossy(&listing.stdout);
    assert!(findings.contains("blocked network"), "{findings}");
    assert!(
        findings.contains("secret env vars visible: []"),
        "{findings}"
    );
    assert!(!findings.contains("READ "), "{findings}");
    // The source tree is read-only to the build: no build/ or egg-info left behind.
    assert!(!fixture("sample-pypkg").join("build").exists());
    let _ = std::fs::remove_dir_all(out);
}
