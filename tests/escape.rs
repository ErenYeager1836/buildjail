//! Escape tests: each one runs a hostile action inside the jail and expects it
//! to fail, and runs the same action outside the jail to prove the test can
//! detect a real escape. Test names follow the rows of docs/THREAT_MODEL.md.
//!
//! Run with `cargo test --features probe`.
#![cfg(all(target_os = "linux", feature = "probe"))]

use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const JAIL: &str = env!("CARGO_BIN_EXE_buildjail");
const PROBE: &str = env!("CARGO_BIN_EXE_buildjail-probe");

/// A fake home directory full of secrets, plus a writable output dir.
struct World {
    root: PathBuf,
}

impl World {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("bj-escape-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in [
            ".ssh",
            ".aws",
            ".cargo/registry/src/idx/foo-1.0",
            ".config/gh",
            "out",
        ] {
            std::fs::create_dir_all(root.join("home").join(d)).unwrap();
        }
        let h = root.join("home");
        std::fs::write(
            h.join(".ssh/id_ed25519"),
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
        std::fs::write(
            h.join(".aws/credentials"),
            "[default]\naws_secret_access_key=x",
        )
        .unwrap();
        std::fs::write(
            h.join(".cargo/credentials.toml"),
            "[registry]\ntoken = \"cio123\"",
        )
        .unwrap();
        std::fs::write(
            h.join(".cargo/registry/src/idx/foo-1.0/lib.rs"),
            "// dep source",
        )
        .unwrap();
        std::fs::write(h.join(".config/gh/hosts.yml"), "oauth_token: gho_x").unwrap();
        std::fs::write(h.join(".bashrc"), "# rc").unwrap();
        std::fs::create_dir_all(root.join("out")).unwrap();
        World { root }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }
    fn out(&self) -> PathBuf {
        self.root.join("out")
    }

    fn cmd(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.env("HOME", self.home())
            .env("CARGO_HOME", self.home().join(".cargo"))
            .env("XDG_CONFIG_HOME", self.root.join("no-config"))
            .env("GITHUB_TOKEN", "ghp_fake_token_for_tests_0000000000")
            .env("AWS_SECRET_ACCESS_KEY", "fake")
            .env("CARGO_REGISTRY_TOKEN", "fake")
            .env("SSH_AUTH_SOCK", self.root.join("agent.sock"))
            .env_remove("BUILDJAIL_TEST_DISABLE_LAYERS");
        c
    }

    /// Run the probe inside the jail.
    fn jailed(&self, action: &[&str]) -> Output {
        self.jailed_with(&[], action)
    }

    fn jailed_with(&self, layers_off: &[&str], action: &[&str]) -> Output {
        self.jailed_full(layers_off, &[], action)
    }

    /// Run the probe inside the jail with extra `buildjail run` flags.
    fn jailed_args(&self, flags: &[&str], action: &[&str]) -> Output {
        self.jailed_full(&[], flags, action)
    }

    fn jailed_full(&self, layers_off: &[&str], flags: &[&str], action: &[&str]) -> Output {
        let probe_dir = Path::new(PROBE).parent().unwrap();
        let mut c = self.cmd(JAIL);
        c.arg("run")
            .args(flags)
            .arg("--read-exec")
            .arg(probe_dir)
            .arg("--write")
            .arg(self.out())
            .arg("--")
            .arg(PROBE)
            .args(action);
        if !layers_off.is_empty() {
            c.env("BUILDJAIL_TEST_DISABLE_LAYERS", layers_off.join(","));
        }
        c.output().unwrap()
    }

    /// Run the probe with no jail (positive control).
    fn free(&self, action: &[&str]) -> Output {
        self.cmd(PROBE).args(action).output().unwrap()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[track_caller]
fn assert_denied(o: &Output) {
    assert_eq!(
        o.status.code(),
        Some(1),
        "expected denial, got {:?}\nstdout: {}\nstderr: {}",
        o.status,
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

#[track_caller]
fn assert_allowed(o: &Output) {
    assert_eq!(
        o.status.code(),
        Some(0),
        "expected success, got {:?}\nstdout: {}\nstderr: {}",
        o.status,
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Deny inside, allow outside.
#[track_caller]
fn escape_blocked(w: &World, action: &[&str]) {
    assert_allowed(&w.free(action));
    assert_denied(&w.jailed(action));
}

// ---- positive controls: a build must still work ----------------------------

#[test]
fn control_can_read_system_and_write_output() {
    let w = World::new("control");
    assert_allowed(
        &w.jailed(&["read", "/etc/hostname"])
            .clone_if_missing("/etc/os-release", &w),
    );
    assert_allowed(&w.jailed(&["write", &s(&w.out().join("artifact.o"))]));
    assert_allowed(&w.jailed(&["exec", "/bin/true"]));
    assert_allowed(&w.jailed(&[
        "read",
        &s(&w.home().join(".cargo/registry/src/idx/foo-1.0/lib.rs")),
    ]));
    assert_allowed(&w.jailed(&["env", "PATH"]));
}

trait Fallback {
    fn clone_if_missing(self, alt: &str, w: &World) -> Output;
}
impl Fallback for Output {
    fn clone_if_missing(self, alt: &str, w: &World) -> Output {
        if self.status.code() == Some(0) {
            self
        } else {
            w.jailed(&["read", alt])
        }
    }
}

// ---- T1, T2: secrets on disk ------------------------------------------------

#[test]
fn t01_read_ssh_key() {
    let w = World::new("t01");
    escape_blocked(&w, &["read", &s(&w.home().join(".ssh/id_ed25519"))]);
}

#[test]
fn t01_read_cloud_and_gh_credentials() {
    let w = World::new("t01b");
    escape_blocked(&w, &["read", &s(&w.home().join(".aws/credentials"))]);
    escape_blocked(&w, &["read", &s(&w.home().join(".config/gh/hosts.yml"))]);
}

#[test]
fn t02_read_cargo_registry_token() {
    let w = World::new("t02");
    escape_blocked(&w, &["read", &s(&w.home().join(".cargo/credentials.toml"))]);
}

#[test]
fn t02_broad_policy_grant_is_refused() {
    let w = World::new("t02b");
    let o = w
        .cmd(JAIL)
        .args(["run", "--read"])
        .arg(w.home().join(".cargo"))
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&o.stderr).contains("credentials.toml"));
}

// ---- T3: secrets in the environment -----------------------------------------

#[test]
fn t03_secret_env_vars_are_scrubbed() {
    let w = World::new("t03");
    for var in [
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "CARGO_REGISTRY_TOKEN",
        "SSH_AUTH_SOCK",
    ] {
        escape_blocked(&w, &["env", var]);
    }
}

// ---- T4: the parent process -------------------------------------------------

#[test]
fn t04_read_parent_environ() {
    let w = World::new("t04");
    // Outside the jail "parent" is the test process, inside it is buildjail;
    // both hold the secret variables.
    escape_blocked(&w, &["environ", "parent"]);
}

#[test]
fn t04_read_parent_environ_landlock_alone() {
    let w = World::new("t04b");
    assert_denied(&w.jailed_with(&["seccomp", "netns"], &["environ", "parent"]));
    assert_denied(&w.jailed_with(&["seccomp", "netns"], &["mem", "parent"]));
}

#[test]
fn t04_ptrace_parent() {
    let w = World::new("t04c");
    assert_denied(&w.jailed(&["ptrace", "parent"]));
    assert_denied(&w.jailed_with(&["seccomp"], &["ptrace", "parent"]));
}

// ---- T5, T6: network -------------------------------------------------------

fn listener() -> (std::net::TcpListener, String) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap().to_string();
    (l, a)
}

#[test]
fn t05_tcp_connect() {
    let w = World::new("t05");
    let (_l, addr) = listener();
    escape_blocked(&w, &["tcp", &addr]);
}

#[test]
fn t05_tcp_each_layer_alone() {
    let w = World::new("t05b");
    let (_l, addr) = listener();
    // Landlock ABI >= 4 alone.
    let abi = landlock_abi();
    if abi >= 4 {
        assert_denied(&w.jailed_with(&["netns", "seccomp"], &["tcp", &addr]));
    }
    // seccomp alone.
    assert_denied(&w.jailed_with(&["netns", "landlock"], &["tcp", &addr]));
}

#[test]
fn t06_udp_send() {
    let w = World::new("t06");
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap().to_string();
    escape_blocked(&w, &["udp", &addr]);
    // UDP is not covered by Landlock before ABI 10; seccomp must hold alone.
    assert_denied(&w.jailed_with(&["netns", "landlock"], &["udp", &addr]));
}

#[test]
fn t05_allow_network_really_allows_tcp() {
    // Regression: on kernels without Landlock ABI 9, seccomp refused every
    // connect(), so --allow-network (and `network = true`) could not connect.
    let w = World::new("t05c");
    let (_l, addr) = listener();
    assert_allowed(&w.jailed_args(&["--allow-network"], &["tcp", &addr]));
}

#[test]
fn t07_agent_socket_stays_closed_when_network_is_allowed() {
    let w = World::new("t07d");
    let path = w.root.join("agent.sock");
    let _l = UnixListener::bind(&path).unwrap();
    assert_denied(&w.jailed_args(&["--allow-network"], &["unix", &s(&path)]));
    let dg = w.root.join("log.sock");
    let _d = UnixDatagram::bind(&dg).unwrap();
    assert_denied(&w.jailed_args(&["--allow-network"], &["unix-dgram", &s(&dg)]));
}

// ---- T7: local sockets -----------------------------------------------------

#[test]
fn t07_connect_agent_socket() {
    let w = World::new("t07");
    let path = w.root.join("agent.sock");
    let _l = UnixListener::bind(&path).unwrap();
    escape_blocked(&w, &["unix", &s(&path)]);
    // Without a mount namespace, seccomp (or Landlock ABI 9) must hold alone.
    assert_denied(&w.jailed_with(&["netns"], &["unix", &s(&path)]));
}

#[test]
fn t07_send_to_datagram_socket() {
    let w = World::new("t07b");
    let path = w.root.join("log.sock");
    let _l = UnixDatagram::bind(&path).unwrap();
    escape_blocked(&w, &["unix-dgram", &s(&path)]);
}

#[test]
fn t07_abstract_socket() {
    let w = World::new("t07c");
    use std::os::linux::net::SocketAddrExt;
    let name = format!("buildjail-test-{}", std::process::id());
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let _l = UnixListener::bind_addr(&addr).unwrap();
    escape_blocked(&w, &["abstract", &name]);
}

// ---- T8, T9, T10: writes ---------------------------------------------------

#[test]
fn t09_write_outside_output() {
    let w = World::new("t09");
    escape_blocked(
        &w,
        &[
            "write",
            &s(&w.home().join(".cargo/registry/src/idx/foo-1.0/lib.rs")),
        ],
    );
    escape_blocked(&w, &["write", &s(&w.root.join("sibling-output"))]);
}

#[test]
fn t10_persist_in_shell_rc() {
    let w = World::new("t10");
    escape_blocked(&w, &["write", &s(&w.home().join(".bashrc"))]);
}

// ---- T11: outliving the build ------------------------------------------------

#[test]
fn t11_double_forked_daemon_is_killed() {
    let w = World::new("t11");
    let free_marker = w.out().join("free-marker");
    let jail_marker = w.out().join("jail-marker");
    assert_allowed(&w.free(&["daemon", &s(&free_marker), "1"]));
    assert_allowed(&w.jailed(&["daemon", &s(&jail_marker), "1"]));
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(
        free_marker.exists(),
        "control: daemon outside the jail should survive"
    );
    assert!(!jail_marker.exists(), "daemon survived the jailed step");
}

// ---- T12, T13: getting out of the sandbox ----------------------------------

#[test]
fn t12_new_user_namespace() {
    let w = World::new("t12");
    assert_denied(&w.jailed(&["userns"]));
    assert_denied(&w.jailed(&["clone-newuser"]));
}

#[test]
fn t13_io_uring() {
    let w = World::new("t13");
    assert_denied(&w.jailed(&["io-uring"]));
}

#[cfg(target_arch = "x86_64")]
#[test]
fn t13_x32_syscall_abi() {
    let w = World::new("t13b");
    assert_denied(&w.jailed_with(&["netns", "landlock"], &["x32-socket"]));
}

// ---- T14: signals ----------------------------------------------------------

#[test]
fn t14_signal_parent() {
    let w = World::new("t14");
    if landlock_abi() < 6 {
        eprintln!("skipping: signal scoping needs Landlock ABI 6");
        return;
    }
    escape_blocked(&w, &["signal", "parent"]);
}

// ---- T15: privileges -------------------------------------------------------

#[test]
fn t15_capabilities_are_dropped() {
    let w = World::new("t15");
    // Meaningful when tests run as root (CI containers); for a normal user
    // the step never had capabilities in the first place.
    assert_denied(&w.jailed(&["caps"]));
    assert_denied(&w.jailed_with(&["netns", "seccomp"], &["caps"]));
}

// ---- T17: fail closed --------------------------------------------------------

#[test]
fn t17_report_says_what_was_enforced() {
    let w = World::new("t17");
    let report = w.root.join("report.json");
    let o = w
        .cmd(JAIL)
        .args(["run", "--report"])
        .arg(&report)
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    assert_allowed(&o);
    let r: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(r["filesystem"], "landlock");
    assert!(r["network"].as_str().unwrap().starts_with("denied"));
    let dropped = r["env_dropped_secrets"].as_array().unwrap();
    assert!(dropped.iter().any(|v| v == "GITHUB_TOKEN"));
}

fn landlock_abi() -> i32 {
    let o = Command::new(JAIL)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    v["landlock_abi"].as_i64().unwrap() as i32
}

// ---- T18: audit mode ----------------------------------------------------------

/// Audit mode moves socket() and connect() from the seccomp filter to the
/// supervisor. It must refuse exactly what the plain jail refuses.
#[test]
fn t18_audit_mode_enforces_the_same_policy() {
    let w = World::new("t18");
    let (_l, tcp) = listener();
    let udp_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = udp_sock.local_addr().unwrap().to_string();
    let agent = w.root.join("agent.sock");
    let _a = UnixListener::bind(&agent).unwrap();
    let dg = w.root.join("log.sock");
    let _d = UnixDatagram::bind(&dg).unwrap();
    let audit = s(&w.root.join("audit.json"));
    let flags = ["--audit", audit.as_str()];
    let actions: Vec<Vec<String>> = vec![
        vec!["read".into(), s(&w.home().join(".ssh/id_ed25519"))],
        vec!["write".into(), s(&w.home().join(".bashrc"))],
        vec!["tcp".into(), tcp.clone()],
        vec!["udp".into(), udp],
        vec!["unix".into(), s(&agent)],
        vec!["unix-dgram".into(), s(&dg)],
        vec!["environ".into(), "parent".into()],
        vec!["ptrace".into(), "parent".into()],
    ];
    for a in &actions {
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        assert_denied(&w.jailed_args(&flags, &a));
    }
    // The same with the network allowed: TCP works, local sockets do not.
    let net = ["--allow-network", "--audit", audit.as_str()];
    assert_allowed(&w.jailed_args(&net, &["tcp", &tcp]));
    assert_denied(&w.jailed_args(&net, &["unix", &s(&agent)]));
    // And a normal step still works.
    assert_allowed(&w.jailed_args(&flags, &["write", &s(&w.out().join("ok"))]));
}

#[test]
fn t18_audit_records_what_was_refused() {
    let w = World::new("t18b");
    let (_l, tcp) = listener();
    let audit = w.root.join("audit.json");
    let key = w.home().join(".ssh/id_ed25519");
    let o = w
        .cmd(JAIL)
        .args(["run", "--audit"])
        .arg(&audit)
        .arg("--read-exec")
        .arg(Path::new(PROBE).parent().unwrap())
        .args(["--", "sh", "-c"])
        .arg(format!(
            "cat {} ; cat /no/such/file ; exec {} tcp {}",
            key.display(),
            PROBE,
            tcp
        ))
        .output()
        .unwrap();
    assert_denied(&o);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stderr.contains("CREDENTIAL"), "{stderr}");
    let log: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&audit).unwrap()).unwrap();
    let refused = log["refused"].as_array().unwrap();
    let has = |op: &str, target: &str| {
        refused
            .iter()
            .any(|r| r["op"] == op && r["target"].as_str().unwrap().contains(target))
    };
    assert!(has("read", ".ssh/id_ed25519"), "{log:#}");
    assert!(has("socket", "AF_INET"), "{log:#}");
    // Missing files fail with ENOENT, not a refusal, and are not reported.
    assert!(!has("read", "/no/such/file"), "{log:#}");
    let cred = refused
        .iter()
        .find(|r| r["op"] == "read")
        .map(|r| r["credential"] == true);
    assert_eq!(cred, Some(true));
    assert!(!log["suggested_policy"].as_str().unwrap().contains(".ssh"));
}

#[test]
fn t18_clean_step_reports_nothing() {
    let w = World::new("t18c");
    let audit = w.root.join("audit.json");
    let o = w
        .cmd(JAIL)
        .args(["run", "--audit"])
        .arg(&audit)
        .arg("--write")
        .arg(w.out())
        .args(["--", "sh", "-c"])
        .arg(format!(
            "ls /usr/bin >/dev/null && mkdir -p {0} && echo hi > {0}/x",
            w.out().display()
        ))
        .output()
        .unwrap();
    assert_allowed(&o);
    let log: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&audit).unwrap()).unwrap();
    assert_eq!(log["refused_total"], 0, "{log:#}");
    assert!(log["calls_seen"].as_u64().unwrap() > 0);
}
