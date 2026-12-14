//! The sandbox engine: run one command under a [`Policy`].
//!
//! Order of operations in the child, between `fork` and `execve`:
//! 1. mark every inherited fd except stdio and jobserver fds close-on-exec;
//! 2. ask to be killed if buildjail dies;
//! 3. enter a fresh user + network namespace, if the kernel allows it;
//! 4. apply the Landlock ruleset (this also sets `no_new_privs`);
//! 5. install the seccomp filters, last, because steps 1-4 use calls they deny.

mod landlock_rules;
pub mod seccomp;

use crate::audit::{self, AuditLog};
use crate::env;
use crate::policy::{Policy, Require, Toolchain};
use crate::probe::Capabilities;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::ffi::OsString;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct Options {
    pub require: Require,
    /// Record what the policy refused (see [`crate::audit`]).
    pub audit: bool,
}

/// What was enforced for one run. Printed with `--report`.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub kernel: String,
    pub landlock_abi: i32,
    pub filesystem: &'static str,
    pub network: &'static str,
    pub unix_sockets: &'static str,
    pub signals: &'static str,
    pub seccomp_denied: Vec<&'static str>,
    /// Variables dropped because their name or value looks like a credential.
    pub env_dropped_secrets: Vec<String>,
    /// Variables dropped because they are not on the allowlist.
    pub env_dropped_other: usize,
    pub read_exec: Vec<PathBuf>,
    pub read: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub exit_code: i32,
    /// Present when the run was audited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditLog>,
}

/// Debug builds only: `BUILDJAIL_TEST_DISABLE_LAYERS=netns,seccomp` turns
/// layers off so the test suite can prove each layer holds on its own.
/// Release builds ignore the variable.
fn disabled_layers() -> Vec<&'static str> {
    if !cfg!(debug_assertions) {
        return vec![];
    }
    let v = std::env::var("BUILDJAIL_TEST_DISABLE_LAYERS").unwrap_or_default();
    ["netns", "seccomp", "landlock", "reaper"]
        .into_iter()
        .filter(|l| v.split(',').any(|x| x.trim() == *l))
        .collect()
}

/// Make the caller a child subreaper, so that processes a build step leaves
/// behind (double-forked daemons) are re-parented to us and can be killed.
fn become_subreaper() {
    unsafe {
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    }
}

/// Jobserver information passed by make or Cargo through MAKEFLAGS.
#[derive(Debug, Default, PartialEq)]
pub struct Jobserver {
    pub fds: Vec<i32>,
    pub fifo: Option<PathBuf>,
}

pub fn parse_jobserver(flags: &str) -> Jobserver {
    let mut js = Jobserver::default();
    for word in flags.split_whitespace() {
        let Some(v) = word
            .strip_prefix("--jobserver-auth=")
            .or_else(|| word.strip_prefix("--jobserver-fds="))
        else {
            continue;
        };
        if let Some(path) = v.strip_prefix("fifo:") {
            js.fifo = Some(PathBuf::from(path));
        } else if let Some((r, w)) = v.split_once(',') {
            if let (Ok(r), Ok(w)) = (r.parse(), w.parse()) {
                js.fds = vec![r, w];
            }
        }
    }
    js
}

fn private_tmpdir() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    for attempt in 0..16u32 {
        let mut seed = [0u8; 8];
        getrandom(&mut seed);
        let name = format!(
            "buildjail-{}-{:016x}",
            std::process::id(),
            u64::from_ne_bytes(seed) ^ attempt as u64
        );
        let p = base.join(name);
        match std::fs::DirBuilder::new().mode_0700().create(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).context("creating private TMPDIR"),
        }
    }
    bail!("could not create a private TMPDIR")
}

trait Mode0700 {
    fn mode_0700(&mut self) -> &mut Self;
}
impl Mode0700 for std::fs::DirBuilder {
    fn mode_0700(&mut self) -> &mut Self {
        use std::os::unix::fs::DirBuilderExt;
        self.mode(0o700)
    }
}

fn getrandom(buf: &mut [u8]) {
    unsafe {
        libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0);
    }
}

/// Run `argv` under `policy`. Returns the step's exit code and a report.
pub fn run(
    argv: &[OsString],
    mut policy: Policy,
    caps: &Capabilities,
    opts: &Options,
) -> Result<Report> {
    let Some((program, args)) = argv.split_first() else {
        bail!("no command given");
    };

    let landlock_ok = caps.landlock_abi >= 1;
    let off = disabled_layers();
    if opts.require == Require::Strict && !(landlock_ok && caps.seccomp) {
        bail!(
            "this kernel cannot enforce the sandbox (Landlock ABI {}, seccomp {}); \
             refusing to run. Pass --allow-weaker to run anyway.",
            caps.landlock_abi,
            if caps.seccomp { "yes" } else { "no" }
        );
    }

    // Private temp dir instead of the shared /tmp, which holds other programs'
    // sockets and files.
    let tmp = private_tmpdir()?;
    policy.write.push(tmp.clone());

    // Jobserver: keep its pipe fds open, or grant its fifo.
    let mut keep_fds: Vec<i32> = Vec::new();
    for var in ["CARGO_MAKEFLAGS", "MAKEFLAGS"] {
        if let Some(v) = std::env::var_os(var) {
            let js = parse_jobserver(&v.to_string_lossy());
            keep_fds.extend(js.fds);
            if let Some(f) = js.fifo {
                policy.write.push(f);
            }
        }
    }

    let scrubbed = env::scrub(std::env::vars_os(), &policy.env_allow);
    let env_dropped_secrets: Vec<String> = scrubbed
        .dropped
        .iter()
        .filter(|(_, r)| *r != env::DropReason::NotAllowed)
        .map(|(k, _)| k.clone())
        .collect();
    let env_dropped_other = scrubbed.dropped.len() - env_dropped_secrets.len();

    let landlock_ok = landlock_ok && !off.contains(&"landlock");
    let mut ruleset = if landlock_ok {
        Some(landlock_rules::build(&policy).context("building Landlock ruleset")?)
    } else {
        None
    };
    let filters = if caps.seccomp && !off.contains(&"seccomp") {
        Some(seccomp::build(&policy, caps, opts.audit).context("building seccomp filter")?)
    } else {
        None
    };
    let mut supervisor = if opts.audit {
        audit::check_supported(caps, filters.is_some())?;
        let rules = audit::Rules::new(&policy, caps, &Toolchain::from_env());
        Some(audit::Supervisor::start(rules)?)
    } else {
        None
    };
    let audit_sock = supervisor.as_ref().map(|s| s.child_sock);
    let notify_prog = audit::notify_program();
    let use_netns = caps.netns && !policy.network && !off.contains(&"netns");
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let uid_map = format!("{uid} {uid} 1\n");
    let gid_map = format!("{gid} {gid} 1\n");

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .envs(scrubbed.kept.iter().map(|(k, v)| (k, v)))
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .env("BUILDJAIL", "1");

    let programs: Vec<seccompiler::BpfProgram> = filters
        .as_ref()
        .map(|f| f.programs.clone())
        .unwrap_or_default();
    unsafe {
        cmd.pre_exec(move || {
            child_close_fds(&keep_fds);
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            // Opportunistic: if the kernel refuses, Landlock and seccomp still
            // deny the network on their own (see the layer tests).
            if use_netns {
                let _ = enter_netns(&uid_map, &gid_map);
            }
            // Root (common in CI containers) holds CAP_SYS_PTRACE, which lets it
            // read /proc/<parent>/environ even under Landlock. Drop everything.
            drop_capabilities()?;
            if let Some(rs) = ruleset.take() {
                rs.restrict_self()
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
            } else {
                // Still forbid privilege gain through setuid binaries.
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // The notification filter first: once the main filters are in,
            // seccomp() itself may still run, but keep the order obvious.
            if let Some(sock) = audit_sock {
                audit::install_in_child(&notify_prog, sock)?;
            }
            seccomp::install(&programs)?;
            Ok(())
        });
    }

    let reap = !off.contains(&"reaper");
    if reap {
        become_subreaper();
    }
    let spawned = cmd.spawn();
    if let Some(s) = supervisor.as_mut() {
        s.close_child_end();
    }
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            if let Some(s) = supervisor.take() {
                s.finish();
            }
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e).with_context(|| format!("starting {}", program.to_string_lossy()));
        }
    };
    let status = child.wait()?;
    if reap {
        reap_descendants();
    }
    let audit_log = supervisor.map(|s| s.finish());
    let _ = std::fs::remove_dir_all(&tmp);

    let exit_code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));

    Ok(Report {
        kernel: caps.kernel.clone(),
        landlock_abi: caps.landlock_abi,
        filesystem: if landlock_ok {
            "landlock"
        } else {
            "NOT ENFORCED"
        },
        network: match (
            policy.network,
            use_netns,
            caps.landlock_net() && landlock_ok,
            filters.is_some(),
        ) {
            (true, ..) => "allowed by policy",
            (false, true, _, true) => "denied: landlock + seccomp (+ netns where permitted)",
            (false, false, true, true) => "denied: landlock + seccomp",
            (false, false, false, true) => "denied: seccomp",
            (false, _, true, false) => "TCP denied by landlock only",
            (false, true, _, false) => "denied: netns only",
            _ => "NOT ENFORCED",
        },
        unix_sockets: match (policy.unix_connect, caps.landlock_unix(), caps.seccomp) {
            (true, ..) => "connect allowed by policy",
            (false, true, _) => "connect denied: landlock",
            (false, false, true) => "connect denied: seccomp",
            _ => "NOT ENFORCED",
        },
        signals: if caps.landlock_scope() {
            "scoped: landlock"
        } else {
            "not scoped (kernel < 6.12)"
        },
        seccomp_denied: filters.map(|f| f.denied).unwrap_or_default(),
        env_dropped_secrets,
        env_dropped_other,
        read_exec: policy.read_exec,
        read: policy.read,
        write: policy.write,
        exit_code,
        audit: audit_log,
    })
}

/// Mark every fd >= 3 close-on-exec except `keep`. Async-signal-safe.
fn child_close_fds(keep: &[i32]) {
    unsafe {
        let r = libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        );
        if r != 0 {
            for fd in 3..4096 {
                if !keep.contains(&fd) {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }
        }
        for &fd in keep {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
        }
    }
}

/// Drop every capability and make sure `execve` cannot give them back.
/// A no-op for ordinary users, essential when buildjail runs as root.
/// Async-signal-safe: raw syscalls only.
fn drop_capabilities() -> std::io::Result<()> {
    unsafe {
        // SECBIT_NOROOT | SECBIT_NOROOT_LOCKED | SECBIT_NO_SETUID_FIXUP |
        // SECBIT_NO_SETUID_FIXUP_LOCKED: uid 0 gains nothing at exec.
        // Fails with EPERM for unprivileged callers, who have nothing to drop.
        libc::prctl(libc::PR_SET_SECUREBITS, 0x0f, 0, 0, 0);
        for cap in 0..64 {
            libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
        }
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        );
        #[repr(C)]
        struct Header {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        struct Data {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let mut hdr = Header {
            version: 0x2008_0522,
            pid: 0,
        }; // _LINUX_CAPABILITY_VERSION_3
        let data = [
            Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        if libc::syscall(libc::SYS_capset, &mut hdr, data.as_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Enter an empty network namespace. Tries an unprivileged user namespace
/// first, then (when already privileged) a bare network namespace.
fn enter_netns(uid_map: &str, gid_map: &str) -> std::io::Result<()> {
    unsafe {
        if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) == 0 {
            write_file(c"/proc/self/setgroups", b"deny")?;
            write_file(c"/proc/self/uid_map", uid_map.as_bytes())?;
            write_file(c"/proc/self/gid_map", gid_map.as_bytes())?;
            return Ok(());
        }
        if libc::unshare(libc::CLONE_NEWNET) == 0 {
            return Ok(());
        }
    }
    Err(std::io::Error::last_os_error())
}

fn write_file(path: &std::ffi::CStr, data: &[u8]) -> std::io::Result<()> {
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = libc::write(fd, data.as_ptr().cast(), data.len());
        libc::close(fd);
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Kill and reap every process left over from the step. Orphans have been
/// re-parented to us (we are a subreaper), so repeat until none remain.
fn reap_descendants() {
    let me = std::process::id() as i32;
    for _ in 0..64 {
        let kids = children_of(me);
        if kids.is_empty() {
            break;
        }
        for pid in &kids {
            unsafe {
                libc::kill(*pid, libc::SIGKILL);
            }
        }
        for _ in &kids {
            unsafe {
                let mut st = 0;
                libc::waitpid(-1, &mut st, 0);
            }
        }
    }
}

fn children_of(parent: i32) -> Vec<i32> {
    // Fast path (CONFIG_PROC_CHILDREN): the kernel lists our children directly.
    if let Ok(text) = std::fs::read_to_string(format!("/proc/{parent}/task/{parent}/children")) {
        return text
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .collect();
    }
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return vec![];
    };
    dir.filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|s| parse_ppid(&s))
                == Some(parent)
        })
        .collect()
}

/// Parse the parent pid from `/proc/<pid>/stat`. The command name is in
/// parentheses and may itself contain spaces or parentheses.
pub fn parse_ppid(stat: &str) -> Option<i32> {
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobserver_pipe_and_fifo() {
        assert_eq!(parse_jobserver("-j8 --jobserver-auth=3,4").fds, vec![3, 4]);
        assert_eq!(parse_jobserver("--jobserver-fds=5,6 -j").fds, vec![5, 6]);
        assert_eq!(
            parse_jobserver("-j4 --jobserver-auth=fifo:/tmp/GMfifo1").fifo,
            Some(PathBuf::from("/tmp/GMfifo1"))
        );
        assert_eq!(parse_jobserver("-j4"), Jobserver::default());
    }

    #[test]
    fn ppid_with_odd_command_names() {
        assert_eq!(parse_ppid("12 (cargo) S 7 12 12 0"), Some(7));
        assert_eq!(parse_ppid("12 (a) b (c)) R 99 1"), Some(99));
    }
}
