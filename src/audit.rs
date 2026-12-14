//! Audit mode: record what a jailed build tried to do that the policy refused.
//!
//! Landlock does not tell an unprivileged process which access it refused
//! (its audit records go to the kernel audit log, which needs root). So the
//! supervisor watches the calls itself, with a seccomp *user notification*
//! filter (`SECCOMP_RET_USER_NOTIF`):
//!
//! * File calls (`openat`, `execve`, `mkdirat`, `unlinkat`, `renameat2`, ...)
//!   are let through unchanged with `SECCOMP_USER_NOTIF_FLAG_CONTINUE`;
//!   Landlock still decides. The supervisor reads the path from the step's
//!   memory, resolves it and checks it against the same rules Landlock was
//!   given, and records it if Landlock will refuse it.
//! * `socket()` and `connect()` are taken out of the main seccomp filter and
//!   decided here instead, with the same rules. Their deciding arguments
//!   (domain, type) are registers, so there is no time-of-check race, and the
//!   addresses read from memory are only logged, never used to allow.
//!
//! Audit mode never widens the jail. If the supervisor stops answering, the
//! kernel fails every notified call with `ENOSYS`: the jail fails closed.

use crate::policy::{Policy, Toolchain};
use crate::probe::Capabilities;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

/// Stop recording distinct refusals after this many; the count keeps going.
const MAX_ENTRIES: usize = 10_000;

/// What a refused call tried to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Op {
    Read,
    Write,
    Exec,
    /// Create or remove an entry in a directory (needs write on the parent).
    Create,
    Remove,
    /// Create a network (non-Unix) socket.
    Socket,
    /// Create a Unix socket while the network is allowed (see seccomp.rs).
    UnixSocket,
    /// Connect to a named or abstract Unix socket, or to a network address.
    Connect,
}

impl Op {
    fn as_str(self) -> &'static str {
        match self {
            Op::Read => "read",
            Op::Write => "write",
            Op::Exec => "exec",
            Op::Create => "create",
            Op::Remove => "remove",
            Op::Socket => "socket",
            Op::UnixSocket => "unix-socket",
            Op::Connect => "connect",
        }
    }
}

/// One distinct refusal, with how often it happened.
#[derive(Debug, Clone, Serialize)]
pub struct Refusal {
    pub op: Op,
    /// A path, a socket address or a socket kind.
    pub target: String,
    /// Who tried: `<package> build script`, `rustc (<package>)` or a program name.
    pub by: String,
    /// The Cargo package, when the process belongs to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub count: u64,
    /// The target is a credential location that no policy can grant.
    pub credential: bool,
}

/// The result of an audited run.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AuditLog {
    /// Calls the supervisor saw.
    pub calls_seen: u64,
    /// Refused calls, counting repeats.
    pub refused_total: u64,
    pub refused: Vec<Refusal>,
    /// More than [`MAX_ENTRIES`] distinct refusals; the list is cut short.
    pub truncated: bool,
    /// A policy file that would let the refused, non-credential accesses
    /// through. Review it before use.
    pub suggested_policy: String,
}

/// Rules the supervisor checks file accesses against: the same paths Landlock
/// was given, resolved the way Landlock resolves them.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    read_exec: Vec<PathBuf>,
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
    devices: Vec<PathBuf>,
    network: bool,
    /// seccomp refuses Unix connects (no Landlock ABI 9 and no grant).
    unix_by_seccomp: bool,
    /// Landlock ABI 9 refuses Unix connects outside writable dirs.
    unix_by_landlock: bool,
    /// Landlock (ABI 6) scopes abstract Unix sockets to the jail.
    abstract_scoped: bool,
    /// Landlock (ABI 4) refuses TCP connect.
    tcp_by_landlock: bool,
    /// Credential paths, for labelling refusals.
    sensitive: Vec<PathBuf>,
}

/// What the supervisor decides for one call.
#[derive(Debug, PartialEq)]
enum Verdict {
    Continue,
    Deny(i32),
}

/// The access a file call needs.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Need {
    Read,
    Write,
    Exec,
    /// Write on the parent directory (create, remove, rename, link).
    Parent(Op),
}

impl Rules {
    pub fn new(policy: &Policy, caps: &Capabilities, tc: &Toolchain) -> Self {
        let canon = |v: &Vec<PathBuf>| -> Vec<PathBuf> {
            v.iter()
                .filter_map(|p| std::fs::canonicalize(p).ok())
                .collect()
        };
        Rules {
            read_exec: canon(&policy.read_exec),
            read: canon(&policy.read),
            write: canon(&policy.write),
            devices: canon(&policy.devices),
            network: policy.network,
            unix_by_seccomp: !policy.unix_connect && !caps.landlock_unix(),
            unix_by_landlock: !policy.unix_connect && caps.landlock_unix(),
            abstract_scoped: caps.landlock_scope(),
            tcp_by_landlock: !policy.network && caps.landlock_net(),
            sensitive: Policy::sensitive_paths(tc),
        }
    }

    fn under(list: &[PathBuf], p: &Path) -> bool {
        list.iter().any(|r| p.starts_with(r))
    }

    /// Would Landlock allow `need` on the resolved path `p`?
    fn allows(&self, need: Need, p: &Path) -> bool {
        match need {
            Need::Read => {
                Self::under(&self.read_exec, p)
                    || Self::under(&self.read, p)
                    || Self::under(&self.write, p)
                    || self.devices.iter().any(|d| d == p)
            }
            Need::Write => Self::under(&self.write, p) || self.devices.iter().any(|d| d == p),
            Need::Exec => Self::under(&self.read_exec, p) || Self::under(&self.write, p),
            Need::Parent(_) => p
                .parent()
                .is_some_and(|parent| Self::under(&self.write, parent)),
        }
    }

    fn is_sensitive(&self, p: &Path) -> bool {
        self.sensitive.iter().any(|s| p.starts_with(s))
    }

    /// The decision for `socket(domain, type, ...)`, mirroring seccomp.rs.
    fn socket(&self, domain: i32, ty: i32) -> Option<(Op, String)> {
        let unix = domain == libc::AF_UNIX;
        let base = ty & 0xf;
        if !self.network && !unix {
            return Some((Op::Socket, socket_kind(domain, base)));
        }
        if !self.network
            && unix
            && self.unix_by_seccomp
            && matches!(
                base,
                libc::SOCK_DGRAM | libc::SOCK_SEQPACKET | libc::SOCK_RAW
            )
        {
            return Some((Op::UnixSocket, socket_kind(domain, base)));
        }
        if self.network && unix && self.unix_by_seccomp {
            return Some((Op::UnixSocket, socket_kind(domain, base)));
        }
        None
    }
}

fn socket_kind(domain: i32, base: i32) -> String {
    let d = match domain {
        libc::AF_UNIX => "AF_UNIX",
        libc::AF_INET => "AF_INET",
        libc::AF_INET6 => "AF_INET6",
        libc::AF_NETLINK => "AF_NETLINK",
        libc::AF_PACKET => "AF_PACKET",
        libc::AF_VSOCK => "AF_VSOCK",
        _ => "",
    };
    let d = if d.is_empty() {
        format!("family {domain}")
    } else {
        d.to_string()
    };
    let t = match base {
        libc::SOCK_STREAM => "stream (TCP)",
        libc::SOCK_DGRAM => "datagram (UDP)",
        libc::SOCK_RAW => "raw",
        libc::SOCK_SEQPACKET => "seqpacket",
        _ => "other",
    };
    let t = if domain == libc::AF_UNIX {
        t.split(' ').next().unwrap_or(t)
    } else {
        t
    };
    format!("{d} {t}")
}

// ---- the notification filter -------------------------------------------------

/// Syscalls the supervisor watches on this architecture.
fn watched() -> Vec<i64> {
    let mut v = vec![
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        libc::SYS_renameat2,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_mknodat,
        libc::SYS_truncate,
        libc::SYS_socket,
        libc::SYS_connect,
    ];
    #[cfg(target_arch = "x86_64")]
    v.extend([
        libc::SYS_open,
        libc::SYS_creat,
        libc::SYS_mkdir,
        libc::SYS_rmdir,
        libc::SYS_unlink,
        libc::SYS_rename,
        libc::SYS_renameat,
        libc::SYS_link,
        libc::SYS_symlink,
        libc::SYS_mknod,
    ]);
    v
}

fn audit_arch() -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        0xC000_003E // AUDIT_ARCH_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        0xC000_00B7 // AUDIT_ARCH_AARCH64
    }
    #[cfg(target_arch = "riscv64")]
    {
        0xC000_00F3 // AUDIT_ARCH_RISCV64
    }
}

/// A classic BPF program: watched syscalls of the native ABI notify, all else
/// is allowed (the main filter decides those).
pub fn notify_program() -> Vec<libc::sock_filter> {
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const RET_K: u16 = 0x06;
    let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let nrs = watched();
    let n = nrs.len() as u8;
    let mut p = vec![
        // A = seccomp_data.arch; other ABIs are the main filter's business.
        ins(LD_W_ABS, 0, 0, 4),
        ins(JEQ_K, 1, 0, audit_arch()),
        ins(RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
        // A = seccomp_data.nr
        ins(LD_W_ABS, 0, 0, 0),
    ];
    for (i, nr) in nrs.iter().enumerate() {
        // On match jump to the NOTIFY return, which follows the ALLOW one.
        let to_notify = n - i as u8;
        p.push(ins(JEQ_K, to_notify, 0, *nr as u32));
    }
    p.push(ins(RET_K, 0, 0, libc::SECCOMP_RET_ALLOW));
    p.push(ins(RET_K, 0, 0, libc::SECCOMP_RET_USER_NOTIF));
    p
}

/// Child side, between fork and exec: install the notification filter and
/// hand its listener fd to the supervisor over `sock`. Async-signal-safe:
/// raw syscalls on memory prepared before the fork.
///
/// # Safety
/// `prog` must outlive the call; must run in the forked child only.
pub unsafe fn install_in_child(prog: &[libc::sock_filter], sock: RawFd) -> std::io::Result<()> {
    unsafe {
        let fprog = libc::sock_fprog {
            len: prog.len() as u16,
            filter: prog.as_ptr() as *mut libc::sock_filter,
        };
        let fd = libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &fprog as *const libc::sock_fprog,
        ) as RawFd;
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // sendmsg with one SCM_RIGHTS fd.
        let mut byte = *b"!";
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut cbuf = [0u64; 4]; // CMSG_SPACE(sizeof(int)) = 24 bytes, aligned
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(4) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd);
        let r = libc::sendmsg(sock, &msg, 0);
        let err = std::io::Error::last_os_error();
        libc::close(fd);
        libc::close(sock);
        if r != 1 {
            return Err(err);
        }
    }
    Ok(())
}

fn recv_fd(sock: RawFd) -> Option<RawFd> {
    unsafe {
        let mut byte = [0u8];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut cbuf = [0u64; 4];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
        let n = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n <= 0 {
            return None;
        }
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() || (*c).cmsg_type != libc::SCM_RIGHTS {
            return None;
        }
        Some(std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<RawFd>()))
    }
}

// ---- the supervisor ------------------------------------------------------------

/// Parent side of an audited run.
pub struct Supervisor {
    /// The child's end of the socket pair; closed in the parent after spawn.
    pub child_sock: RawFd,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<AuditLog>>,
}

impl Supervisor {
    /// Start the supervisor thread. It waits for the listener fd, then serves
    /// notifications until no process is left in the jail.
    pub fn start(rules: Rules) -> Result<Self> {
        let mut fds = [0 as RawFd; 2];
        let r = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error()).context("socketpair for audit");
        }
        let (mine, theirs) = (fds[0], fds[1]);
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let thread = std::thread::Builder::new()
            .name("buildjail-audit".into())
            .spawn(move || {
                let listener = recv_fd(mine);
                unsafe { libc::close(mine) };
                let mut state = State::new(rules);
                if let Some(fd) = listener {
                    serve(fd, &stop2, &mut state);
                    unsafe { libc::close(fd) };
                }
                state.finish()
            })
            .context("starting audit thread")?;
        Ok(Supervisor {
            child_sock: theirs,
            stop,
            thread: Some(thread),
        })
    }

    /// Close the parent's copy of the child's socket end. Call right after
    /// spawn (or a failed spawn), so a child that never sends unblocks the
    /// supervisor.
    pub fn close_child_end(&mut self) {
        if self.child_sock >= 0 {
            unsafe { libc::close(self.child_sock) };
            self.child_sock = -1;
        }
    }

    /// Call after every jailed process is gone.
    pub fn finish(mut self) -> AuditLog {
        self.close_child_end();
        self.stop.store(true, Ordering::SeqCst);
        self.thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default()
    }
}

fn serve(fd: RawFd, stop: &AtomicBool, state: &mut State) {
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut pfd, 1, 100) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if n == 0 {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            continue;
        }
        if pfd.revents & libc::POLLIN != 0 {
            handle_one(fd, state);
        } else if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            // No task uses the filter any more.
            return;
        }
    }
}

fn handle_one(fd: RawFd, state: &mut State) {
    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut req) } != 0 {
        return; // the caller died meanwhile (ENOENT) or a spurious wakeup
    }
    state.log.calls_seen += 1;
    let verdict = state.decide(&req, fd);
    let mut resp: libc::seccomp_notif_resp = unsafe { std::mem::zeroed() };
    resp.id = req.id;
    match verdict {
        Verdict::Continue => resp.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
        Verdict::Deny(errno) => resp.error = -errno,
    }
    unsafe { libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
}

struct State {
    rules: Rules,
    log: AuditLog,
    seen: HashMap<(Op, String, String), usize>,
    who: HashMap<u32, (String, Option<String>)>,
}

impl State {
    fn new(rules: Rules) -> Self {
        State {
            rules,
            log: AuditLog::default(),
            seen: HashMap::new(),
            who: HashMap::new(),
        }
    }

    fn decide(&mut self, req: &libc::seccomp_notif, fd: RawFd) -> Verdict {
        let pid = req.pid;
        let nr = req.data.nr as i64;
        let a = req.data.args;
        let valid = || unsafe {
            let mut id = req.id;
            libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) == 0
        };

        if nr == libc::SYS_socket {
            if let Some((op, target)) = self.rules.socket(a[0] as i32, a[1] as i32) {
                self.record(pid, op, target, false);
                return Verdict::Deny(libc::EPERM);
            }
            return Verdict::Continue;
        }
        if nr == libc::SYS_connect {
            let addr = read_sockaddr(pid, a[1], a[2] as usize);
            let ok = valid();
            if self.rules.unix_by_seccomp && !self.rules.network {
                // Mirrors the main filter: no connect() at all.
                if ok {
                    let t = addr.map(|s| s.describe()).unwrap_or_else(|| "?".into());
                    self.record(pid, Op::Connect, t, false);
                }
                return Verdict::Deny(libc::EPERM);
            }
            // Otherwise Landlock (or nothing) decides; only log a prediction.
            if let (Some(s), true) = (addr, ok) {
                let refused = match &s {
                    SockAddr::Unix(p) => {
                        self.rules.unix_by_landlock && !self.rules.allows(Need::Write, p)
                    }
                    SockAddr::Abstract(_) => self.rules.abstract_scoped,
                    SockAddr::Inet(_) => self.rules.tcp_by_landlock,
                    SockAddr::Other(_) => false,
                };
                if refused {
                    let cred = matches!(&s, SockAddr::Unix(p) if self.rules.is_sensitive(p));
                    self.record(pid, Op::Connect, s.describe(), cred);
                }
            }
            return Verdict::Continue;
        }

        let execs = nr == libc::SYS_execve || nr == libc::SYS_execveat;
        for (need, path) in file_accesses(pid, nr, &a) {
            if !valid() {
                break;
            }
            // A missing file fails with ENOENT before Landlock is asked (PATH
            // lookups try many).
            // Likewise creating an entry that exists fails with EEXIST, and
            // removing one that does not with ENOENT, before Landlock is asked.
            let exists = std::fs::symlink_metadata(&path).is_ok();
            let reaches_landlock = match need {
                Need::Parent(Op::Create) => !exists,
                _ => exists,
            };
            if !reaches_landlock {
                continue;
            }
            if !self.rules.allows(need, &path) {
                let op = match need {
                    Need::Read => Op::Read,
                    Need::Write => Op::Write,
                    Need::Exec => Op::Exec,
                    Need::Parent(op) => op,
                };
                let cred = self.rules.is_sensitive(&path);
                self.record(pid, op, path.to_string_lossy().into_owned(), cred);
            }
        }
        if execs {
            // The process is about to become another program.
            self.who.remove(&pid);
        }
        Verdict::Continue
    }

    fn record(&mut self, pid: u32, op: Op, target: String, credential: bool) {
        self.log.refused_total += 1;
        let (by, package) = self.who.entry(pid).or_insert_with(|| identify(pid)).clone();
        let key = (op, target.clone(), by.clone());
        if let Some(&i) = self.seen.get(&key) {
            self.log.refused[i].count += 1;
            return;
        }
        if self.log.refused.len() >= MAX_ENTRIES {
            self.log.truncated = true;
            return;
        }
        self.seen.insert(key, self.log.refused.len());
        self.log.refused.push(Refusal {
            op,
            target,
            by,
            package,
            count: 1,
            credential,
        });
    }

    fn finish(mut self) -> AuditLog {
        self.log.refused.sort_by(|a, b| {
            (b.credential, a.op, &a.target, &a.by).cmp(&(a.credential, b.op, &b.target, &b.by))
        });
        self.log.suggested_policy = suggest_policy(&self.log.refused, &self.rules.sensitive);
        self.log
    }
}

/// Name the process: a Cargo build script, a rustc run or a program.
fn identify(pid: u32) -> (String, Option<String>) {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
    let name = exe
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "?".into());
    let environ = std::fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
    let var = |name: &[u8]| {
        environ
            .split(|b| *b == 0)
            .find_map(|kv| kv.strip_prefix(name))
            .map(|v| String::from_utf8_lossy(v).into_owned())
    };
    // Cargo's package, or the Python package `pep517 wheel` is building.
    let pkg = var(b"CARGO_PKG_NAME=").or_else(|| var(b"BUILDJAIL_PACKAGE="));
    if exe == std::env::current_exe().unwrap_or_default() {
        // Between fork and exec the step still runs our binary.
        return ("buildjail (starting the step)".into(), pkg);
    }
    let by = match &pkg {
        Some(p) if name.starts_with("build-script-") => format!("{p} build script"),
        Some(p) if name.starts_with("rustc") => format!("rustc ({p}, incl. proc macros)"),
        Some(p) => format!("{name} (run by {p})"),
        None => name,
    };
    (by, pkg)
}

// ---- reading the step's memory and resolving paths ---------------------------

fn read_mem(pid: u32, addr: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: len,
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: len,
    };
    let n = unsafe { libc::process_vm_readv(pid as i32, &local, 1, &remote, 1, 0) };
    buf.truncate(n.max(0) as usize);
    buf
}

/// A NUL-terminated string, read without crossing into an unmapped page.
fn read_cstr(pid: u32, addr: u64) -> Option<Vec<u8>> {
    if addr == 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut at = addr;
    while out.len() < 4096 {
        let to_page_end = (4096 - (at % 4096)) as usize;
        let chunk = read_mem(pid, at, to_page_end.min(4096 - out.len()));
        if chunk.is_empty() {
            return None;
        }
        if let Some(i) = chunk.iter().position(|b| *b == 0) {
            out.extend_from_slice(&chunk[..i]);
            return Some(out);
        }
        at += chunk.len() as u64;
        out.extend_from_slice(&chunk);
    }
    None
}

enum SockAddr {
    Unix(PathBuf),
    Abstract(String),
    Inet(String),
    Other(u16),
}

impl SockAddr {
    fn describe(&self) -> String {
        match self {
            SockAddr::Unix(p) => p.to_string_lossy().into_owned(),
            SockAddr::Abstract(n) => format!("@{n} (abstract)"),
            SockAddr::Inet(a) => a.clone(),
            SockAddr::Other(f) => format!("address family {f}"),
        }
    }
}

fn read_sockaddr(pid: u32, addr: u64, len: usize) -> Option<SockAddr> {
    let b = read_mem(pid, addr, len.min(128));
    if b.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([b[0], b[1]]);
    Some(match family as i32 {
        libc::AF_UNIX => {
            let path = &b[2..];
            if path.first() == Some(&0) {
                let name = &path[1..];
                SockAddr::Abstract(String::from_utf8_lossy(name).into_owned())
            } else {
                let end = path.iter().position(|c| *c == 0).unwrap_or(path.len());
                SockAddr::Unix(PathBuf::from(OsStr::from_bytes(&path[..end])))
            }
        }
        libc::AF_INET if b.len() >= 8 => {
            let port = u16::from_be_bytes([b[2], b[3]]);
            SockAddr::Inet(format!("{}.{}.{}.{}:{port}", b[4], b[5], b[6], b[7]))
        }
        libc::AF_INET6 if b.len() >= 24 => {
            let port = u16::from_be_bytes([b[2], b[3]]);
            let mut seg = [0u8; 16];
            seg.copy_from_slice(&b[8..24]);
            SockAddr::Inet(format!("[{}]:{port}", std::net::Ipv6Addr::from(seg)))
        }
        f => SockAddr::Other(f as u16),
    })
}

/// The paths a file call touches, each with the access Landlock will check.
fn file_accesses(pid: u32, nr: i64, a: &[u64; 6]) -> Vec<(Need, PathBuf)> {
    const AT_FDCWD: i32 = libc::AT_FDCWD;
    let fd = |i: usize| a[i] as i32;
    let path = |dirfd: i32, i: usize, follow: bool| -> Option<PathBuf> {
        let raw = read_cstr(pid, a[i])?;
        resolve(pid, dirfd, &raw, follow)
    };
    let mut out = Vec::new();
    let mut open = |dirfd: i32, i: usize, flags: u64| {
        let flags = flags as i32;
        if flags & libc::O_PATH != 0 {
            return; // Landlock does not check O_PATH opens
        }
        let follow = flags & libc::O_NOFOLLOW == 0;
        let Some(p) = path(dirfd, i, follow) else {
            return;
        };
        let exists = std::fs::symlink_metadata(&p).is_ok();
        if flags & libc::O_CREAT != 0 && !exists {
            out.push((Need::Parent(Op::Create), p));
            return;
        }
        let acc = flags & libc::O_ACCMODE;
        if acc != libc::O_RDONLY || flags & libc::O_TRUNC != 0 {
            out.push((Need::Write, p.clone()));
        }
        if acc != libc::O_WRONLY {
            out.push((Need::Read, p));
        }
    };
    match nr {
        n if n == libc::SYS_openat => open(fd(0), 1, a[2]),
        n if n == libc::SYS_openat2 => {
            let how = read_mem(pid, a[2], 8);
            if how.len() == 8 {
                let flags = u64::from_ne_bytes(how.try_into().unwrap_or([0; 8]));
                open(fd(0), 1, flags);
            }
        }
        #[cfg(target_arch = "x86_64")]
        n if n == libc::SYS_open => open(AT_FDCWD, 0, a[1]),
        #[cfg(target_arch = "x86_64")]
        n if n == libc::SYS_creat => open(
            AT_FDCWD,
            0,
            (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u64,
        ),
        n if n == libc::SYS_execve => out.extend(path(AT_FDCWD, 0, true).map(|p| (Need::Exec, p))),
        n if n == libc::SYS_execveat => out.extend(path(fd(0), 1, true).map(|p| (Need::Exec, p))),
        n if n == libc::SYS_truncate => {
            out.extend(path(AT_FDCWD, 0, true).map(|p| (Need::Write, p)))
        }
        n if n == libc::SYS_mkdirat || n == libc::SYS_mknodat => {
            out.extend(path(fd(0), 1, false).map(|p| (Need::Parent(Op::Create), p)))
        }
        n if n == libc::SYS_unlinkat => {
            out.extend(path(fd(0), 1, false).map(|p| (Need::Parent(Op::Remove), p)))
        }
        n if n == libc::SYS_renameat2 => {
            out.extend(path(fd(0), 1, false).map(|p| (Need::Parent(Op::Remove), p)));
            out.extend(path(fd(2), 3, false).map(|p| (Need::Parent(Op::Create), p)));
        }
        n if n == libc::SYS_linkat => {
            out.extend(path(fd(2), 3, false).map(|p| (Need::Parent(Op::Create), p)))
        }
        n if n == libc::SYS_symlinkat => {
            out.extend(path(fd(1), 2, false).map(|p| (Need::Parent(Op::Create), p)))
        }
        #[cfg(target_arch = "x86_64")]
        n if n == libc::SYS_mkdir || n == libc::SYS_mknod => {
            out.extend(path(AT_FDCWD, 0, false).map(|p| (Need::Parent(Op::Create), p)))
        }
        #[cfg(target_arch = "x86_64")]
        n if n == libc::SYS_rmdir || n == libc::SYS_unlink => {
            out.extend(path(AT_FDCWD, 0, false).map(|p| (Need::Parent(Op::Remove), p)))
        }
        #[cfg(target_arch = "x86_64")]
        n if n == libc::SYS_rename => {
            out.extend(path(AT_FDCWD, 0, false).map(|p| (Need::Parent(Op::Remove), p)));
            out.extend(path(AT_FDCWD, 1, false).map(|p| (Need::Parent(Op::Create), p)));
        }
        #[cfg(target_arch = "x86_64")]
        n if n == libc::SYS_renameat => {
            out.extend(path(fd(0), 1, false).map(|p| (Need::Parent(Op::Remove), p)));
            out.extend(path(fd(2), 3, false).map(|p| (Need::Parent(Op::Create), p)));
        }
        #[cfg(target_arch = "x86_64")]
        n if n == libc::SYS_link => {
            out.extend(path(AT_FDCWD, 1, false).map(|p| (Need::Parent(Op::Create), p)))
        }
        #[cfg(target_arch = "x86_64")]
        n if n == libc::SYS_symlink => {
            out.extend(path(AT_FDCWD, 1, false).map(|p| (Need::Parent(Op::Create), p)))
        }
        _ => {}
    }
    out
}

/// Resolve a path as the step sees it. Returns `None` for paths Landlock does
/// not check by path (pipes, sockets and other anonymous files).
fn resolve(pid: u32, dirfd: i32, raw: &[u8], follow: bool) -> Option<PathBuf> {
    if raw.is_empty() {
        return None; // AT_EMPTY_PATH: the fd itself
    }
    let p = Path::new(OsStr::from_bytes(raw));
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        let base = if dirfd == libc::AT_FDCWD {
            std::fs::read_link(format!("/proc/{pid}/cwd")).ok()?
        } else {
            std::fs::read_link(format!("/proc/{pid}/fd/{dirfd}")).ok()?
        };
        if !base.is_absolute() {
            return None;
        }
        base.join(p)
    };
    let abs = rebase_proc_self(pid, &abs);
    // /proc/<pid>/fd/N is a magic link; follow it the way the kernel would.
    if follow && is_fd_link(&abs) {
        let target = std::fs::read_link(&abs).ok()?;
        return target.is_absolute().then_some(target);
    }
    Some(canonicalize_lenient(&abs, follow))
}

/// `/proc/self` and friends name the supervisor here, not the step.
fn rebase_proc_self(pid: u32, p: &Path) -> PathBuf {
    let s = p.as_os_str().as_bytes();
    let me = format!("/proc/{pid}");
    for (prefix, repl) in [
        (&b"/proc/self"[..], me.clone()),
        (&b"/proc/thread-self"[..], me.clone()),
        (&b"/dev/fd"[..], format!("{me}/fd")),
        (&b"/dev/stdin"[..], format!("{me}/fd/0")),
        (&b"/dev/stdout"[..], format!("{me}/fd/1")),
        (&b"/dev/stderr"[..], format!("{me}/fd/2")),
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if rest.is_empty() || rest[0] == b'/' {
                let mut v = repl.into_bytes();
                v.extend_from_slice(rest);
                return PathBuf::from(OsStr::from_bytes(&v));
            }
        }
    }
    p.to_path_buf()
}

fn is_fd_link(p: &Path) -> bool {
    let c: Vec<_> = p.components().collect();
    c.len() == 5
        && c[1] == Component::Normal(OsStr::new("proc"))
        && c[3] == Component::Normal(OsStr::new("fd"))
}

/// Canonicalize the longest existing prefix, then append the rest lexically.
/// With `follow == false` the last component is not resolved.
fn canonicalize_lenient(p: &Path, follow: bool) -> PathBuf {
    let normalized = normalize(p);
    let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name()) else {
        return normalized; // "/"
    };
    let joined = canonical_dir(parent).join(name);
    // A final symlink is followed unless O_NOFOLLOW (or the call never follows).
    if follow && std::fs::symlink_metadata(&joined).is_ok_and(|m| m.file_type().is_symlink()) {
        return std::fs::canonicalize(&joined).unwrap_or(joined);
    }
    joined
}

/// Canonical form of a directory, cached: builds open many files in few
/// directories, and resolving each path from scratch dominated audit cost.
fn canonical_dir(dir: &Path) -> PathBuf {
    use std::cell::RefCell;
    thread_local! {
        static CACHE: RefCell<HashMap<PathBuf, PathBuf>> = RefCell::new(HashMap::new());
    }
    if let Some(hit) = CACHE.with(|c| c.borrow().get(dir).cloned()) {
        return hit;
    }
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = dir;
    let base = loop {
        if let Ok(c) = std::fs::canonicalize(cur) {
            break Some(c);
        }
        match (cur.file_name(), cur.parent()) {
            (Some(n), Some(parent)) => {
                rest.push(n.to_os_string());
                cur = parent;
            }
            _ => break None,
        }
    };
    let complete = rest.is_empty() && base.is_some();
    let mut out = base.unwrap_or_else(|| PathBuf::from("/"));
    for n in rest.into_iter().rev() {
        out.push(n);
    }
    // Cache only directories that exist; a missing one may be created later.
    if complete {
        CACHE.with(|c| {
            let mut c = c.borrow_mut();
            if c.len() > 100_000 {
                c.clear();
            }
            c.insert(dir.to_path_buf(), out.clone());
        });
    }
    out
}

/// Lexical `.` and `..` removal, used only for the parts that do not exist yet.
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
            _ => {}
        }
    }
    out
}

// ---- output ----------------------------------------------------------------------

/// A policy file granting the refused accesses that a policy may grant.
pub fn suggest_policy(refused: &[Refusal], sensitive: &[PathBuf]) -> String {
    #[derive(Default)]
    struct Grant {
        read: Vec<String>,
        read_exec: Vec<String>,
        write: Vec<String>,
        network: bool,
        unix: bool,
    }
    let mut by_pkg: BTreeMap<String, Grant> = BTreeMap::new();
    for r in refused.iter().filter(|r| !r.credential) {
        let key = r.package.clone().unwrap_or_default();
        let g = by_pkg.entry(key).or_default();
        // The containing directory, unless granting it would expose a
        // credential (a home directory, say): then the file alone.
        let dir = |t: &str| -> String {
            let p = Path::new(t);
            let d = if p.is_dir() { Some(p) } else { p.parent() };
            match d {
                Some(d) if !sensitive.iter().any(|s| s.starts_with(d)) => {
                    d.to_string_lossy().into_owned()
                }
                _ => t.to_string(),
            }
        };
        match r.op {
            Op::Read => g.read.push(dir(&r.target)),
            Op::Exec => g.read_exec.push(dir(&r.target)),
            Op::Write => g.write.push(r.target.clone()),
            Op::Create | Op::Remove => g.write.push(dir(&r.target)),
            Op::Socket => g.network = true,
            Op::UnixSocket => g.unix = true,
            Op::Connect => {
                if r.target.starts_with('/') || r.target.starts_with('@') {
                    g.unix = true
                } else {
                    g.network = true
                }
            }
        }
    }
    let mut out = String::new();
    for (pkg, mut g) in by_pkg {
        for v in [&mut g.read, &mut g.read_exec, &mut g.write] {
            v.sort();
            v.dedup();
            // Drop entries already covered by a shorter one.
            let all = v.clone();
            v.retain(|p| {
                !all.iter()
                    .any(|q| q != p && Path::new(p).starts_with(Path::new(q)))
            });
        }
        if pkg.is_empty() {
            out.push_str("[default]\n");
        } else {
            out.push_str(&format!("[package.{}]\n", toml_key(&pkg)));
        }
        let list = |v: &[String]| {
            v.iter()
                .map(|s| format!("{s:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !g.read.is_empty() {
            out.push_str(&format!("read = [{}]\n", list(&g.read)));
        }
        if !g.read_exec.is_empty() {
            out.push_str(&format!("read-exec = [{}]\n", list(&g.read_exec)));
        }
        if !g.write.is_empty() {
            out.push_str("# review: writes outside the step's own output directory\n");
            out.push_str(&format!("write = [{}]\n", list(&g.write)));
        }
        if g.network {
            out.push_str("# review: lets this step reach the network\n");
            out.push_str("network = true\n");
        }
        if g.unix {
            out.push_str("# review: lets this step talk to local services\n");
            out.push_str("unix-connect = true\n");
        }
        out.push('\n');
    }
    let out = out.trim_end();
    if out.is_empty() {
        String::new()
    } else {
        format!("{out}\n")
    }
}

fn toml_key(k: &str) -> String {
    if k.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        k.to_string()
    } else {
        format!("{k:?}")
    }
}

/// A short human summary for stderr.
pub fn summary(log: &AuditLog) -> String {
    let mut s = String::new();
    if log.refused.is_empty() {
        s.push_str(&format!(
            "buildjail audit: nothing was refused ({} calls checked)\n",
            log.calls_seen
        ));
        return s;
    }
    s.push_str(&format!(
        "buildjail audit: {} access{} refused ({} distinct)\n",
        log.refused_total,
        if log.refused_total == 1 {
            " was"
        } else {
            "es were"
        },
        log.refused.len()
    ));
    let creds = log.refused.iter().filter(|r| r.credential).count();
    if creds > 0 {
        s.push_str(&format!(
            "  {creds} touched credential locations. Treat the package as suspicious.\n"
        ));
    }
    for r in log.refused.iter().take(25) {
        s.push_str(&format!(
            "  {:<11} {}  [{}]{}{}\n",
            r.op.as_str(),
            r.target,
            r.by,
            if r.count > 1 {
                format!(" x{}", r.count)
            } else {
                String::new()
            },
            if r.credential { "  CREDENTIAL" } else { "" }
        ));
    }
    if log.refused.len() > 25 {
        s.push_str(&format!(
            "  ... and {} more in the audit file\n",
            log.refused.len() - 25
        ));
    }
    if !log.suggested_policy.is_empty() {
        s.push_str(
            "\nIf these accesses are legitimate, this policy would allow them (review first):\n\n",
        );
        for line in log.suggested_policy.trim_end().lines() {
            if !line.is_empty() {
                s.push_str("  ");
            }
            s.push_str(line);
            s.push('\n');
        }
    }
    s
}

/// Refuse to audit where the notification filter cannot work.
pub fn check_supported(caps: &Capabilities, seccomp_on: bool) -> Result<()> {
    if !caps.seccomp || !seccomp_on {
        bail!("--audit needs seccomp, which is not available here");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Rules {
        Rules {
            read_exec: vec!["/usr".into()],
            read: vec!["/src".into(), "/etc".into()],
            write: vec!["/out".into()],
            devices: vec!["/dev/null".into()],
            network: false,
            unix_by_seccomp: true,
            unix_by_landlock: false,
            abstract_scoped: true,
            tcp_by_landlock: true,
            sensitive: vec!["/home/u/.ssh".into()],
        }
    }

    #[test]
    fn predicts_landlock_file_decisions() {
        let r = rules();
        assert!(r.allows(Need::Read, Path::new("/usr/include/stdio.h")));
        assert!(r.allows(Need::Exec, Path::new("/usr/bin/cc")));
        assert!(!r.allows(Need::Exec, Path::new("/src/configure")));
        assert!(r.allows(Need::Read, Path::new("/out/x")));
        assert!(r.allows(Need::Write, Path::new("/dev/null")));
        assert!(!r.allows(Need::Write, Path::new("/src/lib.rs")));
        assert!(!r.allows(Need::Read, Path::new("/home/u/.ssh/id_ed25519")));
        assert!(r.allows(Need::Parent(Op::Create), Path::new("/out/gen.rs")));
        assert!(!r.allows(Need::Parent(Op::Create), Path::new("/out")));
        assert!(!r.allows(Need::Read, Path::new("/usrx/a")));
        assert!(r.is_sensitive(Path::new("/home/u/.ssh/id_ed25519")));
    }

    #[test]
    fn mirrors_the_seccomp_socket_rules() {
        let mut r = rules();
        assert!(r.socket(libc::AF_INET, libc::SOCK_STREAM).is_some());
        assert!(r.socket(libc::AF_UNIX, libc::SOCK_STREAM).is_none());
        assert!(
            r.socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC)
                .is_some()
        );
        r.network = true;
        assert!(r.socket(libc::AF_INET, libc::SOCK_STREAM).is_none());
        assert!(r.socket(libc::AF_UNIX, libc::SOCK_STREAM).is_some());
        r.unix_by_seccomp = false;
        assert!(r.socket(libc::AF_UNIX, libc::SOCK_STREAM).is_none());
    }

    #[test]
    fn bpf_jumps_land_on_notify() {
        let p = notify_program();
        let nrs = watched();
        let notify = p.len() - 1;
        for (i, nr) in nrs.iter().enumerate() {
            let at = 4 + i;
            assert_eq!(p[at].k, *nr as u32);
            assert_eq!(at + 1 + p[at].jt as usize, notify);
        }
        assert_eq!(p[notify].k, libc::SECCOMP_RET_USER_NOTIF);
        assert_eq!(p[notify - 1].k, libc::SECCOMP_RET_ALLOW);
    }

    #[test]
    fn proc_self_names_the_step() {
        assert_eq!(
            rebase_proc_self(42, Path::new("/proc/self/environ")),
            PathBuf::from("/proc/42/environ")
        );
        assert_eq!(
            rebase_proc_self(42, Path::new("/dev/stdout")),
            PathBuf::from("/proc/42/fd/1")
        );
        assert_eq!(
            rebase_proc_self(42, Path::new("/proc/selfish")),
            PathBuf::from("/proc/selfish")
        );
        assert!(is_fd_link(Path::new("/proc/42/fd/1")));
        assert!(!is_fd_link(Path::new("/proc/42/fdinfo/1")));
    }

    #[test]
    fn lenient_canonicalize_keeps_missing_tail() {
        let p = canonicalize_lenient(Path::new("/usr/../usr/./no-such-dir/x"), true);
        assert_eq!(p, PathBuf::from("/usr/no-such-dir/x"));
    }

    #[test]
    fn suggests_narrow_grants_and_never_credentials() {
        let mk = |op, t: &str, pkg: Option<&str>, cred| Refusal {
            op,
            target: t.into(),
            by: "x".into(),
            package: pkg.map(Into::into),
            count: 1,
            credential: cred,
        };
        let s = suggest_policy(
            &[
                mk(
                    Op::Read,
                    "/opt/ssl/include/ssl.h",
                    Some("openssl-sys"),
                    false,
                ),
                mk(
                    Op::Read,
                    "/opt/ssl/include/x/y.h",
                    Some("openssl-sys"),
                    false,
                ),
                mk(Op::Read, "/home/u/.ssh/id_rsa", Some("evil"), true),
                mk(
                    Op::Socket,
                    "AF_INET stream (TCP)",
                    Some("sqlx-macros"),
                    false,
                ),
                mk(Op::Read, "/home/u/.gitconfig", None, false),
            ],
            &["/home/u/.ssh".into()],
        );
        assert!(s.contains("[default]\nread = [\"/home/u/.gitconfig\"]"));
        assert!(s.contains("[package.openssl-sys]\nread = [\"/opt/ssl/include\"]"));
        assert!(!s.contains(".ssh"));
        assert!(!s.contains("[package.evil]"));
        assert!(s.contains("[package.sqlx-macros]"));
        assert!(s.contains("network = true"));
        crate::policy::PolicyFile::parse(&s).expect("suggestion parses");
    }
}
