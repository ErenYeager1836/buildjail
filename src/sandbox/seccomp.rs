//! The seccomp-bpf layer.
//!
//! Landlock decides *which files and ports* a step may use; seccomp removes
//! kernel interfaces a build step never needs and that could be used to get
//! around Landlock or to reach the network by a path Landlock does not cover.
//! Denied calls fail with `EPERM` (or `ENOSYS`) rather than killing the process,
//! so feature probes in configure scripts see an ordinary error.

use crate::policy::Policy;
use crate::probe::Capabilities;
use anyhow::{Result, anyhow};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp as Op,
    SeccompCondition as Cond, SeccompFilter, SeccompRule, TargetArch,
};
use std::collections::BTreeMap;

/// Programs to install, in order. Several filters stack; for any call that one
/// of them matches, its errno wins over the others' `Allow`.
pub struct Filters {
    pub programs: Vec<BpfProgram>,
    pub denied: Vec<&'static str>,
}

fn arch() -> Result<TargetArch> {
    match std::env::consts::ARCH {
        "x86_64" => Ok(TargetArch::x86_64),
        "aarch64" => Ok(TargetArch::aarch64),
        "riscv64" => Ok(TargetArch::riscv64),
        other => Err(anyhow!("seccomp filter not available for {other}")),
    }
}

/// Calls no build step needs. Each one is either a way out of the sandbox
/// (namespaces, mounts, ptrace, BPF) or a way around seccomp (io_uring).
fn always_denied() -> Vec<(&'static str, i64)> {
    let mut v = vec![
        ("ptrace", libc::SYS_ptrace),
        ("process_vm_readv", libc::SYS_process_vm_readv),
        ("process_vm_writev", libc::SYS_process_vm_writev),
        ("bpf", libc::SYS_bpf),
        ("perf_event_open", libc::SYS_perf_event_open),
        ("keyctl", libc::SYS_keyctl),
        ("add_key", libc::SYS_add_key),
        ("request_key", libc::SYS_request_key),
        ("userfaultfd", libc::SYS_userfaultfd),
        ("mount", libc::SYS_mount),
        ("umount2", libc::SYS_umount2),
        ("pivot_root", libc::SYS_pivot_root),
        ("chroot", libc::SYS_chroot),
        ("setns", libc::SYS_setns),
        ("unshare", libc::SYS_unshare),
        ("open_by_handle_at", libc::SYS_open_by_handle_at),
        ("io_uring_setup", libc::SYS_io_uring_setup),
        ("io_uring_enter", libc::SYS_io_uring_enter),
        ("io_uring_register", libc::SYS_io_uring_register),
        ("init_module", libc::SYS_init_module),
        ("finit_module", libc::SYS_finit_module),
        ("delete_module", libc::SYS_delete_module),
        ("kexec_load", libc::SYS_kexec_load),
        ("reboot", libc::SYS_reboot),
        ("swapon", libc::SYS_swapon),
        ("swapoff", libc::SYS_swapoff),
        ("acct", libc::SYS_acct),
        ("quotactl", libc::SYS_quotactl),
        ("fsopen", libc::SYS_fsopen),
        ("fsmount", libc::SYS_fsmount),
        ("fsconfig", libc::SYS_fsconfig),
        ("move_mount", libc::SYS_move_mount),
        ("open_tree", libc::SYS_open_tree),
        ("fspick", libc::SYS_fspick),
        ("mount_setattr", libc::SYS_mount_setattr),
        ("fanotify_init", libc::SYS_fanotify_init),
        ("pidfd_getfd", libc::SYS_pidfd_getfd),
    ];
    #[cfg(target_arch = "x86_64")]
    v.extend([
        ("kexec_file_load", libc::SYS_kexec_file_load),
        ("iopl", libc::SYS_iopl),
        ("ioperm", libc::SYS_ioperm),
    ]);
    v
}

/// The socket-level refusals for a policy, as listed in the report. Shared by
/// the seccomp filter and the audit supervisor, which emulates them.
pub fn network_denials(policy: &Policy, caps: &Capabilities) -> Vec<&'static str> {
    let unix_needs_seccomp = !policy.unix_connect && !caps.landlock_unix();
    match (policy.network, unix_needs_seccomp) {
        (false, true) => vec!["socket(non-AF_UNIX)", "connect"],
        (false, false) => vec!["socket(non-AF_UNIX)"],
        (true, true) => vec!["socket(AF_UNIX)"],
        (true, false) => vec![],
    }
}

/// Build the filters. With `audit`, socket() and connect() are left to the
/// audit supervisor's notification filter, which refuses the same calls.
pub fn build(policy: &Policy, caps: &Capabilities, audit: bool) -> Result<Filters> {
    let arch = arch()?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    let mut denied: Vec<&'static str> = Vec::new();

    for (name, nr) in always_denied() {
        rules.insert(nr, vec![]);
        denied.push(name);
    }

    // clone() with CLONE_NEWUSER would give the step a fresh user namespace in
    // which it holds every capability. Block that flag; plain fork/clone work.
    let newuser = libc::CLONE_NEWUSER as u64;
    rules.insert(
        libc::SYS_clone,
        vec![SeccompRule::new(vec![Cond::new(
            0,
            Len::Qword,
            Op::MaskedEq(newuser),
            newuser,
        )?])?],
    );
    denied.push("clone(CLONE_NEWUSER)");

    // Without Landlock ABI 9 (Linux 7.1) nothing but seccomp stops connect()
    // to a named Unix socket such as ssh-agent, gpg-agent, D-Bus or
    // /var/run/docker.sock.
    let unix_needs_seccomp = !policy.unix_connect && !caps.landlock_unix();
    let unix = libc::AF_UNIX as u64;

    if !policy.network && !audit {
        // socket(): only AF_UNIX stream sockets may be created. Everything else
        // (AF_INET/AF_INET6 of any type, so UDP and DNS too, netlink, packet,
        // vsock, ...) fails. This covers what Landlock's TCP rules do not.
        let mut socket_rules = vec![SeccompRule::new(vec![Cond::new(
            0,
            Len::Dword,
            Op::Ne,
            unix,
        )?])?];
        if unix_needs_seccomp {
            // Datagram and seqpacket Unix sockets can send to a named socket
            // with sendmsg() without connect(); refuse to create them.
            for ty in [libc::SOCK_DGRAM, libc::SOCK_SEQPACKET, libc::SOCK_RAW] {
                socket_rules.push(SeccompRule::new(vec![
                    Cond::new(0, Len::Dword, Op::Eq, unix)?,
                    Cond::new(1, Len::Dword, Op::MaskedEq(0xf), ty as u64)?,
                ])?);
            }
        }
        rules.insert(libc::SYS_socket, socket_rules);
        if unix_needs_seccomp {
            // Only Unix sockets exist in the jail, so refusing connect() refuses
            // exactly the Unix connects. socketpair() still works, so pipes and
            // in-process IPC are unaffected.
            rules.insert(libc::SYS_connect, vec![]);
        }
    } else if policy.network && unix_needs_seccomp && !audit {
        // The network is allowed, so connect() must work for TCP. seccomp cannot
        // read connect()'s address argument, so it cannot tell a TCP connect
        // from a connect to ssh-agent. Refuse to create Unix sockets instead;
        // socketpair() still works. glibc's resolver falls back from
        // nss-resolve and nscd to plain DNS.
        rules.insert(
            libc::SYS_socket,
            vec![SeccompRule::new(vec![Cond::new(
                0,
                Len::Dword,
                Op::Eq,
                unix,
            )?])?],
        );
    }
    // In audit mode the socket and connect rules move to the notification
    // filter, where the supervisor refuses the same calls and records them
    // (see crate::audit). The list of what is denied stays the same.
    denied.extend(network_denials(policy, caps));
    let main = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )?;

    // clone3 passes its flags in a struct seccomp cannot read. Report ENOSYS so
    // libc falls back to clone(), whose flags the main filter can check.
    let mut c3 = BTreeMap::new();
    c3.insert(libc::SYS_clone3, vec![]);
    let clone3 = SeccompFilter::new(
        c3,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )?;
    denied.push("clone3 (ENOSYS)");

    let mut programs: Vec<BpfProgram> = vec![main.try_into()?, clone3.try_into()?];
    #[cfg(target_arch = "x86_64")]
    {
        programs.push(x32_filter());
        denied.push("x32 syscall ABI");
    }
    Ok(Filters { programs, denied })
}

/// On x86_64 the x32 ABI reuses AUDIT_ARCH_X86_64 but sets bit 30 of the
/// syscall number, so a filter keyed on exact numbers would miss
/// `socket | 0x40000000`. Refuse every x32 call.
#[cfg(target_arch = "x86_64")]
fn x32_filter() -> BpfProgram {
    use seccompiler::sock_filter;
    const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
    const RET_K: u16 = 0x06; // BPF_RET | BPF_K
    let errno = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
    vec![
        // A = seccomp_data.nr
        sock_filter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // if A >= 0x40000000 goto deny else allow
        sock_filter {
            code: JGE_K,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        },
        sock_filter {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: errno,
        },
        sock_filter {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
    ]
}

/// Install the filters on the calling thread. Called in the child just before
/// exec, after every other setup step (which itself uses some denied calls).
pub fn install(programs: &[BpfProgram]) -> std::io::Result<()> {
    for p in programs {
        seccompiler::apply_filter(p).map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    Ok(())
}
