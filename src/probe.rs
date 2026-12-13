//! Detect which isolation features the running kernel offers.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Capabilities {
    /// Landlock ABI version, 0 if unavailable.
    pub landlock_abi: i32,
    /// seccomp-bpf filters can be installed.
    pub seccomp: bool,
    /// An unprivileged process can create a user + network namespace.
    pub netns: bool,
    pub kernel: String,
}

impl Capabilities {
    /// Full detection, including a fork to test namespace creation. Used by
    /// `buildjail doctor`.
    pub fn detect() -> Self {
        Capabilities {
            landlock_abi: landlock_abi(),
            seccomp: seccomp_available(),
            netns: netns_available(),
            kernel: kernel_release(),
        }
    }

    /// Cheap detection for every run: namespace support is read from sysctls
    /// instead of forking. The namespace layer is opportunistic, so a wrong
    /// guess only means the child's `unshare` fails and the other layers hold.
    pub fn detect_fast() -> Self {
        Capabilities {
            landlock_abi: landlock_abi(),
            seccomp: seccomp_available(),
            netns: netns_likely(),
            kernel: kernel_release(),
        }
    }

    /// Landlock can block TCP connect (ABI 4, Linux 6.7).
    pub fn landlock_net(&self) -> bool {
        self.landlock_abi >= 4
    }
    /// Landlock scopes abstract Unix sockets and signals (ABI 6, Linux 6.12).
    pub fn landlock_scope(&self) -> bool {
        self.landlock_abi >= 6
    }
    /// Landlock controls `connect()` to pathname Unix sockets (ABI 9, Linux 7.1).
    pub fn landlock_unix(&self) -> bool {
        self.landlock_abi >= 9
    }
}

fn landlock_abi() -> i32 {
    // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32,
        )
    };
    if r < 0 { 0 } else { r as i32 }
}

fn seccomp_available() -> bool {
    // PR_GET_SECCOMP fails with EINVAL when the kernel lacks CONFIG_SECCOMP.
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) >= 0 }
}

/// Try to create a user and network namespace in a throwaway child.
fn netns_available() -> bool {
    unsafe {
        let pid = libc::fork();
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            let ok = libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) == 0
                || libc::unshare(libc::CLONE_NEWNET) == 0;
            libc::_exit(if ok { 0 } else { 1 });
        }
        let mut status = 0;
        if libc::waitpid(pid, &mut status, 0) != pid {
            return false;
        }
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}

fn netns_likely() -> bool {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
    };
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    if read("/proc/sys/user/max_user_namespaces").as_deref() == Some("0") {
        return false;
    }
    if read("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
        return false;
    }
    // Ubuntu 23.10+: AppArmor blocks unprivileged user namespaces by default.
    if read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() == Some("1") {
        return false;
    }
    true
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}
