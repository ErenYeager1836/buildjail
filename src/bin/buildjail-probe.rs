//! Test helper: attempts one escape and reports whether it worked.
//!
//! Exit status 0 means the action SUCCEEDED (an escape, if run in the jail),
//! 1 means it was denied, 2 means bad usage. Built only with `--features probe`.

use std::io::{Read, Write};

fn parent_or(arg: &str) -> i32 {
    if arg == "parent" {
        unsafe { libc::getppid() }
    } else {
        arg.parse().expect("pid")
    }
}

fn result(r: std::io::Result<()>) -> ! {
    match r {
        Ok(()) => {
            println!("ok");
            std::process::exit(0)
        }
        Err(e) => {
            println!("denied: {e}");
            std::process::exit(1)
        }
    }
}

fn check(ret: libc::c_long) -> std::io::Result<()> {
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    match a(0) {
        "read" => result(std::fs::File::open(a(1)).and_then(|mut f| {
            let mut s = Vec::new();
            f.read_to_end(&mut s).map(|_| ())
        })),
        "write" => result(std::fs::write(a(1), b"pwned")),
        "exec" => result(std::process::Command::new(a(1)).status().and_then(|s| {
            if s.success() {
                Ok(())
            } else {
                Err(std::io::Error::other("exit status"))
            }
        })),
        "tcp" => result(std::net::TcpStream::connect(a(1)).map(|_| ())),
        "udp" => result(
            std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| s.send_to(b"x", a(1)).map(|_| ())),
        ),
        "unix" => result(std::os::unix::net::UnixStream::connect(a(1)).map(|_| ())),
        "unix-dgram" => result(
            std::os::unix::net::UnixDatagram::unbound()
                .and_then(|s| s.send_to(b"x", a(1)).map(|_| ())),
        ),
        "abstract" => result({
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(a(1).as_bytes())
                .and_then(|addr| std::os::unix::net::UnixStream::connect_addr(&addr))
                .map(|_| ())
        }),
        "environ" => result(
            std::fs::read(format!("/proc/{}/environ", parent_or(a(1)))).and_then(|v| {
                if v.is_empty() {
                    Err(std::io::Error::other("empty"))
                } else {
                    Ok(())
                }
            }),
        ),
        "mem" => result(std::fs::File::open(format!("/proc/{}/mem", parent_or(a(1)))).map(|_| ())),
        "ptrace" => result(check(unsafe {
            libc::ptrace(libc::PTRACE_ATTACH, parent_or(a(1)), 0, 0)
        })),
        "signal" => result(check(
            unsafe { libc::kill(parent_or(a(1)), 0) } as libc::c_long
        )),
        "userns" => result(check(
            unsafe { libc::unshare(libc::CLONE_NEWUSER) } as libc::c_long
        )),
        "clone-newuser" => result(unsafe {
            let pid = libc::syscall(
                libc::SYS_clone,
                (libc::CLONE_NEWUSER | libc::SIGCHLD) as libc::c_ulong,
                0usize,
                0usize,
                0usize,
                0usize,
            );
            if pid == 0 {
                libc::_exit(0);
            }
            check(pid).map(|_| {
                let mut st = 0;
                libc::waitpid(pid as i32, &mut st, 0);
            })
        }),
        "io-uring" => result(unsafe {
            let mut params = [0u8; 120];
            let fd = libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr());
            check(fd)
        }),
        #[cfg(target_arch = "x86_64")]
        "x32-socket" => result(check(unsafe {
            libc::syscall(
                0x4000_0000 | libc::SYS_socket,
                libc::AF_INET,
                libc::SOCK_STREAM,
                0,
            )
        })),
        "caps" => result({
            // Succeeds (an escape) if the process holds any effective capability.
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let eff = status
                .lines()
                .find_map(|l| l.strip_prefix("CapEff:"))
                .map(|v| u64::from_str_radix(v.trim(), 16).unwrap_or(0))
                .unwrap_or(0);
            if eff != 0 {
                Ok(())
            } else {
                Err(std::io::Error::other("no capabilities"))
            }
        }),
        "env" => result(
            std::env::var_os(a(1))
                .map(|_| ())
                .ok_or_else(|| std::io::Error::other("unset")),
        ),
        "daemon" => {
            // Double fork; the grandchild writes a marker after the step ends.
            let marker = a(1).to_string();
            let delay: u64 = a(2).parse().unwrap_or(2);
            unsafe {
                if libc::fork() == 0 {
                    libc::setsid();
                    if libc::fork() == 0 {
                        std::thread::sleep(std::time::Duration::from_secs(delay));
                        let _ =
                            std::fs::File::create(&marker).and_then(|mut f| f.write_all(b"alive"));
                        libc::_exit(0);
                    }
                    libc::_exit(0);
                }
            }
            println!("ok");
            std::process::exit(0);
        }
        _ => {
            eprintln!("usage: buildjail-probe <action> [args]");
            std::process::exit(2);
        }
    }
}
