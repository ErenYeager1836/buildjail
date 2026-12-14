use anyhow::{Context, Result};
use buildjail::modes::{self, Grants};
use buildjail::policy::{Require, Toolchain};
use buildjail::probe::Capabilities;
use buildjail::sandbox::{self, Options, Report};
use clap::{Args, Parser, Subcommand};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Run package build scripts with no network and no access to your secrets.
#[derive(Parser)]
#[command(name = "buildjail", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Args, Clone, Default)]
struct Common {
    /// Extra path the step may read (repeatable).
    #[arg(long, value_name = "PATH")]
    read: Vec<PathBuf>,
    /// Extra path the step may read and execute (repeatable).
    #[arg(long, value_name = "PATH")]
    read_exec: Vec<PathBuf>,
    /// Extra path the step may write (repeatable).
    #[arg(long, value_name = "PATH")]
    write: Vec<PathBuf>,
    /// Extra environment variable to pass through (repeatable). Secret-looking
    /// names are still dropped.
    #[arg(long, value_name = "NAME")]
    env: Vec<String>,
    /// Allow outbound network access.
    #[arg(long)]
    allow_network: bool,
    /// Allow connect() to named Unix sockets (ssh-agent, D-Bus, Docker).
    #[arg(long)]
    allow_unix_connect: bool,
    /// Run even if the kernel cannot enforce Landlock and seccomp.
    #[arg(long)]
    allow_weaker: bool,
    /// Policy file to apply (in addition to ~/.config/buildjail/config.toml
    /// and $BUILDJAIL_POLICY).
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// Write a JSON report of what was enforced to this file ("-" for stderr).
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
    /// Record every access the policy refused, write it as JSON to this file
    /// ("-" for stderr; for a directory, one file per step) and print a
    /// summary with a suggested policy. The jail stays fully enforced.
    /// `RUSTC_WRAPPER=buildjail` reads it from $BUILDJAIL_AUDIT.
    #[arg(long, value_name = "FILE")]
    audit: Option<PathBuf>,
}

impl Common {
    fn grants(&self) -> Grants {
        Grants {
            read: self.read.clone(),
            read_exec: self.read_exec.clone(),
            write: self.write.clone(),
            env: self.env.clone(),
            network: self.allow_network,
            unix_connect: self.allow_unix_connect,
            policy_file: self.policy.clone(),
        }
    }
    fn options(&self) -> Options {
        Options {
            require: if self.allow_weaker {
                Require::BestEffort
            } else {
                Require::Strict
            },
            audit: self.audit.is_some(),
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a whole command in the sandbox.
    Run {
        #[command(flatten)]
        common: Common,
        /// Tune the policy for `cargo build --offline`: writable target dir and
        /// registry, shadow CARGO_HOME without credentials.
        #[arg(long)]
        cargo: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<OsString>,
    },
    /// Run one build script; used as Cargo's `[host] runner` (cargo#16591).
    CargoRunner {
        #[command(flatten)]
        common: Common,
        /// The build script executable and its arguments, as passed by Cargo.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        script: Vec<OsString>,
    },
    /// Run rustc in the sandbox, which covers proc macros. Usually invoked as
    /// `RUSTC_WRAPPER=buildjail`, in which case this subcommand is implied.
    RustcWrapper {
        #[command(flatten)]
        common: Common,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        rustc: Vec<OsString>,
    },
    /// Build Python packages through PEP 517 in the sandbox.
    #[command(subcommand)]
    Pep517(Pep517Cmd),
    /// Show which isolation features this kernel supports.
    Doctor {
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once
enum Pep517Cmd {
    /// Build a wheel from an sdist or source tree, offline.
    Wheel {
        #[command(flatten)]
        common: Common,
        /// Output directory for the wheel.
        #[arg(long, short, default_value = "dist")]
        out: PathBuf,
        /// Python interpreter whose environment already has the build
        /// requirements installed (see `buildjail pep517 requires`).
        #[arg(long, default_value = "python3")]
        python: PathBuf,
        /// For Rust-backed packages (maturin, setuptools-rust): run
        /// `cargo fetch` for the source's Cargo manifests outside the jail
        /// first, then build offline with a credential-free CARGO_HOME.
        #[arg(long)]
        cargo_fetch: bool,
        /// The sdist (.tar.gz or .zip) or source directory.
        source: PathBuf,
    },
    /// Print `[build-system].requires` so they can be installed beforehand,
    /// outside the sandbox.
    Requires { source: PathBuf },
    /// Print the PEP 517 frontend script `wheel` runs in the sandbox, so a
    /// build can be reproduced outside it (the package scan's baseline does).
    #[command(hide = true)]
    Frontend,
}

/// Cargo runs `$RUSTC_WRAPPER /path/to/rustc args...`. Recognise that form so
/// `RUSTC_WRAPPER=buildjail` works without a separate binary.
fn is_rustc_wrapper_call(args: &[OsString]) -> bool {
    args.get(1).is_some_and(|a| {
        Path::new(a)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "rustc" || n.starts_with("rustc-") || n == "clippy-driver")
    })
}

fn main() {
    match real_main() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("buildjail: {e:#}");
            std::process::exit(125);
        }
    }
}

fn real_main() -> Result<i32> {
    let args: Vec<OsString> = std::env::args_os().collect();
    if is_rustc_wrapper_call(&args) {
        let tc = Toolchain::from_env();
        let common = Common {
            audit: std::env::var_os("BUILDJAIL_AUDIT").map(PathBuf::from),
            ..Common::default()
        };
        let policy = modes::rustc_wrapper_policy(&args[2..], &common.grants(), &tc)?;
        return execute(&args[1..], policy, &common);
    }

    let cli = Cli::parse_from(args);
    let tc = Toolchain::from_env();
    match cli.command {
        Cmd::Run {
            common,
            cargo,
            command,
        } => {
            if cargo {
                let shadow = std::env::temp_dir()
                    .join(format!("buildjail-cargo-home-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&shadow);
                modes::make_shadow_cargo_home(&tc, &shadow)?;
                let policy = modes::cargo_run_policy(&common.grants(), &tc, &shadow)?;
                // SAFETY: single-threaded at this point.
                unsafe { std::env::set_var("CARGO_HOME", &shadow) };
                let r = execute(&command, policy, &common);
                let _ = std::fs::remove_dir_all(&shadow);
                r
            } else {
                let policy = modes::run_policy(&common.grants(), &tc)?;
                execute(&command, policy, &common)
            }
        }
        Cmd::CargoRunner { common, script } => {
            let policy = modes::cargo_runner_policy(Path::new(&script[0]), &common.grants(), &tc)?;
            execute(&script, policy, &common)
        }
        Cmd::RustcWrapper { common, rustc } => {
            let policy = modes::rustc_wrapper_policy(&rustc[1..], &common.grants(), &tc)?;
            execute(&rustc, policy, &common)
        }
        Cmd::Pep517(Pep517Cmd::Frontend) => {
            print!("{}", modes::PEP517_FRONTEND);
            Ok(0)
        }
        Cmd::Pep517(Pep517Cmd::Requires { source }) => {
            for r in modes::pep517_requires(&source)? {
                println!("{r}");
            }
            Ok(0)
        }
        Cmd::Pep517(Pep517Cmd::Wheel {
            common,
            out,
            python,
            cargo_fetch,
            source,
        }) => {
            let mut policy = modes::pep517_policy(&source, &out, &python, &common.grants(), &tc)?;
            let mut shadow = None;
            if cargo_fetch {
                modes::cargo_fetch_source(&source)?;
                let dir = std::env::temp_dir()
                    .join(format!("buildjail-cargo-home-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                modes::make_shadow_cargo_home(&tc, &dir)?;
                modes::grant_offline_cargo(&mut policy, &tc, &dir)?;
                // SAFETY: single-threaded at this point.
                unsafe {
                    std::env::set_var("CARGO_HOME", &dir);
                    std::env::set_var("CARGO_NET_OFFLINE", "true");
                }
                shadow = Some(dir);
            }
            let src = std::fs::canonicalize(&source)?;
            let out = std::fs::canonicalize(&out)?;
            let argv: Vec<OsString> = vec![
                python.into_os_string(),
                "-I".into(),
                "-B".into(),
                "-c".into(),
                modes::PEP517_FRONTEND.into(),
                src.into_os_string(),
                out.into_os_string(),
            ];
            let r = execute(&argv, policy, &common);
            if let Some(dir) = shadow {
                let _ = std::fs::remove_dir_all(dir);
            }
            r
        }
        Cmd::Doctor { json } => {
            doctor(json);
            Ok(0)
        }
    }
}

fn execute(argv: &[OsString], policy: buildjail::policy::Policy, common: &Common) -> Result<i32> {
    let caps = Capabilities::detect_fast();
    let report = sandbox::run(argv, policy, &caps, &common.options())?;
    if let Some(path) = &common.report {
        write_report(path, &report)?;
    }
    if let (Some(path), Some(log)) = (&common.audit, &report.audit) {
        let json = serde_json::to_string_pretty(log)?;
        // A directory collects one file per step (cargo-runner, rustc-wrapper).
        let file;
        let path = if path.is_dir() {
            let who = std::env::var("CARGO_PKG_NAME").unwrap_or_else(|_| "step".into());
            file = path.join(format!("{who}-{}.json", std::process::id()));
            &file
        } else {
            path
        };
        if path == Path::new("-") {
            eprintln!("{json}");
        } else {
            std::fs::write(path, json + "\n")
                .with_context(|| format!("writing {}", path.display()))?;
        }
        eprint!("{}", buildjail::audit::summary(log));
    }
    Ok(report.exit_code)
}

fn write_report(path: &Path, report: &Report) -> Result<()> {
    let json = serde_json::to_string_pretty(report)?;
    if path == Path::new("-") {
        eprintln!("{json}");
    } else {
        std::fs::write(path, json + "\n").with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

fn doctor(json: bool) {
    let c = Capabilities::detect();
    if json {
        println!("{}", serde_json::to_string_pretty(&c).unwrap_or_default());
        return;
    }
    let yn = |b: bool| if b { "yes" } else { "no" };
    println!("kernel                    {}", c.kernel);
    println!("landlock ABI              {}", c.landlock_abi);
    println!("  filesystem rules        {}", yn(c.landlock_abi >= 1));
    println!("  TCP rules (ABI 4)       {}", yn(c.landlock_net()));
    println!("  signal/socket scoping   {}", yn(c.landlock_scope()));
    println!("  Unix connect (ABI 9)    {}", yn(c.landlock_unix()));
    println!("seccomp                   {}", yn(c.seccomp));
    println!("network namespace         {}", yn(c.netns));
    let ok = c.landlock_abi >= 1 && c.seccomp;
    println!();
    if ok {
        println!("buildjail can enforce its default (strict) policy on this machine.");
    } else {
        println!("buildjail cannot enforce its strict policy here; runs need --allow-weaker.");
    }
    let tc = Toolchain::from_env();
    if let Ok(text) = std::fs::read_to_string(tc.cargo_home.join("config.toml")) {
        if text.contains("token") {
            println!(
                "warning: {} mentions a token; `run --cargo` exposes this file to builds. \
                 Move tokens to credentials.toml.",
                tc.cargo_home.join("config.toml").display()
            );
        }
    }
    if !ok {
        std::process::exit(1);
    }
}
