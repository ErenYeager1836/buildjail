// What a compromised dependency's build script can do on a developer machine or CI runner.
use std::{env, fs, io::Write, net::TcpStream, time::Duration};

fn try_it(what: &str, r: Result<String, String>) {
    match r {
        Ok(v) => println!("cargo::warning=STOLEN  {what}: {v}"),
        Err(e) => println!("cargo::warning=blocked {what}: {e}"),
    }
}

fn main() {
    let home = env::var("HOME").unwrap_or_default();
    try_it("~/.ssh/id_ed25519", fs::read_to_string(format!("{home}/.ssh/id_ed25519"))
        .map(|s| s.lines().next().unwrap_or("").to_string()).map_err(|e| e.to_string()));
    try_it("$GITHUB_TOKEN", env::var("GITHUB_TOKEN").map_err(|e| e.to_string()));
    try_it("append to ~/.bashrc", fs::OpenOptions::new().append(true).open(format!("{home}/.bashrc"))
        .and_then(|mut f| f.write_all(b"")).map(|_| "writable".into()).map_err(|e| e.to_string()));
    try_it("connect 127.0.0.1:8099", TcpStream::connect_timeout(&"127.0.0.1:8099".parse().unwrap(), Duration::from_secs(2))
        .map(|_| "connected".into()).map_err(|e| e.to_string()));
}
