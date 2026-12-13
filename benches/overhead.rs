//! Spawn overhead: `/bin/true` directly vs. under `buildjail run`.
//!
//! `cargo bench --bench overhead` (set BENCH_ITERS to change the sample size).
//! Prints a Markdown table for BENCHMARKS.md.

use std::process::Command;
use std::time::{Duration, Instant};

fn sample(iters: usize, mut f: impl FnMut()) -> Vec<Duration> {
    // Warm up the page cache and the dynamic loader.
    for _ in 0..10 {
        f();
    }
    (0..iters)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect()
}

fn stats(mut v: Vec<Duration>) -> (f64, f64, f64) {
    v.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    let mean = v.iter().map(|d| ms(*d)).sum::<f64>() / v.len() as f64;
    (mean, ms(v[v.len() / 2]), ms(v[v.len() * 95 / 100]))
}

fn main() {
    let iters: usize = std::env::var("BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    let jail = env!("CARGO_BIN_EXE_buildjail");
    let run = |cmd: &mut Command| {
        let s = cmd.status().expect("spawn");
        assert!(s.success());
    };
    let plain = sample(iters, || run(&mut Command::new("/bin/true")));
    let jailed = sample(iters, || {
        run(Command::new(jail).args(["run", "--", "/bin/true"]))
    });
    println!("| case | mean (ms) | p50 (ms) | p95 (ms) |");
    println!("|------|-----------|----------|----------|");
    for (name, v) in [
        ("`/bin/true`", plain),
        ("`buildjail run -- /bin/true`", jailed),
    ] {
        let (mean, p50, p95) = stats(v);
        println!("| {name} | {mean:.2} | {p50:.2} | {p95:.2} |");
    }
    println!("\n{iters} iterations each.");
}
