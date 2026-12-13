// A typical -sys style build script: compile C with the system compiler and
// generate Rust code into OUT_DIR. Uses no crates so the fixture builds offline.
use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let cc = env::var("CC").unwrap_or_else(|_| "cc".into());
    let obj = out.join("answer.o");
    let ok = Command::new(&cc)
        .args(["-c", "-fPIC", "csrc/answer.c", "-o"])
        .arg(&obj)
        .status()
        .expect("run C compiler");
    assert!(ok.success());
    let ok = Command::new("ar").arg("crs").arg(out.join("libanswer.a")).arg(&obj).status().unwrap();
    assert!(ok.success());
    fs::write(out.join("generated.rs"), "pub const GENERATED: &str = \"from build.rs\";\n").unwrap();
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=answer");
    println!("cargo:rerun-if-changed=csrc/answer.c");
}
