# leaky's build.rs reads ~/.ssh, $GITHUB_TOKEN and ~/.bashrc, and opens a socket (see docs/demo/leaky)
cargo build --offline
cargo clean -q
buildjail run --cargo -- cargo build --offline
