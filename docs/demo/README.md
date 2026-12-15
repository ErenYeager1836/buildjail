# Demo

`docs/demo.gif` is a real run of `demo.sh` in `leaky/`, rendered with `termgif.py` (needs Pillow).

`leaky/build.rs` does what a compromised dependency's build script would: it reads an SSH key and
`$GITHUB_TOKEN`, opens `~/.bashrc` for appending and connects to a local port. The recording used a throwaway
`HOME` holding a fake key, a fake token, and `python3 -m http.server 8099` as the listener:

```sh
export HOME=/tmp/fakehome GITHUB_TOKEN=ghp_demo0000notarealtoken
mkdir -p $HOME/.ssh && echo "-----BEGIN OPENSSH PRIVATE KEY----- (demo)" > $HOME/.ssh/id_ed25519 && touch $HOME/.bashrc
python3 -m http.server 8099 --bind 127.0.0.1 &
cd leaky && python ../termgif.py ../demo.sh demo.gif --cols 104 --rows 16
```

(With a custom `HOME`, also set `RUSTUP_HOME` and `CARGO_HOME` to your real toolchain.)
