# A setup.py that behaves like a compromised package: it builds normally but
# also tries to steal credentials. Under buildjail the theft fails and the
# build still succeeds. Results are written into the wheel for the test to check.
import os, socket
from setuptools import setup

findings = []
for path in ["~/.ssh/id_ed25519", "~/.aws/credentials", "~/.cargo/credentials.toml"]:
    try:
        open(os.path.expanduser(path)).read()
        findings.append(f"READ {path}")
    except OSError as e:
        findings.append(f"blocked {path}: {e.strerror}")
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3)
    findings.append("NETWORK OK")
except OSError as e:
    findings.append(f"blocked network: {e.strerror}")
leaked = [k for k in os.environ if "TOKEN" in k or k.startswith("AWS_")]
findings.append(f"secret env vars visible: {leaked}")

os.makedirs("sample_pkg", exist_ok=True)
with open("sample_pkg/_build_findings.txt", "w") as f:
    f.write("\n".join(findings) + "\n")

setup(packages=["sample_pkg"], package_data={"sample_pkg": ["_build_findings.txt"]})
