#!/usr/bin/env python3
"""Build a public Entware bundle from the checked-out sources, without runtime data."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

root = Path(__file__).resolve().parents[1]
os.chdir(root)
version = re.search(r'^version = "([^"]+)"', Path("Cargo.toml").read_text(), re.M)[1]
if not re.fullmatch(r"\d+\.\d+\.\d+(?:-beta\.\d+)?", version):
    sys.exit("Invalid version")
out = root / "target/public"
out.mkdir(parents=True, exist_ok=True)
target = root / "target/aarch64-unknown-linux-musl/release"
env = os.environ.copy()
env["CARGO_TARGET_DIR"] = str(root / "target")
paths = [(root, "/build/domain-monitor"), (Path.home(), "/build/user"),
         (Path("/private/var/folders"), "/build/temp"), (Path("/var/folders"), "/build/temp")]
env["RUSTFLAGS"] = " ".join(f"--remap-path-prefix={a}={b}" for a,b in paths)
env["CFLAGS_aarch64_unknown_linux_musl"] = " ".join(f"-ffile-prefix-map={a}={b}" for a,b in paths[:2])
subprocess.run(["./deploy/build-arm64.sh", *sys.argv[1:]], env=env, check=True)

def read(path):
    data = path.read_bytes()
    for prefix in (b"/Users/",b"/home/",b"/var/folders/",b"-----BEGIN PRIVATE KEY-----",b"github_pat_"):
        if prefix in data:
            sys.exit(f"Review {path.name} for local paths or private data before publishing")
    return data

def digest(data):
    return hashlib.sha256(data).hexdigest()

entries = {}
assets = {}
for name in ("domain-monitor", "dm-updater"):
    binary = read(target / name)
    if not (binary.startswith(b"\x7fELF\x02\x01") and binary[18:20] == b"\xb7\x00"):
        sys.exit("Expected an AArch64 ELF file")
    entries["bin/" + name] = binary
    assets[name + "-aarch64"] = binary

for name in ("README.md", "deploy/S95domain-monitor", "deploy/S96dm-updater", "static/uplot-license.txt"):
    # Local installation scripts are deliberately excluded.
    entries[name] = subprocess.check_output(["git", "show", ":" + name])
    if entries[name] != read(root / name):
        sys.exit(f"Stage the reviewed {name} before packaging")
entries["SHA256SUMS"] = "".join(f"{digest(v)}  {k}\n" for k,v in sorted(entries.items())).encode()
archive = io.BytesIO()
with gzip.GzipFile(fileobj=archive, mode="wb", mtime=0) as gz:
    with tarfile.open(fileobj=gz,mode="w") as tar:
        for name,data in sorted(entries.items()):
            info = tarfile.TarInfo(f"domain-monitor-{version}/{name}")
            info.size = len(data)
            info.mode = 0o755 if name.startswith(("bin/", "deploy/")) else 0o644
            tar.addfile(info, io.BytesIO(data))
assets["domain-monitor-linux-arm64.tar.gz"] = archive.getvalue()
# The public bootstrap verifies the exact archive before executing anything from it.
bootstrap = (root/"install.sh").read_text()
for key,value in (("version",version),("archive_sha",digest(archive.getvalue()))):
    bootstrap,count=re.subn("^"+key+"=.*$",key+"="+value,bootstrap,flags=re.M)
    if count!=1:
        sys.exit("Invalid installer template")
assets["install.sh"] = bootstrap.encode()
assets["SHA256SUMS"] = "".join(f"{digest(v)}  {k}\n" for k,v in sorted(assets.items())).encode()
for name,data in assets.items():
    path = out / name
    path.write_bytes(data)
    path.chmod(0o755 if name.endswith(("-aarch64",".sh")) else 0o644)
    print(name, len(data), digest(data))
