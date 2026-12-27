"""Run the shell installer against a fake filesystem and release. No root or network."""
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

repo = Path(__file__).resolve().parent.parent
script = (repo / "install.sh").read_text()
version = re.search(r"^version=(.*)$", script, re.M)[1]
with tempfile.TemporaryDirectory() as folder:
    work = Path(folder)
    base = work / "opt"
    tools = work / "tools"
    (base / "bin").mkdir(parents=True)
    (base / "etc/init.d").mkdir(parents=True)
    (base / "bin/sh").symlink_to("/bin/sh")
    tools.mkdir()

    def fake(name, body):
        path = tools / name
        path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
        path.chmod(0o755)

    fake("id", "echo 0")
    fake("chown", ":")
    fake("df", "echo 'x 100000 10 99990'")
    fake("uname", '[ "$1" = -m ] && echo "${ARCH:-aarch64}" || echo Linux')
    fake("start-stop-daemon", "exit 1")
    fake("sha256sum", """python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1" """)
    fake("curl", """case "$*" in
    *127.0.0.1*) echo "$VER";;
    *) for dest in "$@"; do :; done; cp "$BUNDLE" "$dest";;
    esac""")
    bundle = work / "fixture.tar.gz"
    with tarfile.open(bundle, "w:gz") as tar:
        def add(path, body):
            entry = tarfile.TarInfo(f"domain-monitor-{version}/" + path)
            data = ("#!/bin/sh\nset -eu\n"+body+"\n").encode()
            entry.size = len(data)
            entry.mode = 0o755
            tar.addfile(entry, io.BytesIO(data))
        add("bin/domain-monitor", """if [ "$1" = --version ]; then echo "Domain Monitor $VER"
else
    echo sample > "$DM_DATA/panel.der"
    echo initial > "$DM_DATA/login.hash"
    printf '%028d' 1
fi""")
        add("bin/dm-updater", 'echo "dm-updater $VER"')
        add("deploy/S95domain-monitor", 'export DM_LAN=192.168.1.1\nexit 0')
        add("deploy/S96dm-updater", """if [ "$1" = start ]; then
  [ "${FAIL:-0}" = 0 ] || exit 1
  echo running > "$ROOT/var/lib/dm-updater/status.json"
  touch "$ROOT/var/lib/dm-updater/running"
fi""")

    code = script.replace("base=/opt\n", 'base="$ROOT"\n')
    code = re.sub("^PATH=.*$", 'PATH="$TOOLS:$PATH"', code, flags=re.M)
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    code = re.sub("^archive_sha=.*$", "archive_sha="+digest, code, flags=re.M)
    assert 'base="$ROOT"' in code and 'PATH="$TOOLS:' in code
    def run(ok=False, src=code, **opts):
        env = dict(PATH=os.environ["PATH"], VER=version, TOOLS=str(tools), ROOT=str(base),
                   BUNDLE=str(bundle), SSH_CONNECTION="192.168.4.2 41000 192.168.4.1 22", **opts)
        p = subprocess.run(["/bin/sh","-c",src],env=env,capture_output=True,text=True)
        assert (p.returncode==0)==ok, p.stderr
        assert not list(base.glob(".domain-monitor.*"))
        return p.stdout
    run(ARCH="mips")
    run(DM_LAN="8.8.8.8")
    run(src=code.replace(digest,"0"*64))
    data = base / "var/lib/domain-monitor"
    assert not data.exists()
    run(FAIL="1")
    for path in [data,base/"bin/domain-monitor",base/"etc/init.d/S95domain-monitor",base/"var/lib/dm-updater"]:
        assert not path.exists()
    text = run(True)
    assert "https://192.168.4.1:8787/" in text
    assert "DM_LAN=192.168.4.1" in (base/"etc/init.d/S95domain-monitor").read_text()
    (data/"login.hash").write_text("preserved")
    run()
    assert (data/"login.hash").read_text()=="preserved"
    print("Installer: architecture, address, digest, start failure, initial setup and repeat run OK")
