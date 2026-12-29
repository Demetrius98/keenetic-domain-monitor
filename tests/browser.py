"""Run the real local UI against an isolated preview database."""
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time

root = Path(__file__).resolve().parents[1]
binary = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")) / "debug/domain-monitor"


def seed(path):
    stamp = int(time.time()) - 300
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO events VALUES(?, 'site.example', 'old-event')", (stamp - 10 * 86400,))
        db.execute("INSERT INTO events VALUES(?, 'site.example', 'recent-event')", (stamp,))
        for i, state in enumerate(["up", "down", "partial", "up"]):
            ts = stamp + i * 60
            db.execute("INSERT INTO line VALUES(?,?,1,2)", (ts, state))
            db.execute("INSERT INTO app_usage VALUES(?,?,?,?)", (ts, i + 1, 2**23, 2**24))
            db.execute("INSERT INTO samples VALUES('site.example',?,?,1,2,3,?,'','')",
                       (ts, state, [50, None, 60, 70][i]))
            db.execute("INSERT INTO https_results VALUES('site.example',?,?)",
                       (ts, [1, 3, 2, 1][i]))
    db.close()


with tempfile.TemporaryDirectory() as data:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DM_")}
    env.update(DM_DATA=data, DM_PREVIEW="1", DM_PORT=str(port))
    password = secrets.token_hex(18)
    subprocess.run([binary, "init", "site.example"], env=env, input=password + "\n",
                   check=True, text=True)
    seed(Path(data) / "monitor.db")
    svc = subprocess.Popen([binary, "serve"], env=env)
    try:
        for _ in range(150):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise TimeoutError("Preview server did not start")
        subprocess.run(["node", "tests/browser.mjs"], cwd=root, text=True, timeout=90,
                       input=json.dumps({"port": port, "password": password}), check=True)
    finally:
        svc.terminate()
        svc.wait(timeout=5)
