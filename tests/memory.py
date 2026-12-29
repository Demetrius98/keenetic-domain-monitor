"""Repeatable local memory regression check. Synthetic data, loopback and no scheduler."""
import argparse
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import statistics
import subprocess
import tempfile
import time


def seed(path, stamp):
    with sqlite3.connect(path) as db:
        # Keep the query mix and shape identical between the two releases.
        opt = json.loads(db.execute("SELECT opt FROM sites LIMIT 1").fetchone()[0])
        last = dict(ts=stamp, state="up", cause="OK", ips=["192.0.2.1"], elapsed=30,
                    tries=1, dns=[], tests={k: dict(status="ok", ms=30, detail="HTTP 200")
                                           for k in ("https4", "http4", "tcp4", "tls4", "quic4")})
        db.execute("UPDATE sites SET last=?", (json.dumps(last),))
        for i in range(99):
            opt["name"] = f"s{i}.example.org"
            db.execute("INSERT INTO sites(name,opt,last) VALUES(?,?,?)",
                       (opt["name"], json.dumps(opt), json.dumps(last)))
        db.executemany("INSERT INTO app_usage VALUES(?,?,?,?)",
                       ((stamp - n * 60, 0.01, 7000000, 10000000) for n in range(60001)))
        db.execute("INSERT INTO line SELECT ts,'up',1,2 FROM app_usage")
        db.execute("""INSERT INTO samples SELECT 'example.org',ts,'up',1,2,3,4,'192.0.2.1','OK'
                      FROM app_usage ORDER BY ts DESC LIMIT 10080""")
        db.execute("INSERT INTO https_results SELECT name,ts,1 FROM samples")
    db.close()


def rss(pid):
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)]))


def exercise(binary, d, rounds, leaks):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DM_")}
    env.update(DM_PREVIEW="1", DM_DATA=d, DM_PORT=str(port))
    password = secrets.token_hex(16)
    subprocess.run([binary, "init", "example.org"], input=password+"\n",
                   env=env, text=True, check=True, stdout=subprocess.DEVNULL)
    # The stress dataset spans more than 41 days. Keep the full baseline.
    config = Path(d) / "config.toml"
    config.write_text(config.read_text().replace("days = 30", "days = 365"))
    seed(Path(d) / "monitor.db", int(time.time()) - 120)
    svc = subprocess.Popen([binary, "serve"], env=env)
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    headers = {"Content-Type": "application/json", "X-Monitor": "1"}

    def call(action, **kw):
        login = action == "login"
        if not login:
            kw["action"] = action
        client.request("POST", "/login" if login else "/api", json.dumps(kw), headers)
        res = client.getresponse()
        data = res.read()
        assert res.status == 200, (action, res.status)
        if login:
            headers["Cookie"] = res.getheader("Set-Cookie").split(";")[0]
        else:
            return json.loads(data)

    def cycle():
        status = call("status")
        assert len(status["sites"]) == 100
        assert status["sites"][0]["last"]["tests"]["https4"]["ms"] == 30
        for action, width in [("charts", 3), ("history", 6), ("metrics", 4), ("line", 4)]:
            obj = call(action, name="example.org", period=86400)
            rows = obj if action == "line" else obj["rows"]
            assert 1430 <= len(rows) <= 1441 and len(rows[0]) == width
        assert len(call("availability", period=86400)["bins"]) == 96

    try:
        for _ in range(150):
            try:
                client.connect()
                break
            except OSError:
                time.sleep(0.02)
        call("login", username="monitor", password=password)
        for _ in range(10):
            cycle()
        samples = []
        for i in range(rounds):
            if i % 20 == 0:
                call("logout")
                headers.pop("Cookie")
                call("login", username="monitor", password=password)
            cycle()
            if i % 5 == 4:
                samples.append(rss(svc.pid))
        assert call("metrics", period=31536000)["samples"] >= 60001
        call("logout")
        client.close()
        first, last = (statistics.median(part) for part in (samples[:5], samples[-5:]))
        print(f"{binary.name}: {rounds} rounds after warmup, RSS KiB "
              f"first={first} last={last} min={min(samples)} max={max(samples)}", flush=True)
        if leaks:
            result = subprocess.run(["leaks", "-quiet", str(svc.pid)], capture_output=True, text=True)
            print("\n".join(line for line in (result.stdout + result.stderr).splitlines()
                            if "leak" in line.lower() or "error" in line.lower())[:800])
            result.check_returncode()
        assert last - first < 2048, "Sustained RSS increase, inspect with a profiler"
    finally:
        client.close()
        svc.terminate()
        svc.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--rounds", type=int, default=200)
    parser.add_argument("--leaks", action="store_true", help="Run Apple's leaks on the test process")
    args = parser.parse_args()
    if args.rounds < 50:
        parser.error("Use at least 50 rounds")
    with tempfile.TemporaryDirectory() as work:
        exercise(args.binary.resolve(), work, args.rounds, args.leaks)
