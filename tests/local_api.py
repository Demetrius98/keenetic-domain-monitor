"""Local integration test. No domains or mail recipients are contacted."""
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time

root = Path(__file__).resolve().parent.parent
target = Path(os.environ.get("CARGO_TARGET_DIR") or root / "target")
binary = target / "debug/domain-monitor"
with tempfile.TemporaryDirectory() as d:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        with socket.socket() as proxy_sock:
            proxy_sock.bind(("127.0.0.1", 0))
            proxy_port = proxy_sock.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("DM_")}
    env.update(DM_PREVIEW="1", DM_PORT=str(port), DM_DATA=d,
               DM_KEENDNS_HOST="monitor.example.org", DM_KEENDNS_PORT=str(proxy_port))
    version = subprocess.check_output([binary, "--version"], env=env, text=True)
    assert version.startswith("Domain Monitor ")
    for args in (["probe", "bad/name"], ["init", "example.org"], ["init-new"]):
        failed = subprocess.run([binary, *args], env=dict(env, DM_LAN="127.0.0.1"),
                                input=b"short\n", capture_output=True)
        assert failed.returncode != 0 and not (Path(d)/"login.hash").exists()
    password = secrets.token_hex(16)
    subprocess.run([binary, "init", "example.org"], input=(password+"\n").encode(), env=env, check=True)
    # Reproduce a 0.2.3 database with only the last per-protocol results.
    with sqlite3.connect(str(Path(d)/"monitor.db")) as conn:
        conn.executescript("""DROP TABLE https_results; DROP TABLE app_usage; DROP TABLE domain_groups;
            DELETE FROM flags WHERE key IN ('groups_v1', 'https_v1');""")
        t=json.loads(conn.execute("SELECT opt FROM sites WHERE name='example.org'").fetchone()[0])
        t.update(name="legacy.example.org",group="Перенос")
        ts=int(time.time())-60
        last=dict(ts=ts,state="partial",cause="test",ips=[],dns=[],tries=1,elapsed=40,
                  tests={"https4":dict(status="ok",ms=40,detail="200")})
        conn.execute("INSERT INTO sites(name,opt,last) VALUES (?,?,?)",(t["name"],json.dumps(t),json.dumps(last)))
        for row in [(ts-300,"down",None), (ts-180,"up",20), (ts,"partial",40)]:
            conn.execute("INSERT INTO samples(name,ts,state,ttfb) VALUES (?,?,?,?)",(t["name"],*row))
    conn.close()
    config_file = Path(d)/"config.toml"
    assert "days = 30" in config_file.read_text()
    svc = subprocess.Popen([binary, "serve"], env=env)
    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), 0.2):
                    break
            except OSError:
                time.sleep(0.03)
        headers = {"Content-Type": "application/json", "X-Monitor": "1"}
        def request(action, code=200, **fields):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            path = "/login" if action == "login" else "/api"
            if action != "login":
                fields["action"] = action
            c.request("POST", path, json.dumps(fields), headers)
            r = c.getresponse()
            data = r.read()
            c.close()
            assert r.status == code, (action, r.status, code)
            if code == 200:
                if action == "login":
                    headers["Cookie"] = r.getheader("Set-Cookie").split(";")[0]
                return json.loads(data)
        for path, mime in [("/app.css","text/css"), ("/app.js","text/javascript"),
                           ("/plot.css","text/css"), ("/plot.js","text/javascript")]:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", path)
            response = c.getresponse()
            assert response.status == 200 and response.getheader("Content-Type").startswith(mime)
            assert response.read() and response.getheader("Cache-Control") == "no-store"
            c.close()
        request("status", 401)
        request("login",400,username="x"*257,password="")
        for op in ("upgrade_config","upgrade_check","upgrade_install","upgrade_rollback"):
            request(op,401)
        request("metrics",401)
        request("availability",401)
        request("charts",401,name="legacy.example.org")
        request("create_group",401,name="Ignored")
        request("login", 401, password=password)
        request("login", username="monitor", password=password)
        headers["Sec-Fetch-Site"] = "cross-site"
        request("status", 403)
        del headers["Sec-Fetch-Site"]
        request("invalid", 400)
        request("account", 400, username="monitor", current_password=password)
        request("account", 400, username="valid", current_password="")
        request("mailtest", 400)
        assert request("events",before=0) == []
        initial = request("status")["upgrades"]
        policy = initial["policy"]
        assert policy == dict(mode="confirm",hours=6,start=180,end=300,email=True,channel="stable")
        assert not initial["installer"] and not initial["available"]
        for bad in (dict(mode="random"), dict(channel="rc"), dict(start=1440), dict(end=-1), dict(hours=7), dict(command="bad")):
            request("upgrade_config",400,policy=dict(policy,**bad))
        request("upgrade_check",400)
        request("upgrade_install",400,version="9.0.0")
        request("upgrade_rollback",400,version="0.3.1")
        request("upgrade_config",policy=dict(policy,mode="off"))
        assert request("status")["upgrades"]["next"] is None
        custom=dict(mode="auto",hours=12,start=1380,end=90,email=False,channel="beta")
        request("upgrade_config",policy=custom)
        assert request("status")["upgrades"]["policy"]==custom
        h = http.client.HTTPConnection("127.0.0.1",port,timeout=3)
        h.request("GET","/health")
        assert h.getresponse().read().decode()==initial["current"]
        h.close()
        assert request("status")["settings"]["days"] == 30
        assert request("status")["groups"]==["Перенос"]
        chart=request("charts",name="legacy.example.org",period=3600)
        assert chart["counts"]==[2,1,0,0] and chart["avg"]==30 and chart["peak"]==40
        assert chart["rows"][-1][2]==[0,1,0,0]
        request("delete",name="legacy.example.org")
        assert request("history", name="example.org", period=31536000)["total"]==0
        assert request("line", period=31536000)==[]
        availability=request("availability",period=3600)
        assert availability["totals"]==[0,0,0] and len(availability["bins"])==60
        assert availability["end"]-availability["start"]==3600
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.load_verify_locations(cafile=str(Path(d)/"panel.crt"))
        def proxy(path, expected, host="monitor.example.org", cookie="", fields=None):
            h = {"Host":host, "Content-Type":"application/json", "X-Monitor":"1", "Cookie":cookie}
            c = http.client.HTTPSConnection("127.0.0.1", proxy_port, context=tls, timeout=8)
            c.request("GET" if fields is None else "POST", path,
                      None if fields is None else json.dumps(fields), h)
            r = c.getresponse()
            body = r.read()
            c.close()
            assert r.status == expected, (path, r.status, expected)
            return r
        assert proxy("/",200).getheader("Strict-Transport-Security")
        proxy("/",200,host=f"127.0.0.1:{proxy_port}")
        proxy("/health",404)
        proxy("/",403,host="another.example.org")
        proxy("/updates",401)
        proxy("/api",401,cookie=headers["Cookie"].replace("dm_session=", "__Host-kdm="), fields={"action":"status"})
        ck = proxy("/login",200,fields={"username":"monitor","password":password}).getheader("Set-Cookie")
        assert ck.startswith("__Host-kdm=") and all(k in ck for k in ("; Secure","HttpOnly","SameSite=Strict"))
        ck = ck.split(";")[0]
        proxy("/api",200,cookie=ck,fields={"action":"status"})
        proxy("/api",200,cookie=ck,fields={"action":"logout"})
        proxy("/api",401,cookie=ck,fields={"action":"status"})
        request("status")
        print("KeenDNS TLS listener, host allowlist, session isolation and logout OK")
        headers.pop("X-Monitor")
        request("status", 403)
        headers["X-Monitor"] = "1"
        request("create_group", name="  Тестовая группа  ")
        for bad in ("", "  ", "тестовая ГРУППА", "A"*49):
            request("create_group",400,name=bad)
        assert set(request("status")["groups"])=={"Перенос","Тестовая группа"}
        stats=request("metrics",period=31536000)
        assert stats["bucket"]==21600 and "peak" in stats and "avg" in stats
        assert request("charts",name="example.org",period=3600)["counts"]==[0,0,0,0]
        request("add", text="docs.example.org, shop.example.org", group="test")
        assert set(request("status")["groups"])=={"Перенос","test","Тестовая группа"}
        request("add", 400, text="example.org")
        request("add", 400, text="http://example.org")
        data = request("status")
        assert data["preview"] and len(data["sites"]) == 3
        t = data["sites"][0]["target"]
        t.update(interval=600, start=1200, end=360, enabled=False)
        request("update", target=t)
        assert request("status")["sites"][0]["target"] == t
        assert all(row["notify_down"] for row in data["sites"])
        request("notify_down",400,name="not-listed.example.org",enabled=False)
        request("notify_down",400,name=t["name"],enabled="false")
        request("notify_down",name=t["name"],enabled=False)
        selected=request("status")["sites"]
        assert selected[0]["target"]==t and not selected[0]["notify_down"]
        assert all(r["notify_down"] for r in selected[1:])
        request("update",target=t)
        assert not request("status")["sites"][0]["notify_down"]
        request("update", 400, target=dict(t,group="invalid"), notify_down="true")
        request("update", 400, target=dict(t,interval=1), notify_down=True)
        unchanged = request("status")["sites"][0]
        assert unchanged["target"]==t and not unchanged["notify_down"]
        t["group"]="First group"
        request("update", target=t, notify_down=True)
        updated = request("status")["sites"][0]
        assert updated["target"]==t and updated["notify_down"]
        request("update", target=t, notify_down=False)
        muted = request("status")["sites"]
        assert muted[0]["target"]==t and not muted[0]["notify_down"]
        assert all(row["notify_down"] for row in muted[1:])
        config = data["settings"]
        config["interval"] = 180
        config["mail"].update(enabled=True)
        request("settings", 400, settings=config)
        config["mail"].update(host="smtp.example.org", to="a@example.org", password=secrets.token_hex(12))
        config["mail"]["from"] = "b@example.org"
        request("settings", settings=config)
        updated = request("status")
        assert updated["has_password"] and updated["settings"]["mail"]["password"] == ""
        assert updated["settings"]["interval"] == 180
        changed = updated["settings"]
        changed["mail"]["host"] = "smtp2.example.org"
        request("settings", 400, settings=changed)
        changed["mail"]["enabled"] = False
        request("settings", settings=changed, forget=True)
        assert not request("status")["has_password"]
        request("delete", name="shop.example.org")
        assert len(request("status")["sites"]) == 2
        mail=request("status")["settings"]["mail"]
        mail.update(sender_name="Test Sender", host="mail.example.org", password=secrets.token_hex(16), enabled=True)
        request("mail", mail=mail)
        snap=request("status")
        assert snap["settings"]["mail"]["sender_name"]=="Test Sender"
        assert snap["settings"]["mail"]["from"]=="b@example.org"
        assert snap["settings"]["mail"]["password"]=="" and snap["has_password"]
        request("mail",400,mail=dict(mail,sender_name="Invalid\r\nBcc"))
        request("mail",400,mail=dict(mail,**{"from":"invalid"}))
        request("schedule",settings=dict(snap["settings"],days=366),code=400)
        request("schedule",settings=dict(snap["settings"],days=365,interval=600))
        assert request("status")["has_password"]
        restore=request("status")["settings"]["mail"]
        restore["enabled"]=False
        request("mail", mail=restore, forget=True)
        other=proxy("/login",200,fields={"username":"monitor","password":password}).getheader("Set-Cookie").split(";")[0]
        newpass=secrets.token_hex(16)
        assert request("status")["username"]=="monitor"
        request("account",400,username="demo",current_password="wrong")
        request("account",400,username="demo",current_password=password,new_password=newpass,confirm="wrong")
        request("account",400,username="a b",current_password=password)
        request("account",400,username="demo",current_password=password,new_password="x",confirm="x")
        request("account",username="demo",current_password=password)
        request("status",401)
        proxy("/api",401,cookie=other,fields={"action":"status"})
        request("login",401,username="monitor",password=password)
        request("login",username="demo",password=password)
        request("account",username="demo",current_password=password,new_password=newpass,confirm=newpass)
        request("status",401)
        assert newpass not in (Path(d)/"login.hash").read_text()
        request("login",401,username="demo",password=password)
        request("login",username="demo",password=newpass)
        request("account",username="test.name",current_password=newpass,new_password=password,confirm=password)
        request("status",401)
        svc.terminate()
        svc.wait(timeout=5)
        svc=subprocess.Popen([binary,"serve"], env=env)
        for _ in range(150):
            try:
                with socket.create_connection(("127.0.0.1",port),0.2): break
            except OSError: time.sleep(0.02)
        request("login",username="test.name",password=password)
        assert request("status")["username"]=="test.name"
        assert request("status")["upgrades"]["policy"]==custom
        assert len(request("status")["upgrades"]["history"])==2
        print("Update modes, access control, schedule, validation, restart and health OK")
        assert set(request("status")["groups"])=={"Перенос","test","First group","Тестовая группа"}
        print("Legacy database migration, saved groups, HTTPS, TTFB, metrics, chart permissions and restart OK")
        assert not request("status")["sites"][0]["notify_down"]
        request("notify_down",name=t["name"],enabled=True)
        assert request("status")["sites"][0]["notify_down"]
        print("Per-domain notification preferences survive edits and restart")
        assert request("status")["settings"]["days"]==365
        assert request("status")["settings"]["interval"]==600
        print("Legacy migration, credentials, session invalidation, restart and email settings OK")
        # A stale tab, omitted field or rejected setting cannot silently erase history.
        current = request("status")["settings"]
        with sqlite3.connect(str(Path(d)/"monitor.db")) as db:
            ts = int(time.time()) - 45 * 86400
            db.execute("INSERT INTO line VALUES(?,'up',1,2)", (ts,))
            db.execute("INSERT INTO app_usage VALUES(?,1,2,3)", (ts,))
        db.close()
        request("schedule", settings={k:v for k,v in current.items() if k!="days"})
        assert request("status")["settings"]["days"] == 365
        for days in [0, -1, 366, 1.5, None]:
            request("schedule", 400, settings=dict(current, days=days))
        request("schedule",400,previous_days=30,settings=dict(current,days=1))
        assert len(request("line",period=31536000)) == 1
        assert request("metrics",period=31536000)["samples"] >= 1
        # Only the server may set a deadline. A forged deadline must not skip the grace period.
        start = int(time.time())
        request("schedule",previous_days=365,settings=dict(current,days=30))
        assert len(request("line",period=31536000)) == 1
        short = request("status")["settings"]
        grace = short["retention_grace"]
        assert short["days"] == 30 and grace["previous_days"] == 365
        assert start + 259200 <= grace["apply_at"] <= int(time.time()) + 259200
        request("schedule", settings=dict(short, interval=720,
                retention_grace={"previous_days":31, "apply_at":1}))
        request("schedule", settings={k:v for k,v in short.items() if k not in ("days","retention_grace")})
        assert request("status")["settings"]["retention_grace"] == grace

        def start_server():
            process = subprocess.Popen([binary,"serve"], env=env)
            for _ in range(150):
                try:
                    with socket.create_connection(("127.0.0.1",port),0.2): break
                except OSError: time.sleep(0.02)
            return process

        svc.terminate()
        svc.wait(timeout=5)
        svc = start_server()
        request("login",username="test.name",password=password)
        assert request("status")["settings"]["retention_grace"] == grace
        assert len(request("line",period=31536000)) == 1
        request("cancel_retention",400,previous_days=30,previous_apply_at=1)
        request("cancel_retention",previous_days=30,previous_apply_at=grace["apply_at"])
        restored = request("status")["settings"]
        assert restored["days"] == 365 and "retention_grace" not in restored
        assert len(request("line",period=31536000)) == 1

        # Simulate booting after the deadline, without changing the system clock.
        request("schedule", previous_days=365, settings=dict(current, days=30))
        deadline = request("status")["settings"]["retention_grace"]["apply_at"]
        svc.terminate()
        svc.wait(timeout=5)
        text = config_file.read_text()
        assert f"apply_at = {deadline}" in text
        config_file.write_text(text.replace(f"apply_at = {deadline}", "apply_at = 1"))
        svc = start_server()
        request("login",username="test.name",password=password)
        for _ in range(100):
            if "retention_grace" not in request("status")["settings"]: break
            time.sleep(0.02)
        assert request("line",period=31536000) == []
        assert request("status")["settings"]["days"] == 30
        assert "retention_grace" not in config_file.read_text()
        with sqlite3.connect(str(Path(d)/"monitor.db")) as db:
            assert db.execute("SELECT COUNT(*) FROM app_usage WHERE ts=?", (ts,)).fetchone()[0] == 0
        db.close()
        print("Retention default, 72-hour grace, restart, cancellation and delayed cleanup OK")
        request("check", name="example.org")
        request("check", 400, name="example.org")
        assert "example.org" in request("status")["queued"]
        request("check", 400, name="none.example")
        request("notify_down",400,name="example.org",enabled="invalid")
        request("logout")
        request("status", 401)
        print("Local API, domain lifecycle, scheduling, mail validation, secret handling and logout OK")
    finally:
        svc.terminate()
        svc.wait(timeout=5)
