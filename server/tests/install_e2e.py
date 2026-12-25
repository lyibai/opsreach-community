"""安装全过程，会真的安装系统服务，只在 CI 的一次性机器上运行：
一行命令安装 → 上线 → 自检 → 错误注册码不影响在用的服务 → 重复安装不产生新设备 → 控制台远程卸载。"""
import os, secrets, shutil, json, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path

if not os.environ.get("CI"):
    sys.exit("会改动本机系统服务，只在 CI 上运行")
sys.path.insert(0, str(Path(__file__).parent))
import env as T
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

win = os.name == "nt"; tmp = Path(tempfile.mkdtemp()); (tmp / "agents").mkdir(); P = []
for f in (T.ROOT / "dist").glob("opsreach-agent*"): shutil.copy(f, tmp / "agents" / f.name)
E = {**os.environ, "OR_DATA_DIR": str(tmp / "data"), "OR_AGENT_DIR": str(tmp / "agents"), "OR_ADMIN_USER": "sam", "OR_ADMIN_PASSWORD": "Init-pass-1", "OR_RELAY_SECRET": secrets.token_hex(24), "OR_RELAYS": json.dumps([{"id": "seoul", "url": f"http://127.0.0.1:{T.R1}"}]), "OR_LANG": "en", "PYTHONUTF8": "1"}
BIN = Path(os.environ["ProgramFiles"]) / "OpsReach/opsreach-agent.exe" if win else Path("/usr/local/bin/opsreach-agent")


def start(n, cmd, **kw):
    f = open(tmp / (n + ".log"), "wb"); P.append(subprocess.Popen(cmd, env={**E, **kw.pop("env", {})}, stdout=f, stderr=f, **kw))


def sh(*a, **kw):
    r = subprocess.run(a, capture_output=True, timeout=180, env={**E, **kw}); o = (r.stdout + r.stderr).decode("utf-8", "replace"); print("$", " ".join(map(str, a))[:120], "\n", o[-1500:], flush=True); return r.returncode, o


def until(f, t=60):
    e = time.time() + t
    while time.time() < e:
        if r := f(): return r
        time.sleep(.5)
    raise AssertionError("超时")


try:
    start("server", [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(T.PORT), "--log-level", "warning"], cwd=T.ROOT / "server")
    for _ in range(150):
        try: urllib.request.urlopen(T.URL + "/healthz", timeout=1); break
        except OSError: time.sleep(.2)
    start("relay", [str(T.ROOT / ("dist/relay.exe" if win else "dist/relay-linux"))], env={"OR_RELAY_ID": "seoul", "OR_LISTEN": f"127.0.0.1:{T.R1}", "OR_CONTROL_URL": T.URL, "OR_SPOOL_DIR": str(tmp / "spool")})
    c = T.Client(); c.req("POST", "/api/auth/login", {"username": "sam", "password": "Init-pass-1"}); c.req("POST", "/api/auth/password", {"current": "Init-pass-1", "new": "Good-pass-22"}); s = c.req("POST", "/api/auth/mfa/setup")[1]["secret"]; c.req("POST", "/api/auth/mfa/enable", {"secret": s, "code": T.totp(s)})
    code = c.op("enroll_code", {"label": "inst", "auto": True, "uses": 5})[1]["code"]; devs = lambda: c.op("device_list")[1]["devices"]; up = lambda: [d for d in devs() if d["online"] and d["metrics"].get("mem")]
    one = lambda: sh("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", f"irm {T.URL}/i/win | iex", OR_CODE=code) if win else sh("sh", "-c", f"curl -fsSL {T.URL}/i/linux | sh", OR_CODE=code)
    assert one()[0] == 0; d = until(up)[0]; print(d["os_name"], d["version"], d["metrics"].get("build"), d["metrics"].get("caps")); assert BIN.exists()
    r = c.op("run_command", {"device": d["id"], "command": "whoami"}); print(r); assert r[0] == 200 and ("system" if win else "root") in r[1]["output"].lower()  # 以系统服务身份运行
    rc, o = sh(str(BIN), "doctor"); assert "Console connection" in o and "Relay" in o and o.count("[OK  ]") >= 5, o
    cp = tmp / ("OpsReach-Setup-x.exe" if win else "setup"); shutil.copy(BIN, cp); assert sh(str(cp), "setup", "--quiet", "--server", "http://127.0.0.1:9", "--code", "AAAAA-BBBBB-CCCCC-DDDDD")[0] != 0; time.sleep(2); assert up(), "错误的注册码弄坏了在用的服务"
    assert sh(str(cp), "setup", "--quiet", "--server", T.URL, "--code", code)[0] == 0 and sh(str(cp), "setup", "--quiet")[0] == 0; time.sleep(3); until(up); assert len(devs()) == 1, devs()
    s, r = c.op("device_delete", {"device": d["id"], "uninstall": True}); assert s == 200, r
    until(lambda: not BIN.exists(), 40); assert devs() == [] and (sh("sc.exe", "query", "OpsReachAgent")[0] != 0 if win else not Path("/etc/systemd/system/opsreach-agent.service").exists() and not Path("/etc/opsreach/agent.json").exists()); print("OK")
except BaseException:
    for f in tmp.glob("*.log"): print("----", f.name, f.read_text("utf-8", "replace")[-2000:])
    if win: sh("powershell", "-NoProfile", "-Command", "Get-WinEvent -ProviderName OpsReachAgent -MaxEvents 20 | % Message")
    else: sh("journalctl", "-u", "opsreach-agent", "-n", "30", "--no-pager")
    raise
finally:
    for p in P: p.terminate()
