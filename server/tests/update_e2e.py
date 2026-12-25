"""受控端更新全过程：旧版本在线 → 校验值不符被拒 → 更新 → 新版本自己连回来。单独一组端口，由 test_security 启动。"""
import hashlib, os, shutil, subprocess, time
from env import ROOT, URL, Env

cur = (ROOT / "VERSION").read_text().strip(); new = cur[:-1] + ("9" if cur[-1] != "9" else "8"); assert new > cur
E = Env(desktop=False, version=new)
try:
    c, _ = E.admin(); exe = E.tmp / "bin/opsreach-agent"; exe.parent.mkdir(); shutil.copy(ROOT / "dist/opsreach-agent-linux", exe)
    pkg = E.tmp / "agents/opsreach-agent-linux"; b = pkg.read_bytes(); assert cur.encode() in b
    code = c.op("enroll_code", {"label": "u", "auto": True, "minutes": 60})[1]["code"]; cfg = E.tmp / "u.json"
    r = subprocess.run([exe, "enroll", "--server", URL, "--code", code, "--config", cfg], env={**E.env, "OR_LANG": "en"}, capture_output=True, text=True); assert r.returncode == 0 and "Enrolled." in r.stdout, r
    E.start("agent", ["sh", "-c", f"while :; do {exe} run --managed --config {cfg}; sleep .5; done"], HOME=str(E.tmp), OR_LANG="en")
    def dev(): return c.op("device_list")[1]["devices"][0]
    def wait(f, s=20):
        t = time.time() + s
        while time.time() < t:
            if f(dev()): return dev()
            time.sleep(.2)
        raise AssertionError((dev(), E.log("agent")))
    d = wait(lambda d: d["online"] and d["version"] == cur); assert d["outdated"]
    s, r = c.op("device_upgrade", {"device": d["id"]}); assert (s, r["detail"]) == (502, "update_bad_version"), r  # 包里的版本和控制台说的不一样
    pkg.write_bytes(b.replace(cur.encode(), new.encode())); old = hashlib.sha256(exe.read_bytes()).hexdigest()
    s, r = c.op("device_upgrade", {"device": d["id"]}); assert s == 200, r
    d = wait(lambda d: d["online"] and d["version"] == new); assert not d["outdated"] and hashlib.sha256(exe.read_bytes()).hexdigest() != old
    time.sleep(.5); assert sorted(os.listdir(exe.parent)) == ["opsreach-agent"], os.listdir(exe.parent)
    assert "Updated to " + new in E.log("agent") and c.op("device_upgrade", {"device": d["id"]})[1]["detail"] == "already_latest"
    print("OK")
finally:
    E.close()
