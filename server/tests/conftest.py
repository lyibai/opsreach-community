import os, subprocess, time

import pytest
from env import DISP, Env


@pytest.fixture(scope="session")
def E():
    e = Env()
    try:
        e.c, e.secret = e.admin()
        e.dev = e.agent(e.c)
        e.start("xterm", ["xterm", "-geometry", "110x36+60+60", "-e", "bash --norc"], DISPLAY=DISP)
        for _ in range(60):  # 等终端窗口真正出现，首次启动要建字体缓存
            if "xterm" in subprocess.run(["xwininfo", "-root", "-tree"], env={**os.environ, "DISPLAY": DISP}, capture_output=True, text=True).stdout.lower():
                break
            time.sleep(.5)
        time.sleep(1)
        yield e
    finally:
        e.close()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    """失败时留下现场：各进程日志、远端焦点、每个网页的状态和截图。"""
    r = (yield).get_result()
    e, b = item.funcargs.get("E"), item.funcargs.get("B")
    if call.when != "call" or not r.failed or not e:
        return
    os.makedirs("/tmp/shots", exist_ok=True); X = {**os.environ, "DISPLAY": DISP}
    for n in ("agent", "wm", "xvfb", "relay-seoul", "server"):
        try: print(f"---- {n}\n{e.log(n)[-2500:]}")
        except Exception as x: print("----", n, x)
    for c in (["xprop", "-root", "_NET_ACTIVE_WINDOW", "_NET_CLIENT_LIST"], ["xwininfo", "-root", "-tree"]):
        print(subprocess.run(c, env=X, capture_output=True, text=True).stdout[:1500])
    for i, p in enumerate(p for c in (b.contexts if b else []) for p in c.pages):
        try:
            print(p.url, p.evaluate("JSON.stringify({s:window.__stats,S:window.__or&&{...__or.S,ticket:0},foc:document.activeElement&&document.activeElement.id,vis:document.visibilityState})")[:1500], getattr(p, "errs", None)); p.screenshot(path=f"/tmp/shots/{item.name}_{i}.png")
        except Exception as x: print("page", i, x)
