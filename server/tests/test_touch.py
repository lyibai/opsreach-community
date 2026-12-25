"""手机、平板：手势、软键盘、文件互传、回到前台重连。用 Chromium 模拟触屏，真机 Safari 仍需人工看一遍"""
import ctypes, os, subprocess, time
from env import *
from test_browser import B, X, page, until  # noqa: F401  只取工具，不把那边的用例带过来
IOS = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1"
# 桌面版 Chromium 没有系统分享面板，这里记下交给它的文件
SHARE = "window.shared=[];navigator.canShare=()=>true;navigator.share=async o=>{for(const f of o.files)shared.push([f.name,f.type,[...new Uint8Array(await f.arrayBuffer())].reduce((a,b)=>(a*31+b)>>>0,7)])};localStorage.setItem('or_v_guide','1');"


class Finger:
    def __init__(s, pg): s.c = pg.context.new_cdp_session(pg); s.pg = pg
    def ev(s, t, *p): s.c.send("Input.dispatchTouchEvent", {"type": t, "touchPoints": [{"x": x, "y": y, "id": i} for i, (x, y) in enumerate(p)]})
    def tap(s, *p): s.ev("touchStart", *p); time.sleep(.04); s.ev("touchEnd"); time.sleep(.1)
    def slide(s, a, b, n=12, lift=True):
        s.ev("touchStart", *a)
        for i in range(1, n + 1): s.ev("touchMove", *[(p[0] + (q[0] - p[0]) * i / n, p[1] + (q[1] - p[1]) * i / n) for p, q in zip(a, b)]); time.sleep(.012)
        if lift: s.ev("touchEnd"); time.sleep(.1)


def phone(E, B, mode, kind="desktop", vp=(390, 844), **kw):
    cx = dict(viewport={"width": vp[0], "height": vp[1]}, has_touch=True, is_mobile=True, user_agent=IOS, **kw)
    pg = page(E, B, **cx); pg.add_init_script(SHARE + f"localStorage.setItem('or_v_tmode','\"{mode}\"')"); pg.goto(f"{URL}/view#k={kind}&t={E.dev['id']}"); pg.wait_for_function("window.__or&&(__or.info.w||__or.info.kind)", timeout=30000)
    pg.evaluate("(()=>{const s=WebSocket.prototype.send;window.out=[];WebSocket.prototype.send=function(b){try{const u=new Uint8Array(b);if(u[0]===2)out.push(JSON.parse(new TextDecoder().decode(u.subarray(1))))}catch{}return s.call(this,b)};const c=RTCDataChannel.prototype.send;RTCDataChannel.prototype.send=function(b){try{if(b[0]===1&&b[1]===2)out.push(JSON.parse(new TextDecoder().decode(b.subarray(2))))}catch{}return c.call(this,b)}})()"); time.sleep(.6); return pg


def sent(pg, t): return [m for m in pg.evaluate("out") if m["t"] == t]


def ptr():
    """远程桌面上真实的光标位置"""
    x = ctypes.CDLL("libX11.so.6"); x.XOpenDisplay.restype = ctypes.c_void_p; x.XDefaultRootWindow.restype = ctypes.c_ulong; d = ctypes.c_void_p(x.XOpenDisplay(DISP.encode())); w = ctypes.c_ulong(); v = [ctypes.c_int() for _ in range(5)]
    x.XQueryPointer(d, ctypes.c_ulong(x.XDefaultRootWindow(d)), ctypes.byref(w), ctypes.byref(w), *map(ctypes.byref, v)); x.XCloseDisplay(d); return [v[0].value, v[1].value]


def test_direct_touch(E, B):
    pg = phone(E, B, "direct"); f = Finger(pg); b = pg.evaluate("(()=>{const b=cv.getBoundingClientRect();return [b.left,b.top,__or.scale]})()"); at = lambda x, y: (b[0] + x * b[2], b[1] + y * b[2])
    f.tap(at(1200, 700)); m = sent(pg, "mb"); assert [x["b"] for x in m] == [0, 0] and abs(m[0]["x"] - 1200) < 6 and abs(m[0]["y"] - 700) < 6; assert until(lambda: abs(ptr()[0] - 1200) < 6 and abs(ptr()[1] - 700) < 6)
    pg.evaluate("out.length=0"); f.tap(at(1200, 700)); f.tap(at(1206, 704)); m = sent(pg, "mb"); assert len(m) == 4 and len({(x["x"], x["y"]) for x in m[-4:]}) == 1  # 连点两下落在同一点，才算双击
    pg.evaluate("out.length=0"); f.ev("touchStart", at(900, 500)); time.sleep(.6); f.ev("touchEnd"); time.sleep(.1); assert [x["b"] for x in sent(pg, "mb")] == [2, 2]  # 长按=右键
    pg.keyboard.press("Escape"); pg.evaluate("out.length=0"); f.ev("touchStart", at(600, 500)); time.sleep(.6)
    for i in range(1, 9): f.ev("touchMove", at(600 + i * 50, 500)); time.sleep(.02)
    f.ev("touchEnd"); time.sleep(.2); m = sent(pg, "mb"); assert [(x["b"], x["d"]) for x in m] == [(0, True), (0, False)] and m[1]["x"] - m[0]["x"] > 300  # 长按再拖=拖动
    pg.evaluate("out.length=0"); f.slide([(200, 500)], [(200, 380)]); time.sleep(.5); w = sent(pg, "wheel"); assert not sent(pg, "mb") and sum(x["y"] for x in w) < -100 and len(w) > 8  # 单指滑动=滚动，松手有惯性
    f.slide([(170, 420), (220, 420)], [(60, 420), (330, 420)]); s = pg.evaluate("__or.scale"); assert s > b[2] * 2; pg.evaluate("out.length=0"); x0 = pg.evaluate("cv.getBoundingClientRect().left")
    f.slide([(300, 420)], [(200, 420)]); time.sleep(.6); assert pg.evaluate("cv.getBoundingClientRect().left") < x0 - 60 and not sent(pg, "wheel")  # 放大后单指移动画面
    r = pg.evaluate("(()=>{const b=cv.getBoundingClientRect();return [b.left,b.right,innerWidth]})()"); assert r[0] <= .5 and r[1] >= r[2] - .5  # 不会拖出边界露出空白
    f.slide([(60, 420), (330, 420)], [(180, 420), (210, 420)]); assert abs(pg.evaluate("__or.scale") - b[2]) < .01; assert not pg.errs, pg.errs; pg.close()


def test_trackpad_and_keys(E, B):
    pg = phone(E, B, "pad"); f = Finger(pg); f.slide([(150, 650)], [(230, 650)]); a = ptr(); f.slide([(150, 650)], [(230, 690)]); c = ptr(); assert c[0] > a[0] + 80 and c[1] > a[1] + 30; assert not sent(pg, "mb")
    f.tap((200, 700)); assert [x["b"] for x in sent(pg, "mb")] == [0, 0] and abs(ptr()[0] - c[0]) < 3; time.sleep(.4); pg.evaluate("out.length=0"); f.tap((150, 700), (230, 700)); assert [x["b"] for x in sent(pg, "mb")] == [2, 2]
    pg.evaluate("out.length=0"); f.tap((200, 700)); f.slide([(200, 700)], [(140, 700)]); m = sent(pg, "mb"); assert [x["d"] for x in m] == [True, False, True, False] and m[3]["x"] < m[2]["x"] - 60  # 连点后拖
    f.tap((100, 700), (180, 700), (260, 700)); assert pg.is_visible("#keys") and pg.evaluate("document.activeElement.id") == "ime"
    pg.evaluate("out.length=0"); pg.keyboard.insert_text("你好"); assert sent(pg, "text")[0]["s"] == "你好"; pg.tap("#keys >> text=Ctrl"); pg.keyboard.insert_text("c"); assert [x["c"] for x in sent(pg, "key")] == ["ControlLeft", "KeyC", "KeyC", "ControlLeft"] and pg.get_attribute("#keys >> text=Ctrl", "aria-pressed") == "false"
    # 中文输入法：组字过程不发送，上屏只发一次；组字里的删除不能变成退格（事件按 Safari 的次序和类型模拟）
    pg.evaluate("out.length=0;(()=>{const i=document.getElementById('ime'),e=(t,d,c)=>i.dispatchEvent(Object.defineProperty(new InputEvent('input',{data:d,isComposing:c}),'inputType',{value:t}));i.dispatchEvent(new CompositionEvent('compositionstart'));e('insertCompositionText','ni',true);e('deleteCompositionText',null,false);e('insertFromComposition','你',false);i.dispatchEvent(new CompositionEvent('compositionend',{data:'你'}))})()"); assert [x["s"] for x in sent(pg, "text")] == ["你"] and not sent(pg, "key")
    pg.tap("#keys .hd"); assert not pg.is_visible("#keys"); f.tap((100, 700), (180, 700), (260, 700)); f.tap((200, 700)); assert pg.is_visible("#keys")  # 点画面不会收起键盘
    pg.tap("#fab .m"); pg.tap("text=直接触控"); assert pg.evaluate("localStorage.or_v_tmode") == '"direct"'; pg.evaluate("out.length=0"); f.tap((200, 60)); assert not pg.is_visible("#pop") and not sent(pg, "mb")  # 点空白处只收面板，不会误点远程
    assert not pg.errs, pg.errs; pg.close()


def test_share_files(E, B):
    pg = phone(E, B, "pad"); d = E.tmp / "OpsReach"; pg.tap("#fab .m"); pg.tap(".tile:has-text('文件')"); pg.wait_for_selector(".pl button"); assert "共享目录" in pg.inner_text(".pl")
    q = pg.evaluate("(()=>{const a=cv.getBoundingClientRect(),b=side.getBoundingClientRect();return [a.top,a.bottom,b.top]})()"); assert q[0] >= 0 and q[1] <= q[2] + 1  # 竖屏时画面让到面板上方
    pg.set_input_files(".ups input >> nth=2", [{"name": "照片 1.png", "mimeType": "image/png", "buffer": open(os.path.join(os.path.dirname(__file__), "../app/static/icon-180.png"), "rb").read()}, {"name": "说明.txt", "mimeType": "text/plain", "buffer": "你好\nhello".encode()}]); assert until(lambda: (d / "照片 1.png").exists() and (d / "说明.txt").exists())
    row = lambda n: f"#side .it:has-text('{n}')"; pg.tap(row("照片 1.png") + " >> button >> nth=0"); pg.tap("#pop >> text=预览"); pg.wait_for_function("document.querySelector('.pv img')?.naturalWidth===180"); pg.tap(".mask [data-x]")
    pg.tap(row("说明.txt") + " >> button >> nth=0"); pg.tap("#pop >> text=预览"); assert "你好\nhello" in pg.inner_text(".pv pre"); pg.tap(".mask [data-x]")
    # 多选取回：先放在列表里，点一下交给系统分享面板
    pg.tap("[aria-label=多选]"); pg.tap(row("照片 1.png")); pg.tap(row("说明.txt")); assert "已选 2 项" in pg.inner_text("#sel"); pg.tap("#sel >> text=下载"); pg.wait_for_selector("text=已取回 2 个文件"); pg.tap("text=全部存储或分享"); pg.wait_for_function("shared.length===2")
    h = lambda b: __import__("functools").reduce(lambda a, x: (a * 31 + x) & 0xffffffff, b, 7); assert {tuple(x) for x in pg.evaluate("shared")} == {("照片 1.png", "image/png", h((d / "照片 1.png").read_bytes())), ("说明.txt", "text/plain", h((d / "说明.txt").read_bytes()))}; assert not pg.query_selector(".gi")
    # 移到子目录；不能移进自己里面
    (d / "归档").mkdir(); pg.tap("[aria-label=刷新]"); pg.tap(row("说明.txt") + " >> button >> nth=0"); pg.tap("#pop >> text=移动到…"); pg.tap(row("归档") + " >> button >> nth=0"); pg.wait_for_function("__or.cwd.endsWith('归档')"); pg.tap("text=移到这里"); assert until(lambda: (d / "归档/说明.txt").exists()) and not (d / "说明.txt").exists(); pg.wait_for_selector(row("说明.txt")); assert pg.evaluate("__or.cwd").endswith("归档")  # 停在目标目录
    pg.evaluate("p=>__or.send({t:'fmv',id:901,path:p,dir:p+'/x'})", str(d / "归档")); pg.wait_for_selector("text=不能移到这里")
    # 从别的 App 拖进来：放到目录上传进该目录，放到画面上进共享目录并放进远程剪贴板
    pg.tap("[aria-label=上一级]"); pg.wait_for_selector(row("归档")); drop = "([s,n])=>{const dt=new DataTransfer();dt.items.add(new File(['x'+n],n));const e=document.querySelector(s);for(const t of ['dragover','drop'])e.dispatchEvent(new DragEvent(t,{dataTransfer:dt,bubbles:true,cancelable:true}))}"
    pg.evaluate(drop, ["#side .it[data-d] button", "a.pages"]); assert until(lambda: (d / "归档/a.pages").exists()); pg.evaluate(drop, ["#cv", "b.pages"]); assert until(lambda: (d / "b.pages").exists()); assert until(lambda: "b.pages" in subprocess.run(["xclip", "-o", "-selection", "clipboard", "-t", "text/uri-list"], env=X, capture_output=True, text=True).stdout)
    # 远程复制了文字：iOS 只能在点击里写剪贴板，给一个按钮
    time.sleep(1.5); assert "远程复制了" not in pg.inner_text("#toasts")  # 自己传过去的文件不会反过来提示
    for _ in range(2):  # 再次复制同样的文字，按钮要重新出现
        subprocess.Popen(["xclip", "-i", "-selection", "clipboard"], env=X, stdin=subprocess.PIPE).communicate("来自远端".encode()); pg.wait_for_selector(".toast.act >> text=复制到本机"); pg.evaluate("document.querySelector('.toast.act').remove()")
    pg.evaluate("__or.send({t:'clip',s:'来自手机'})"); time.sleep(1.8); assert "远程复制了" not in pg.inner_text("#toasts")
    assert not pg.errs, pg.errs; pg.close()


def test_resume_and_terminal(E, B):
    pg = phone(E, B, "pad"); sid = pg.evaluate("__or.S.sid"); vis = "h=>{Object.defineProperty(document,'hidden',{get:()=>h,configurable:true});document.dispatchEvent(new Event('visibilitychange'))}"
    pg.evaluate(vis, True); time.sleep(1.7); pg.evaluate(vis, False); time.sleep(3); assert pg.evaluate("__or.S.sid") == sid  # 连接还活着：不重连
    pg.evaluate(vis, True); pg.evaluate("__or.pc?.close();__or.ws.onmessage=()=>{}"); time.sleep(1.7); pg.evaluate(vis, False)  # 切走期间系统悄悄掐断了网络：回来马上换新会话
    assert until(lambda: pg.evaluate("__or.S.sid") != sid and pg.evaluate("document.getElementById('state').hidden"), 8); assert not pg.errs, pg.errs; pg.close()
    pg = phone(E, B, "pad", "terminal", permissions=["clipboard-read", "clipboard-write"]); f = E.tmp / "touch.txt"; pg.tap("#fab .k"); pg.keyboard.type(f"cat > {f}"); pg.keyboard.press("Enter"); pg.keyboard.type("abc"); pg.keyboard.press("Enter"); time.sleep(.3); pg.tap("#keys >> text=Ctrl"); pg.keyboard.type("d"); time.sleep(.3)
    pg.keyboard.type(f"echo end >> {f}"); pg.keyboard.press("Enter"); assert until(lambda: f.exists() and f.read_text() == "abc\nend\n"); pg.evaluate("p=>navigator.clipboard.writeText('echo clip >> '+p)", str(f)); pg.tap("#keys >> text=粘贴"); time.sleep(.3); pg.keyboard.press("Enter"); assert until(lambda: "clip" in f.read_text())
    r = pg.evaluate("[document.querySelector('.xterm-screen').getBoundingClientRect().bottom,keys.getBoundingClientRect().top]"); assert r[0] <= r[1] + 1; assert not pg.errs, pg.errs; pg.close()


def test_install_and_recent(E, B):
    pg = page(E, B, viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True, user_agent=IOS); pg.goto(URL); pg.wait_for_selector("text=添加到主屏幕"); m = pg.evaluate("fetch('/manifest.webmanifest').then(r=>r.json())"); assert m["display"] == "standalone" and all(pg.evaluate("u=>fetch(u).then(r=>r.status)", i["src"]) == 200 for i in m["icons"])
    pg.goto(URL + "/#devices"); pg.tap("text=远程控制"); pg.wait_for_url("**/view#**"); pg.go_back(); pg.goto(URL + "/#home"); pg.reload(); pg.wait_for_selector(".rc button"); assert E.dev["name"] in pg.inner_text(".rc"); assert not pg.errs, pg.errs; pg.close()
    n = B.new_context(locale="zh-CN").request.get(URL + "/manifest.webmanifest").json()["name"]; assert n == "控制台"  # 未登录时不透露系统名称


def test_keyboard_keeps_size_and_zoom_choices(E, B):
    pg = phone(E, B, "direct", vp=(1180, 820)); f = Finger(pg); s = pg.evaluate("__or.scale"); y0 = pg.evaluate("cv.getBoundingClientRect().top"); f.tap((600, 700)); assert abs(pg.evaluate("__or.vc.y") - (700 - y0) / s) < 4
    pg.evaluate("__or.T.keys(true)"); pg.evaluate("(()=>{const v=visualViewport;Object.defineProperty(v,'height',{get:()=>420,configurable:true});v.dispatchEvent(new Event('resize'))})()"); time.sleep(.3)
    b = pg.evaluate("(()=>{const b=cv.getBoundingClientRect();return [b.top,b.height]})()"); assert abs(pg.evaluate("__or.scale") - s) < .001; y = b[0] + pg.evaluate("__or.vc.y") * s; assert 0 < y < 420 - pg.evaluate("document.getElementById('keys').offsetHeight")  # 大小不变，刚点的位置还看得见
    pg.evaluate("__or.T.keys(false)"); pg.evaluate("(()=>{const v=visualViewport;delete v.height;v.dispatchEvent(new Event('resize'))})()"); time.sleep(.3); assert abs(pg.evaluate("cv.getBoundingClientRect().top") - y0) < 2 and abs(pg.evaluate("__or.scale") - s) < .001
    pg.evaluate("__or.T.fit('one')"); assert pg.evaluate("__or.scale") > s * 1.2; pg.evaluate("__or.T.fit('fit')"); assert abs(pg.evaluate("__or.scale") - s) < .001; assert not pg.errs, pg.errs; pg.close()


def test_right_click_without_mouse(E, B):
    """没有外接鼠标也能右键：长按松开、双指点按（手指有点抖也算）、悬浮按钮"""
    R, L = [(2, True), (2, False)], [(0, True), (0, False)]; got = lambda pg: [(x["b"], x["d"]) for x in sent(pg, "mb")]
    pg = phone(E, B, "pad", vp=(1180, 820)); f = Finger(pg); a, b = (500, 400), (560, 400); assert pg.get_by_label("鼠标右键").is_visible()
    pg.evaluate("out.length=0"); f.ev("touchStart", a); f.ev("touchMove", (503, 402)); f.ev("touchMove", (500, 400)); time.sleep(.6); f.ev("touchEnd"); time.sleep(.1); assert got(pg) == R
    pg.keyboard.press("Escape"); pg.evaluate("out.length=0"); f.ev("touchStart", a, b); time.sleep(.2)
    for d in (4, 1, 5, 0): f.ev("touchMove", (500 + d, 400), (560, 400 + d)); time.sleep(.06)
    f.ev("touchEnd"); time.sleep(.1); assert got(pg) == R
    pg.keyboard.press("Escape"); pg.evaluate("out.length=0"); pg.get_by_label("鼠标右键").tap(); time.sleep(.2); assert got(pg) == R
    pg.keyboard.press("Escape"); pg.evaluate("out.length=0"); f.ev("touchStart", a); time.sleep(.6); [(f.ev("touchMove", (500 + i * 20, 400)), time.sleep(.02)) for i in range(1, 7)]; f.ev("touchEnd"); time.sleep(.2); assert got(pg) == L; assert not pg.errs, pg.errs; pg.close()  # 长按再拖=左键拖动
    pg = phone(E, B, "direct", vp=(1180, 820)); f = Finger(pg); pg.evaluate("out.length=0"); pg.get_by_label("鼠标右键").tap(); time.sleep(.2); assert not got(pg); f.tap(a); assert got(pg) == R; time.sleep(.5); pg.evaluate("out.length=0"); f.tap((500, 460)); assert got(pg) == L; assert not pg.errs, pg.errs; pg.close()
