"""码流与延迟基准：真实 X11 桌面 → 受控端 → 中继 → 真实 Chrome。用法 python bench.py [单程延迟毫秒 限速kbps]，参数用于模拟弱网"""
import sys, time
from env import *
from playwright.sync_api import sync_playwright

PAGE = """<body style="margin:0;font:15px/1.7 'DejaVu Sans',sans-serif;background:#fff"><div id=t style="padding:30px 80px;max-width:1500px"></div><textarea id=e style="position:fixed;left:80px;top:60px;width:900px;height:300px;font:16px monospace;display:none"></textarea><canvas id=v width=960 height=540 style="position:fixed;left:480px;top:220px;display:none"></canvas><script>
const W='服务器 运维 会话 审计 network latency bandwidth codec palette 中继 首尔 广州 windows service kernel driver update error 0x80070005'.split(' ');let s=7,r=()=>(s=s*16807%2147483647)/2147483647,h='';for(let i=0;i<400;i++){h+='<p style="margin:0 0 10px;color:'+(i%7==3?'#c0202c':i%7==5?'#1450c8':'#222')+'">';for(let j=0;j<22;j++)h+=W[r()*W.length|0]+' ';h+='</p>'}t.innerHTML=h;
let raf;function stop(){cancelAnimationFrame(raf);v.style.display=e.style.display='none'}
function scroll2(){stop();let y=0;(function f(){y+=6;window.scrollTo(0,y%9000);raf=requestAnimationFrame(f)})()}
function video(){stop();v.style.display='block';const g=v.getContext('2d'),I=g.createImageData(960,540);let k=0;(function f(){k++;if(k%2){const d=I.data;for(let y=0,i=0;y<540;y++)for(let x=0;x<960;x++,i+=4){d[i]=127+120*Math.sin(x/60+k/18+Math.sin(y/50));d[i+1]=127+120*Math.sin(y/45-k/24);d[i+2]=127+120*Math.sin((x+y)/80+k/30);d[i+3]=255}g.putImageData(I,0,0)}raf=requestAnimationFrame(f)})()}
function type(){stop();e.style.display='block';e.value='';e.focus()}</script>"""
net = [int(x) for x in sys.argv[1:3]]
e = Env(slow=net or None)
try:
    c, s = e.admin(); d = e.agent(c)
    with sync_playwright() as p:
        rb = p.chromium.launch(channel="chrome", headless=False, args=["--start-maximized", "--no-first-run"], env={**os.environ, "DISPLAY": DISP}); rp = rb.new_context(no_viewport=True).new_page(); rp.set_content(PAGE)
        b = p.chromium.launch(channel="chrome"); cx = b.new_context(bypass_csp=True, locale="zh-CN", viewport={"width": 1920, "height": 1080}); k, v = c.cookie.split("=", 1); cx.add_cookies([{"name": k, "value": v, "url": URL}]); pg = cx.new_page()
        pg.goto(f"{URL}/view#k=desktop&t={d['id']}"); pg.wait_for_function("window.__stats&&__stats.w", timeout=40000); time.sleep(6)
        ap = next(q for n, q in e.p if n == "agent").pid
        def cpu(): f = open(f"/proc/{ap}/stat").read().split(); return (int(f[13]) + int(f[14])) / os.sysconf("SC_CLK_TCK")
        def measure(name, sec, act=None):
            pg.evaluate("()=>{window.__a=[];clearInterval(window.__i);window.__i=setInterval(()=>__a.push({...__stats}),1000)}"); c0, t0 = cpu(), time.time(); end = t0 + sec
            while time.time() < end: act() if act else time.sleep(.2)
            a = pg.evaluate("__a")[1:]; n = len(a) or 1
            print(f"{name:<14}{sum(x['rx'] for x in a)*8/1000/n:8.1f} kbps {sum(x['nf'] for x in a)/n:5.1f} 帧/秒  往返 {sum(x['ping'] for x in a)/n:5.0f} ms  受控端 CPU {(cpu()-c0)/(time.time()-t0)*100:4.0f}%（单核=100%）", flush=True)
        print("编码", pg.evaluate("__stats.codec"), "线路", pg.evaluate("__or.S.path"), "网络", f"每段单程 {net[0]} ms，限速 {net[1]} kbps（操作者与受控端各一段）" if net else "本机")
        measure("静止", 8)
        rp.evaluate("type()"); time.sleep(1); pg.mouse.click(400, 330)
        measure("打字", 10, lambda: (pg.keyboard.press("abcdefgh ijklm"[int(time.time() * 6) % 14].replace(" ", "Space")), time.sleep(.12)))
        lat = pg.evaluate("""async()=>{const g=document.getElementById('cv').getContext('2d',{willReadFrequently:true}),r=[];for(let i=0;i<12;i++){const snap=()=>{const d=g.getImageData(80,150,1000,340).data;let h=0;for(let j=0;j<d.length;j+=4)h=(h*31+d[j])|0;return h};const a=snap(),t=performance.now();__or.send({t:'key',c:'KeyX',d:true});__or.send({t:'key',c:'KeyX',d:false});while(snap()===a&&performance.now()-t<3000)await new Promise(z=>setTimeout(z,2));r.push(performance.now()-t);await new Promise(z=>setTimeout(z,350))}return r.sort((a,b)=>a-b)}""")
        print(f"按键→画面变化  中位 {lat[6]:.0f} ms  最大 {lat[-1]:.0f} ms")
        rp.evaluate("scroll2()"); time.sleep(1); measure("网页滚动", 10)
        rp.evaluate("video()"); time.sleep(1); measure("半屏视频", 10)
        rp.evaluate("stop()"); time.sleep(2.5); pg.screenshot(path="/tmp/bench.png")
        rp.evaluate("stop();let y=0;window.__sw=setInterval(()=>window.scrollTo(0,(y^=1)*4500),1500)"); pg.evaluate("__or.send({t:'stat',on:true})"); time.sleep(7); measure("两个画面来回切", 9); print("复用次数", pg.evaluate("__or.stat.reuse")); rp.evaluate("clearInterval(__sw)"); time.sleep(3)
        if "PULSE_SERVER" in e.env:
            pg.mouse.click(400, 700); f = e.tmp / "s.raw"; f.write_bytes(os.urandom(1 << 20).translate(bytes(i // 8 for i in range(256))) * 4); e.start("play", ["pacat", "--device=vs", "--format=s16le", "--rate=48000", "--channels=2", str(f)]); time.sleep(1.5); measure("静止画面 + 声音", 8)
        b.close(); rb.close()
finally:
    e.close()
