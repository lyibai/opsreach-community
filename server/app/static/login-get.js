/* 发给对方的下载页：没有登录，只负责把合适的程序交到对方手里。注册码在网址 # 后面，不会发到服务器 */
(async () => {
const $ = i => document.getElementById(i), h = (t, c = '', x = '') => { const n = document.createElement(t); n.className = c; n.textContent = x; return n; }, B = $('b');
const en = document.documentElement.lang === 'en'; $('lang').textContent = en ? '中文' : 'English'; $('lang').lang = en ? 'zh-CN' : 'en'; $('lang').onclick = () => { document.cookie = `or_lang=${en ? 'zh' : 'en'};path=/;max-age=31536000;samesite=lax${location.protocol === 'https:' ? ';secure' : ''}`; location.reload(); };
const code = (location.hash.slice(1).toUpperCase().match(/^([A-Z2-9]{5}-){3}[A-Z2-9]{5}$/) || [''])[0], UA = navigator.userAgent, phone = /iPhone|iPad|Android/.test(UA) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1), os = phone ? '' : /Windows/.test(UA) ? 'windows' : /Linux|X11/.test(UA) ? 'linux' : '';
let I; try { I = await (await fetch('/api/agent/get')).json(); } catch { $('t').textContent = '网络不通，请刷新重试'; return; }
const steps = l => { const o = h('ol'); l.forEach(x => o.append(h('li', '', x))); B.append(o); }, copy = async (t, b) => { try { await navigator.clipboard.writeText(t); const o = b.textContent; b.textContent = '已复制'; setTimeout(() => b.textContent = o, 1500); } catch { } };
const cmd = c => { const d = h('div', 'cmd'), k = h('button', '', '复制'); k.onclick = () => copy(c, k); d.append(h('code', '', c), k); B.append(d); };
const lead = (t, p) => { $('t').textContent = t; $('lead').textContent = p; };
if (!code && !I.help) return lead('链接已失效', '请向管理员要一个新的链接。');
code ? lead('安装远程受控端', '安装后，管理员可以随时远程维护这台电脑。只在公司或你信任的人发来链接时安装。') : lead('远程协助', '不用安装，关掉窗口就结束。对方每次连接都要你点「允许」。');
if (!os) { const k = h('button', 'pri', '复制网址'); k.onclick = () => copy(location.href, k); B.append(h('p', 'hint', phone ? '请在需要被远程的电脑上打开这个网址，手机和平板不能作为被控端。' : '目前支持 Windows 和 Linux 电脑，还不支持 macOS。'), k); return; }
const u = location, f = I.files[os]; if (!f) return B.append(h('p', 'hint', '服务器上还没有这个系统的程序，请联系管理员。'));
if (os === 'windows') {
  const name = (code ? 'OpsReach-Setup-' : 'OpsReach-Help-') + u.hostname + (u.port ? '_' + u.port : '') + (code ? '-' + code : '') + '.exe', b = h('button', 'pri', code ? '下载安装程序' : '下载并开始'), t0 = b.textContent;
  b.onclick = async () => { b.disabled = true; try { const r = await fetch('/api/agent/download/windows'); if (!r.ok) throw 0; const rd = r.body.getReader(), P = []; let n = 0; for (; ;) { const { done, value } = await rd.read(); if (done) break; P.push(value); n += value.length; b.textContent = Math.floor(n / f.size * 100) + '%'; } const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob(P)); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 6e4); b.textContent = '已下载，请打开它'; setTimeout(() => b.textContent = t0, 6000); } catch { b.textContent = '下载失败，点击重试'; } b.disabled = false; };
  B.append(b); steps(code ? ['打开下载好的程序', '系统询问是否允许更改时，点「是」', '看到「安装完成」就可以了，右下角会出现图标'] : ['打开下载好的程序', '把窗口里的 9 位协助码告诉对方', '对方连接时，点「是」允许']);
  B.append(h('p', 'hint', '如果系统提示「已保护你的电脑」，点「更多信息」，再点「仍要运行」。'));
} else {
  if (code) { cmd(`curl -fsSL ${u.origin}/i/linux | sudo OR_CODE='${code}' sh`); steps(['打开终端，粘贴上面的命令执行', '输入本机密码，等待安装完成']); }
  else { cmd(`curl -fL ${u.origin}/api/agent/download/linux -o /tmp/opsreach-help && chmod +x /tmp/opsreach-help && /tmp/opsreach-help help --server ${u.origin}`); steps(['打开终端，粘贴上面的命令执行', '把显示的 9 位协助码告诉对方', '对方连接时，点「是」允许']); }
}
const s = h('p', 'sha', 'SHA-256 ' + f.sha256); B.append(s);
})();
