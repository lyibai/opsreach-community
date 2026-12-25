/* 手机、平板上的操作方式：手势、缩放与摆放、悬浮按钮、底部面板、键盘条、剪贴板与系统分享。
   两种触控方式：触控板（手指推光标，适合手机）和直接触控（点哪就是哪，适合平板）。 */
const IOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const MIME = { jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', heic: 'image/heic', svg: 'image/svg+xml', mp4: 'video/mp4', mov: 'video/quicktime', mp3: 'audio/mpeg', m4a: 'audio/mp4', wav: 'audio/wav', pdf: 'application/pdf', txt: 'text/plain', log: 'text/plain', csv: 'text/csv', html: 'text/html', json: 'application/json', zip: 'application/zip', doc: 'application/msword', xls: 'application/vnd.ms-excel', ppt: 'application/vnd.ms-powerpoint', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation' };
const mimeOf = n => MIME[n.split('.').pop().toLowerCase()] || 'application/octet-stream';
/* 存到本机：iPhone、iPad 走系统分享面板（存到「文件」「照片」、隔空投送、发给其他 App），其他系统直接下载 */
const canShare = (() => { try { return IOS && !!navigator.canShare?.({ files: [new File(['x'], 'x.txt', { type: 'text/plain' })] }); } catch { return false; } })();
function saveBlob(b, name) { const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = name; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 6e4); }
async function shareFiles(list) { // list: [{name, blob}]，必须在点击里调用
  const fs = list.map(x => new File([x.blob], x.name, { type: mimeOf(x.name) }));
  if (canShare && navigator.canShare({ files: fs })) { try { await navigator.share({ files: fs }); return true; } catch (e) { if (e.name === 'AbortError') return false; } }
  fs.forEach(f => saveBlob(f, f.name)); return true;
}

function Touch(C) {
  const { el, ic, toast } = OR, { cv, stage, send, pref, keep } = C, $ = i => document.getElementById(i), vv = window.visualViewport;
  document.body.classList.add('touch'); let vc = null; let mode = pref('tmode', Math.min(innerWidth, innerHeight) >= 700 ? 'direct' : 'pad'), Z = { s: 1, x: 0, y: 0, p: pref('fit', 'fit') }, kb = 0, H0 = 0, W0 = 0, was = 0;
  const probe = el('<div class="sa"></div>'); document.body.append(probe);
  const area = () => { const p = getComputedStyle(probe), l = parseFloat(p.paddingLeft) || 0, r = parseFloat(p.paddingRight) || 0, top = vv ? vv.offsetTop : 0, IH = stage.clientHeight, k = $('keys').hidden ? 0 : $('keys').offsetHeight; kb = vv ? Math.max(0, Math.round(IH - vv.height - vv.offsetTop)) : 0; if (kb < 60) kb = 0; const sd = $('side'), low = !sd.hidden && innerWidth <= 700 && innerWidth < IH ? IH - kb - sd.offsetTop : 0; /* 竖屏打开文件面板时，画面让到面板上方，边看边操作 */ const typing = document.activeElement === C.ime; if (!typing || IH > H0 || innerWidth !== W0) { H0 = IH; W0 = innerWidth; } return { l, t: top, w: innerWidth - l - r, h: IH - kb - top - Math.max(k, low), full: (typing ? H0 : IH) - Math.max(low, 0) }; };

  /* ---- 摆放：缩放后仍铺满可见区域。键盘弹出时画面大小不变，只上移到能看见输入位置 ---- */
  function place() {
    const i = C.info; const A = area(); document.body.style.setProperty('--kb', kb + 'px'); if (scrollY) scrollTo(0, 0); if (!i.w) { C.resized(); return; }
    const s0 = Math.min(A.w / i.w, A.full / i.h), top = Math.max(4, 3 / s0); if (Z.p === 'fit') Z.s = 1; else if (Z.p === 'fill') Z.s = Math.max(A.w / i.w, A.full / i.h) / s0; else if (Z.p === 'one') Z.s = Math.max(1, (1 / devicePixelRatio > s0 ? 1 / devicePixelRatio : 1) / s0); /* 高分屏上 1 倍会比完整显示还小，改用整数倍 */
    Z.s = Math.max(1, Math.min(top, Z.s)); const s = C.scale = s0 * Z.s, w = i.w * s, h = i.h * s;
    const hide = A.full - A.h; if (hide > was + 40 && h > A.h && vc) { const y = Z.y + vc.y * s, m = Math.min(90, A.h / 3); if (y > A.t + A.h - m) Z.y -= y - A.t - A.h + m; } was = hide;
    Z.x = w <= A.w + .5 ? A.l + (A.w - w) / 2 : Math.min(A.l, Math.max(A.l + A.w - w, Z.x)); Z.y = h <= A.h + .5 ? A.t + (A.h - h) / 2 : Math.min(A.t, Math.max(A.t + A.h - h, Z.y));
    cv.style.width = w + 'px'; cv.style.height = h + 'px'; cv.style.transform = `translate(${Z.x}px,${Z.y}px)`; C.overlay(); C.resized();
  }
  const zoomed = () => { const A = area(), i = C.info; return i.w * C.scale > A.w + 1 || i.h * C.scale > A.h + 1; };
  const zoomAt = (s, mx, my, px, py) => { const b = C.scale, rx = (px - Z.x) / b, ry = (py - Z.y) / b, k = s / Z.s; Z.p = ''; Z.s = s; Z.x = mx - rx * b * k; Z.y = my - ry * b * k; place(); };
  const follow = () => { if (!zoomed()) return; const A = area(), m = Math.min(70, A.h / 4), x = Z.x + vc.x * C.scale, y = Z.y + vc.y * C.scale, x0 = Z.x, y0 = Z.y; if (x < A.l + m) Z.x += A.l + m - x; if (x > A.l + A.w - m) Z.x -= x - A.l - A.w + m; if (y < A.t + m) Z.y += A.t + m - y; if (y > A.t + A.h - m) Z.y -= y - A.t - A.h + m; if (Z.x !== x0 || Z.y !== y0) place(); };
  vv?.addEventListener('resize', place); vv?.addEventListener('scroll', place); addEventListener('resize', place); addEventListener('orientationchange', () => setTimeout(place, 250));
  new MutationObserver(place).observe($('side'), { attributes: true, attributeFilter: ['hidden'] });
  for (const e of ['gesturestart', 'gesturechange']) document.addEventListener(e, x => x.preventDefault()); /* Safari 的整页缩放 */

  /* ---- 手势 ---- */
  const T = new Map(), ring = el('<div id="ring" hidden></div>'); stage.append(ring); let st = null, last = null, fling = 0, lp = 0;
  const clampv = p => ({ x: Math.max(0, Math.min(C.info.w - 1, p.x)), y: Math.max(0, Math.min(C.info.h - 1, p.y)) }), at = (x, y) => clampv({ x: (x - Z.x) / C.scale, y: (y - Z.y) / C.scale }), rv = () => ({ x: Math.round(vc.x), y: Math.round(vc.y) });
  const mid = () => { const [a, b] = [...T.values()]; return { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, d: Math.hypot(a.x - b.x, a.y - b.y) || 1 }; };
  const show = (x, y, c = '') => { ring.className = c; ring.hidden = true; void ring.offsetWidth; ring.style.left = x + 'px'; ring.style.top = y + 'px'; ring.hidden = false; }, setv = p => { vc = p; C.vc = p; C.overlay(); };
  const btn = (b, d) => { C.flush(); send({ t: 'mb', b, d, ...rv() }); }, click = b => { btn(b, true); btn(b, false); };
  const wheel = (dx, dy) => { const k = pref('natural', true) ? 1.6 : -1.6; C.wheel(dx * k, dy * k); }, stop = () => { cancelAnimationFrame(fling); fling = 0; };
  const glide = (vx, vy, f) => { stop(); const step = () => { vx *= .94; vy *= .94; if (Math.hypot(vx, vy) < .4) return; f(vx, vy); fling = requestAnimationFrame(step); }; if (Math.hypot(vx, vy) > 3) step(); };
  const pan = (dx, dy) => { Z.p = ''; Z.x += dx; Z.y += dy; place(); };
  stage.addEventListener('touchstart', e => { if (C.kind === 'desktop' && C.live) e.preventDefault(); }, { passive: false }); /* 保住软键盘，也不触发 Safari 边缘返回 */
  stage.addEventListener('pointerdown', e => {
    if (e.pointerType !== 'touch' || !C.live || C.kind !== 'desktop') return; e.preventDefault(); stop(); C.closePanels(); T.set(e.pointerId, { x: e.clientX, y: e.clientY }); if (!vc) setv(clampv({ x: C.rpos.x || C.info.w / 2, y: C.rpos.y || C.info.h / 2 }));
    if (T.size === 1) {
      st = { t: Date.now(), m: 0, n: 1, x: e.clientX, y: e.clientY, vx: 0, vy: 0 }; clearTimeout(lp);
      if (mode === 'pad' && last && Date.now() - last.t < 300 && C.can()) { st.drag = true; btn(0, true); }
      else lp = setTimeout(() => { const q = [...T.values()][0]; if (!st || T.size !== 1 || !C.can() || Math.hypot(q.x - st.x, q.y - st.y) > 9 || st.act === 'pan' || st.act === 'scroll') return; st.hold = true; st.m0 = st.m; if (mode === 'pad') show(st.x, st.y, 'hold'); else { setv(at(st.x, st.y)); C.move(rv()); show(st.x, st.y, 'hold'); } }, 420);
    } else if (st) { clearTimeout(lp); st.n = Math.max(st.n, T.size); if (T.size === 2) { st.p = mid(); st.q = st.p; st.act = ''; st.z = Z.s; } }
  });
  stage.addEventListener('pointermove', e => {
    const p = T.get(e.pointerId); if (!p || !st) return; const dx = e.clientX - p.x, dy = e.clientY - p.y; p.x = e.clientX; p.y = e.clientY; st.m += Math.hypot(dx, dy); st.vx = st.vx * .6 + dx * .4; st.vy = st.vy * .6 + dy * .4; st.mt = Date.now();
    if (T.size === 1 && st.n === 1) {
      if (st.hold && !st.drag ? st.m - st.m0 < 12 : st.m < 6 && !st.act) return;
      if (mode === 'pad') { if (st.hold && !st.drag) { st.drag = true; btn(0, true); ring.hidden = true; } st.act = 'move'; const k = pref('pspeed', 1) * (1 + Math.min(1.8, Math.hypot(dx, dy) / 12)) / Math.max(C.scale, .22); setv(clampv({ x: vc.x + dx * k, y: vc.y + dy * k })); follow(); if (C.can()) C.move(rv()); return; }
      if (st.hold) { if (!st.drag) { st.drag = true; btn(0, true); ring.className = 'drag'; } ring.style.left = p.x + 'px'; ring.style.top = p.y + 'px'; setv(at(p.x, p.y)); C.move(rv()); return; }
      if (!st.act) { st.act = zoomed() ? 'pan' : 'scroll'; if (st.act === 'scroll' && C.can()) { setv(at(st.x, st.y)); C.move(rv()); } } if (st.act === 'pan') pan(dx, dy); else if (C.can()) wheel(dx, dy); return;
    }
    if (T.size === 2 && !st.drag) {
      const m = mid(), dd = Math.abs(m.d - st.p.d), mv = Math.hypot(m.x - st.p.x, m.y - st.p.y); if (!st.act && (dd > 16 || mv > 12)) { st.act = dd > mv * .8 ? 'zoom' : 'scroll'; if (st.act === 'scroll' && mode === 'direct' && C.can()) { setv(at(st.p.x, st.p.y)); C.move(rv()); } }
      if (st.act === 'zoom') zoomAt(Math.max(.9, st.z * m.d / st.p.d), m.x, m.y, st.q.x, st.q.y); else if (st.act === 'scroll') { if (C.can()) wheel(m.x - st.q.x, m.y - st.q.y); else pan(m.x - st.q.x, m.y - st.q.y); } st.q = m;
    }
  });
  const up = e => {
    if (!T.delete(e.pointerId) || !st) return; clearTimeout(lp); if (T.size) return; const s = st, quick = s.n > 1 ? !s.act && Date.now() - s.t < 700 : s.m < 12 && Date.now() - s.t < 380 /* 两三根手指很难同时落下、同时抬起，放宽一些 */, off = e.type === 'pointercancel'; st = null; ring.hidden = true;
    if (s.drag) { btn(0, false); last = null; return; } if (off) return;
    if (s.act === 'zoom') { if (Z.s < 1.06) { Z.p = 'fit'; place(); } if (mode === 'pad') setv(clampv(vc)); return; }
    if ((s.act === 'scroll' || s.act === 'pan') && Date.now() - s.mt < 60) { glide(s.vx, s.vy, s.act === 'pan' ? pan : (x, y) => C.can() && wheel(x, y)); return; }
    if (s.hold && C.can()) { click(2); return; }
    if (!quick) return; if (s.n >= 3) { keys($('keys').hidden); return; } if (!C.can()) return;
    if (mode === 'direct') { const near = last && s.n === 1 && Date.now() - last.t < 380 && Math.hypot(s.x - last.x, s.y - last.y) < 26; if (!near) setv(at(s.n === 2 ? s.p.x : s.x, s.n === 2 ? s.p.y : s.y)); show(s.n === 2 ? s.p.x : s.x, s.n === 2 ? s.p.y : s.y, 'tap'); setTimeout(() => ring.className === 'tap' && (ring.hidden = true), 320); }
    const rb = s.n === 2 || arm; armed(false); click(rb ? 2 : 0); last = s.n === 1 ? { t: Date.now(), x: s.x, y: s.y } : null;
  };
  stage.addEventListener('pointerup', up); stage.addEventListener('pointercancel', up);
  /* iPad 接鼠标、触控板或 Apple Pencil：本地光标跟着走 */
  cv.addEventListener('pointermove', e => { if (e.pointerType !== 'touch' && C.info.w) setv(at(e.clientX, e.clientY)); });

  /* ---- 键盘条：桌面发按键，终端发控制字符 ---- */
  const K = [['Esc', 'Escape', '\x1b'], ['Tab', 'Tab', '\t'], ['Ctrl', '*ControlLeft'], ['Alt', '*AltLeft'], ['Shift', '*ShiftLeft', null], ['Win', '*MetaLeft', null], ['←', 'ArrowLeft', '\x1b[D'], ['↑', 'ArrowUp', '\x1b[A'], ['↓', 'ArrowDown', '\x1b[B'], ['→', 'ArrowRight', '\x1b[C'], ['复制', 'ControlLeft+KeyC', null], ['粘贴', 'paste', 'paste'], ['全选', 'ControlLeft+KeyA', null], ['撤销', 'ControlLeft+KeyZ', null], ['Del', 'Delete', '\x1b[3~'], ['|', '', '|'], ['/', '', '/'], ['-', '', '-'], ['~', '', '~'], ['Home', 'Home', '\x1b[H'], ['End', 'End', '\x1b[F'], ['PgUp', 'PageUp', '\x1b[5~'], ['PgDn', 'PageDown', '\x1b[6~'], ...[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].map(n => ['F' + n, 'F' + n, null])];
  function keys(on) {
    const k = $('keys'), term = C.kind !== 'desktop'; k.hidden = !on; if (!on) { C.ime.blur(); C.term?.blur(); place(); return; }
    if (!k.children.length) {
      const w = el('<div class="kr"></div>'); for (const [t, c, seq] of K) { if (term ? seq === null || (seq === undefined && t !== 'Ctrl') : !c) continue; const x = el(`<button type="button" ${c[0] === '*' ? 'aria-pressed="false"' : ''}>${t}</button>`); x.onclick = () => { if (c[0] === '*') { const y = x.getAttribute('aria-pressed') !== 'true'; C.sticky(c.slice(1), y); x.setAttribute('aria-pressed', y); } else if (c === 'paste') pasteLocal(); else if (term) C.input(seq); else if (c.includes('+')) C.combo(...c.split('+')); else C.press(c); }; w.append(x); }
      const h = el(`<button type="button" class="hd" aria-label="收起键盘">${ic('kbdx')}</button>`); h.onclick = () => keys(false); k.append(w, h); for (const n of ['mousedown', 'touchend']) k.addEventListener(n, e => { if (n === 'mousedown') e.preventDefault(); });
    }
    term ? C.term?.focus() : C.ime.focus({ preventScroll: true }); place();
  }
  C.ime.addEventListener('blur', () => setTimeout(() => { if (!$('keys').hidden && document.activeElement !== C.ime && C.kind === 'desktop' && document.hasFocus()) keys(false); }, 250));

  /* ---- 剪贴板：iOS 只允许在点击里读写 ---- */
  async function pasteLocal() {
    if (C.S.noclip) return toast('当前策略不允许使用剪贴板', 1);
    try {
      if (C.kind === 'desktop' && navigator.clipboard.read) { const its = await navigator.clipboard.read(), im = its.find(x => x.types.includes('image/png') && !x.types.includes('text/plain')); if (im) { send({ t: 'cimg', png: await C.png64(await im.getType('image/png')) }); setTimeout(() => C.combo('ControlLeft', 'KeyV'), 350); return; } const tx = its.find(x => x.types.includes('text/plain')); if (tx) return paste(await (await tx.getType('text/plain')).text()); return toast('剪贴板是空的'); }
      paste(await navigator.clipboard.readText());
    } catch { toast('没有读到剪贴板，请在系统弹出的提示里点「粘贴」', 1); }
  }
  const paste = t => { if (!t) return toast('剪贴板是空的'); if (C.kind !== 'desktop') return C.input(t.replace(/\r?\n/g, '\r')); send({ t: 'clip', s: t }); setTimeout(() => C.combo('ControlLeft', 'KeyV'), 250); };

  /* ---- 悬浮按钮：不挡画面，可拖到任意一侧 ---- */
  /* 右键按钮：触控板方式直接在光标处右击；直接触控方式先按它，再点目标 */
  let arm = false; const armed = v => { arm = v; fab?.querySelector('.r').setAttribute('aria-pressed', v); };
  let fab, dim; function dock() {
    if (!fab) {
      fab = el(`<div id="fab" role="toolbar" aria-label="会话工具"><button class="k" aria-label="键盘">${ic('kbd')}</button><button class="r" aria-label="鼠标右键" title="鼠标右键" aria-pressed="false">${ic('mr')}</button><button class="m" aria-label="打开面板"><i class="nd"></i>${ic('grid')}</button></div>`); document.body.append(fab);
      let P = pref('fab', { r: 1, y: .62 }), d = null; const put = () => { const h = stage.clientHeight - kb - fab.offsetHeight - 20; fab.style.top = 10 + Math.max(0, h) * P.y + 'px'; fab.classList.toggle('l', !P.r); }; put(); addEventListener('resize', put); vv?.addEventListener('resize', put);
      fab.addEventListener('pointerdown', e => { d = { x: e.clientX, y: e.clientY, t: fab.offsetTop, on: 0 }; wake(); }); addEventListener('pointermove', e => { if (!d) return; if (!d.on && Math.hypot(e.clientX - d.x, e.clientY - d.y) < 8) return; d.on = 1; const y = Math.max(10, Math.min(stage.clientHeight - kb - fab.offsetHeight - 10, d.t + e.clientY - d.y)); fab.style.transition = 'none'; fab.style.top = y + 'px'; fab.style.transform = `translateX(${e.clientX - d.x}px)`; });
      for (const n of ['pointerup', 'pointercancel']) addEventListener(n, e => { if (!d) return; if (d.on) { P = { r: e.clientX > innerWidth / 2 ? 1 : 0, y: Math.max(0, Math.min(1, (fab.offsetTop - 10) / Math.max(1, stage.clientHeight - kb - fab.offsetHeight - 20))) }; keep('fab', P); fab.style.transition = fab.style.transform = ''; put(); fab.addEventListener('click', x => { x.stopPropagation(); x.preventDefault(); }, { capture: true, once: true }); setTimeout(() => fab.dispatchEvent(new Event('click')), 60); } d = null; });
      fab.querySelector('.k').onclick = () => keys($('keys').hidden); fab.querySelector('.r').onclick = () => { if (mode !== 'pad') { armed(!arm); if (arm) toast('再点一下目标，就是右键'); return; } if (!vc) setv(clampv({ x: C.rpos.x || C.info.w / 2, y: C.rpos.y || C.info.h / 2 })); C.move(rv()); click(2); }; fab.querySelector('.m').onclick = e => C.pop(e.currentTarget, panel); fab.put = put;
    }
    fab.hidden = false; fab.querySelector('.k').hidden = !(C.can() || C.kind !== 'desktop'); fab.querySelector('.r').hidden = !(C.can() && C.kind === 'desktop'); fab.put(); wake(); if (!pref('guide', 0) && C.can()) { keep('guide', 1); setTimeout(guide, 600); }
  }
  const wake = () => { fab.classList.remove('dim'); clearTimeout(dim); dim = setTimeout(() => fab.classList.add('dim'), 3500); };
  function panel(p) {
    const S = C.S, d = C.kind === 'desktop', ok = C.can() || !d, g = el('<div class="tiles"></div>'), n = C.net();
    const h = el(`<header class="ph"><span class="nd ${n.c}"></span><div><b>${OR.esc(S.target)}</b><small>${OR.esc(n.t)}</small></div><button class="btn sm danger">${ic('off')}断开</button></header>`); h.lastChild.onclick = () => { C.closePanels(); C.quit(); }; p.append(h);
    const tile = (i, t, f, on) => { const x = el(`<button class="tile" ${on === undefined ? '' : `aria-pressed="${!!on}"`}>${ic(i)}<span>${t}</span></button>`); x.onclick = () => f(x); g.append(x); }, sub = (t, b) => () => { p.replaceChildren(); const k = el(`<header class="ph"><button class="icon" aria-label="返回">${ic('back')}</button><b>${t}</b></header>`); k.firstChild.onclick = () => { p.replaceChildren(); panel(p); }; p.append(k); b(p); }, go = f => () => { C.closePanels(); f(); };
    if (d && ok) p.append(C.group('触控方式', C.seg([['pad', '触控板'], ['direct', '直接触控']], mode, v => { mode = v; armed(false); keep('tmode', v); C.overlay(); toast(v === 'pad' ? '手指滑动推光标，点按是左键，长按是右键' : '点哪里就是哪里，长按是右键'); })));
    if (d && ok) { const q = el('<div class="kg"></div>'); for (const [t, k] of C.quickKeys()) { const b = el(`<button>${t}</button>`); b.onclick = go(() => C.combo(...k)); q.append(b); } p.append(q); }
    if (C.canFull && !OR.standalone) tile('full', C.isFull() ? '退出全屏' : '全屏', go(C.full)); if (ok) tile('kbd', '键盘', go(() => keys(true))); if (!S.nofiles && !C.watch) tile('file', '文件', go(() => C.side('file'))); if (ok && !S.noclip) tile('clip', '粘贴', go(pasteLocal));
    if (d) { if (ok) tile('cmd', '组合键', sub('组合键', C.popKeys)); if (!C.watch) tile('pc', '画面', sub('画面', C.popView)); if (!S.noaudio) tile('vol', '声音', sub('声音', C.popSound)); if (ok && !C.watch) tile('send', '发送文字', go(C.sendText)); if (!C.watch) tile('ai', 'AI 副驾', go(() => C.side('ai'))); if (!C.watch) if (ok && !C.watch && C.can2('chat')) { tile('chat', C.unread ? `聊天（${C.unread}）` : '聊天', go(() => C.side('chat'))); tile('pen', '标注', go(() => C.pen())); } if (!C.watch) tile('more', '更多', sub('更多', C.popMore)); }
    tile('net', '连接状态', go(C.stats)); if (d) tile('hand', '手势', sub('手势', b => { b.append(C.group('光标速度（触控板方式）', C.seg([[.6, '慢'], [1, '中'], [1.6, '快']], pref('pspeed', 1), v => keep('pspeed', v))), C.group('滚动方向', C.seg([[true, '跟随手指'], [false, '相反']], pref('natural', true), v => keep('natural', v)))); const x = el('<button class="btn full">查看手势说明</button>'); x.onclick = go(guide); b.append(x); })); p.append(g);
  }
  function guide() {
    const R = mode === 'pad' ? [['单指滑动', '移动光标'], ['点按 / 连点两下', '左键 / 双击'], ['长按松开、双指点按，或悬浮的右键按钮', '右键'], ['双指滑动', '滚动'], ['长按再拖，或连点后拖', '拖动、框选'], ['双指张合', '放大画面'], ['三指点按', '打开或收起键盘']] : [['点按 / 连点两下', '左键 / 双击'], ['长按松开、双指点按，或悬浮的右键按钮', '右键'], ['长按再拖', '拖动、框选'], ['单指滑动', '滚动；放大后是移动画面'], ['双指滑动', '滚动'], ['双指张合', '放大画面'], ['三指点按', '打开或收起键盘']];
    const b = el(`<div class="gd"><p class="muted">${mode === 'pad' ? '现在是「触控板」方式，像用笔记本的触控板。' : '现在是「直接触控」方式，点哪里就是哪里。'}可在悬浮按钮里切换。</p><dl>${R.map(([a, t]) => `<dt>${a}</dt><dd>${t}</dd>`).join('')}</dl><div class="acts"><button class="btn pri">知道了</button></div></div>`), M = OR.modal('手势', b); b.querySelector('.pri').onclick = M.close;
  }

  /* ---- 切到别的 App 再回来：系统会断开网络连接，回来立即重连；会话中保持亮屏 ---- */
  let lock, hid = 0; const wl = async () => { try { if (!document.hidden && C.live && !lock) { lock = await navigator.wakeLock?.request('screen'); lock?.addEventListener('release', () => { lock = null; }); } } catch { } };
  document.addEventListener('visibilitychange', () => { if (document.hidden) { hid = Date.now(); return; } wl(); if (hid && Date.now() - hid > 1500) C.revive(); hid = 0; });
  addEventListener('pageshow', e => { if (e.persisted) C.revive(); });
  return { place, keys, dock, wl, net: c => { if (fab) fab.querySelector('.nd').className = 'nd ' + c; }, gone: () => { if (fab) fab.hidden = true; keys(false); }, fit: v => { Z.p = v; place(); }, get fitv() { return Z.p; }, pasteLocal };
}
