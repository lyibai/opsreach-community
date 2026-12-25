// 画面解码：AV1/VP9（WebCodecs）与 JPEG 图块兜底；实时会话与录像回放共用
class Screen {
  constructor(canvas) { this.c = canvas; this.g = canvas.getContext('2d', { alpha: false, desynchronized: true }); this.w = this.h = 0; this.dec = null; this.ready = false; this.onframe = this.onerror = () => { }; this.jq = Promise.resolve(); this.gen = 0; }
  static async codecs() { // 按优先级返回本浏览器真正能解的编码
    const L = [['av1-444', 'av01.1.08M.08'], ['av1-420', 'av01.0.08M.08'], ['vp9-444', 'vp09.01.41.08.03'], ['vp9-420', 'vp09.00.41.08']], r = [];
    if ('VideoDecoder' in window) for (const [n, c] of L) try { if ((await VideoDecoder.isConfigSupported({ codec: c, codedWidth: 1920, codedHeight: 1080 })).supported) r.push(n); } catch { }
    r.push('jpeg'); return r;
  }
  /* 软件解码：浏览器解不了这种编码时用（iPad 回放电脑上录的 AV1、没装 AV1 扩展的 Edge 等） */
  static async can(m) { if (m.codec === 'jpeg') return true; try { return 'VideoDecoder' in window && (await VideoDecoder.isConfigSupported({ codec: m.codec, codedWidth: m.w, codedHeight: m.h })).supported; } catch { return false; } }
  async softly() { if (!this.sd) { await OR.load('/s/vendor/swdec.js'); this.sd = await SwDec({ locateFile: f => '/s/vendor/' + f }); } this.soft = true; } // 成功后 info() 起都走软件解码
  sw(d, key, seq) {
    if (!this.ready && !key) return false; const w = this.sd, r = (w.HEAPU8.set(d, w._sd_in(d.length)), w._sd_decode(d.length)); if (r < 0) { this.ready = false; this.onerror(new Error('soft')); return; } this.ready = true; if (!r) return; this.onframe(seq);
    if (!this.sp && !this.mute) this.sp = requestAnimationFrame(() => { this.sp = 0; if (this.soft && this.ready) this.paint(); }); // 一次刷新只画最后一帧
  }
  paint() { const w = this.sd, p = w._sd_rgba(), W = w._sd_w(), H = w._sd_h(); if (p) this.g.putImageData(new ImageData(new Uint8ClampedArray(w.HEAPU8.buffer, p, W * H * 4), W, H), 0, 0); }
  info(m) { // 新的画面规格：重建解码器
    this.gen++; this.w = m.w; this.h = m.h; this.codec = m.codec; this.ready = false;
    if (this.c.width !== m.w || this.c.height !== m.h) { this.c.width = m.w; this.c.height = m.h; }
    this.close();
    if (m.codec === 'jpeg') { this.ready = true; return; } if (this.soft) { if (this.sd._sd_open(m.codec.startsWith('av01') ? 1 : 2)) this.onerror(new Error('soft')); return; }
    const gen = this.gen;
    this.dec = new VideoDecoder({ output: f => { if (gen === this.gen) { if (!this.mute) this.g.drawImage(f, 0, 0, this.w, this.h); this.onframe(f.timestamp); } f.close(); }, error: e => { if (gen === this.gen) { this.dec = null; this.ready = false; this.onerror(e); } } });
    const cfg = { codec: m.codec, codedWidth: m.w, codedHeight: m.h, optimizeForLatency: true, hardwareAcceleration: 'no-preference' };
    if (m.codec.startsWith('vp09')) cfg.colorSpace = { fullRange: true, matrix: 'bt709', primaries: 'bt709', transfer: 'iec61966-2-1' };
    this.dec.configure(cfg);
  }
  video(b) { // b: 完整 VIDEO 消息
    const v = new DataView(b.buffer, b.byteOffset, b.byteLength), key = v.getUint8(1) & 1, seq = v.getUint32(2, true), d = b.subarray(11);
    if (this.codec === 'jpeg') { this.jpeg(d, seq); return; }
    if (this.soft) return this.sw(d, key, seq);
    if (!this.dec || (!this.ready && !key)) return false;
    this.ready = true;
    try { this.dec.decode(new EncodedVideoChunk({ type: key ? 'key' : 'delta', timestamp: seq, data: d })); } catch (e) { this.ready = false; this.onerror(e); }
  }
  jpeg(d, seq) { const v = new DataView(d.buffer, d.byteOffset, d.byteLength), t = []; for (let o = 0; o + 8 <= d.length;) { const n = v.getUint32(o + 4, true); t.push([v.getUint16(o, true), v.getUint16(o + 2, true), createImageBitmap(new Blob([d.subarray(o + 8, o + 8 + n)], { type: 'image/jpeg' }))]); o += 8 + n; } this.jq = this.jq.then(async () => { for (const [x, y, p] of t) try { const i = await p; this.g.drawImage(i, x, y); i.close(); } catch { } this.onframe(seq); }); }
  close() { if (this.dec && this.dec.state !== 'closed') try { this.dec.close(); } catch { } this.dec = null; }
  shot(max = 1568, q = .82) { const f = Math.min(1, max / Math.max(this.w, this.h)), c = document.createElement('canvas'); c.width = Math.round(this.w * f); c.height = Math.round(this.h * f); const g = c.getContext('2d'); g.imageSmoothingQuality = 'high'; g.drawImage(this.c, 0, 0, c.width, c.height); return { url: c.toDataURL('image/jpeg', q), w: c.width, h: c.height, f }; }
}
