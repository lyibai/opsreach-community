// 会话用的声音与压缩：远程声音播放（Opus 或 PCM）、喊话采集、消息解压
const Zip = {
  ok: (() => { try { new DecompressionStream('deflate-raw'); return true; } catch { return false; } })(),
  run: async (b, s) => new Uint8Array(await new Response(new Blob([b]).stream().pipeThrough(s)).arrayBuffer()),
  open: b => Zip.run(b.subarray(1), new DecompressionStream('deflate-raw')),
  async pack(b) { const z = await Zip.run(b, new CompressionStream('deflate-raw')), o = new Uint8Array(z.length + 1); o[0] = 6; o.set(z, 1); return o; }
};
class Sound {
  constructor() { this.vol = 1; this.next = 0; this.got = 0; this.lag = .06; }
  static async codec() { try { if ('AudioDecoder' in window && (await AudioDecoder.isConfigSupported({ codec: 'opus', sampleRate: 48000, numberOfChannels: 2 })).supported) return 'opus'; } catch { } return 'pcm'; }
  start() {
    if (this.cx) return; const C = window.AudioContext || window.webkitAudioContext; if (!C) return;
    this.cx = new C({ sampleRate: 48000, latencyHint: 'interactive' }); this.g = this.cx.createGain(); this.g.gain.value = this.vol; this.g.connect(this.cx.destination);
    // 浏览器要求先有一次点击或按键才放声音
    this.wake = () => { if (this.cx && this.cx.state === 'suspended') this.cx.resume().then(() => this.onstate && this.onstate()).catch(() => { }); }; for (const e of ['pointerdown', 'keydown']) addEventListener(e, this.wake, true); this.wake();
  }
  get blocked() { return !!this.cx && this.cx.state === 'suspended'; }
  volume(v) { this.vol = v; if (this.g) this.g.gain.value = v; }
  stop() { if (!this.cx) return; for (const e of ['pointerdown', 'keydown']) removeEventListener(e, this.wake, true); try { this.d && this.d.state !== 'closed' && this.d.close(); } catch { } this.d = null; this.cx.close().catch(() => { }); this.cx = null; this.next = 0; }
  feed(b) {
    if (!this.cx || this.cx.state !== 'running' || b.length < 3) return; this.got++;
    if (b[1] === 2) { const n = (b.length - 2) >> 1, v = new DataView(b.buffer, b.byteOffset + 2), a = this.cx.createBuffer(1, n, 24000), c = a.getChannelData(0); for (let i = 0; i < n; i++) c[i] = v.getInt16(i * 2, true) / 32768; this.play(a); return; }
    if (!this.d) { this.ts = 0; this.d = new AudioDecoder({ output: f => { if (this.cx) { const a = this.cx.createBuffer(f.numberOfChannels, f.numberOfFrames, f.sampleRate); for (let c = 0; c < f.numberOfChannels; c++) f.copyTo(a.getChannelData(c), { planeIndex: c, format: 'f32-planar' }); this.play(a); } f.close(); }, error: () => { this.d = null; } }); this.d.configure({ codec: 'opus', sampleRate: 48000, numberOfChannels: 2 }); }
    try { this.d.decode(new EncodedAudioChunk({ type: 'key', timestamp: this.ts, data: b.subarray(2) })); this.ts += 20000; } catch { this.d = null; }
  }
  play(a) { // 抖动缓冲：断过就多垫一点，积压太多就追上来，延迟不会越听越大
    const now = this.cx.currentTime; if (this.next < now + .005) { if (this.next && now - this.next < .5) this.lag = Math.min(.25, this.lag + .02); this.next = now + this.lag; } else if (this.next > now + this.lag + .3) return; else this.lag = Math.max(.05, this.lag - .00005);
    const s = this.cx.createBufferSource(); s.buffer = a; s.connect(this.g); s.start(this.next); this.next += a.duration; this.peak = Math.max((this.peak || 0) * .9, Math.abs(a.getChannelData(0)[a.length >> 1]));
  }
}
class Mic { // 喊话：把操作者的麦克风送到远程电脑的扬声器
  async start(send) {
    this.st = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 } });
    const cx = this.cx = new AudioContext({ sampleRate: 48000 }), src = cx.createMediaStreamSource(this.st), sp = cx.createScriptProcessor(1024, 1, 1); let ts = 0;
    const cfg = { codec: 'opus', sampleRate: 48000, numberOfChannels: 1, bitrate: 32000, opus: { frameDuration: 20000 } }; let e = null;
    try { if ('AudioEncoder' in window && (await AudioEncoder.isConfigSupported(cfg)).supported) { e = this.e = new AudioEncoder({ output: c => { const b = new Uint8Array(c.byteLength + 2); b[0] = 3; b[1] = 1; c.copyTo(b.subarray(2)); send(b); }, error: () => { this.e = null; } }); e.configure(cfg); } } catch { e = null; }
    sp.onaudioprocess = v => { const f = v.inputBuffer.getChannelData(0); if (this.e) { this.e.encode(new AudioData({ format: 'f32-planar', sampleRate: 48000, numberOfFrames: f.length, numberOfChannels: 1, timestamp: ts, data: f.slice() })); ts += f.length / 48000 * 1e6; } else { const b = new Uint8Array(2 + (f.length >> 1) * 2), d = new DataView(b.buffer); b[0] = 3; b[1] = 2; for (let i = 0; i < f.length >> 1; i++) d.setInt16(2 + i * 2, Math.max(-1, Math.min(1, (f[i * 2] + f[i * 2 + 1]) / 2)) * 32767, true); send(b); } };
    src.connect(sp); sp.connect(cx.destination); return this;
  }
  stop() { this.st && this.st.getTracks().forEach(t => t.stop()); try { this.e && this.e.close(); } catch { } this.cx && this.cx.close().catch(() => { }); }
}
