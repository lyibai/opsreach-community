/* 网页软件解码器：AV1 用 dav1d，VP9 用 libvpx，含 4:4:4。只在浏览器自己解不了时载入（回放录像、旁观）。
   输出 RGBA，颜色按受控端的编码设置：BT.709 全范围。 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <emscripten.h>
#include <dav1d/dav1d.h>
#include <vpx/vp8dx.h>
#include <vpx/vpx_decoder.h>

static Dav1dContext *av;
static vpx_codec_ctx_t vp;
static int vp_on, kind, W, H, cap_in, cap_out;
static uint8_t *in, *out;
static Dav1dPicture pic;
static vpx_image_t *img;

static void nofree(const uint8_t *b, void *u) {}

/* k: 1=AV1 2=VP9。每次换画面规格都重建，返回 0 为成功 */
EMSCRIPTEN_KEEPALIVE int sd_open(int k) {
  if (av) { if (pic.data[0]) dav1d_picture_unref(&pic); dav1d_close(&av); av = 0; }
  if (vp_on) { vpx_codec_destroy(&vp); vp_on = 0; }
  memset(&pic, 0, sizeof pic); img = 0; kind = k;
  if (k == 1) {
    Dav1dSettings s; dav1d_default_settings(&s);
    s.n_threads = 1; s.max_frame_delay = 1; s.frame_size_limit = 16384 * 8192;
    return dav1d_open(&av, &s);
  }
  if (vpx_codec_dec_init(&vp, vpx_codec_vp9_dx(), 0, 0)) return -1;
  vp_on = 1;
  return 0;
}

EMSCRIPTEN_KEEPALIVE uint8_t *sd_in(int n) {
  if (n > cap_in) { free(in); in = malloc(n); cap_in = in ? n : 0; }
  return in;
}

/* 1=有新画面 0=没有 -1=出错 */
EMSCRIPTEN_KEEPALIVE int sd_decode(int n) {
  int got = 0;
  if (kind == 1) {
    Dav1dData d; dav1d_data_wrap(&d, in, n, nofree, 0);
    while (d.sz) {
      int r = dav1d_send_data(av, &d);
      if (r < 0 && r != DAV1D_ERR(EAGAIN)) { dav1d_data_unref(&d); return -1; }
      Dav1dPicture p; memset(&p, 0, sizeof p);
      int g = dav1d_get_picture(av, &p);
      if (g < 0 && g != DAV1D_ERR(EAGAIN)) { if (d.sz) dav1d_data_unref(&d); return -1; }
      if (g < 0 && r < 0) { dav1d_data_unref(&d); return -1; }
      if (g < 0) continue;
      if (pic.data[0]) dav1d_picture_unref(&pic);
      pic = p; got = 1;
    }
    if (got) { W = pic.p.w; H = pic.p.h; }
    return got;
  }
  if (!vp_on || vpx_codec_decode(&vp, in, n, 0, 0)) return -1;
  vpx_codec_iter_t it = 0; vpx_image_t *i;
  while ((i = vpx_codec_get_frame(&vp, &it))) { img = i; W = i->d_w; H = i->d_h; got = 1; }
  return got;
}

EMSCRIPTEN_KEEPALIVE int sd_w(void) { return W; }
EMSCRIPTEN_KEEPALIVE int sd_h(void) { return H; }

static inline uint8_t clip(int v) { return v < 0 ? 0 : v > 255 ? 255 : v; }

/* 把最后一帧转成 RGBA */
EMSCRIPTEN_KEEPALIVE uint8_t *sd_rgba(void) {
  const uint8_t *p[3]; int s[3], sx, sy;
  if (kind == 1) {
    if (!pic.data[0] || pic.p.bpc != 8 || pic.p.layout == DAV1D_PIXEL_LAYOUT_I400) return 0;
    for (int i = 0; i < 3; i++) p[i] = pic.data[i];
    s[0] = pic.stride[0]; s[1] = s[2] = pic.stride[1];
    sx = pic.p.layout != DAV1D_PIXEL_LAYOUT_I444; sy = pic.p.layout == DAV1D_PIXEL_LAYOUT_I420;
  } else {
    if (!img || img->bit_depth != 8) return 0;
    for (int i = 0; i < 3; i++) p[i] = img->planes[i], s[i] = img->stride[i];
    sx = img->x_chroma_shift; sy = img->y_chroma_shift;
  }
  int n = W * H * 4;
  if (n > cap_out) { free(out); out = malloc(n); cap_out = out ? n : 0; }
  if (!out) return 0;
  for (int y = 0; y < H; y++) {
    const uint8_t *Y = p[0] + (long)y * s[0], *U = p[1] + (long)(y >> sy) * s[1], *V = p[2] + (long)(y >> sy) * s[2];
    uint8_t *o = out + (long)y * W * 4;
    for (int x = 0; x < W; x++, o += 4) {
      int c = (Y[x] << 16) + 32768, u = U[x >> sx] - 128, v = V[x >> sx] - 128;
      o[0] = clip((c + 103206 * v) >> 16);
      o[1] = clip((c - 12276 * u - 30679 * v) >> 16);
      o[2] = clip((c + 121609 * u) >> 16);
      o[3] = 255;
    }
  }
  return out;
}
