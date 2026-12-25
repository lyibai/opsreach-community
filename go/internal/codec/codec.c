#include "codec.h"
#include <stdlib.h>
#include <string.h>
#include <aom/aom_encoder.h>
#include <aom/aomcx.h>
#include <vpx/vpx_encoder.h>
#include <vpx/vp8cx.h>
#if defined(__SSE2__)
#include <emmintrin.h>
#endif

struct or_enc {
  int codec, w, h, i444, bw, bh;
  int64_t pts;
  uint8_t *y, *u, *v; int ys, us;
  aom_codec_ctx_t a; aom_image_t ai; uint8_t *amap;
  vpx_codec_ctx_t v9; vpx_image_t vi;
};

/* BT.709 全范围，定点 16 位 */
static inline uint8_t cl(int x) { return x < 0 ? 0 : x > 255 ? 255 : (uint8_t)x; }
static void conv(struct or_enc *e, const uint8_t *src, int st, int x0, int y0, int x1, int y1) {
  for (int y = y0; y < y1; y++) {
    const uint8_t *s = src + (size_t)y * st + x0 * 4;
    uint8_t *Y = e->y + (size_t)y * e->ys;
    if (e->i444) {
      uint8_t *U = e->u + (size_t)y * e->us, *V = e->v + (size_t)y * e->us;
      for (int x = x0; x < x1; x++, s += 4) {
        int b = s[0], g = s[1], r = s[2];
        Y[x] = (uint8_t)((13933 * r + 46871 * g + 4732 * b + 32768) >> 16);
        U[x] = cl(((-7509 * r - 25259 * g + 32768 * b + 32768) >> 16) + 128);
        V[x] = cl(((32768 * r - 29763 * g - 3005 * b + 32768) >> 16) + 128);
      }
    } else {
      for (int x = x0; x < x1; x++, s += 4)
        Y[x] = (uint8_t)((13933 * s[2] + 46871 * s[1] + 4732 * s[0] + 32768) >> 16);
    }
  }
  if (!e->i444) {
    for (int y = y0 & ~1; y < y1; y += 2) {
      const uint8_t *s0 = src + (size_t)y * st;
      const uint8_t *s1 = y + 1 < e->h ? s0 + st : s0;
      uint8_t *U = e->u + (size_t)(y / 2) * e->us, *V = e->v + (size_t)(y / 2) * e->us;
      for (int x = x0 & ~1; x < x1; x += 2) {
        int n = x + 1 < e->w ? 4 : 0, i = x * 4;
        int b = s0[i] + s0[i + n] + s1[i] + s1[i + n];
        int g = s0[i + 1] + s0[i + n + 1] + s1[i + 1] + s1[i + n + 1];
        int r = s0[i + 2] + s0[i + n + 2] + s1[i + 2] + s1[i + n + 2];
        U[x / 2] = cl(((-7509 * r - 25259 * g + 32768 * b + 131072) >> 18) + 128);
        V[x / 2] = cl(((32768 * r - 29763 * g - 3005 * b + 131072) >> 18) + 128);
      }
    }
  }
}

void or_set_speed(or_enc *e, int s) {
  if (e->codec == OR_AV1) aom_codec_control(&e->a, AOME_SET_CPUUSED, s < 6 ? 6 : s > 11 ? 11 : s);
  else vpx_codec_control(&e->v9, VP8E_SET_CPUUSED, s < 5 ? 5 : s > 9 ? 9 : s);
}

or_enc *or_open(int codec, int w, int h, int i444, int threads, int speed) {
  or_enc *e = calloc(1, sizeof *e);
  if (!e) return NULL;
  e->codec = codec; e->w = w; e->h = h; e->i444 = i444;
  e->amap = malloc((size_t)((w + 15) / 16) * ((h + 15) / 16));
  e->bw = (w + 63) / 64; e->bh = (h + 63) / 64;
  int tiles = threads >= 4 ? 2 : threads >= 2 ? 1 : 0;
  if (codec == OR_AV1) {
    aom_codec_iface_t *f = aom_codec_av1_cx();
    aom_codec_enc_cfg_t c;
    if (aom_codec_enc_config_default(f, &c, AOM_USAGE_REALTIME)) goto bad;
    c.g_w = w; c.g_h = h; c.g_threads = threads; c.g_profile = i444 ? 1 : 0;
    c.g_timebase.num = 1; c.g_timebase.den = 1000; c.g_lag_in_frames = 0; c.g_pass = AOM_RC_ONE_PASS;
    c.rc_end_usage = AOM_CBR; c.rc_target_bitrate = 4000; c.rc_dropframe_thresh = 0;
    c.rc_min_quantizer = 0; c.rc_max_quantizer = 63; c.kf_mode = AOM_KF_DISABLED; c.g_error_resilient = 0;
    c.rc_buf_initial_sz = 600; c.rc_buf_optimal_sz = 600; c.rc_buf_sz = 1000;
    if (aom_codec_enc_init(&e->a, f, &c, 0)) goto bad;
    or_set_speed(e, speed);
    aom_codec_control(&e->a, AV1E_SET_TUNE_CONTENT, AOM_CONTENT_SCREEN);
    aom_codec_control(&e->a, AV1E_SET_ENABLE_PALETTE, 1);
    aom_codec_control(&e->a, AV1E_SET_AQ_MODE, 0);
    aom_codec_control(&e->a, AV1E_SET_DELTAQ_MODE, 0);
    aom_codec_control(&e->a, AV1E_SET_ROW_MT, 1);
    aom_codec_control(&e->a, AV1E_SET_TILE_COLUMNS, tiles);
    aom_codec_control(&e->a, AV1E_SET_ENABLE_OBMC, 0);
    aom_codec_control(&e->a, AV1E_SET_ENABLE_WARPED_MOTION, 0);
    aom_codec_control(&e->a, AV1E_SET_ENABLE_GLOBAL_MOTION, 0);
    aom_codec_control(&e->a, AV1E_SET_ENABLE_REF_FRAME_MVS, 0);
    aom_codec_control(&e->a, AV1E_SET_ENABLE_CFL_INTRA, 0);
    aom_codec_control(&e->a, AV1E_SET_ENABLE_TPL_MODEL, 0);
    aom_codec_control(&e->a, AV1E_SET_COEFF_COST_UPD_FREQ, 3);
    aom_codec_control(&e->a, AV1E_SET_MODE_COST_UPD_FREQ, 3);
    aom_codec_control(&e->a, AV1E_SET_MV_COST_UPD_FREQ, 3);
    aom_codec_control(&e->a, AV1E_SET_COLOR_RANGE, AOM_CR_FULL_RANGE);
    aom_codec_control(&e->a, AV1E_SET_COLOR_PRIMARIES, AOM_CICP_CP_BT_709);
    aom_codec_control(&e->a, AV1E_SET_TRANSFER_CHARACTERISTICS, AOM_CICP_TC_SRGB);
    aom_codec_control(&e->a, AV1E_SET_MATRIX_COEFFICIENTS, AOM_CICP_MC_BT_709);
    if (!aom_img_alloc(&e->ai, i444 ? AOM_IMG_FMT_I444 : AOM_IMG_FMT_I420, w, h, 32)) goto bad;
    e->ai.range = AOM_CR_FULL_RANGE; e->ai.mc = AOM_CICP_MC_BT_709;
    e->y = e->ai.planes[0]; e->u = e->ai.planes[1]; e->v = e->ai.planes[2]; e->ys = e->ai.stride[0]; e->us = e->ai.stride[1];
  } else {
    vpx_codec_iface_t *f = vpx_codec_vp9_cx();
    vpx_codec_enc_cfg_t c;
    if (vpx_codec_enc_config_default(f, &c, 0)) goto bad;
    c.g_w = w; c.g_h = h; c.g_threads = threads; c.g_profile = i444 ? 1 : 0;
    c.g_timebase.num = 1; c.g_timebase.den = 1000; c.g_lag_in_frames = 0; c.g_pass = VPX_RC_ONE_PASS;
    c.rc_end_usage = VPX_CBR; c.rc_target_bitrate = 4000; c.rc_dropframe_thresh = 0;
    c.rc_min_quantizer = 0; c.rc_max_quantizer = 63; c.kf_mode = VPX_KF_DISABLED; c.g_error_resilient = 0;
    if (vpx_codec_enc_init(&e->v9, f, &c, 0)) goto bad;
    or_set_speed(e, speed);
    vpx_codec_control(&e->v9, VP9E_SET_TUNE_CONTENT, VP9E_CONTENT_SCREEN);
    vpx_codec_control(&e->v9, VP9E_SET_AQ_MODE, 0);
    vpx_codec_control(&e->v9, VP9E_SET_ROW_MT, 1);
    vpx_codec_control(&e->v9, VP9E_SET_TILE_COLUMNS, tiles);
    vpx_codec_control(&e->v9, VP8E_SET_STATIC_THRESHOLD, 1);
    vpx_codec_control(&e->v9, VP9E_SET_COLOR_SPACE, VPX_CS_BT_709);
    vpx_codec_control(&e->v9, VP9E_SET_COLOR_RANGE, VPX_CR_FULL_RANGE);
    if (!vpx_img_alloc(&e->vi, i444 ? VPX_IMG_FMT_I444 : VPX_IMG_FMT_I420, w, h, 32)) goto bad;
    e->vi.cs = VPX_CS_BT_709; e->vi.range = VPX_CR_FULL_RANGE;
    e->y = e->vi.planes[0]; e->u = e->vi.planes[1]; e->v = e->vi.planes[2]; e->ys = e->vi.stride[0]; e->us = e->vi.stride[1];
  }
  return e;
bad:
  or_close(e);
  return NULL;
}

/* chg：源画面有变化、需要重新转换的块；dirty：需要编码的块（其余原样取自参考槽）。
   ref/dst：参考哪个槽、写进哪个槽（仅 AV1，共 8 个）。每个槽是一幅完整的历史画面，切回旧窗口时直接引用，几乎不花流量 */
int or_encode(or_enc *e, const uint8_t *bgra, int st, const uint8_t *chg, const uint8_t *dirty, int q, int key, int ref, int dst, const uint8_t **out, int *is_key) {
  if (key || e->pts == 0) dirty = chg = NULL;
  if (bgra) {
    if (!chg) conv(e, bgra, st, 0, 0, e->w, e->h);
    else for (int by = 0; by < e->bh; by++) for (int bx = 0; bx < e->bw; bx++) {
      if (!chg[by * e->bw + bx]) continue;
      int x1 = (bx + 1) * 64, y1 = (by + 1) * 64;
      conv(e, bgra, st, bx * 64, by * 64, x1 > e->w ? e->w : x1, y1 > e->h ? e->h : y1);
    }
  }
  e->pts += 33;
  *out = NULL; *is_key = 0;
  if (e->codec == OR_AV1) {
    aom_active_map_t m; m.rows = (e->h + 15) / 16; m.cols = (e->w + 15) / 16; m.active_map = NULL;
    if (dirty) {
      for (unsigned y = 0; y < m.rows; y++) for (unsigned x = 0; x < m.cols; x++) e->amap[y * m.cols + x] = dirty[(y / 4) * e->bw + x / 4];
      m.active_map = e->amap;
    }
    aom_codec_control(&e->a, AOME_SET_ACTIVEMAP, &m);
    aom_codec_control(&e->a, AV1E_SET_QUANTIZER_ONE_PASS, q);
    if (!key) {
      aom_svc_ref_frame_config_t rc; memset(&rc, 0, sizeof rc);
      for (int i = 0; i < 7; i++) rc.ref_idx[i] = ref;
      rc.reference[0] = 1; rc.ref_idx[6] = dst; rc.refresh[dst] = 1;
      aom_codec_control(&e->a, AV1E_SET_SVC_REF_FRAME_CONFIG, &rc);
    }
    if (aom_codec_encode(&e->a, &e->ai, e->pts, 33, key ? AOM_EFLAG_FORCE_KF : 0)) return -1;
    aom_codec_iter_t it = NULL; const aom_codec_cx_pkt_t *p;
    while ((p = aom_codec_get_cx_data(&e->a, &it)))
      if (p->kind == AOM_CODEC_CX_FRAME_PKT) { *out = p->data.frame.buf; *is_key = !!(p->data.frame.flags & AOM_FRAME_IS_KEY); return (int)p->data.frame.sz; }
  } else {
    vpx_active_map_t m; m.rows = (e->h + 15) / 16; m.cols = (e->w + 15) / 16; m.active_map = NULL;
    if (dirty) {
      for (unsigned y = 0; y < m.rows; y++) for (unsigned x = 0; x < m.cols; x++) e->amap[y * m.cols + x] = dirty[(y / 4) * e->bw + x / 4];
      m.active_map = e->amap;
    }
    vpx_codec_control(&e->v9, VP8E_SET_ACTIVEMAP, &m);
    vpx_codec_control(&e->v9, VP9E_SET_QUANTIZER_ONE_PASS, q);
    if (vpx_codec_encode(&e->v9, &e->vi, e->pts, 33, key ? VPX_EFLAG_FORCE_KF : 0, VPX_DL_REALTIME)) return -1;
    vpx_codec_iter_t it = NULL; const vpx_codec_cx_pkt_t *p;
    while ((p = vpx_codec_get_cx_data(&e->v9, &it)))
      if (p->kind == VPX_CODEC_CX_FRAME_PKT) { *out = p->data.frame.buf; *is_key = !!(p->data.frame.flags & VPX_FRAME_IS_KEY); return (int)p->data.frame.sz; }
  }
  return 0;
}

void or_close(or_enc *e) {
  if (!e) return;
  if (e->codec == OR_AV1) { if (e->a.iface) aom_codec_destroy(&e->a); if (e->y) aom_img_free(&e->ai); }
  else { if (e->v9.iface) vpx_codec_destroy(&e->v9); if (e->y) vpx_img_free(&e->vi); }
  free(e->amap); free(e);
}

int or_diff(const uint8_t *cur, int cs, uint8_t *prev, int ps, int w, int h, uint8_t *dirty) {
  int bw = (w + 63) / 64, bh = (h + 63) / 64, n = 0;
  memset(dirty, 0, (size_t)bw * bh);
  for (int y = 0; y < h; y++) {
    const uint8_t *a = cur + (size_t)y * cs; uint8_t *b = prev + (size_t)y * ps;
    if (!memcmp(a, b, (size_t)w * 4)) continue;
    uint8_t *d = dirty + (y / 64) * bw;
    for (int bx = 0; bx < bw; bx++) {
      int x = bx * 64, len = (x + 64 > w ? w - x : 64) * 4;
      if (memcmp(a + x * 4, b + x * 4, len)) { memcpy(b + x * 4, a + x * 4, len); if (!d[bx]) { d[bx] = 1; n++; } }
    }
  }
  return n;
}

/* 64x64 块的内容指纹，用来认出「这块画面以前出现过」 */
void or_hash(const uint8_t *p, int stride, int w, int h, const uint8_t *mask, uint64_t *out) {
  int bw = (w + 63) / 64, bh = (h + 63) / 64;
  for (int by = 0; by < bh; by++) for (int bx = 0; bx < bw; bx++) {
    if (mask && !mask[by * bw + bx]) continue;
    int x = bx * 64, y1 = (by + 1) * 64 > h ? h : (by + 1) * 64, n = (x + 64 > w ? w - x : 64) * 4;
    uint64_t a = 0x9E3779B97F4A7C15ull, b = 0xC2B2AE3D27D4EB4Full;
    for (int y = by * 64; y < y1; y++) {
      const uint8_t *s = p + (size_t)y * stride + x * 4; int i = 0;
      for (; i + 16 <= n; i += 16) { uint64_t u, v; memcpy(&u, s + i, 8); memcpy(&v, s + i + 8, 8); a = (a ^ u) * 0x9FB21C651E98DF25ull; a ^= a >> 32; b = (b ^ v) * 0xD6E8FEB86659FD93ull; b ^= b >> 32; }
      for (; i + 4 <= n; i += 4) { uint32_t u; memcpy(&u, s + i, 4); a = (a ^ u) * 0x9FB21C651E98DF25ull; a ^= a >> 32; }
    }
    a ^= b * 0x9E3779B97F4A7C15ull; out[by * bw + bx] = a ^ (a >> 29);
  }
}
