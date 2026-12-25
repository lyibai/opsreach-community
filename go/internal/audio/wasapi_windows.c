#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define INITGUID
#include "wasapi_windows.h"
#include <windows.h>
#include <initguid.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <endpointvolume.h>
#include <mmreg.h>
#include <stdlib.h>
#include <string.h>

DEFINE_GUID(OR_CLSID_Enum, 0xBCDE0395, 0xE52F, 0x467C, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E);
DEFINE_GUID(OR_IID_Enum, 0xA95664D2, 0x9614, 0x4F35, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6);
DEFINE_GUID(OR_IID_Client, 0x1CB9AD4C, 0xDBFA, 0x4C32, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2);
DEFINE_GUID(OR_IID_Cap, 0xC8ADBD64, 0xE71E, 0x48A0, 0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17);
DEFINE_GUID(OR_IID_Ren, 0xF294ACFC, 0x3146, 0x4483, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2);
DEFINE_GUID(OR_FLOAT, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);

DEFINE_GUID(OR_IID_Vol, 0x5CDF2C82, 0x841E, 0x4546, 0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A);

#define CAPN 48000
struct or_aud {
  IMMDeviceEnumerator *en; IMMDevice *dev; IAudioClient *cl; IAudioCaptureClient *cap; IAudioRenderClient *ren;
  int rate, ch, bits, flt; UINT32 size; double pos; float pl, pr;
  int16_t q[CAPN * 2]; int n; ULONGLONG t0; ULONGLONG made; int loop; ULONGLONG chk; LPWSTR id;
};

static LPWSTR defid(or_aud *a) { IMMDevice *d = NULL; LPWSTR s = NULL; if (SUCCEEDED(IMMDeviceEnumerator_GetDefaultAudioEndpoint(a->en, eRender, eConsole, &d))) { IMMDevice_GetId(d, &s); IMMDevice_Release(d); } return s; }

or_aud *or_aud_open(int loopback) {
  CoInitializeEx(NULL, COINIT_MULTITHREADED);
  or_aud *a = calloc(1, sizeof *a); WAVEFORMATEX *f = NULL; a->loop = loopback;
  if (FAILED(CoCreateInstance(&OR_CLSID_Enum, NULL, CLSCTX_ALL, &OR_IID_Enum, (void **)&a->en)) ||
      FAILED(IMMDeviceEnumerator_GetDefaultAudioEndpoint(a->en, eRender, eConsole, &a->dev)) ||
      FAILED(IMMDevice_Activate(a->dev, &OR_IID_Client, CLSCTX_ALL, NULL, (void **)&a->cl)) || FAILED(IAudioClient_GetMixFormat(a->cl, &f))) goto bad;
  IMMDevice_GetId(a->dev, &a->id);
  a->rate = f->nSamplesPerSec; a->ch = f->nChannels; a->bits = f->wBitsPerSample;
  a->flt = f->wFormatTag == WAVE_FORMAT_IEEE_FLOAT || (f->wFormatTag == WAVE_FORMAT_EXTENSIBLE && IsEqualGUID(&((WAVEFORMATEXTENSIBLE *)f)->SubFormat, &OR_FLOAT));
  if ((a->flt && a->bits != 32) || (!a->flt && a->bits != 16 && a->bits != 32)) goto bad;
  if (FAILED(IAudioClient_Initialize(a->cl, AUDCLNT_SHAREMODE_SHARED, loopback ? AUDCLNT_STREAMFLAGS_LOOPBACK : 0, loopback ? 2000000 : 1000000, 0, f, NULL))) goto bad;
  IAudioClient_GetBufferSize(a->cl, &a->size);
  if (FAILED(loopback ? IAudioClient_GetService(a->cl, &OR_IID_Cap, (void **)&a->cap) : IAudioClient_GetService(a->cl, &OR_IID_Ren, (void **)&a->ren))) goto bad;
  if (FAILED(IAudioClient_Start(a->cl))) goto bad;
  CoTaskMemFree(f); a->t0 = a->chk = GetTickCount64(); return a;
bad:
  if (f) CoTaskMemFree(f);
  or_aud_close(a); return NULL;
}

static float smp(or_aud *a, const BYTE *p, int i, int c) {
  if (c >= a->ch) c = 0;
  int k = i * a->ch + c;
  return a->flt ? ((const float *)p)[k] : a->bits == 16 ? ((const int16_t *)p)[k] / 32768.f : ((const int32_t *)p)[k] / 2147483648.f;
}
static int16_t s16(float v) { v *= 32767.f; return v > 32767 ? 32767 : v < -32768 ? -32768 : (int16_t)v; }

/* 读满 frames 帧（48 kHz 双声道）。没有程序在播放时环回不出数据，按时钟补静音，调用方据此停发 */
int or_aud_read(or_aud *a, int16_t *out, int frames) {
  for (;;) {
    UINT32 pk = 0; if (FAILED(IAudioCaptureClient_GetNextPacketSize(a->cap, &pk))) return -1;
    while (pk) {
      BYTE *p; UINT32 n; DWORD fl; if (FAILED(IAudioCaptureClient_GetBuffer(a->cap, &p, &n, &fl, NULL, NULL))) return -1;
      double step = a->rate / 48000.0;
      for (UINT32 i = 0; i < n; i++) { /* 线性插值重采样到 48 kHz；多数设备本来就是 48 kHz，相当于直通 */
        float l = 0, r = 0; if (!(fl & AUDCLNT_BUFFERFLAGS_SILENT)) { l = smp(a, p, i, 0); r = smp(a, p, i, 1); }
        while (a->pos < 1.0) { if (a->n < CAPN) { float k = (float)a->pos; a->q[a->n * 2] = s16(a->pl + (l - a->pl) * k); a->q[a->n * 2 + 1] = s16(a->pr + (r - a->pr) * k); a->n++; a->made++; } a->pos += step; }
        a->pos -= 1.0; a->pl = l; a->pr = r;
      }
      IAudioCaptureClient_ReleaseBuffer(a->cap, n);
      if (FAILED(IAudioCaptureClient_GetNextPacketSize(a->cap, &pk))) return -1;
    }
    ULONGLONG now = GetTickCount64(), want = (now - a->t0) * 48;
    if (now - a->chk > 2000) { /* 用户换了默认播放设备：重开 */
      a->chk = now; LPWSTR s = defid(a); int ch = s && a->id && wcscmp(s, a->id); if (s) CoTaskMemFree(s); if (ch) return -1;
    }
    if (want > a->made + 48 * 200) { while (a->made + 48 * 60 < want) { if (a->n < CAPN) { a->q[a->n * 2] = a->q[a->n * 2 + 1] = 0; a->n++; } a->made++; } }
    if (a->n >= frames) { memcpy(out, a->q, (size_t)frames * 4); a->n -= frames; memmove(a->q, a->q + frames * 2, (size_t)a->n * 4); return 0; }
    Sleep(5);
  }
}

int or_aud_write(or_aud *a, const int16_t *in, int frames) {
  int o = (int)((long long)frames * a->rate / 48000), done = 0;
  for (int t = 0; done < o && t < 100; t++) {
    UINT32 pad; if (FAILED(IAudioClient_GetCurrentPadding(a->cl, &pad))) return -1;
    int n = (int)(a->size - pad); if (n > o - done) n = o - done; if (n <= 0) { Sleep(5); continue; }
    BYTE *p; if (FAILED(IAudioRenderClient_GetBuffer(a->ren, n, &p))) return -1;
    for (int i = 0; i < n; i++) {
      int s = (int)((long long)(done + i) * 48000 / a->rate); if (s >= frames) s = frames - 1;
      for (int c = 0; c < a->ch; c++) { int v = c < 2 ? in[s * 2 + c] : 0, k = i * a->ch + c; if (a->flt) ((float *)p)[k] = v / 32768.f; else if (a->bits == 16) ((int16_t *)p)[k] = (int16_t)v; else ((int32_t *)p)[k] = v << 16; }
    }
    if (FAILED(IAudioRenderClient_ReleaseBuffer(a->ren, n, 0))) return -1;
    done += n;
  }
  return 0;
}

void or_aud_close(or_aud *a) {
  if (!a) return;
  if (a->cl) IAudioClient_Stop(a->cl);
  if (a->cap) IAudioCaptureClient_Release(a->cap);
  if (a->ren) IAudioRenderClient_Release(a->ren);
  if (a->cl) IAudioClient_Release(a->cl);
  if (a->dev) IMMDevice_Release(a->dev);
  if (a->en) IMMDeviceEnumerator_Release(a->en);
  if (a->id) CoTaskMemFree(a->id);
  free(a);
}

/* 环回采集取的是端点音量之前的声音，端点静音后操作者照样听得到。调用方保证不并发 */
static LPWSTR mdev; static BOOL mwas;
static int setmute(IMMDevice *d, BOOL on, BOOL *was) {
  IAudioEndpointVolume *v = NULL; if (FAILED(IMMDevice_Activate(d, &OR_IID_Vol, CLSCTX_ALL, NULL, (void **)&v))) return -1;
  if (was) IAudioEndpointVolume_GetMute(v, was);
  HRESULT r = IAudioEndpointVolume_SetMute(v, on, NULL); IAudioEndpointVolume_Release(v); return FAILED(r) ? -1 : 0;
}
int or_aud_mute(int on) {
  CoInitializeEx(NULL, COINIT_MULTITHREADED);
  IMMDeviceEnumerator *en = NULL; IMMDevice *d = NULL; LPWSTR id = NULL; int r = -1;
  if (FAILED(CoCreateInstance(&OR_CLSID_Enum, NULL, CLSCTX_ALL, &OR_IID_Enum, (void **)&en))) return -1;
  if (on && SUCCEEDED(IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &d))) IMMDevice_GetId(d, &id);
  if (mdev && !(id && !wcscmp(id, mdev))) { /* 恢复，或默认设备已经换了 */
    IMMDevice *o = NULL; r = 0;
    if (!mwas && SUCCEEDED(IMMDeviceEnumerator_GetDevice(en, mdev, &o))) { r = setmute(o, FALSE, NULL); IMMDevice_Release(o); }
    CoTaskMemFree(mdev); mdev = NULL;
  } else if (!on) r = 0;
  if (id && !mdev) { r = setmute(d, TRUE, &mwas); if (!r) { mdev = id; id = NULL; } } else if (id) r = 0;
  if (id) CoTaskMemFree(id);
  if (d) IMMDevice_Release(d);
  IMMDeviceEnumerator_Release(en); return r;
}
