#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include "plat.h"
#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <stdlib.h>
#include <string.h>

struct or_cap {
  int x, y, w, h, gdi, has, all;
  ID3D11Device *dev; ID3D11DeviceContext *ctx; IDXGIOutputDuplication *dup; ID3D11Texture2D *tex; int mapped;
  HDC sdc, mdc; HBITMAP bmp, old; uint8_t *bits; DWORD last;
  HCURSOR cur; uint8_t *rgba; int cw, ch, hx, hy; uint64_t cid; wchar_t desk[64];
};

/* ---- 输入桌面切换：登录界面、锁屏、UAC 都在 Winlogon 桌面 ---- */
static int desk_name(HDESK d, wchar_t *o) { DWORD n; o[0] = 0; return GetUserObjectInformationW(d, UOI_NAME, o, 63 * sizeof(wchar_t), &n); }
static int sync_desk(wchar_t *cur) {
  HDESK d = OpenInputDesktop(0, FALSE, GENERIC_ALL);
  if (!d) d = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_SWITCHDESKTOP);
  if (!d) return 0;
  wchar_t a[64], b[64]; desk_name(d, a); desk_name(GetThreadDesktop(GetCurrentThreadId()), b);
  int ch = 0;
  if (wcscmp(a, b)) { ch = SetThreadDesktop(d) ? 1 : 0; if (!ch) CloseDesktop(d); /* 成功后句柄随线程保留 */ }
  else CloseDesktop(d);
  if (cur) { if (wcscmp(cur, a)) { if (cur[0]) ch = 1; wcsncpy(cur, a, 63); } }
  return ch;
}
void or_input_sync(void) { sync_desk(NULL); }

typedef struct { int *o, n, max; } edctx;
static BOOL CALLBACK edcb(HMONITOR m, HDC h, LPRECT r, LPARAM p) {
  (void)h; (void)r; edctx *c = (edctx *)p; MONITORINFO i = { sizeof i }; if (c->n >= c->max || !GetMonitorInfoW(m, &i)) return TRUE;
  int *o = c->o + c->n * 4; o[0] = i.rcMonitor.left; o[1] = i.rcMonitor.top; o[2] = i.rcMonitor.right - i.rcMonitor.left; o[3] = i.rcMonitor.bottom - i.rcMonitor.top;
  if ((i.dwFlags & MONITORINFOF_PRIMARY) && c->n) { int t[4]; memcpy(t, c->o, 16); memcpy(c->o, o, 16); memcpy(o, t, 16); }
  c->n++; return TRUE;
}
static void dpi(void) {
  static int done; if (done) return; done = 1;
  typedef BOOL (WINAPI *F)(HANDLE); F f = (F)(void *)GetProcAddress(GetModuleHandleW(L"user32"), "SetProcessDpiAwarenessContext");
  if (!f || !f((HANDLE)-4)) SetProcessDPIAware();
}
int or_displays(int *o, int max) { dpi(); sync_desk(NULL); edctx c = { o, 0, max }; EnumDisplayMonitors(NULL, NULL, edcb, (LPARAM)&c); return c.n; }

static int dx_open(or_cap *c) {
  IDXGIFactory1 *f = NULL; if (FAILED(CreateDXGIFactory1(&IID_IDXGIFactory1, (void **)&f))) return 0;
  IDXGIAdapter1 *a; int ok = 0;
  for (UINT i = 0; !ok && IDXGIFactory1_EnumAdapters1(f, i, &a) == S_OK; i++) {
    IDXGIOutput *o;
    for (UINT j = 0; !ok && IDXGIAdapter1_EnumOutputs(a, j, &o) == S_OK; j++) {
      DXGI_OUTPUT_DESC d; IDXGIOutput_GetDesc(o, &d);
      if (d.AttachedToDesktop && d.DesktopCoordinates.left == c->x && d.DesktopCoordinates.top == c->y && (d.Rotation <= DXGI_MODE_ROTATION_IDENTITY)) {
        D3D_FEATURE_LEVEL fl; IDXGIOutput1 *o1 = NULL;
        if (SUCCEEDED(D3D11CreateDevice((IDXGIAdapter *)a, D3D_DRIVER_TYPE_UNKNOWN, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &c->dev, &fl, &c->ctx)) &&
            SUCCEEDED(IDXGIOutput_QueryInterface(o, &IID_IDXGIOutput1, (void **)&o1)) &&
            SUCCEEDED(IDXGIOutput1_DuplicateOutput(o1, (IUnknown *)c->dev, &c->dup))) {
          D3D11_TEXTURE2D_DESC t = {0}; t.Width = c->w; t.Height = c->h; t.MipLevels = t.ArraySize = 1; t.Format = DXGI_FORMAT_B8G8R8A8_UNORM; t.SampleDesc.Count = 1; t.Usage = D3D11_USAGE_STAGING; t.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
          ok = SUCCEEDED(ID3D11Device_CreateTexture2D(c->dev, &t, NULL, &c->tex));
        }
        if (o1) IDXGIOutput1_Release(o1);
        if (!ok) { if (c->dup) IDXGIOutputDuplication_Release(c->dup); if (c->ctx) ID3D11DeviceContext_Release(c->ctx); if (c->dev) ID3D11Device_Release(c->dev); c->dup = NULL; c->ctx = NULL; c->dev = NULL; }
      }
      IDXGIOutput_Release(o);
    }
    IDXGIAdapter1_Release(a);
  }
  IDXGIFactory1_Release(f); return ok;
}
static int gdi_open(or_cap *c) {
  c->sdc = GetDC(NULL); if (!c->sdc) return 0; c->mdc = CreateCompatibleDC(c->sdc);
  BITMAPINFO b = {0}; b.bmiHeader.biSize = sizeof b.bmiHeader; b.bmiHeader.biWidth = c->w; b.bmiHeader.biHeight = -c->h; b.bmiHeader.biPlanes = 1; b.bmiHeader.biBitCount = 32;
  c->bmp = CreateDIBSection(c->mdc, &b, DIB_RGB_COLORS, (void **)&c->bits, NULL, 0); if (!c->bmp) return 0;
  c->old = SelectObject(c->mdc, c->bmp); c->gdi = 1; return 1;
}
or_cap *or_cap_open(int disp) {
  int g[64], n = or_displays(g, 16); if (n <= 0) return NULL;
  or_cap *c = calloc(1, sizeof *c); sync_desk(c->desk);
  if (disp == -1 && n > 1) { /* 多屏拼合：桌面复制接口只能逐屏取，改走 GDI */
    c->x = GetSystemMetrics(SM_XVIRTUALSCREEN); c->y = GetSystemMetrics(SM_YVIRTUALSCREEN); c->w = GetSystemMetrics(SM_CXVIRTUALSCREEN); c->h = GetSystemMetrics(SM_CYVIRTUALSCREEN); c->all = 1;
    if (gdi_open(c)) return c;
    or_cap_close(c); return NULL;
  }
  if (disp < 0 || disp >= n) disp = 0;
  c->x = g[disp*4]; c->y = g[disp*4+1]; c->w = g[disp*4+2]; c->h = g[disp*4+3];
  if (!getenv("OR_FORCE_GDI") && dx_open(c)) return c;
  if (gdi_open(c)) return c;
  or_cap_close(c); return NULL;
}
static int gdi_next(or_cap *c, int ms, const uint8_t **p, int *st) {
  DWORD now = GetTickCount(), el = now - c->last; if (el < 33) { DWORD w = 33 - el; if ((int)w > ms) { Sleep(ms); return 0; } Sleep(w); }
  c->last = GetTickCount();
  if (c->all ? GetSystemMetrics(SM_CXVIRTUALSCREEN) != c->w || GetSystemMetrics(SM_CYVIRTUALSCREEN) != c->h : c->x == 0 && c->y == 0 && GetSystemMetrics(SM_CXSCREEN) != c->w) return -1;
  if (!BitBlt(c->mdc, 0, 0, c->w, c->h, c->sdc, c->x, c->y, SRCCOPY | CAPTUREBLT)) return -1;
  GdiFlush(); *p = c->bits; *st = c->w * 4; return 1;
}
int or_cap_next(or_cap *c, int ms, const uint8_t **p, int *st) {
  if (sync_desk(c->desk)) return -1;
  if (c->gdi) return gdi_next(c, ms, p, st);
  if (c->mapped) { ID3D11DeviceContext_Unmap(c->ctx, (ID3D11Resource *)c->tex, 0); c->mapped = 0; }
  DXGI_OUTDUPL_FRAME_INFO fi; IDXGIResource *r = NULL;
  HRESULT hr = IDXGIOutputDuplication_AcquireNextFrame(c->dup, ms, &fi, &r);
  if (hr == DXGI_ERROR_WAIT_TIMEOUT) return 0;
  if (FAILED(hr)) return -1;
  int img = fi.LastPresentTime.QuadPart != 0 || !c->has;
  if (img) {
    ID3D11Texture2D *t = NULL; IDXGIResource_QueryInterface(r, &IID_ID3D11Texture2D, (void **)&t);
    if (t) { ID3D11DeviceContext_CopyResource(c->ctx, (ID3D11Resource *)c->tex, (ID3D11Resource *)t); ID3D11Texture2D_Release(t); }
  }
  IDXGIResource_Release(r); IDXGIOutputDuplication_ReleaseFrame(c->dup);
  if (!img) return 0;
  D3D11_MAPPED_SUBRESOURCE m; if (FAILED(ID3D11DeviceContext_Map(c->ctx, (ID3D11Resource *)c->tex, 0, D3D11_MAP_READ, 0, &m))) return -1;
  c->mapped = 1; c->has = 1; *p = m.pData; *st = m.RowPitch; return 1;
}
void or_cap_size(or_cap *c, int *x, int *y, int *w, int *h) { *x = c->x; *y = c->y; *w = c->w; *h = c->h; }
const char *or_cap_kind(or_cap *c) { return c->gdi ? "gdi" : "dxgi"; }

static void grab_cursor(or_cap *c, HCURSOR hc) {
  ICONINFO ii; if (!GetIconInfo(hc, &ii)) return;
  BITMAP bm; GetObjectW(ii.hbmMask, sizeof bm, &bm);
  int w = bm.bmWidth, h = ii.hbmColor ? bm.bmHeight : bm.bmHeight / 2;
  if (w > 0 && h > 0 && w <= 256 && h <= 256) {
    HDC dc = GetDC(NULL); BITMAPINFO b = {0}; b.bmiHeader.biSize = sizeof b.bmiHeader; b.bmiHeader.biWidth = w; b.bmiHeader.biPlanes = 1; b.bmiHeader.biBitCount = 32;
    uint8_t *mask = calloc(1, (size_t)w * h * 8), *col = calloc(1, (size_t)w * h * 4), *o = malloc((size_t)w * h * 4);
    int mh = ii.hbmColor ? h : h * 2; b.bmiHeader.biHeight = -mh; GetDIBits(dc, ii.hbmMask, 0, mh, mask, &b, DIB_RGB_COLORS);
    int alpha = 0;
    if (ii.hbmColor) { b.bmiHeader.biHeight = -h; GetDIBits(dc, ii.hbmColor, 0, h, col, &b, DIB_RGB_COLORS); for (int i = 0; i < w * h; i++) if (col[i*4+3]) { alpha = 1; break; } }
    for (int i = 0; i < w * h; i++) {
      uint8_t *d = o + i * 4;
      if (ii.hbmColor) { d[0] = col[i*4+2]; d[1] = col[i*4+1]; d[2] = col[i*4]; d[3] = alpha ? col[i*4+3] : (mask[i*4] ? 0 : 255); }
      else { int a = mask[i*4] != 0, x = mask[(i + w * h) * 4] != 0; /* and/xor：反色像素画成黑色，保证浅底可见 */ d[0] = d[1] = d[2] = (!a && x) ? 255 : 0; d[3] = (a && !x) ? 0 : 255; }
    }
    free(c->rgba); c->rgba = o; c->cw = w; c->ch = h; c->hx = ii.xHotspot; c->hy = ii.yHotspot;
    free(mask); free(col); ReleaseDC(NULL, dc);
  }
  if (ii.hbmColor) DeleteObject(ii.hbmColor);
  if (ii.hbmMask) DeleteObject(ii.hbmMask);
}
int or_cap_cursor(or_cap *c, or_cursor *o) {
  CURSORINFO ci = { sizeof ci }; if (!GetCursorInfo(&ci)) return 0;
  o->x = ci.ptScreenPos.x - c->x; o->y = ci.ptScreenPos.y - c->y; o->visible = (ci.flags & CURSOR_SHOWING) != 0;
  int ch = 0;
  if (o->visible && ci.hCursor && ci.hCursor != c->cur) { c->cur = ci.hCursor; grab_cursor(c, ci.hCursor); c->cid = (uint64_t)(uintptr_t)ci.hCursor; ch = c->rgba != NULL; }
  o->rgba = c->rgba; o->w = c->cw; o->h = c->ch; o->hx = c->hx; o->hy = c->hy; o->id = c->cid; return ch;
}
void or_cap_close(or_cap *c) {
  if (!c) return;
  if (c->mapped) ID3D11DeviceContext_Unmap(c->ctx, (ID3D11Resource *)c->tex, 0);
  if (c->tex) ID3D11Texture2D_Release(c->tex);
  if (c->dup) IDXGIOutputDuplication_Release(c->dup);
  if (c->ctx) ID3D11DeviceContext_Release(c->ctx);
  if (c->dev) ID3D11Device_Release(c->dev);
  if (c->mdc) { SelectObject(c->mdc, c->old); DeleteDC(c->mdc); }
  if (c->bmp) DeleteObject(c->bmp);
  if (c->sdc) ReleaseDC(NULL, c->sdc);
  free(c->rgba); free(c);
}

void or_mouse_move(int x, int y) {
  int vx = GetSystemMetrics(SM_XVIRTUALSCREEN), vy = GetSystemMetrics(SM_YVIRTUALSCREEN), vw = GetSystemMetrics(SM_CXVIRTUALSCREEN), vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
  INPUT i = {0}; i.type = INPUT_MOUSE; i.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
  i.mi.dx = (LONG)(((x - vx) * 65536LL + 32768) / (vw ? vw : 1)); i.mi.dy = (LONG)(((y - vy) * 65536LL + 32768) / (vh ? vh : 1)); SendInput(1, &i, sizeof i);
}
void or_mouse_button(int b, int dn) {
  static const DWORD f[5][2] = {{MOUSEEVENTF_LEFTUP, MOUSEEVENTF_LEFTDOWN}, {MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MIDDLEDOWN}, {MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_RIGHTDOWN}, {MOUSEEVENTF_XUP, MOUSEEVENTF_XDOWN}, {MOUSEEVENTF_XUP, MOUSEEVENTF_XDOWN}};
  if (b < 0 || b > 4) return; if (GetSystemMetrics(SM_SWAPBUTTON) && (b == 0 || b == 2)) b = 2 - b;
  INPUT i = {0}; i.type = INPUT_MOUSE; i.mi.dwFlags = f[b][dn ? 1 : 0]; if (b >= 3) i.mi.mouseData = b == 3 ? XBUTTON1 : XBUTTON2; SendInput(1, &i, sizeof i);
}
void or_wheel(int dx, int dy) {
  INPUT i = {0}; i.type = INPUT_MOUSE;
  if (dy) { i.mi.dwFlags = MOUSEEVENTF_WHEEL; i.mi.mouseData = (DWORD)dy; SendInput(1, &i, sizeof i); }
  if (dx) { i.mi.dwFlags = MOUSEEVENTF_HWHEEL; i.mi.mouseData = (DWORD)dx; SendInput(1, &i, sizeof i); }
}
void or_key(int code, int dn) {
  INPUT i = {0}; i.type = INPUT_KEYBOARD; i.ki.wScan = code & 0xFF; i.ki.dwFlags = KEYEVENTF_SCANCODE | (dn ? 0 : KEYEVENTF_KEYUP) | ((code & 0xE000) ? KEYEVENTF_EXTENDEDKEY : 0); SendInput(1, &i, sizeof i);
}
void or_text(uint32_t cp) {
  WORD u[2]; int n = 1; if (cp == '\n') { or_key(0x1C, 1); or_key(0x1C, 0); return; }
  if (cp >= 0x10000) { cp -= 0x10000; u[0] = 0xD800 + (cp >> 10); u[1] = 0xDC00 + (cp & 0x3FF); n = 2; } else u[0] = (WORD)cp;
  INPUT i[4]; memset(i, 0, sizeof i);
  for (int k = 0; k < n; k++) for (int up = 0; up < 2; up++) { INPUT *q = &i[k + up * n]; q->type = INPUT_KEYBOARD; q->ki.wScan = u[k]; q->ki.dwFlags = KEYEVENTF_UNICODE | (up ? KEYEVENTF_KEYUP : 0); }
  SendInput(2 * n, i, sizeof *i);
}

/* ---- 分辨率、隐私屏、屏蔽本机键鼠 ---- */
typedef struct { int x, y; wchar_t name[32]; int ok; } nmctx;
static BOOL CALLBACK nmcb(HMONITOR m, HDC h, LPRECT r, LPARAM p) {
  (void)h; (void)r; nmctx *c = (nmctx *)p; MONITORINFOEXW i; memset(&i, 0, sizeof i); i.cbSize = sizeof i;
  if (GetMonitorInfoW(m, (MONITORINFO *)&i) && i.rcMonitor.left == c->x && i.rcMonitor.top == c->y) { wcsncpy(c->name, i.szDevice, 31); c->ok = 1; return FALSE; }
  return TRUE;
}
static int mon_name(int disp, wchar_t *o) {
  int g[64], n = or_displays(g, 16); if (disp < 0 || disp >= n) return 0;
  nmctx c; memset(&c, 0, sizeof c); c.x = g[disp*4]; c.y = g[disp*4+1]; EnumDisplayMonitors(NULL, NULL, nmcb, (LPARAM)&c); wcscpy(o, c.name); return c.ok;
}
int or_modes(int disp, int *o, int max) {
  wchar_t nm[32]; if (!mon_name(disp, nm)) return 0;
  int n = 0; DEVMODEW d; memset(&d, 0, sizeof d); d.dmSize = sizeof d;
  for (DWORD i = 0; EnumDisplaySettingsExW(nm, i, &d, 0) && n < max; i++) {
    if (d.dmBitsPerPel != 32 || d.dmPelsWidth < 800 || d.dmPelsHeight < 600) continue;
    int k = 0; while (k < n && (o[k*2] != (int)d.dmPelsWidth || o[k*2+1] != (int)d.dmPelsHeight)) k++;
    if (k == n) { o[n*2] = d.dmPelsWidth; o[n*2+1] = d.dmPelsHeight; n++; }
  }
  return n;
}
int or_set_mode(int disp, int w, int h) {
  if (!w) return ChangeDisplaySettingsExW(NULL, NULL, NULL, 0, NULL) == DISP_CHANGE_SUCCESSFUL; /* 还原到注册表里保存的分辨率 */
  wchar_t nm[32]; if (!mon_name(disp, nm)) return 0;
  DEVMODEW d; memset(&d, 0, sizeof d); d.dmSize = sizeof d; d.dmPelsWidth = w; d.dmPelsHeight = h; d.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT;
  return ChangeDisplaySettingsExW(nm, &d, NULL, CDS_FULLSCREEN, NULL) == DISP_CHANGE_SUCCESSFUL;
}

static HWND pw; static DWORD ptid; static HANDLE prdy; static int pok;
static LRESULT CALLBACK pproc(HWND h, UINT m, WPARAM w, LPARAM l) {
  if (m == WM_TIMER) { SetWindowPos(h, HWND_TOPMOST, GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN), GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN), SWP_NOACTIVATE); return 0; }
  return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI pthr(LPVOID a) {
  (void)a; sync_desk(NULL);
  WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = pproc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"OpsReachPrivacy"; c.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH); RegisterClassW(&c);
  pw = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT, c.lpszClassName, L"", WS_POPUP, GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN),
                       GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN), NULL, NULL, c.hInstance, NULL);
  if (pw) { SetLayeredWindowAttributes(pw, 0, 255, LWA_ALPHA); pok = SetWindowDisplayAffinity(pw, 0x11 /* WDA_EXCLUDEFROMCAPTURE，Windows 10 2004 起 */) != 0; }
  if (pok) { ShowWindow(pw, SW_SHOWNOACTIVATE); SetTimer(pw, 1, 1000, NULL); }
  SetEvent(prdy);
  MSG m; while (pok && GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
  if (pw) DestroyWindow(pw); pw = NULL; return 0;
}
int or_privacy(int on) {
  if (!on) { if (ptid) PostThreadMessageW(ptid, WM_QUIT, 0, 0); ptid = 0; return 1; }
  if (ptid) return 1;
  pok = 0; prdy = CreateEventW(NULL, TRUE, FALSE, NULL); HANDLE t = CreateThread(NULL, 0, pthr, NULL, 0, &ptid);
  if (!t) { ptid = 0; return 0; }
  WaitForSingleObject(prdy, 3000); CloseHandle(prdy); CloseHandle(t); if (!pok) ptid = 0; return pok;
}
int or_block_input(int on) { return BlockInput(on) != 0 || !on; }

/* 标注：全屏透明窗口，背景色即透明色，鼠标穿透 */
typedef struct { int x0, y0, x1, y1, w; COLORREF c; } penseg;
static HWND nw; static DWORD ntid; static HANDLE nrdy; static HDC ndc; static HBITMAP nbm;
static LRESULT CALLBACK nproc(HWND h, UINT m, WPARAM w, LPARAM l) {
  if (m == WM_APP) {
    penseg *s = (penseg *)l; int ox = GetSystemMetrics(SM_XVIRTUALSCREEN), oy = GetSystemMetrics(SM_YVIRTUALSCREEN); LOGBRUSH lb = { BS_SOLID, s->c, 0 };
    HPEN p = ExtCreatePen(PS_GEOMETRIC | PS_SOLID | PS_ENDCAP_ROUND | PS_JOIN_ROUND, s->w, &lb, 0, NULL); HGDIOBJ o = SelectObject(ndc, p); MoveToEx(ndc, s->x0 - ox, s->y0 - oy, NULL); LineTo(ndc, s->x1 - ox, s->y1 - oy); SetPixel(ndc, s->x1 - ox, s->y1 - oy, s->c); SelectObject(ndc, o); DeleteObject(p);
    RECT r = { min(s->x0, s->x1) - ox - s->w, min(s->y0, s->y1) - oy - s->w, max(s->x0, s->x1) - ox + s->w, max(s->y0, s->y1) - oy + s->w }; InvalidateRect(h, &r, FALSE); free(s); return 0;
  }
  if (m == WM_PAINT) { PAINTSTRUCT ps; HDC d = BeginPaint(h, &ps); BitBlt(d, ps.rcPaint.left, ps.rcPaint.top, ps.rcPaint.right - ps.rcPaint.left, ps.rcPaint.bottom - ps.rcPaint.top, ndc, ps.rcPaint.left, ps.rcPaint.top, SRCCOPY); EndPaint(h, &ps); return 0; }
  if (m == WM_ERASEBKGND) return 1;
  return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI nthr(LPVOID a) {
  (void)a; sync_desk(NULL); int x = GetSystemMetrics(SM_XVIRTUALSCREEN), y = GetSystemMetrics(SM_YVIRTUALSCREEN), w = GetSystemMetrics(SM_CXVIRTUALSCREEN), h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
  HDC s = GetDC(NULL); ndc = CreateCompatibleDC(s); nbm = CreateCompatibleBitmap(s, w, h); HGDIOBJ old = SelectObject(ndc, nbm); ReleaseDC(NULL, s); PatBlt(ndc, 0, 0, w, h, BLACKNESS);
  WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = nproc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"OpsReachPen"; RegisterClassW(&c);
  nw = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT, c.lpszClassName, L"", WS_POPUP, x, y, w, h, NULL, NULL, c.hInstance, NULL);
  if (nw) { SetLayeredWindowAttributes(nw, RGB(0, 0, 0), 0, LWA_COLORKEY); ShowWindow(nw, SW_SHOWNOACTIVATE); }
  SetEvent(nrdy); MSG m; while (nw && GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
  if (nw) DestroyWindow(nw);
  nw = NULL; SelectObject(ndc, old); DeleteObject(nbm); DeleteDC(ndc); return 0;
}
static HANDLE nth;
void or_pen(int x0, int y0, int x1, int y1, uint32_t c, int w) {
  if (!ntid) { nrdy = CreateEventW(NULL, TRUE, FALSE, NULL); nth = CreateThread(NULL, 0, nthr, NULL, 0, &ntid); if (!nth) { ntid = 0; CloseHandle(nrdy); return; } WaitForSingleObject(nrdy, 3000); CloseHandle(nrdy); }
  if (!nw) return;
  penseg *s = malloc(sizeof *s); *s = (penseg){ x0, y0, x1, y1, w, RGB((c >> 16) & 255, (c >> 8) & 255, c & 255) }; if (!s->c) s->c = RGB(1, 1, 1);
  if (!PostMessageW(nw, WM_APP, 0, (LPARAM)s)) free(s);
}
void or_pen_clear(void) { if (ntid) { PostThreadMessageW(ntid, WM_QUIT, 0, 0); WaitForSingleObject(nth, 2000); CloseHandle(nth); ntid = 0; } }
