/* 被控电脑上看得见的界面：托盘图标、状态窗口（协助码、聊天）、「正在被远程」提示条。以登录用户身份运行，不带任何权限 */
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include "ui.h"
#include <windows.h>
#include <windowsx.h>
#include <shellapi.h>
#include <stdlib.h>
#include <string.h>

#define PM_POST (WM_APP + 1)
#define PM_TRAY (WM_APP + 2)
enum { B_SEND = 100, B_END, B_ADMIN, B_COPY, M_SHOW, M_END, M_QUIT };
static HWND win, barw, edlog, edin, bsend, bend, badm, bcopy;
static HFONT fbig, fhead, ftext, fcode; static HICON ion, ioff; static HBRUSH white, field;
static wchar_t head[256], big[128], sub[512], tip[128], bart[256], **T;
static int on, help, adm, chat, sc = 96, asked; static UINT taskbar; static WNDPROC edold; static RECT rchat, rend, full;
static int slim; static DWORD near_at; /* 提示条：没人理会几秒后缩成屏幕顶边的一条细线，鼠标移上去再展开 */
#define S(x) MulDiv(x, sc, 96)
#define BLUE RGB(43, 98, 234)
#define INK RGB(27, 42, 68)
#define GREY RGB(100, 115, 142)

static HFONT font(int px, int w) { return CreateFontW(-S(px), 0, 0, 0, w, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Microsoft YaHei UI"); }
static HICON icon(COLORREF c) {
  BITMAPINFO bi; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = -32; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
  DWORD *p; HBITMAP col = CreateDIBSection(NULL, &bi, 0, (void **)&p, NULL, 0), mask = CreateBitmap(32, 32, 1, 1, NULL); if (!col) return NULL;
  for (int y = 0; y < 32; y++) for (int x = 0; x < 32; x++) { /* 圆角方块里一台显示器 */
    int cx = x < 8 ? 8 - x : x > 23 ? x - 23 : 0, cy = y < 8 ? 8 - y : y > 23 ? y - 23 : 0, in = cx * cx + cy * cy <= 64;
    int scr = x >= 7 && x <= 24 && y >= 8 && y <= 19 && !(x >= 9 && x <= 22 && y >= 10 && y <= 17), ft = (x >= 14 && x <= 17 && y >= 20 && y <= 22) || (x >= 11 && x <= 20 && y >= 22 && y <= 23);
    p[y * 32 + x] = !in ? 0 : scr || ft ? 0xFFFFFFFF : 0xFF000000 | GetRValue(c) << 16 | GetGValue(c) << 8 | GetBValue(c);
  }
  ICONINFO ii = { TRUE, 0, 0, mask, col }; HICON h = CreateIconIndirect(&ii); DeleteObject(col); DeleteObject(mask); return h;
}
static void tray(DWORD op) {
  NOTIFYICONDATAW n; memset(&n, 0, sizeof n); n.cbSize = sizeof n; n.hWnd = win; n.uID = 1; n.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP; n.uCallbackMessage = PM_TRAY; n.hIcon = on ? ion : ioff;
  lstrcpynW(n.szTip, bart[0] ? bart : tip, 128); Shell_NotifyIconW(op, &n);
}
static void copy(const wchar_t *s) {
  size_t n = (wcslen(s) + 1) * 2; HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, n); if (!g) return; memcpy(GlobalLock(g), s, n); GlobalUnlock(g);
  if (OpenClipboard(win)) { EmptyClipboard(); if (!SetClipboardData(CF_UNICODETEXT, g)) GlobalFree(g); CloseClipboard(); } else GlobalFree(g);
}
/* 有会话或有消息时才展开聊天区 */
static void layout(void) {
  int live = bart[0] != 0, c = chat || live, w = S(400), y = S(help ? 206 : 168), sa = help && !adm && !live;
  if (c) { MoveWindow(edlog, S(20), y, w - S(40), S(150), TRUE); MoveWindow(edin, S(20), y + S(160), w - S(40) - S(84), S(32), TRUE); MoveWindow(bsend, w - S(20) - S(76), y + S(160), S(76), S(32), TRUE); y += S(206); }
  ShowWindow(edlog, c ? SW_SHOWNA : SW_HIDE); ShowWindow(edin, c ? SW_SHOWNA : SW_HIDE); ShowWindow(bsend, c ? SW_SHOWNA : SW_HIDE); EnableWindow(edin, live); EnableWindow(bsend, live);
  MoveWindow(bend, S(20), y, w - S(40), S(36), TRUE); ShowWindow(bend, live ? SW_SHOWNA : SW_HIDE);
  MoveWindow(badm, S(20), y, w - S(40), S(36), TRUE); ShowWindow(badm, sa ? SW_SHOWNA : SW_HIDE); if (live || sa) y += S(52);
  MoveWindow(bcopy, w - S(20) - S(76), S(66), S(76), S(32), TRUE); ShowWindow(bcopy, help && big[0] >= '0' && big[0] <= '9' ? SW_SHOWNA : SW_HIDE);
  RECT r = { 0, 0, w, y }; AdjustWindowRectEx(&r, GetWindowLongW(win, GWL_STYLE), FALSE, 0); int ww = r.right - r.left, wh = r.bottom - r.top; RECT q; GetWindowRect(win, &q); MONITORINFO mi = { sizeof mi }; /* 变高后底边不能跑到屏幕外 */
  if (!IsIconic(win) && GetMonitorInfoW(MonitorFromWindow(win, MONITOR_DEFAULTTONEAREST), &mi)) { if (q.top + wh > mi.rcWork.bottom - S(16)) q.top = mi.rcWork.bottom - S(16) - wh; if (q.top < mi.rcWork.top) q.top = mi.rcWork.top; }
  SetWindowPos(win, NULL, q.left, q.top, ww, wh, SWP_NOZORDER | SWP_NOACTIVATE | (IsIconic(win) ? SWP_NOMOVE : 0)); InvalidateRect(win, NULL, TRUE);
}
static void show(int activate) {
  if (!IsWindowVisible(win)) { RECT r, a; GetWindowRect(win, &r); SystemParametersInfoW(SPI_GETWORKAREA, 0, &a, 0); SetWindowPos(win, NULL, a.right - (r.right - r.left) - S(16), a.bottom - (r.bottom - r.top) - S(16), 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); }
  if (activate) { ShowWindow(win, SW_SHOWNORMAL); SetForegroundWindow(win); return; }
  if (IsIconic(win)) ShowWindow(win, SW_SHOWNOACTIVATE); /* 只露出来，不抢正在用的窗口的焦点 */
  SetWindowPos(win, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW); SetWindowPos(win, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}
static void addlog(const wchar_t *s) { int n = GetWindowTextLengthW(edlog); if (n > 60000) { SetWindowTextW(edlog, L""); n = 0; } SendMessageW(edlog, EM_SETSEL, n, n); if (n) SendMessageW(edlog, EM_REPLACESEL, 0, (LPARAM)L"\r\n"); SendMessageW(edlog, EM_REPLACESEL, 0, (LPARAM)s); }
static void bar(void) {
  slim = 0; near_at = GetTickCount(); if (!bart[0]) { KillTimer(barw, 1); ShowWindow(barw, SW_HIDE); return; }
  HDC d = GetDC(barw); HGDIOBJ o = SelectObject(d, ftext); SIZE a, b, e; GetTextExtentPoint32W(d, bart, (int)wcslen(bart), &a); GetTextExtentPoint32W(d, T[UI_CHAT], (int)wcslen(T[UI_CHAT]), &b); GetTextExtentPoint32W(d, T[UI_END], (int)wcslen(T[UI_END]), &e); SelectObject(d, o); ReleaseDC(barw, d);
  int h = S(36), x = S(34) + a.cx + S(14); SetRect(&rchat, x, S(5), x + b.cx + S(24), h - S(5)); x = rchat.right + S(6); SetRect(&rend, x, S(5), x + e.cx + S(24), h - S(5)); int w = rend.right + S(8), sw = GetSystemMetrics(SM_CXSCREEN);
  SetWindowRgn(barw, CreateRoundRectRgn(0, 0, w + 1, h + 1, h, h), TRUE); SetWindowPos(barw, HWND_TOPMOST, (sw - w) / 2, S(6), w, h, SWP_NOACTIVATE | SWP_SHOWWINDOW); InvalidateRect(barw, NULL, TRUE); SetTimer(barw, 1, 200, NULL);
}
static void slimbar(int on) {
  RECT r; int w, h, x, y; slim = on; if (on) { GetWindowRect(barw, &full); w = S(72); h = S(5); x = (full.left + full.right - w) / 2; HMONITOR m = MonitorFromWindow(barw, MONITOR_DEFAULTTONEAREST); MONITORINFO i = { sizeof i }; GetMonitorInfoW(m, &i); y = i.rcMonitor.top; } else { r = full; w = r.right - r.left; h = r.bottom - r.top; x = r.left; y = r.top; }
  SetWindowRgn(barw, CreateRoundRectRgn(0, 0, w + 1, h + 1, h, h), TRUE); SetWindowPos(barw, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE | SWP_SHOWWINDOW); InvalidateRect(barw, NULL, TRUE);
}
static void rnd(HDC d, RECT r, COLORREF c, int q) { HBRUSH b = CreateSolidBrush(c); HGDIOBJ o = SelectObject(d, b), p = SelectObject(d, GetStockObject(NULL_PEN)); RoundRect(d, r.left, r.top, r.right + 1, r.bottom + 1, q, q); SelectObject(d, o); SelectObject(d, p); DeleteObject(b); }
static void txt(HDC d, HFONT f, COLORREF c, const wchar_t *s, int l, int t, int r, int b, UINT fl) { RECT q = { l, t, r, b }; HGDIOBJ o = SelectObject(d, f); SetTextColor(d, c); SetBkMode(d, TRANSPARENT); DrawTextW(d, s, -1, &q, fl | DT_NOPREFIX); SelectObject(d, o); }

static LRESULT CALLBACK barproc(HWND h, UINT m, WPARAM w, LPARAM l) {
  POINT p = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
  switch (m) {
  case WM_TIMER: {
    POINT c; RECT r; GetCursorPos(&c); GetWindowRect(h, &r); if (slim) InflateRect(&r, S(10), S(4)); DWORD t = GetTickCount();
    if (PtInRect(&r, c) || (GetCapture() == h)) { near_at = t; if (slim) slimbar(0); } else if (!slim && t - near_at > 4000) slimbar(1);
    return 0; }
  case WM_NCHITTEST: ScreenToClient(h, &p); if (slim) return HTCLIENT; return PtInRect(&rchat, p) || PtInRect(&rend, p) ? HTCLIENT : HTCAPTION; /* 其余地方按住可拖走 */
  case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
  case WM_SETCURSOR: SetCursor(LoadCursorW(NULL, (LPCWSTR)(LOWORD(l) == HTCLIENT ? IDC_HAND : IDC_SIZEALL))); return TRUE;
  case WM_LBUTTONUP: if (slim) return 0; if (PtInRect(&rend, p)) orUIEvent(UI_E_END, NULL); else if (PtInRect(&rchat, p)) { show(1); SetFocus(edin); } return 0;
  case WM_ERASEBKGND: return 1;
  case WM_PAINT: {
    PAINTSTRUCT ps; HDC d = BeginPaint(h, &ps); RECT r; GetClientRect(h, &r); HBRUSH b = CreateSolidBrush(slim ? RGB(214, 48, 68) : RGB(24, 34, 56)); FillRect(d, &r, b); DeleteObject(b); if (slim) { EndPaint(h, &ps); return 0; }
    RECT q = { S(16), r.bottom / 2 - S(4), S(24), r.bottom / 2 + S(4) }; rnd(d, q, RGB(255, 92, 92), S(8)); txt(d, ftext, RGB(255, 255, 255), bart, S(34), 0, rchat.left, r.bottom, DT_SINGLELINE | DT_VCENTER);
    rnd(d, rchat, RGB(58, 74, 110), S(24)); txt(d, ftext, RGB(255, 255, 255), T[UI_CHAT], rchat.left, rchat.top, rchat.right, rchat.bottom, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
    rnd(d, rend, RGB(214, 48, 68), S(24)); txt(d, ftext, RGB(255, 255, 255), T[UI_END], rend.left, rend.top, rend.right, rend.bottom, DT_SINGLELINE | DT_VCENTER | DT_CENTER); EndPaint(h, &ps); return 0; }
  }
  return DefWindowProcW(h, m, w, l);
}
static void sendchat(void) {
  wchar_t b[1000], q[1300]; int n = GetWindowTextW(edin, b, 1000); while (n && b[n - 1] <= ' ') b[--n] = 0;
  if (!n || !bart[0]) return; wcscpy(q, T[UI_ME]); wcscat(q, b); addlog(q); SetWindowTextW(edin, L""); orUIEvent(UI_E_CHAT, b);
}
static LRESULT CALLBACK edproc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_CHAR && w == '\r') { sendchat(); return 0; } return CallWindowProcW(edold, h, m, w, l); }
static void quit(void) { if (asked) return; asked = 1; if (!bart[0] || MessageBoxW(win, T[UI_ASKQUIT], L"OpsReach", MB_YESNO | MB_ICONQUESTION) == IDYES) orUIEvent(UI_E_QUIT, NULL); asked = 0; }

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
  if (m == taskbar && taskbar) { tray(NIM_ADD); return 0; }
  switch (m) {
  case PM_POST: {
    wchar_t *s = (wchar_t *)l;
    switch (w) {
    case UI_HEAD: lstrcpynW(head, s, 256); InvalidateRect(h, NULL, TRUE); break;
    case UI_BIG: lstrcpynW(big, s, 128); layout(); break;
    case UI_SUB: lstrcpynW(sub, s, 512); InvalidateRect(h, NULL, TRUE); break;
    case UI_TIP: lstrcpynW(tip, s, 128); tray(NIM_MODIFY); break;
    case UI_ON: on = s[0] == '1'; tray(NIM_MODIFY); InvalidateRect(h, NULL, TRUE); break;
    case UI_BAR: lstrcpynW(bart, s, 256); if (!bart[0]) { chat = GetWindowTextLengthW(edlog) > 0; } bar(); layout(); tray(NIM_MODIFY); break;
    case UI_LOG: chat = 1; addlog(s); layout(); show(0); FlashWindow(h, TRUE); MessageBeep(MB_OK); break;
    case UI_SHOW: show(1); break;
    case UI_QUIT: DestroyWindow(h); break;
    }
    free(s); return 0; }
  case PM_TRAY:
    if (l == WM_LBUTTONUP) show(1);
    if (l == WM_RBUTTONUP) {
      POINT p; GetCursorPos(&p); HMENU q = CreatePopupMenu(); AppendMenuW(q, MF_STRING, M_SHOW, T[UI_OPEN]); if (bart[0]) AppendMenuW(q, MF_STRING, M_END, T[UI_END]); if (help) AppendMenuW(q, MF_STRING, M_QUIT, T[UI_EXIT]);
      SetForegroundWindow(h); TrackPopupMenu(q, TPM_RIGHTBUTTON, p.x, p.y, 0, h, NULL); DestroyMenu(q);
    }
    return 0;
  case WM_COMMAND:
    switch (LOWORD(w)) {
    case B_SEND: sendchat(); SetFocus(edin); break;
    case B_END: case M_END: orUIEvent(UI_E_END, NULL); break;
    case B_ADMIN: orUIEvent(UI_E_ADMIN, NULL); break;
    case B_COPY: copy(big); break;
    case M_SHOW: show(1); break;
    case M_QUIT: quit(); break;
    }
    return 0;
  case WM_CLOSE: if (help) quit(); else ShowWindow(h, SW_HIDE); return 0;
  case WM_CTLCOLORSTATIC: case WM_CTLCOLOREDIT: SetTextColor((HDC)w, INK); SetBkColor((HDC)w, RGB(243, 247, 254)); return (LRESULT)field;
  case WM_DRAWITEM: {
    DRAWITEMSTRUCT *d = (DRAWITEMSTRUCT *)l; int dis = d->itemState & ODS_DISABLED, dn = d->itemState & ODS_SELECTED, id = (int)d->CtlID; wchar_t t[96]; GetWindowTextW(d->hwndItem, t, 96); FillRect(d->hDC, &d->rcItem, white);
    COLORREF bg = id == B_END ? (dn ? RGB(180, 36, 54) : RGB(214, 48, 68)) : id == B_SEND ? (dis ? RGB(170, 190, 235) : dn ? RGB(30, 78, 200) : BLUE) : dn ? RGB(214, 226, 250) : RGB(230, 238, 253);
    rnd(d->hDC, d->rcItem, bg, S(10)); txt(d->hDC, ftext, id == B_END || id == B_SEND ? RGB(255, 255, 255) : BLUE, t, d->rcItem.left, d->rcItem.top, d->rcItem.right, d->rcItem.bottom, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
    if (d->itemState & ODS_FOCUS) { RECT q = d->rcItem; InflateRect(&q, -S(3), -S(3)); DrawFocusRect(d->hDC, &q); } return TRUE; }
  case WM_PAINT: {
    PAINTSTRUCT ps; HDC d = BeginPaint(h, &ps); RECT r; GetClientRect(h, &r); FillRect(d, &r, white); RECT q = { S(20), S(25), S(29), S(34) }; rnd(d, q, on ? RGB(24, 160, 96) : RGB(170, 180, 198), S(9));
    txt(d, fhead, INK, head, S(38), S(16), r.right - S(16), S(44), DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS); int code = big[0] >= '0' && big[0] <= '9' && help;
    txt(d, code ? fcode : fbig, code ? BLUE : INK, big, S(20), S(54), r.right - S(help ? 104 : 20), S(110), DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS); txt(d, ftext, GREY, sub, S(20), S(114), r.right - S(20), S(help ? 198 : 164), DT_WORDBREAK); EndPaint(h, &ps); return 0; }
  case WM_ERASEBKGND: return 1;
  case WM_DESTROY: tray(NIM_DELETE); PostQuitMessage(0); return 0;
  }
  return DefWindowProcW(h, m, w, l);
}
void or_ui_post(int k, const wchar_t *s) { wchar_t *c = _wcsdup(s); if (!win || !PostMessageW(win, PM_POST, k, (LPARAM)c)) free(c); }

int or_ui_run(int h, int admin, const wchar_t *labels) {
  typedef BOOL (WINAPI *F)(HANDLE); F f = (F)(void *)GetProcAddress(GetModuleHandleW(L"user32"), "SetProcessDpiAwarenessContext"); if (!f || !f((HANDLE)-2)) SetProcessDPIAware();
  help = h; adm = admin; static wchar_t *tb[UI_LABELS]; T = tb; wchar_t *q = _wcsdup(labels); for (int i = 0; i < UI_LABELS; i++) { tb[i] = q; wchar_t *n = wcschr(q, 1); if (n) { *n = 0; q = n + 1; } else q = (wchar_t *)L""; }
  HDC d = GetDC(NULL); sc = GetDeviceCaps(d, LOGPIXELSX); ReleaseDC(NULL, d); HINSTANCE in = GetModuleHandleW(NULL);
  fbig = font(26, 600); fcode = font(36, 700); fhead = font(16, 600); ftext = font(13, 400); white = CreateSolidBrush(RGB(255, 255, 255)); field = CreateSolidBrush(RGB(243, 247, 254)); ion = icon(BLUE); ioff = icon(RGB(140, 150, 168));
  WNDCLASSW c; memset(&c, 0, sizeof c); c.hInstance = in; c.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW); c.hIcon = ion; c.lpfnWndProc = proc; c.lpszClassName = L"OpsReachUI"; c.hbrBackground = white; RegisterClassW(&c); c.lpfnWndProc = barproc; c.lpszClassName = L"OpsReachBar"; RegisterClassW(&c);
  taskbar = RegisterWindowMessageW(L"TaskbarCreated");
  win = CreateWindowExW(0, L"OpsReachUI", T[UI_TITLE], WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN, 0, 0, 400, 200, NULL, NULL, in, NULL); if (!win) return 0;
  barw = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, L"OpsReachBar", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, in, NULL);
  edlog = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, 0, 0, 1, 1, win, NULL, in, NULL); edin = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL, 0, 0, 1, 1, win, NULL, in, NULL); SendMessageW(edin, EM_LIMITTEXT, 900, 0); edold = (WNDPROC)SetWindowLongPtrW(edin, GWLP_WNDPROC, (LONG_PTR)edproc);
  struct { HWND *w; int id, t; } B[] = { { &bsend, B_SEND, UI_SEND }, { &bend, B_END, UI_END }, { &badm, B_ADMIN, UI_ADMIN }, { &bcopy, B_COPY, UI_COPY } }; for (int i = 0; i < 4; i++) *B[i].w = CreateWindowExW(0, L"BUTTON", T[B[i].t], WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 1, 1, win, (HMENU)(INT_PTR)B[i].id, in, NULL);
  SendMessageW(edlog, WM_SETFONT, (WPARAM)ftext, 0); SendMessageW(edin, WM_SETFONT, (WPARAM)ftext, 0); SendMessageW(win, WM_SETICON, ICON_BIG, (LPARAM)ion); SendMessageW(win, WM_SETICON, ICON_SMALL, (LPARAM)ion);
  layout(); tray(NIM_ADD); if (help) show(1); orUIEvent(UI_E_READY, NULL);
  MSG m; while (GetMessageW(&m, NULL, 0, 0) > 0) if (!IsDialogMessageW(win, &m)) { TranslateMessage(&m); DispatchMessageW(&m); }
  return 1;
}
