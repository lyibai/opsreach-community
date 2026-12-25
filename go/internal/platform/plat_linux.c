#include "plat.h"
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/extensions/XShm.h>
#include <X11/extensions/shape.h>
#include <pthread.h>
#include <X11/extensions/XTest.h>
#include <X11/extensions/Xfixes.h>
#include <X11/extensions/Xdamage.h>
#include <X11/extensions/Xrandr.h>
#include <X11/keysym.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct or_cap { Display *d; Window root; int x, y, w, h, rw, rh, shm, dmg_ev, rr_ev, dirty; XShmSegmentInfo si; XImage *im; Damage dmg; uint8_t *rgba; unsigned long serial; };
static int xerr(Display *d, XErrorEvent *e) { (void)d; (void)e; return 0; }

/* 没有窗口管理器的虚拟屏幕：把键盘焦点交给最上层的可见窗口 */
void or_focus(void) {
  Display *d = XOpenDisplay(NULL); if (!d) return; XSetErrorHandler(xerr);
  Window r, p, *k = NULL, f = 0; unsigned n = 0; int rv; XGetInputFocus(d, &f, &rv);
  if (XQueryTree(d, DefaultRootWindow(d), &r, &p, &k, &n)) for (int i = (int)n - 1; i >= 0; i--) {
    XWindowAttributes a; if (!XGetWindowAttributes(d, k[i], &a) || a.map_state != IsViewable || a.class == InputOnly || a.width < 80 || a.height < 40) continue;
    if (f != k[i]) XSetInputFocus(d, k[i], RevertToPointerRoot, CurrentTime);
    break;
  }
  if (k) XFree(k); XCloseDisplay(d);
}

/* 剪贴板换了主人就算变了：再次复制同样的内容也能知道 */
void *or_clip_open(void) {
  Display *d = XOpenDisplay(NULL); int ev, er; if (!d) return NULL; XSetErrorHandler(xerr);
  if (!XFixesQueryExtension(d, &ev, &er)) { XCloseDisplay(d); return NULL; }
  XFixesSelectSelectionInput(d, DefaultRootWindow(d), XInternAtom(d, "CLIPBOARD", False), XFixesSetSelectionOwnerNotifyMask); XSync(d, False); return d;
}
int or_clip_changed(void *p) { Display *d = p; int n = 0; XEvent e; while (XPending(d)) { XNextEvent(d, &e); n = 1; } return n; }
void or_clip_close(void *p) { XCloseDisplay(p); }

int or_displays(int *o, int max) {
  Display *d = XOpenDisplay(NULL); if (!d) return 0;
  int n = 0; XRRMonitorInfo *m = XRRGetMonitors(d, DefaultRootWindow(d), True, &n);
  if (n > max) n = max;
  for (int i = 0; i < n; i++) { o[i*4] = m[i].x; o[i*4+1] = m[i].y; o[i*4+2] = m[i].width; o[i*4+3] = m[i].height; }
  if (m) XRRFreeMonitors(m);
  if (n <= 0) { o[0] = o[1] = 0; o[2] = DisplayWidth(d, DefaultScreen(d)); o[3] = DisplayHeight(d, DefaultScreen(d)); n = 1; }
  XCloseDisplay(d); return n;
}

or_cap *or_cap_open(int disp) {
  int g[64]; int n = or_displays(g, 16); if (n <= 0) return NULL; int all = disp == -1; if (disp < 0 || disp >= n) disp = 0;
  XSetErrorHandler(xerr);
  or_cap *c = calloc(1, sizeof *c); c->d = XOpenDisplay(NULL); if (!c->d) { free(c); return NULL; }
  c->root = DefaultRootWindow(c->d); c->x = g[disp*4]; c->y = g[disp*4+1]; c->w = g[disp*4+2]; c->h = g[disp*4+3];
  int s = DefaultScreen(c->d); c->rw = DisplayWidth(c->d, s); c->rh = DisplayHeight(c->d, s);
  if (all) { c->x = c->y = 0; c->w = c->rw; c->h = c->rh; }
  c->im = XShmCreateImage(c->d, DefaultVisual(c->d, s), DefaultDepth(c->d, s), ZPixmap, NULL, &c->si, c->w, c->h);
  if (c->im) {
    c->si.shmid = shmget(IPC_PRIVATE, (size_t)c->im->bytes_per_line * c->h, IPC_CREAT | 0600);
    if (c->si.shmid >= 0) { c->si.shmaddr = c->im->data = shmat(c->si.shmid, 0, 0); c->si.readOnly = False; c->shm = XShmAttach(c->d, &c->si); XSync(c->d, False); shmctl(c->si.shmid, IPC_RMID, 0); }
  }
  if (!c->shm || c->im->bits_per_pixel != 32) { or_cap_close(c); return NULL; }
  int e; if (XDamageQueryExtension(c->d, &c->dmg_ev, &e)) c->dmg = XDamageCreate(c->d, c->root, XDamageReportNonEmpty); else c->dmg_ev = -1000;
  if (XRRQueryExtension(c->d, &c->rr_ev, &e)) XRRSelectInput(c->d, c->root, RRScreenChangeNotifyMask); else c->rr_ev = -1000;
  XFixesQueryExtension(c->d, &e, &e);
  c->dirty = 1; return c;
}

int or_cap_next(or_cap *c, int ms, const uint8_t **p, int *st) {
  if (!c->dirty && !XPending(c->d)) { struct pollfd f = { ConnectionNumber(c->d), POLLIN, 0 }; XFlush(c->d); poll(&f, 1, ms); }
  while (XPending(c->d)) { XEvent ev; XNextEvent(c->d, &ev); if (ev.type == c->rr_ev + RRScreenChangeNotify) return -1; if (ev.type == c->dmg_ev + XDamageNotify) c->dirty = 1; }
  if (c->dmg_ev < 0) c->dirty = 1;
  if (!c->dirty) return 0;
  if (c->dmg) XDamageSubtract(c->d, c->dmg, None, None);
  c->dirty = 0;
  if (!XShmGetImage(c->d, c->root, c->im, c->x, c->y, AllPlanes)) return -1;
  *p = (const uint8_t *)c->im->data; *st = c->im->bytes_per_line; return 1;
}
void or_cap_size(or_cap *c, int *x, int *y, int *w, int *h) { *x = c->x; *y = c->y; *w = c->w; *h = c->h; }
const char *or_cap_kind(or_cap *c) { (void)c; return "x11"; }

int or_cap_cursor(or_cap *c, or_cursor *o) {
  XFixesCursorImage *i = XFixesGetCursorImage(c->d); if (!i) return 0;
  o->x = i->x - c->x; o->y = i->y - c->y; o->visible = 1; o->hx = i->xhot; o->hy = i->yhot; o->w = i->width; o->h = i->height; o->id = i->cursor_serial;
  int ch = c->serial != i->cursor_serial || !c->rgba;
  if (ch) {
    c->serial = i->cursor_serial; free(c->rgba); c->rgba = malloc((size_t)i->width * i->height * 4 + 4);
    for (int k = 0; k < i->width * i->height; k++) {
      unsigned long v = i->pixels[k]; int a = (v >> 24) & 255, r = (v >> 16) & 255, g = (v >> 8) & 255, b = v & 255;
      if (a) { r = r * 255 / a; g = g * 255 / a; b = b * 255 / a; }
      c->rgba[k*4] = r > 255 ? 255 : r; c->rgba[k*4+1] = g > 255 ? 255 : g; c->rgba[k*4+2] = b > 255 ? 255 : b; c->rgba[k*4+3] = a;
    }
  }
  o->rgba = c->rgba; XFree(i); return ch;
}
void or_cap_close(or_cap *c) {
  if (!c) return;
  if (c->dmg) XDamageDestroy(c->d, c->dmg);
  if (c->shm) XShmDetach(c->d, &c->si);
  if (c->si.shmaddr) shmdt(c->si.shmaddr);
  if (c->im) { c->im->data = NULL; XDestroyImage(c->im); }
  XCloseDisplay(c->d); free(c->rgba); free(c);
}

static Display *id;
static Display *in(void) { if (!id) { id = XOpenDisplay(NULL); if (id) { XSetErrorHandler(xerr); XTestGrabControl(id, True); } } return id; }
void or_input_sync(void) {}
void or_mouse_move(int x, int y) { if (in()) { XTestFakeMotionEvent(id, -1, x, y, 0); XFlush(id); } }
void or_mouse_button(int b, int dn) { static const int m[] = {1, 2, 3, 8, 9}; if (b < 0 || b > 4 || !in()) return; XTestFakeButtonEvent(id, m[b], dn, 0); XFlush(id); }
void or_wheel(int dx, int dy) {
  if (!in()) return;
  static int ax, ay; ax += dx; ay += dy;
  while (ay >= 60) { XTestFakeButtonEvent(id, 4, 1, 0); XTestFakeButtonEvent(id, 4, 0, 0); ay -= 120; }
  while (ay <= -60) { XTestFakeButtonEvent(id, 5, 1, 0); XTestFakeButtonEvent(id, 5, 0, 0); ay += 120; }
  while (ax >= 60) { XTestFakeButtonEvent(id, 7, 1, 0); XTestFakeButtonEvent(id, 7, 0, 0); ax -= 120; }
  while (ax <= -60) { XTestFakeButtonEvent(id, 6, 1, 0); XTestFakeButtonEvent(id, 6, 0, 0); ax += 120; }
  XFlush(id);
}
void or_key(int code, int dn) { if (code > 0 && code < 248 && in()) { XTestFakeKeyEvent(id, code + 8, dn, 0); XFlush(id); } }
void or_text(uint32_t cp) {
  if (!in()) return;
  /* 借一个空闲键码临时绑定该字符；轮换使用避免应用读到旧映射 */
  static int kc[8], nk = -1, pos;
  if (nk < 0) {
    nk = 0; int lo, hi, per; XDisplayKeycodes(id, &lo, &hi); KeySym *m = XGetKeyboardMapping(id, lo, hi - lo + 1, &per);
    for (int k = hi; k >= lo && nk < 8; k--) { int used = 0; for (int j = 0; j < per; j++) if (m[(k - lo) * per + j]) used = 1; if (!used) kc[nk++] = k; }
    XFree(m);
  }
  if (!nk) return;
  KeySym ks = cp == '\n' ? XK_Return : cp == '\t' ? XK_Tab : cp < 0x100 ? cp : 0x01000000 | cp;
  int k = kc[pos++ % nk]; KeySym two[2] = {ks, ks};
  XChangeKeyboardMapping(id, k, 2, two, 1); XSync(id, False); usleep(12000);
  XTestFakeKeyEvent(id, k, 1, 0); XTestFakeKeyEvent(id, k, 0, 0); XSync(id, False); usleep(3000);
}

int or_modes(int disp, int *o, int max) {
  (void)disp; Display *d = XOpenDisplay(NULL); if (!d) return 0;
  int k = 0, n = 0; XRRScreenConfiguration *c = XRRGetScreenInfo(d, DefaultRootWindow(d));
  if (c) { XRRScreenSize *s = XRRConfigSizes(c, &k); for (int i = 0; i < k && n < max; i++) if (s[i].width >= 800 && s[i].height >= 600) { o[n*2] = s[i].width; o[n*2+1] = s[i].height; n++; } XRRFreeScreenConfigInfo(c); }
  XCloseDisplay(d); return n;
}
int or_set_mode(int disp, int w, int h) {
  (void)disp; static int ow, oh; int back = !w; if (back) { if (!ow) return 1; w = ow; h = oh; ow = 0; }
  Display *d = XOpenDisplay(NULL); if (!d) return 0;
  XSetErrorHandler(xerr); int k = 0, ok = 0; XRRScreenConfiguration *c = XRRGetScreenInfo(d, DefaultRootWindow(d));
  if (c) {
    XRRScreenSize *s = XRRConfigSizes(c, &k); Rotation r; int cur = XRRConfigCurrentConfiguration(c, &r);
    for (int i = 0; i < k; i++) if (s[i].width == w && s[i].height == h) { if (!back && !ow && cur < k && cur != i) { ow = s[cur].width; oh = s[cur].height; } ok = XRRSetScreenConfig(d, c, DefaultRootWindow(d), i, r, CurrentTime) == 0; break; }
    XRRFreeScreenConfigInfo(c);
  }
  XCloseDisplay(d); return ok;
}
int or_privacy(int on) { return !on; }
int or_block_input(int on) { return !on; }

/* 标注：一个按笔迹裁剪形状的置顶窗口，没画到的地方不存在，画到的地方鼠标也能穿过 */
static struct { Display *d; Window w; Pixmap pm, mk; GC g, m; } pn; static pthread_mutex_t pl = PTHREAD_MUTEX_INITIALIZER;
void or_pen(int x0, int y0, int x1, int y1, uint32_t c, int w) {
  pthread_mutex_lock(&pl);
  if (!pn.d && (pn.d = XOpenDisplay(NULL))) {
    XSetErrorHandler(xerr); Window r = DefaultRootWindow(pn.d); int s = DefaultScreen(pn.d), W = DisplayWidth(pn.d, s), H = DisplayHeight(pn.d, s); XSetWindowAttributes a; a.override_redirect = True;
    pn.w = XCreateWindow(pn.d, r, 0, 0, W, H, 0, CopyFromParent, InputOutput, CopyFromParent, CWOverrideRedirect, &a); pn.pm = XCreatePixmap(pn.d, r, W, H, DefaultDepth(pn.d, s)); pn.mk = XCreatePixmap(pn.d, r, W, H, 1);
    pn.g = XCreateGC(pn.d, pn.pm, 0, NULL); pn.m = XCreateGC(pn.d, pn.mk, 0, NULL); XSetForeground(pn.d, pn.m, 0); XFillRectangle(pn.d, pn.mk, pn.m, 0, 0, W, H); XSetForeground(pn.d, pn.m, 1);
    XShapeCombineRectangles(pn.d, pn.w, ShapeInput, 0, 0, NULL, 0, ShapeSet, Unsorted);
  }
  if (pn.d) {
    XSetForeground(pn.d, pn.g, c & 0xFFFFFF); XSetLineAttributes(pn.d, pn.g, w, LineSolid, CapRound, JoinRound); XSetLineAttributes(pn.d, pn.m, w, LineSolid, CapRound, JoinRound);
    XDrawLine(pn.d, pn.pm, pn.g, x0, y0, x1, y1); XDrawLine(pn.d, pn.mk, pn.m, x0, y0, x1, y1);
    XSetWindowBackgroundPixmap(pn.d, pn.w, pn.pm); XShapeCombineMask(pn.d, pn.w, ShapeBounding, 0, 0, pn.mk, ShapeSet); XMapRaised(pn.d, pn.w); XClearWindow(pn.d, pn.w); XFlush(pn.d);
  }
  pthread_mutex_unlock(&pl);
}
void or_pen_clear(void) { pthread_mutex_lock(&pl); if (pn.d) XCloseDisplay(pn.d); memset(&pn, 0, sizeof pn); pthread_mutex_unlock(&pl); }
