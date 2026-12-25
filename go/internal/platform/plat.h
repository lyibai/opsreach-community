#ifndef OR_PLAT_H
#define OR_PLAT_H
#include <stdint.h>
typedef struct or_cap or_cap;
typedef struct { int x, y, visible; int hx, hy, w, h; uint8_t *rgba; uint64_t id; } or_cursor;
int or_displays(int *xywh, int max);                 /* 每屏 4 个 int，返回屏数 */
or_cap *or_cap_open(int display);                    /* -1=全部屏幕拼成一幅 */
/* 1=有新画面 0=超时 -1=需要重开（分辨率变化/桌面切换） */
int or_cap_next(or_cap *c, int timeout_ms, const uint8_t **bgra, int *stride);
void or_cap_size(or_cap *c, int *x, int *y, int *w, int *h);
const char *or_cap_kind(or_cap *c);
/* 更新 cur；光标形状变化返回 1（rgba 归 cap 所有，下次调用前有效） */
int or_cap_cursor(or_cap *c, or_cursor *cur);
void or_cap_close(or_cap *c);
int or_modes(int display, int *wh, int max);         /* 可选分辨率，每项 2 个 int */
int or_set_mode(int display, int w, int h);          /* 临时切换，w=0 还原；成功返回 1 */
int or_privacy(int on);                              /* 本机屏幕变黑、远程画面不受影响；不支持返回 0 */
int or_block_input(int on);                          /* 屏蔽本机键鼠；不支持返回 0 */
void or_input_sync(void);                            /* 输入线程切到当前输入桌面 */
void or_mouse_move(int x, int y);                    /* 虚拟桌面绝对坐标 */
void or_mouse_button(int b, int down);               /* 0左 1中 2右 3后退 4前进 */
void or_wheel(int dx, int dy);                       /* 120 为一格 */
void or_key(int code, int down);                     /* Windows: 扫描码(|0xE000)；Linux: evdev 键码 */
void or_text(uint32_t cp);
void or_pen(int x0, int y0, int x1, int y1, uint32_t rgb, int w); /* 在屏幕上画标注，虚拟桌面坐标；鼠标可穿透 */
void or_pen_clear(void);
#endif
