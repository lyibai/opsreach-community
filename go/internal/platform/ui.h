#ifndef OR_UI_H
#define OR_UI_H
#include <wchar.h>
enum { UI_HEAD = 1, UI_BIG, UI_SUB, UI_TIP, UI_ON, UI_BAR, UI_LOG, UI_SHOW, UI_QUIT };
enum { UI_E_READY, UI_E_CHAT, UI_E_END, UI_E_QUIT, UI_E_ADMIN };
enum { UI_TITLE, UI_CHAT, UI_END, UI_SEND, UI_COPY, UI_ADMIN, UI_OPEN, UI_EXIT, UI_ME, UI_ASKQUIT, UI_LABELS };
int or_ui_run(int help, int admin, const wchar_t *labels); /* labels 以 \x01 分隔；一直运行到 UI_QUIT */
void or_ui_post(int kind, const wchar_t *s);               /* 可在任意线程调用 */
extern void orUIEvent(int kind, wchar_t *s);               /* Go 实现 */
#endif
