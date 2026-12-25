package platform

// #include "ui.h"
import "C"

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 与 ui.h 里的编号一致
var uiKinds = map[string]C.int{"head": C.UI_HEAD, "big": C.UI_BIG, "sub": C.UI_SUB, "tip": C.UI_TIP, "on": C.UI_ON, "bar": C.UI_BAR, "log": C.UI_LOG, "show": C.UI_SHOW, "quit": C.UI_QUIT}
var uiEvents = map[C.int]string{C.UI_E_READY: "ready", C.UI_E_CHAT: "chat", C.UI_E_END: "end", C.UI_E_QUIT: "quit", C.UI_E_ADMIN: "admin"}
var uiEvent func(kind, text string)

//export orUIEvent
func orUIEvent(k C.int, s *C.wchar_t) {
	t := ""
	if s != nil {
		t = windows.UTF16PtrToString((*uint16)(unsafe.Pointer(s)))
	}
	uiEvent(uiEvents[k], t)
}

// RunUI 占用当前线程，直到收到 quit
func RunUI(help, admin bool, labels []string, ev func(kind, text string)) {
	uiEvent = ev
	p, _ := windows.UTF16PtrFromString(strings.Join(labels, "\x01"))
	C.or_ui_run(cb(help), cb(admin), (*C.wchar_t)(unsafe.Pointer(p)))
}
func PostUI(kind, text string) {
	if k := uiKinds[kind]; k != 0 {
		p, _ := windows.UTF16PtrFromString(strings.ReplaceAll(text, "\x00", ""))
		C.or_ui_post(k, (*C.wchar_t)(unsafe.Pointer(p)))
	}
}
