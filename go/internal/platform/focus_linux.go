package platform

// void or_focus(void);
// void *or_clip_open(void); int or_clip_changed(void *); void or_clip_close(void *);
import "C"

// Focus 把键盘焦点交给最上层窗口，用于没有窗口管理器的网关虚拟屏幕
func Focus() { C.or_focus() }

// WatchClipboard 返回「上次问过之后剪贴板变过没有」和收尾函数
func WatchClipboard() (func() bool, func()) {
	p := C.or_clip_open()
	if p == nil {
		return func() bool { return false }, func() {}
	}
	return func() bool { return C.or_clip_changed(p) != 0 }, func() { C.or_clip_close(p) }
}
