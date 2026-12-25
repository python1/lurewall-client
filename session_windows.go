// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const sessionClass = "LurewallClientSession"

// watchSession calls end when Windows signs the person out or shuts down.
// Windows tells only programs that have a window, so this makes one that is
// never shown. Once the message is answered this process may be killed at any
// moment, so end must have finished by then.
func watchSession(end func()) {
	const wmQueryEndSession, wmEndSession = 0x11, 0x16
	user32 := syscall.NewLazyDLL("user32.dll")
	def := user32.NewProc("DefWindowProcW")
	go func() {
		runtime.LockOSThread()
		class, _ := syscall.UTF16PtrFromString(sessionClass)
		inst, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
		wc := struct {
			size, style                        uint32
			proc                               uintptr
			clsExtra, wndExtra                 int32
			instance, icon, cursor, background uintptr
			menu, class                        *uint16
			iconSmall                          uintptr
		}{instance: inst, class: class}
		wc.size = uint32(unsafe.Sizeof(wc))
		wc.proc = syscall.NewCallback(func(h, msg, w, l uintptr) uintptr {
			switch uint32(msg) {
			case wmQueryEndSession:
				return 1 // never stands in the way
			case wmEndSession:
				if w != 0 { // zero: the sign-out was called off
					end()
				}
				return 0
			}
			r, _, _ := def.Call(h, msg, w, l)
			return r
		})
		if r, _, err := user32.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
			fmt.Fprintln(os.Stderr, "sign-out can't be noticed:", err)
			return
		}
		h, _, err := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(class)), 0, 0, 0, 0, 0, 0, 0, inst, 0)
		if h == 0 {
			fmt.Fprintln(os.Stderr, "sign-out can't be noticed:", err)
			return
		}
		get, dispatch := user32.NewProc("GetMessageW"), user32.NewProc("DispatchMessageW")
		var m struct {
			hwnd    uintptr
			message uint32
			w, l    uintptr
			time    uint32
			x, y    int32
			private uint32
		}
		for {
			if r, _, _ := get.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
				return
			}
			dispatch.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
}
