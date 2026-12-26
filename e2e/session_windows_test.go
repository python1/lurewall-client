// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

import (
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// Windows ends a program at sign-out or shutdown with two messages to its
// window. This sends the client those same messages. A hosted machine can't
// really sign out: that would end the test run itself.
func TestSignOutReleasesPaused(t *testing.T) {
	const query, end = 0x11, 0x16
	const signOut = 0x80000000 // ENDSESSION_LOGOFF; zero means shutdown
	user32 := syscall.NewLazyDLL("user32.dll")
	for name, why := range map[string]uintptr{"sign-out": signOut, "shutdown": 0} {
		t.Run(name, func(t *testing.T) {
			r := start(t, "protect")
			p := r.run("frozen", "read="+r.a, "read="+r.b)
			r.until("frozen", "paused")
			class, _ := syscall.UTF16PtrFromString("LurewallClientSession")
			var h uintptr
			r.wait("the client's window", func() bool {
				for h = 0; ; {
					h, _, _ = user32.NewProc("FindWindowExW").Call(0, h, uintptr(unsafe.Pointer(class)), 0)
					var pid uint32
					user32.NewProc("GetWindowThreadProcessId").Call(h, uintptr(unsafe.Pointer(&pid)))
					if h == 0 || int(pid) == r.client.Process.Pid {
						return h != 0
					}
				}
			})
			if h == 0 {
				t.FailNow()
			}
			send := func(msg, w uintptr) (answer uintptr) {
				user32.NewProc("SendMessageTimeoutW").Call(h, msg, w, why, 0, 5000, uintptr(unsafe.Pointer(&answer)))
				return
			}
			if send(query, 0) != 1 {
				t.Error("the client stands in the way of signing out")
			}
			send(end, 0) // called off: nothing may change
			if r.beating(p.beat) || r.find("frozen").Status != "paused" {
				t.Error("a cancelled sign-out released the program")
			}
			if send(query, 0) != 1 {
				t.Error("the client stands in the way of signing out")
			}
			from := time.Now()
			send(end, 1)
			// Windows may kill the client as soon as it has answered.
			r.client.Process.Kill()
			t.Logf("answered in %s", time.Since(from).Round(time.Millisecond))
			r.client.Wait()
			if !r.beating(p.beat) {
				t.Error("signing out left a program frozen")
			}
			if _, err := os.Lstat(r.a); err == nil {
				t.Error("signing out left a decoy behind")
			}
			if r.logged("resumed") != 1 || r.logged("client_stopped") != 1 {
				t.Error("the signed log does not say so")
			}
		})
	}
}
