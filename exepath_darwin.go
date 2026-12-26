// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"syscall"
	"unsafe"
)

// exePath asks the kernel for the file a process really runs. What ps prints
// comes from the process itself, which can claim to be anything.
func exePath(pid int) string {
	const sysProcInfo, callPIDInfo, flavorPath = 336, 2, 11 // proc_pidpath
	b := make([]byte, 4096)
	_, _, e := syscall.Syscall6(sysProcInfo, callPIDInfo, uintptr(pid), flavorPath, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if e != 0 {
		return ""
	}
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
