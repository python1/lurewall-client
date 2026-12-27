// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"syscall"
	"unsafe"
)

func fileTimes(st *syscall.Stat_t) (read, change, modified int64) {
	return st.Atimespec.Nano(), st.Ctimespec.Nano(), st.Mtimespec.Nano()
}

// sharesData says whether a clone was ever made of this file. macOS sets this
// mark on the original, and it stays when the clone is deleted.
func sharesData(path string) bool {
	const (
		getattrlist               = 220
		returned, cloneID, flags  = 0x80000000, 0x100, 0x200
		noFollow, packAll, extend = 0x1, 0x8, 0x20
		mayShare                  = 0x1
	)
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return false
	}
	want := struct {
		count, _                       uint16
		common, volume, dir, file, ext uint32
	}{count: 5, common: returned, ext: cloneID | flags}
	b := make([]byte, 64) // length, 5 words of what is valid, clone id, flags
	if _, _, e := syscall.Syscall6(getattrlist, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&want)), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), noFollow|packAll|extend, 0); e != 0 {
		return false
	}
	return binary.LittleEndian.Uint32(b[20:])&flags != 0 && binary.LittleEndian.Uint64(b[32:])&mayShare != 0
}

// keepOutOfBackups sets the same mark as "tmutil addexclusion", which needs no
// administrator. Spotlight needs nothing: it skips hidden files and folders.
func keepOutOfBackups(path string) {
	const setxattr, noFollow = 236, 1
	value := append([]byte("bplist00\x5f\x10\x11com.apple.backupd\x08"), 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1c)
	p, e1 := syscall.BytePtrFromString(path)
	n, e2 := syscall.BytePtrFromString("com.apple.metadata:com_apple_backup_excludeItem")
	if e1 == nil && e2 == nil {
		_, _, _ = syscall.Syscall6(setxattr, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&value[0])), uintptr(len(value)), 0, noFollow)
	}
}
