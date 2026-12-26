// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"os"
	"syscall"
	"unsafe"
)

// listReaders asks the kernel who has this pipe open for reading.
//
// lsof can't answer that on macOS: it knows no device number for a named pipe,
// so a search by path never matches.
func listReaders(id ident) []int { return pipeReaders(id.ino) }

func procInfo(call, pid, flavor, arg int, b []byte) int {
	n, _, e := syscall.Syscall6(336, uintptr(call), uintptr(pid), uintptr(flavor), uintptr(arg), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if e != 0 {
		return 0
	}
	return min(int(n), len(b))
}

func pipeReaders(ino uint64) (out []int) {
	const (
		listPIDs, pidInfo, fdInfo = 1, 2, 3 // calls
		allPIDs, listFDs, vnodeFD = 1, 1, 1 // flavors
		typeVnode, forReading     = 1, 1
	)
	le := binary.LittleEndian
	pids := make([]byte, 4*20000)
	fds := make([]byte, 8*20000)
	info := make([]byte, 176) // struct vnode_fdinfo
	pids = pids[:procInfo(listPIDs, allPIDs, 0, 0, pids)]
	for ; len(pids) >= 4; pids = pids[4:] {
		pid := int(le.Uint32(pids))
		if pid == 0 || pid == os.Getpid() {
			continue
		}
		list := fds[:procInfo(pidInfo, pid, listFDs, 0, fds)]
		for ; len(list) >= 8; list = list[8:] {
			if le.Uint32(list[4:]) != typeVnode {
				continue
			}
			if procInfo(fdInfo, pid, vnodeFD, int(le.Uint32(list)), info) < 40 {
				continue
			}
			// openflags at 0; then, after 24 bytes, device, mode and inode
			if le.Uint32(info)&forReading != 0 && le.Uint16(info[28:])&syscall.S_IFMT == syscall.S_IFIFO && le.Uint64(info[32:]) == ino {
				out = append(out, pid)
				break
			}
		}
	}
	return out
}
