// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"os"
	"slices"
	"syscall"
	"time"
	"unsafe"
)

// readersOf returns the processes that have this pipe open for reading.
//
// lsof can't answer that on macOS: it knows no device number for a named pipe,
// so a search by path never matches. This asks the kernel directly.
func readersOf(path string) []int {
	var st syscall.Stat_t
	if syscall.Lstat(path, &st) != nil {
		return nil
	}
	// The readers were woken a moment ago and may still be on their way out of
	// open(), when their new file is not listed yet. Nobody else can join them
	// now, so stop once two looks in a row agree. With nobody there, give up
	// after about 90 ms: it opened the pipe and left at once.
	var last []int
	for wait := 3 * time.Millisecond; ; wait *= 2 {
		time.Sleep(wait)
		pids := pipeReaders(st.Ino)
		slices.Sort(pids)
		if len(pids) > 0 && slices.Equal(pids, last) || wait > 40*time.Millisecond {
			return pids
		}
		last = pids
	}
}

// wakeReaders frees programs that macOS forgot to tell the data has ended. When
// two read one pipe at once and the writer closes it, sometimes only one of them
// is woken and the other would wait for ever. Opening and closing it again helps.
func wakeReaders(path string, stop func() bool) {
	var st syscall.Stat_t
	if syscall.Lstat(path, &st) != nil {
		return
	}
	for i := 1; i <= 60 && !stop(); i++ {
		time.Sleep(min(time.Duration(i)*50*time.Millisecond, time.Second))
		if len(pipeReaders(st.Ino)) == 0 {
			return
		}
		if fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0); err == nil {
			syscall.Close(fd)
		}
	}
}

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
