// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32   = syscall.NewLazyDLL("kernel32.dll")
	ntdll      = syscall.NewLazyDLL("ntdll.dll")
	iphlpapi   = syscall.NewLazyDLL("iphlpapi.dll")
	pImageName = kernel32.NewProc("QueryFullProcessImageNameW")
	pSuspend   = ntdll.NewProc("NtSuspendProcess")
	pResume    = ntdll.NewProc("NtResumeProcess")
	pTcpTable  = iphlpapi.NewProc("GetExtendedTcpTable")
	pUdpTable  = iphlpapi.NewProc("GetExtendedUdpTable")
	pUdp4Peers = iphlpapi.NewProc("InternalGetUdpTable2")
	pUdp6Peers = iphlpapi.NewProc("InternalGetUdp6Table2")
	pHeap      = kernel32.NewProc("GetProcessHeap")
	pHeapSize  = kernel32.NewProc("HeapSize")
	pHeapFree  = kernel32.NewProc("HeapFree")
)

const (
	queryLimited  = 0x1000
	suspendResume = 0x0800
)

func listProcs() map[int]Proc {
	m := map[int]Proc{}
	h, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return m
	}
	defer syscall.CloseHandle(h)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(h, &e); err == nil; err = syscall.Process32Next(h, &e) {
		p := Proc{PID: int(e.ProcessID), PPID: int(e.ParentProcessID), Name: syscall.UTF16ToString(e.ExeFile[:])}
		p.Path = p.Name
		if ph, err := syscall.OpenProcess(queryLimited, false, e.ProcessID); err == nil {
			buf := make([]uint16, 1024)
			n := uint32(len(buf))
			if r, _, _ := pImageName.Call(uintptr(ph), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r != 0 {
				p.Path = syscall.UTF16ToString(buf[:n])
			}
			var c, x, k, u syscall.Filetime
			if syscall.GetProcessTimes(ph, &c, &x, &k, &u) == nil {
				p.Start = c.Nanoseconds() / 1e6
			}
			syscall.CloseHandle(ph)
		}
		m[p.PID] = p
	}
	return m
}

var errGone = errors.New("process has ended")

func ntCall(fn *syscall.LazyProc, pid int) error {
	h, err := syscall.OpenProcess(suspendResume, false, uint32(pid))
	if err != nil {
		if errors.Is(err, syscall.Errno(87)) { // no such process
			return errGone
		}
		return err
	}
	defer syscall.CloseHandle(h)
	if r, _, _ := fn.Call(uintptr(h)); r != 0 {
		return fmt.Errorf("Windows refused (0x%08x)", uint32(r))
	}
	return nil
}

func suspend(pid int) error { return ntCall(pSuspend, pid) }
func resume(pid int) error  { return ignoreGone(ntCall(pResume, pid)) }
func gone(err error) bool   { return errors.Is(err, errGone) }
func ignoreGone(err error) error {
	if gone(err) {
		return nil
	}
	return err
}

func kill(pid int) error {
	h, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		if errors.Is(err, syscall.Errno(87)) {
			return nil
		}
		return err
	}
	defer syscall.CloseHandle(h)
	return syscall.TerminateProcess(h, 1)
}

func remotes(pids []int) map[int][]string {
	return pick(allRemotes(), pids)
}

func pick(all map[int][]string, pids []int) map[int][]string {
	m := map[int][]string{}
	for _, p := range pids {
		if len(all[p]) > 0 {
			m[p] = all[p]
		}
	}
	return m
}

// Windows tells us about a read late, so keep a few seconds of history: what
// was connected before the read, and what has come and gone since.
type netSnap struct {
	ts  int64
	all map[int][]string
}

var netLog struct {
	mu    sync.Mutex
	snaps []netSnap
}

func sampleNetwork(quit <-chan struct{}) {
	for {
		s := netSnap{now(), allRemotes()}
		netLog.mu.Lock()
		netLog.snaps = append(netLog.snaps, s)
		if n := len(netLog.snaps); n > 150 {
			netLog.snaps = append([]netSnap(nil), netLog.snaps[n-150:]...)
		}
		netLog.mu.Unlock()
		select {
		case <-quit:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func netBefore(pids []int, ts int64) map[int][]string {
	netLog.mu.Lock()
	defer netLog.mu.Unlock()
	for i := len(netLog.snaps) - 1; i >= 0; i-- {
		if s := netLog.snaps[i]; s.ts <= ts {
			return pick(s.all, pids)
		}
	}
	return remotes(pids)
}

func netHistory(pids []int, since int64) map[int][]string {
	netLog.mu.Lock()
	defer netLog.mu.Unlock()
	m := map[int][]string{}
	for _, s := range netLog.snaps {
		if s.ts > since {
			for p, r := range pick(s.all, pids) {
				m[p] = append(m[p], r...)
			}
		}
	}
	return m
}

func allRemotes() map[int][]string {
	m := map[int][]string{}
	for _, t := range []struct{ family, row, addr, port, pid, state, alen int }{
		{2, 24, 12, 16, 20, 0, 4},      // MIB_TCPROW_OWNER_PID
		{23, 56, 24, 44, 52, 48, 16}} { // MIB_TCP6ROW_OWNER_PID
		b := netTable(pTcpTable, t.family, 5) // TCP_TABLE_OWNER_PID_ALL
		if len(b) < 4 {
			continue
		}
		n := int(binary.LittleEndian.Uint32(b))
		for i := 0; i < n && 4+(i+1)*t.row <= len(b); i++ {
			r := b[4+i*t.row:]
			pid, st := binary.LittleEndian.Uint32(r[t.pid:]), binary.LittleEndian.Uint32(r[t.state:])
			if st < 3 { // closed or listening
				continue
			}
			ip := net.IP(append([]byte(nil), r[t.addr:t.addr+t.alen]...))
			a := net.JoinHostPort(ip.String(), fmt.Sprint(binary.BigEndian.Uint16(r[t.port:])))
			if outside(a) {
				m[int(pid)] = append(m[int(pid)], a)
			}
		}
	}
	four, ok4 := udpPeers(pUdp4Peers)
	six, ok6 := udpPeers(pUdp6Peers)
	if ok4 && ok6 {
		peersKnown.Store(true)
	}
	if peersKnown.Load() {
		parseUDPTable2(four, net.IPv4len, m)
		parseUDPTable2(six, net.IPv6len, m)
	} else {
		parseUDPTable(netTable(pUdpTable, 2, 1), net.IPv4len, m) // UDP_TABLE_OWNER_PID
		parseUDPTable(netTable(pUdpTable, 23, 1), net.IPv6len, m)
	}
	return m
}

// peersKnown: this Windows can say what a UDP port is connected to. From then on
// the older table is never used, not even when one look fails: it shows a port
// connected inside this computer like any other, which would look like a new one.
var peersKnown atomic.Bool

// udpPeers asks for the table that also has the other ends. Microsoft does not
// document the function, only the table (udpmib.h), so it may be missing.
func udpPeers(call *syscall.LazyProc) ([]byte, bool) {
	if call.Find() != nil {
		return nil, false
	}
	heap, _, _ := pHeap.Call()
	var table unsafe.Pointer
	r, _, _ := call.Call(uintptr(unsafe.Pointer(&table)), heap, 0)
	if table == nil {
		return nil, false
	}
	defer pHeapFree.Call(heap, 0, uintptr(table))
	size, _, _ := pHeapSize.Call(heap, 0, uintptr(table))
	if r != 0 || size == ^uintptr(0) {
		return nil, false
	}
	return append([]byte(nil), unsafe.Slice((*byte)(table), size)...), true
}

func netTable(call *syscall.LazyProc, family, class int) []byte {
	size := uint32(64 * 1024)
	for i := 0; i < 5; i++ {
		b := make([]byte, size)
		r, _, _ := call.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
		if r == 0 {
			return b
		}
		if r != 122 { // anything but "buffer too small"
			return nil
		}
		size += 4096
	}
	return nil
}

func detach(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000 | 0x00000200}
	return c
}
