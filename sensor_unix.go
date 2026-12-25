// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// On macOS a decoy is a named pipe. Opening it to read blocks the reader until
// we supply the contents, so we can see exactly which process is asking and
// decide before it gets a single byte. This needs no administrator rights.
const usePipes = true

func createDecoy(d *Decoy) error { return syscall.Mkfifo(d.Path, 0o600) }

func samePath(a, b string) bool { return a == b }

// Only Windows matches reads by path; here the pipe itself says who is reading.
func realPath(p string) string { return p }

func watchDecoy(s *DecoySet, d *Decoy, onRead func(*Decoy, []int)) {
	go func() {
		for !s.stop.Load() {
			fd, err := syscall.Open(d.Path, syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
			if err == syscall.EINTR {
				continue
			}
			if s.stop.Load() {
				return
			}
			if err != nil { // someone deleted it: put it back
				d.Armed = false
				time.Sleep(time.Second)
				if _, e := os.Lstat(d.Path); os.IsNotExist(e) && !s.stop.Load() {
					_ = createDecoy(d)
					d.Armed = true
				}
				continue
			}
			pids := readersOf(d.Path)
			// Swap in a fresh pipe first, so this reader sees exactly one copy.
			fresh := d.Path + ".new"
			if syscall.Mkfifo(fresh, 0o600) == nil {
				_ = os.Rename(fresh, d.Path)
			}
			go func() {
				onRead(d, pids) // returns only after any pause has been applied
				for b := d.body; len(b) > 0; {
					n, e := syscall.Write(fd, b)
					if e == syscall.EINTR {
						continue
					}
					if e != nil {
						break
					}
					b = b[n:]
				}
				syscall.Close(fd)
			}()
		}
	}()
	d.Armed = true
}

func readersOf(path string) []int {
	out, _ := exec.Command(tool("lsof"), "-w", "-n", "-P", "-Fp", "--", path).Output()
	var pids []int
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "p") {
			if n, err := strconv.Atoi(l[1:]); err == nil && n != os.Getpid() {
				pids = append(pids, n)
			}
		}
	}
	return pids
}

// Absolute paths, so a poisoned PATH can't swap the tools we rely on.
func tool(name string) string {
	for _, d := range []string{"/usr/sbin/", "/usr/bin/", "/bin/", "/sbin/"} {
		if _, err := os.Stat(d + name); err == nil {
			return d + name
		}
	}
	return name
}

func sensorNote(*App) (state, text string) {
	return "ok", "Every decoy identifies the exact process that opens it."
}
func enableDeepWatch(*App) error { return nil }

const sensorLimits = "Each decoy is a named pipe, not an ordinary file. The program that opens it has to wait until this app answers, which is how the app sees who it is first. No administrator rights are needed. A careful attacker can tell: a file listing shows the decoy as a pipe with no size, and a program that only reads ordinary files will skip it and never be noticed. Alerts still hand over the fake contents."
