// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows && !darwin

package main

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// listReaders looks through /proc for this exact pipe, wherever it is now.
func listReaders(id ident) (out []int) {
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		dir := "/proc/" + p.Name()
		fds, _ := os.ReadDir(dir + "/fd")
		for _, f := range fds {
			var st syscall.Stat_t
			if syscall.Stat(dir+"/fd/"+f.Name(), &st) != nil {
				continue
			}
			if x, err := identOf(&st); err != nil || !x.same(id) {
				continue
			}
			b, _ := os.ReadFile(dir + "/fdinfo/" + f.Name())
			_, rest, _ := strings.Cut(string(b), "flags:")
			if w := strings.Fields(rest); len(w) > 0 {
				if n, err := strconv.ParseInt(w[0], 8, 64); err == nil && n&3 == syscall.O_WRONLY {
					continue
				}
			}
			out = append(out, pid)
			break
		}
	}
	return
}

func wakeReaders(string, func() bool) {}
