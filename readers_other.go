// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows && !darwin

package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func listReaders(path string) []int {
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

func wakeReaders(string, func() bool) {}
