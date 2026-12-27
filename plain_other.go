// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows && !darwin

package main

import "syscall"

func fileTimes(st *syscall.Stat_t) (read, change, modified int64) {
	return st.Atim.Nano(), st.Ctim.Nano(), st.Mtim.Nano()
}

func sharesData(string) bool { return false }

func keepOutOfBackups(string) {}
