// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows && !darwin

package main

import (
	"fmt"
	"os"
	"strings"
)

func exePath(pid int) string {
	p, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return strings.TrimSuffix(p, " (deleted)")
}
