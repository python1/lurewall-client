// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import "syscall"

func peek(p string) {
	if fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
		syscall.Close(fd)
	}
}
