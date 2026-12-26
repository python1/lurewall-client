// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"io"
	"os"
	"syscall"
	"time"
)

// slow behaves like a program the system is slow to list. While an open file
// travels through a socket the pipe still has its reader, but no program does.
func slow(path string, hidden time.Duration) []byte {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return []byte("socketpair: " + err.Error())
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY, 0)
	if err != nil {
		return []byte("open: " + err.Error())
	}
	err = syscall.Sendmsg(pair[0], []byte{1}, syscall.UnixRights(fd), nil, 0)
	syscall.Close(fd)
	if err != nil {
		return []byte("send: " + err.Error())
	}
	time.Sleep(hidden)
	b, oob := make([]byte, 1), make([]byte, 64)
	_, n, _, _, err := syscall.Recvmsg(pair[1], b, oob, 0)
	if err != nil {
		return []byte("receive: " + err.Error())
	}
	m, err := syscall.ParseSocketControlMessage(oob[:n])
	if err != nil || len(m) != 1 {
		return []byte("receive: nothing came")
	}
	fds, err := syscall.ParseUnixRights(&m[0])
	if err != nil || len(fds) != 1 {
		return []byte("receive: no file came")
	}
	f := os.NewFile(uintptr(fds[0]), path)
	defer f.Close()
	all, _ := io.ReadAll(f)
	return all
}
