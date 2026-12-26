// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func listProcs() map[int]Proc {
	c := exec.Command(tool("ps"), "-axo", "pid=,ppid=,lstart=,comm=")
	c.Env = append(os.Environ(), "LC_ALL=C")
	out, _ := c.Output()
	return parsePS(string(out))
}

func parsePS(out string) map[int]Proc {
	m := map[int]Proc{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 8 {
			continue
		}
		pid, e1 := strconv.Atoi(f[0])
		ppid, e2 := strconv.Atoi(f[1])
		if e1 != nil || e2 != nil {
			continue
		}
		// comm may contain spaces: take everything after the year.
		i := strings.Index(l, f[5]+" "+f[6])
		comm := strings.Join(f[7:], " ")
		if i >= 0 {
			comm = strings.TrimSpace(l[i+len(f[5])+1+len(f[6]):])
		}
		p := Proc{PID: pid, PPID: ppid, Name: comm, Path: comm}
		if t, err := time.ParseInLocation("Jan 2 15:04:05 2006", strings.Join(f[3:7], " "), time.Local); err == nil {
			p.Start = t.UnixMilli()
		}
		if x := exePath(pid); x != "" {
			p.Path = x
		}
		m[pid] = p
	}
	return m
}

func suspend(pid int) error { return syscall.Kill(pid, syscall.SIGSTOP) }
func resume(pid int) error  { return ignoreGone(syscall.Kill(pid, syscall.SIGCONT)) }
func kill(pid int) error    { return ignoreGone(syscall.Kill(pid, syscall.SIGKILL)) }
func gone(err error) bool   { return errors.Is(err, syscall.ESRCH) }
func ignoreGone(err error) error {
	if gone(err) {
		return nil
	}
	return err
}

// remotes lists the outside addresses each process is connected to.
func remotes(pids []int) map[int][]string {
	s := make([]string, len(pids))
	for i, p := range pids {
		s[i] = strconv.Itoa(p)
	}
	out, _ := exec.Command(tool("lsof"), "-w", "-n", "-P", "-a", "-iTCP", "-p", strings.Join(s, ","), "-Fpn").Output()
	m, pid := map[int][]string{}, 0
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "p") {
			pid, _ = strconv.Atoi(l[1:])
		} else if strings.HasPrefix(l, "n") {
			if _, to, ok := strings.Cut(l[1:], "->"); ok {
				if f := strings.Fields(to); len(f) > 0 && outside(f[0]) {
					m[pid] = append(m[pid], f[0])
				}
			}
		}
	}
	return m
}

// The reader is held while we look, so what is open now is the baseline.
func netBefore(pids []int, _ int64) map[int][]string { return remotes(pids) }

func netHistory([]int, int64) map[int][]string { return nil }

func sampleNetwork(<-chan struct{}) {}

func detach(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return c
}
