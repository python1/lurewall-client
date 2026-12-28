// SPDX-License-Identifier: AGPL-3.0-only

// stub is a harmless stand-in for programs in the live tests. It is copied
// under different names, writes a heartbeat so a freeze is visible from
// outside, and runs small steps: read, shread, again, connect, udp, udpany, brief, peek, folder, skim, sneak, slow, spawn, sleep.
package main

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func main() {
	out := os.Args[1] // heartbeat file; what was read goes to <out>.got
	go func() {
		_ = os.WriteFile(out+".pid", []byte(strconv.Itoa(os.Getpid())), 0o600)
		last := time.Now()
		for i := 0; ; i++ {
			// One write over the old number: a reader never finds the file empty.
			if f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				_, _ = f.WriteAt([]byte(fmt.Sprintf("%010d", i)), 0)
				f.Close()
			}
			time.Sleep(80 * time.Millisecond)
			if gap := time.Since(last); gap > 300*time.Millisecond { // for the verdict on a freeze
				if f, err := os.OpenFile(out+".late", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
					fmt.Fprintf(f, "%s %s\n", time.Now().Format(time.RFC3339Nano), gap) // it ended now, and lasted this long
					f.Close()
				}
			}
			last = time.Now()
		}
	}()
	keep := func(b []byte) {
		f, err := os.OpenFile(out+".got", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.Write(b)
			f.Close()
		}
	}
	for _, step := range os.Args[2:] {
		do, arg, _ := strings.Cut(step, "=")
		switch do {
		case "read":
			b, _ := os.ReadFile(arg)
			keep(b)
		case "shread": // the way an AI agent does it: through a shell
			c := exec.Command("/bin/sh", "-c", `cat "$0"; true`, arg)
			if runtime.GOOS == "windows" {
				c = exec.Command("cmd", "/c", "type", arg)
			}
			b, _ := c.Output()
			keep(b)
		case "connect":
			if c, err := net.Dial("tcp", arg); err == nil {
				defer c.Close()
			}
		case "again": // again=path|times: ordinary reads, one after another
			p, times, _ := strings.Cut(arg, "|")
			n, _ := strconv.Atoi(times)
			for i := 0; i < n; i++ {
				_, _ = os.ReadFile(p)
			}
		case "udp", "udpany": // udp=address|ms: fix the other end, or only send to it
			to, ms, _ := strings.Cut(arg, "|")
			n, _ := strconv.Atoi(ms)
			var c net.Conn
			var err error
			if do == "udp" {
				if c, err = net.Dial("udp", to); err == nil {
					_, _ = c.Write([]byte("x"))
				}
			} else if a, e := net.ResolveUDPAddr("udp", to); e == nil {
				var u *net.UDPConn
				if u, err = net.ListenUDP("udp", &net.UDPAddr{IP: map[bool]net.IP{true: net.IPv4(127, 0, 0, 1)}[a.IP.IsLoopback()]}); err == nil {
					_, _ = u.WriteTo([]byte("x"), a)
					c = u
				}
			}
			if err == nil && c != nil {
				time.Sleep(time.Duration(n) * time.Millisecond)
				defer c.Close()
			}
		case "brief": // brief=address|ms: connect, wait, hang up
			to, ms, _ := strings.Cut(arg, "|")
			n, _ := strconv.Atoi(ms)
			if c, err := net.Dial("tcp", to); err == nil {
				time.Sleep(time.Duration(n) * time.Millisecond)
				c.Close()
			}
		case "peek": // peek=path|times: open without waiting and leave at once
			p, times, _ := strings.Cut(arg, "|")
			n, _ := strconv.Atoi(times)
			for i := 0; i < n; i++ {
				peek(p)
				time.Sleep(60 * time.Millisecond)
			}
		case "folder": // folder=dir|times: read every file in it, over and over
			dir, times, _ := strings.Cut(arg, "|")
			n, _ := strconv.Atoi(times)
			for i := 0; i < n; i++ {
				list, _ := os.ReadDir(dir)
				for _, e := range list {
					if strings.Contains(e.Name(), ".lwc-") {
						keep([]byte("OLD PIPE BESIDE THE DECOY: " + e.Name() + "\n"))
					}
					_, _ = os.ReadFile(filepath.Join(dir, e.Name()))
				}
			}
			keep([]byte("FOLDER DONE\n"))
		case "skim": // skim=dir: malware that only reads ordinary files and skips pipes
			n := 0
			_ = filepath.WalkDir(arg, func(p string, e fs.DirEntry, err error) error {
				if err != nil || e.IsDir() && e.Name() == "data" {
					return fs.SkipDir
				}
				if e.Type().IsRegular() && !strings.HasPrefix(e.Name(), "beat") {
					if b, err := os.ReadFile(p); err == nil {
						keep(b)
						n++
					}
				}
				return nil
			})
			keep([]byte(fmt.Sprintf("SKIMMED %d FILES\n", n)))
		case "sneak": // sneak=path: read it, then put its read time back
			st, err := os.Stat(arg)
			b, _ := os.ReadFile(arg)
			keep(b)
			if err == nil {
				err = os.Chtimes(arg, st.ModTime().Add(-time.Hour), st.ModTime())
			}
			keep([]byte(fmt.Sprintf("SNEAKED %v\n", err)))
		case "slow": // slow=path|ms: attached to the pipe, but not listed for a while
			p, ms, _ := strings.Cut(arg, "|")
			n, _ := strconv.Atoi(ms)
			keep(slow(p, time.Duration(n)*time.Millisecond))
		case "spawn": // spawn=exe|out|step|step
			f := strings.Split(arg, "|")
			c := exec.Command(f[0], f[1:]...)
			if c.Start() == nil {
				go func() { _ = c.Wait() }()
			}
		case "sleep":
			n, _ := strconv.Atoi(arg)
			time.Sleep(time.Duration(n) * time.Millisecond)
		case "exit":
			return
		}
	}
	time.Sleep(90 * time.Second)
}
