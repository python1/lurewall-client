// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestDiagnosePipeReaders prints what this Mac reports when a program opens a
// named pipe: who was found, by which method, and how fast. It also fails if the
// method the client uses gets it wrong.
func TestDiagnosePipeReaders(t *testing.T) {
	v, _ := exec.Command("/usr/bin/sw_vers", "-productVersion").Output()
	t.Logf("macOS %s", strings.TrimSpace(string(v)))
	ms := func(from time.Time) string {
		return fmt.Sprintf("%.1f ms", float64(time.Since(from).Microseconds())/1000)
	}
	for _, c := range []struct {
		name string
		args []string
		n    int
	}{{"cat", []string{"/bin/cat"}, 1}, {"through a shell", []string{"/bin/sh", "-c", `cat "$0"; true`}, 1}, {"two at once", []string{"/bin/cat"}, 2}} {
		for try := 1; try <= 3; try++ {
			p := filepath.Join(t.TempDir(), "pipe")
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
			var started []int
			done := make(chan struct{}, c.n)
			for i := 0; i < c.n; i++ {
				k := exec.Command(c.args[0], append(append([]string(nil), c.args[1:]...), p)...)
				if err := k.Start(); err != nil {
					t.Fatal(err)
				}
				started = append(started, k.Process.Pid)
				t.Cleanup(func() { k.Process.Kill() })
				go func() { k.Wait(); done <- struct{}{} }()
			}
			time.Sleep(150 * time.Millisecond) // let them all reach the pipe
			fd, err := syscall.Open(p, syscall.O_WRONLY|syscall.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			opened := time.Now()
			var st syscall.Stat_t
			syscall.Lstat(p, &st)
			seen := "never in 1 s"
			for time.Since(opened) < time.Second {
				if len(pipeReaders(st.Ino)) > 0 {
					seen = ms(opened)
					break
				}
			}
			aside := p + asideMark + "x"
			os.Rename(p, aside)
			from := time.Now()
			found := readersOf(aside, ident{uint64(st.Dev), st.Ino})
			took := ms(from)
			t.Logf("%s #%d: started %v", c.name, try, started)
			t.Logf("    kernel (used by the client): found %v in %s; first listed after %s", found, took, seen)
			table := listProcs()
			for _, pid := range found {
				q := table[pid]
				t.Logf("    %d: name %q, parent %d, real file %q", pid, q.Name, q.PPID, exePath(pid))
			}
			from = time.Now()
			out, err := exec.Command(tool("lsof"), "-w", "-n", "-P", "-Fp", "--", aside).Output()
			t.Logf("    lsof by path (the old way): %q (%v) in %s", strings.TrimSpace(string(out)), err, ms(from))
			if len(found) > 0 {
				from = time.Now()
				out, _ = exec.Command(tool("lsof"), "-w", "-n", "-P", "-p", fmt.Sprint(found[0])).Output()
				line := "pipe not listed"
				for _, l := range strings.Split(string(out), "\n") {
					if strings.Contains(l, "FIFO") {
						line = strings.Join(strings.Fields(l), " ")
					}
				}
				t.Logf("    lsof by process: %s in %s", line, ms(from))
			}
			if len(found) != c.n {
				t.Errorf("%s: %d programs have the pipe open, found %v", c.name, c.n, found)
			}
			for _, pid := range found {
				if !slices.Contains(started, pid) && !slices.Contains(started, table[pid].PPID) {
					t.Errorf("%s: found %d, which this test did not start", c.name, pid)
				}
			}
			syscall.Write(fd, []byte("x"))
			syscall.Close(fd)
			known := map[int]bool{}
			for _, pid := range found {
				known[pid] = true
			}
			s := &DecoySet{}
			s.away.Add(1)
			go s.putAway(aside, ident{uint64(st.Dev), st.Ino}, known, nil, func([]int) {})
			t.Cleanup(func() { s.settle(10 * time.Second) })
			for i := 0; i < c.n; i++ {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Errorf("%s: a reader was left hanging", c.name)
				}
			}
		}
	}
}
