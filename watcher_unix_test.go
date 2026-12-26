// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"time"
)

type watched struct {
	t     *testing.T
	s     *DecoySet
	d     *Decoy
	reads chan []int
	lost  chan string
}

func watchOne(t *testing.T) *watched {
	w := &watched{t: t, s: &DecoySet{dir: t.TempDir()}, reads: make(chan []int, 100), lost: make(chan string, 100)}
	d, err := w.s.plant(homeRecipes[0], t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	w.d = d
	w.watch()
	t.Cleanup(func() { w.s.removeAll(); w.s.settle(3 * time.Second) })
	return w
}

func (w *watched) watch() {
	watchDecoy(w.s, w.d, func(_ *Decoy, p []int) { w.reads <- p }, func(_ *Decoy, p string) { w.lost <- p })
}

// read opens the file with another program and says whether that was reported.
func (w *watched) read(what, path string) {
	w.t.Helper()
	c := exec.Command("cat", path)
	if err := c.Start(); err != nil {
		w.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = c.Wait(); close(done) }()
	for end := time.After(5 * time.Second); ; {
		select {
		case pids := <-w.reads:
			if !slices.Contains(pids, c.Process.Pid) {
				continue
			}
		case <-end:
			w.t.Errorf("%s: never reported", what)
		}
		break
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		w.t.Errorf("%s: the reader was left hanging", what)
		_ = c.Process.Kill()
	}
}

func (w *watched) expect(problem string) {
	w.t.Helper()
	select {
	case p := <-w.lost:
		if p != problem {
			w.t.Errorf("reported as %q, not %q", p, problem)
		}
	case <-time.After(5 * time.Second):
		w.t.Errorf("nobody was told that it is %s", problem)
	}
	if armed, _ := w.d.status(); armed {
		w.t.Error("it still counts as watched")
	}
}

func TestEveryReadIsReportedWhateverFails(t *testing.T) {
	pipe, swap := makePipe, swapFiles
	for _, c := range []struct {
		name string
		make func(string) error
		swap func(string, string) error
	}{
		{"folder is locked", func(string) error { return syscall.EACCES }, swap},
		{"disk is full", func(string) error { return syscall.ENOSPC }, swap},
		{"filesystem can't swap", pipe, func(string, string) error { return syscall.ENOTSUP }},
		{"new pipe vanishes", func(string) error { return nil }, swap},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer func() { makePipe, swapFiles = pipe, swap }()
			makePipe, swapFiles = c.make, c.swap
			w := watchOne(t)
			w.read("first read", w.d.Path)
			w.expect("stuck")
			for _, what := range []string{"second read", "third read"} {
				w.read(what, w.d.Path)
			}
			if ours, err := w.d.renew(); !ours || err == nil {
				t.Errorf("renewed while it still can't be: %v %v", ours, err)
			}
			w.d.mu.Lock() // the watcher takes the same lock before it uses these
			makePipe, swapFiles = pipe, swap
			w.d.mu.Unlock()
			if ours, err := w.d.renew(); !ours || err != nil {
				t.Fatalf("not renewed: %v %v", ours, err)
			}
			w.watch()
			w.read("read after it was renewed", w.d.Path)
			if armed, lost := w.d.status(); !armed || lost != "" {
				t.Errorf("armed %v, problem %q", armed, lost)
			}
			if len(w.lost) != 0 {
				t.Errorf("a second report: %s", <-w.lost)
			}
			w.s.removeAll()
			w.s.settle(3 * time.Second)
		})
	}
}

func TestReadOfAMovedDecoyIsReported(t *testing.T) {
	w := watchOne(t)
	time.Sleep(100 * time.Millisecond) // let the watcher start waiting
	moved := w.d.Path + "-moved"
	if err := os.Rename(w.d.Path, moved); err != nil {
		t.Fatal(err)
	}
	w.read("read under another name", moved)
	w.expect("removed")
}

func TestDecoyThatCantBeOpenedIsNotWatched(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may open anything")
	}
	pipe := makePipe
	defer func() { makePipe = pipe }()
	makePipe = func(p string) error { return syscall.Mkfifo(p, 0) }
	w := watchOne(t)
	w.read("the read before", w.d.Path)
	w.expect("unreachable")
	if err := os.Chmod(w.d.Path, 0o600); err != nil {
		t.Fatal(err)
	}
	w.read("read once it can be opened again", w.d.Path)
	w.s.removeAll()
	w.s.settle(3 * time.Second)
}
