// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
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

// Whoever opens a pipe that was swapped out is reported and gets an answer,
// also when it has to stay beside the decoy. In the end none are left.
func TestOldPipesNeverHang(t *testing.T) {
	swap := swapFiles
	for _, c := range []struct {
		name string
		swap func(string, string) error
		dir  func(*watched) string
	}{
		{"same disk", swap, func(w *watched) string { return filepath.Join(w.s.dir, oldFolder) }},
		{"another disk", func(a, b string) error {
			if filepath.Dir(a) != filepath.Dir(b) {
				return syscall.EXDEV
			}
			return swap(a, b)
		}, func(w *watched) string { return filepath.Dir(w.d.Path) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer func() { swapFiles = swap }()
			swapFiles = c.swap
			w := watchOne(t)
			w.read("the decoy", w.d.Path)
			old := pipesIn(c.dir(w), "")
			if len(old) != 1 {
				t.Fatalf("old pipes: %v", old)
			}
			for _, what := range []string{"the old pipe", "the old pipe again"} {
				w.read(what, old[0])
			}
			if armed, lost := w.d.status(); !armed || lost != "" {
				t.Errorf("armed %v, problem %q", armed, lost)
			}
			w.s.settle(10 * time.Second)
			if left := pipesIn(c.dir(w), ""); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
			w.read("the decoy after that", w.d.Path)
			w.s.removeAll()
			w.s.settle(5 * time.Second)
			if left := pipesIn(c.dir(w), ""); len(left) > 0 {
				t.Errorf("left behind after quitting: %v", left)
			}
		})
	}
}

// After a crash programs may be waiting on pipes nobody answers any more.
func TestCleaningUpAfterACrashFreesReaders(t *testing.T) {
	dir, home := t.TempDir(), t.TempDir()
	d := &Decoy{Path: filepath.Join(home, "decoy"), Pipe: true}
	paths := []string{d.Path, d.Path + asideMark + "beside", filepath.Join(dir, oldFolder, "decoy"+asideMark+"old")}
	if err := os.Mkdir(filepath.Dir(paths[2]), 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal([]*Decoy{d})
	if err := os.WriteFile(filepath.Join(dir, "decoys.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	ends := make(chan string, len(paths))
	for _, p := range paths {
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		c := exec.Command("cat", p)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill() })
		go func() { _ = c.Wait(); ends <- p }()
	}
	time.Sleep(300 * time.Millisecond) // let them all wait
	if len(ends) > 0 {
		t.Fatal("a reader did not wait, so this proves nothing")
	}
	if problems := cleanManifest(dir); len(problems) > 0 {
		t.Error(problems)
	}
	for range paths {
		select {
		case <-ends:
		case <-time.After(5 * time.Second):
			t.Fatal("a reader was left hanging")
		}
	}
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("left behind: %s", p)
		}
	}
}
