// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"os"
	"sync/atomic"
	"syscall"
	"testing"
)

// A program must never find the decoy missing while the pipes are swapped.
func TestSwapLeavesNoGap(t *testing.T) {
	s := &DecoySet{dir: t.TempDir()}
	d, err := s.plant(homeRecipes[0], t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	var looks, missing atomic.Int64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				looks.Add(1)
				if _, err := os.Lstat(d.Path); err != nil {
					missing.Add(1)
				}
			}
		}
	}()
	for i := 0; i < 500; i++ {
		fd, err := syscall.Open(d.Path, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		aside, problem := d.takeAside(fd)
		syscall.Close(fd)
		if aside == "" || problem != "" {
			t.Fatalf("swap %d: %q %q", i, aside, problem)
		}
		os.Remove(aside)
	}
	close(stop)
	<-done
	t.Logf("looked %d times", looks.Load())
	if missing.Load() > 0 {
		t.Errorf("missing %d times", missing.Load())
	}
	if err := s.drop(d); err != nil {
		t.Error(err)
	}
}
