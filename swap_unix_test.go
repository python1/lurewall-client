// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A program must never find the decoy missing while the pipes are swapped.
func TestSwapLeavesNoGap(t *testing.T) {
	s := &DecoySet{dir: t.TempDir()}
	d, err := s.plant(homeRecipes[0], t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	var looks, swap atomic.Int64
	type miss struct {
		began, ended time.Time
		from, to     int64 // the swap that was going on before and after the look
		err          error
		again        error // the same look, straight afterwards
	}
	var missed []miss // read only once the looking has ended
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				looks.Add(1)
				from, began := swap.Load(), time.Now()
				if _, err := os.Lstat(d.Path); err != nil {
					ended := time.Now()
					_, again := os.Lstat(d.Path)
					missed = append(missed, miss{began, ended, from, swap.Load(), err, again})
				}
			}
		}
	}()
	for i := 0; i < 500; i++ {
		swap.Store(int64(i))
		// A program started at this moment, such as an earlier test's notification,
		// would inherit the open pipe and really be a reader. So none may start.
		syscall.ForkLock.RLock()
		fd, err := syscall.Open(d.Path, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			syscall.ForkLock.RUnlock()
			t.Fatal(err)
		}
		id, _ := identify(d.Path)
		aside, problem := d.takeAside()
		syscall.Close(fd)
		syscall.ForkLock.RUnlock()
		if aside == "" || problem != "" {
			t.Fatalf("swap %d: %q %q", i, aside, problem)
		}
		if filepath.Dir(aside) != filepath.Join(s.dir, oldFolder) {
			t.Fatalf("the old pipe was left at %s", aside)
		}
		s.away.Add(1)
		go s.putAway(aside, id, nil, d.body, func(p []int) { t.Errorf("a read by %v that never was", p) })
	}
	for s.away.Load() > 0 { // most of the old pipes are deleted now
		time.Sleep(10 * time.Millisecond)
	}
	close(stop)
	<-done
	t.Logf("looked %d times", looks.Load())
	for _, m := range missed {
		var no syscall.Errno
		errors.As(m.err, &no)
		t.Logf("missed at %s, look took %s, swap %d to %d: %v (error number %d); looking again: %v", m.began.Format("15:04:05.000000"), m.ended.Sub(m.began), m.from, m.to, m.err, int(no), m.again)
	}
	if len(missed) > 0 {
		t.Errorf("missing %d times", len(missed))
	}
	if left := pipesIn(filepath.Join(s.dir, oldFolder), ""); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
	if err := s.drop(d); err != nil {
		t.Error(err)
	}
}
