// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"crypto/rand"
	"errors"
	"math/big"
	"os"
	"syscall"
	"time"
)

// Ordinary decoys are for programs that skip pipes. Nobody has to wait for us
// here, so they never show who read them, only that it happened.
//
// The system moves a file's last-read time when that is older than its last
// change. So it is kept older, and any ordinary read moves it. Putting the time
// back moves another one, the change time, which a program can't set. macOS leaves
// that one alone when only the read time is set, so there the system is also asked
// to tell us (watchAttrs). A copy made by cloning reads nothing, but on macOS it
// leaves a mark on the original.

// plainState is what the file looked like when we last set its times.
type plainState struct {
	atime, ctime, mtime, size int64
	since                     int64 // when the file watch began
	shared                    bool
}

var (
	errBlind = errors.New("this disk does not record when a file is read")
	// Replaced in tests, for a disk that does not record reads.
	readByte = func(f *os.File) error { _, err := f.ReadAt(make([]byte, 1), 0); return err }
)

func writePlain(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(body)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = os.Remove(path) // half a file, and we made it just now
	}
	return err
}

// identifyPlain never follows a link.
func identifyPlain(p string) (ident, error) {
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		return ident{}, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || int(st.Uid) != os.Getuid() {
		return ident{}, errNotOurs
	}
	return ident{uint64(st.Dev), uint64(st.Ino)}, nil
}

func stateOf(path string, st *syscall.Stat_t) plainState {
	a, c, m := fileTimes(st)
	return plainState{atime: a, ctime: c, mtime: m, size: st.Size, shared: sharesData(path)}
}

// armLocked sets the times so that the next read shows. With try, it first reads
// the file itself to see whether this disk records that at all.
func (d *Decoy) armLocked(try bool) error {
	fd, err := syscall.Open(d.Path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), d.Path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || !d.id.same(ident{uint64(st.Dev), uint64(st.Ino)}) {
		return errNotOurs
	}
	if d.changed == 0 { // some day in the last year, like a file somebody forgot
		n, err := rand.Int(rand.Reader, big.NewInt(int64(300*24*time.Hour/time.Microsecond)))
		if err != nil {
			return err
		}
		d.changed = time.Now().Add(-30*24*time.Hour).UnixMicro() - n.Int64()
	}
	set := func() error {
		m, a := d.changed, d.changed-time.Hour.Microseconds()
		if err := syscall.Futimes(fd, []syscall.Timeval{syscall.NsecToTimeval(a * 1000), syscall.NsecToTimeval(m * 1000)}); err != nil {
			return err
		}
		if err := syscall.Fstat(fd, &st); err != nil {
			return err
		}
		d.base = stateOf(d.Path, &st)
		if d.base.atime >= d.base.mtime {
			return errBlind
		}
		return nil
	}
	watch := func() (err error) { // a new one each time, so that our own changes don't count
		if d.unwatch != nil {
			d.unwatch()
		}
		d.base.since = time.Now().UnixNano()
		d.touched, d.unwatch, err = watchAttrs(d.Path, d.id)
		return err
	}
	if err := set(); err != nil {
		return err
	}
	if !try {
		return watch()
	}
	if err := readByte(f); err != nil {
		return err
	}
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if a, _, _ := fileTimes(&st); a == d.base.atime {
		return errBlind
	}
	if err := set(); err != nil {
		return err
	}
	return watch()
}

// startPlain starts watching an ordinary decoy, or marks it as not watched.
func (d *Decoy) startPlain() {
	d.mu.Lock()
	defer d.mu.Unlock()
	keepOutOfBackups(d.Path) // before the times: this moves the change time
	switch err := d.armLocked(true); {
	case errors.Is(err, errBlind):
		d.failLocked("blind", err)
	case err != nil:
		d.failLocked("unreachable", err)
	default:
		d.armed = d.lost == ""
	}
}

// lookPlain compares the file with what we left, and sets it up for the next
// read. Reads between two looks count as one. The problem is reported once.
func (s *DecoySet) lookPlain(d *Decoy) (seen plainSeen, problem string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.checkLocked(); p != "" || d.lost != "" || !d.armed { // not armed: being put back right now
		return seen, p
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(d.Path, &st); err != nil {
		return seen, d.checkLocked()
	}
	now := stateOf(d.Path, &st)
	seen.read = now.atime != d.base.atime
	seen.copied = now.shared && !d.base.shared
	// Some honest reads (mmap, rsync) make macOS report a change too. They leave the
	// true time of the read, though. Only a time that is not new was set by somebody.
	fresh := seen.read && now.atime >= d.base.since-int64(time.Second)
	seen.touched = now.ctime != d.base.ctime || d.touched() && !fresh
	if now.mtime != d.base.mtime || now.size != d.base.size {
		return seen, d.failLocked("changed", nil)
	}
	if seen == (plainSeen{}) {
		return
	}
	if seen.copied { // the mark stays for good, so only a fresh file shows the next copy
		aside, err := d.renewLocked()
		if err != nil {
			if p := d.checkLocked(); p != "" {
				return seen, p
			}
			return seen, d.failLocked("stuck", err)
		}
		s.away.Add(1)
		go func() {
			defer s.away.Add(-1)
			for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && !s.stop.Load(); {
				time.Sleep(20 * time.Millisecond)
			}
			_ = os.Remove(aside)
		}()
		keepOutOfBackups(d.Path)
	}
	if err := d.armLocked(false); err != nil {
		if p := d.checkLocked(); p != "" {
			return seen, p
		}
		return seen, d.failLocked("stuck", err)
	}
	return seen, ""
}
