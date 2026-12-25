// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"os"
	"slices"
	"syscall"
	"time"
)

// On macOS a decoy is a named pipe. Opening it to read blocks the reader until
// we supply the contents, so we can see exactly which process is asking and
// decide before it gets a single byte. This needs no administrator rights.
const usePipes = true

func createDecoy(d *Decoy) error { return syscall.Mkfifo(d.Path, 0o600) }

func samePath(a, b string) bool { return a == b }

// Only Windows matches reads by path; here the pipe itself says who is reading.
func realPath(p string) string { return p }

// ident is one exact pipe. While a watcher waits on a pipe the system keeps it
// alive, so its number can't be handed to a look-alike.
type ident struct{ dev, ino uint64 }

func (a ident) same(b ident) bool { return a == b && a.ino != 0 }

func identOf(st *syscall.Stat_t) (ident, error) {
	if st.Mode&syscall.S_IFMT != syscall.S_IFIFO || int(st.Uid) != os.Getuid() {
		return ident{}, errNotOurs
	}
	return ident{uint64(st.Dev), uint64(st.Ino)}, nil
}

// identify never follows a link.
func identify(p string) (ident, error) {
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		return ident{}, err
	}
	return identOf(&st)
}

// wakeWatcher lets a watcher that is waiting on this pipe notice it must stop.
// The returned function lets go again.
func wakeWatcher(d *Decoy) func() {
	fd, err := syscall.Open(d.Path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return func() {}
	}
	return func() { time.AfterFunc(100*time.Millisecond, func() { syscall.Close(fd) }) }
}

func watchDecoy(s *DecoySet, d *Decoy, onRead func(*Decoy, []int), onLost func(*Decoy, string)) {
	d.mu.Lock()
	gen := d.gen
	d.armed = true
	d.mu.Unlock()
	stood := func() bool { // told to stand down
		d.mu.Lock()
		defer d.mu.Unlock()
		return s.stop.Load() || d.gen != gen
	}
	limit := &bucket{burst: 5, every: 500 * time.Millisecond}
	go func() {
		for !stood() {
			fd, err := syscall.Open(d.Path, syscall.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err == syscall.EINTR {
				continue
			}
			if stood() {
				if err == nil {
					syscall.Close(fd)
				}
				return
			}
			if err == nil {
				limit.wait(stood)
			}
			aside, problem := "", ""
			if err == nil {
				aside, problem = d.takeAside(fd)
			} else {
				problem = d.check()
			}
			if problem != "" {
				onLost(d, problem)
			}
			if err != nil || aside == "" {
				if err == nil {
					syscall.Close(fd) // never write to something we did not make
				}
				if _, lost := d.status(); lost != "" {
					return
				}
				time.Sleep(200 * time.Millisecond)
				continue
			}
			go func() {
				defer os.Remove(aside)
				// Every reader waits until we write, so look until no new one
				// turns up: one that was slow to open must not slip past.
				seen := map[int]bool{}
				for first := true; ; first = false {
					var pids []int
					for _, p := range readersOf(aside) {
						if !seen[p] {
							seen[p] = true
							pids = append(pids, p)
						}
					}
					if len(pids) == 0 && !first {
						break
					}
					onRead(d, pids) // returns only after any pause has been applied
					if len(pids) == 0 {
						break
					}
				}
				for b := d.body; len(b) > 0; {
					n, e := syscall.Write(fd, b)
					if e == syscall.EINTR {
						continue
					}
					if e != nil {
						break
					}
					b = b[n:]
				}
				syscall.Close(fd)
				wakeReaders(aside, s.stop.Load)
			}()
			if problem != "" {
				return
			}
		}
	}()
}

// takeAside moves the pipe being read to a unique name and puts a fresh one in
// its place, so these readers get exactly one copy and nobody else can join
// them. It touches nothing unless both the open pipe and the path are ours.
func (d *Decoy) takeAside(fd int) (aside, problem string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return "", ""
	}
	if id, err := identOf(&st); err != nil || !id.same(d.id) {
		return "", d.checkLocked()
	}
	if p := d.checkLocked(); p != "" || d.lost != "" {
		return "", p
	}
	aside = d.Path + asideMark + randFrom(alnum, 12)
	if syscall.Mkfifo(aside, 0o600) != nil {
		return "", d.checkLocked()
	}
	fresh, err := identify(aside)
	if err != nil {
		return "", d.checkLocked()
	}
	if err := exchange(aside, d.Path); err != nil {
		_ = os.Remove(aside)
		return "", d.checkLocked()
	}
	if id, err := identify(aside); err != nil || !id.same(d.id) {
		// Theirs was swapped in at the last instant: give it back untouched.
		if exchange(aside, d.Path) == nil {
			if id, err := identify(aside); err == nil && id.same(fresh) {
				_ = os.Remove(aside)
			}
		}
		return "", d.checkLocked()
	}
	d.id = fresh
	return aside, ""
}

func watchSession(func()) {} // the system sends a signal instead

// readersOf returns the programs that have this pipe open for reading. They were
// woken a moment ago and may still be on their way out of open(), when their new
// file is not listed yet, so it stops once two looks in a row agree. With nobody
// there it soon gives up: that program opened the pipe and left at once.
func readersOf(path string) []int {
	var last []int
	for wait := 3 * time.Millisecond; ; wait *= 2 {
		time.Sleep(wait)
		pids := listReaders(path)
		slices.Sort(pids)
		if len(pids) > 0 && slices.Equal(pids, last) || wait > 40*time.Millisecond {
			return pids
		}
		last = pids
	}
}

// Absolute paths, so a poisoned PATH can't swap the tools we rely on.
func tool(name string) string {
	for _, d := range []string{"/usr/sbin/", "/usr/bin/", "/bin/", "/sbin/"} {
		if _, err := os.Stat(d + name); err == nil {
			return d + name
		}
	}
	return name
}

func sensorNote(*App) (state, text string) {
	return "ok", "Every decoy identifies the exact process that opens it."
}
func enableDeepWatch(*App) error { return nil }

const sensorLimits = "Each decoy is a named pipe, not an ordinary file. The program that opens it has to wait until this app answers, which is how the app sees who it is first. No administrator rights are needed. A careful attacker can tell: a file listing shows the decoy as a pipe with no size, and a program that only reads ordinary files will skip it and never be noticed. Alerts still hand over the fake contents."
