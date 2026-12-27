// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
func wakeWatcher(d *Decoy) func() { return wake(d.Path) }

func wake(path string) func() {
	let := hold(path)
	return func() { time.AfterFunc(100*time.Millisecond, let) }
}

// hold opens one of our pipes for reading and writing at once. That never waits,
// and it frees everyone who is waiting to open it, in either direction. A program
// waiting on a pipe that is only deleted would wait for ever. When the returned
// function lets go, readers find the end of the file.
func hold(path string) func() {
	if _, err := identify(path); err != nil {
		return func() {}
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return func() {}
	}
	return func() { syscall.Close(fd) }
}

// Replaced in tests, to make each of them fail.
var (
	makePipe  = func(p string) error { return syscall.Mkfifo(p, 0o600) }
	swapFiles = exchange
)

const openPipe = syscall.O_WRONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

// watcher answers the readers of one decoy.
//
// Opening our own pipe for writing succeeds only because someone opened it for
// reading. So from that moment there is a read to report, and every way out of
// here reports it, whatever else goes wrong.
type watcher struct {
	s      *DecoySet
	d      *Decoy
	gen    int
	limit  *bucket
	onRead func(*Decoy, []int)
	onLost func(*Decoy, string)
}

func watchDecoy(s *DecoySet, d *Decoy, onRead func(*Decoy, []int), onLost func(*Decoy, string)) {
	if d.Plain {
		d.startPlain() // checkDecoys looks at it from then on
		return
	}
	d.mu.Lock()
	w := &watcher{s: s, d: d, gen: d.gen, limit: &bucket{burst: 5, every: 500 * time.Millisecond}, onRead: onRead, onLost: onLost}
	d.armed = d.lost == ""
	d.mu.Unlock()
	go w.run()
}

// stood says whether this watcher was told to stand down.
func (w *watcher) stood() bool {
	w.d.mu.Lock()
	defer w.d.mu.Unlock()
	return w.s.stop.Load() || w.d.gen != w.gen
}

func (w *watcher) run() {
	failures := 0
	for !w.stood() {
		fd, err := syscall.Open(w.d.Path, openPipe, 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			if w.stood() {
				return
			}
			problem := w.d.check()
			if _, lost := w.d.status(); problem == "" && lost == "" {
				// It is in place but can't be opened. That may pass; until it
				// does, nothing is being watched, and it must not look as if.
				w.d.setArmed(false)
				if failures++; failures < 5 {
					time.Sleep(200 * time.Millisecond)
					continue
				}
				problem = w.d.fail("unreachable", err)
			}
			if problem != "" {
				w.onLost(w.d, problem)
			}
			w.d.mu.Lock()
			id := w.d.id
			w.d.mu.Unlock()
			w.linger(id, nil) // it may become reachable again
			return
		}
		if failures > 0 {
			failures = 0
			w.d.setArmed(true)
		}
		w.s.busy.Add(1)
		if !w.stood() {
			w.limit.wait(w.stood)
		}
		if w.stood() {
			w.leave(fd)
			return
		}
		id, ours := w.d.owns(fd)
		if !ours {
			// Not our pipe: never write to it. If ours is still in place, this
			// one was put there only for a moment.
			syscall.Close(fd)
			problem := w.d.check()
			if _, lost := w.d.status(); problem != "" {
				w.onLost(w.d, problem)
			} else if lost == "" {
				w.onRead(w.d, nil)
			}
			w.s.busy.Add(-1)
			if _, lost := w.d.status(); lost != "" {
				return
			}
			continue
		}
		w.s.away.Add(1)
		aside, problem := w.d.takeAside()
		if aside == "" {
			w.s.away.Add(-1)
		}
		if problem != "" {
			w.onLost(w.d, problem)
		}
		if aside != "" {
			go func() {
				seen := w.serve(fd, aside, id, nil)
				w.s.busy.Add(-1)
				w.s.putAway(aside, id, seen, w.d.body, func(pids []int) { w.onRead(w.d, pids) })
			}()
			continue
		}
		seen := w.serve(fd, w.d.Path, id, nil)
		w.s.busy.Add(-1)
		w.linger(id, seen)
		return
	}
}

// leave is the way out when told to stand down. Usually it was this client that
// woke us, but a real reader may have come at the same moment.
func (w *watcher) leave(fd int) {
	defer w.s.busy.Add(-1)
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return
	}
	if id, err := identOf(&st); err == nil {
		for i := 0; i < 3; i++ {
			if pids := listReaders(id); len(pids) > 0 {
				w.onRead(w.d, pids)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// serve reports everyone who has this pipe open and then gives them the
// contents. Readers wait until we write, so it looks until no new one turns up:
// one that was slow to open must not slip past.
func (w *watcher) serve(fd int, path string, id ident, known map[int]bool) map[int]bool {
	seen := map[int]bool{}
	fresh := func(list []int) (out []int) {
		for _, p := range list {
			if !seen[p] && !known[p] {
				out = append(out, p)
			}
			seen[p] = true
		}
		return
	}
	pids := fresh(readersOf(path, id))
	w.onRead(w.d, pids) // returns only after any pause has been applied
	for len(pids) > 0 {
		if pids = fresh(readersOf(path, id)); len(pids) > 0 {
			w.onRead(w.d, pids)
		}
	}
	for b := w.d.body; len(b) > 0; {
		n, e := syscall.Write(fd, b)
		if e == syscall.EINTR {
			continue
		}
		if e != nil {
			break
		}
		b = b[n:]
	}
	if late := fresh(listReaders(id)); len(late) > 0 {
		w.onRead(w.d, late)
	}
	syscall.Close(fd)
	return seen
}

// putAway looks after a pipe that was swapped out and served, and deletes it
// about two seconds later. Deleting it at once can make a program that was just
// looking up the decoy's name fail, on macOS. Until then somebody may still open
// it: whoever does is reported, and gets an answer. It also frees readers macOS
// forgot to tell that the data has ended, which happens when two share a pipe.
func (s *DecoySet) putAway(path string, id ident, seen map[int]bool, body []byte, onRead func([]int)) {
	defer s.away.Add(-1)
	if seen == nil {
		seen = map[int]bool{}
	}
	fresh := func(list []int) (out []int) {
		for _, p := range list {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		return
	}
	empty := false // the first readers have all gone
	begin, wait := time.Now(), 10*time.Millisecond
	for !s.stop.Load() {
		there := letIn(path, id, func() []byte {
			pids := readersOf(path, id)
			now := fresh(pids)
			if len(now) > 0 || empty && len(pids) == 0 {
				onRead(now)
			}
			if len(now) == len(pids) && (len(now) > 0 || empty) {
				return body // only new ones: they get the contents too
			}
			return nil
		})
		empty = empty || !there
		age, longest := time.Since(begin), 50*time.Millisecond
		if age > time.Minute || age > 2*time.Second && !there {
			break
		}
		if age > 2*time.Second {
			longest = time.Second
		}
		time.Sleep(wait)
		wait = min(wait*2, longest)
	}
	let := hold(path)
	_ = os.Remove(path)
	time.Sleep(50 * time.Millisecond) // for one that had just found the name
	if now := fresh(listReaders(id)); len(now) > 0 {
		onRead(now)
	}
	let()
}

// letIn opens a pipe only if someone has it open, or is waiting to, for reading.
// That lets the waiting ones in. It says whether anyone was there.
func letIn(path string, id ident, answer func() []byte) bool {
	fd, err := syscall.Open(path, openPipe|syscall.O_NONBLOCK, 0)
	for err == syscall.EINTR {
		fd, err = syscall.Open(path, openPipe|syscall.O_NONBLOCK, 0)
	}
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return false
	}
	if now, err := identOf(&st); err != nil || !now.same(id) {
		return false
	}
	_, _ = syscall.Write(fd, answer())
	return true
}

// linger keeps answering a pipe that could not be renewed. The decoy already
// counts as not watched, but as long as the pipe is there somebody can open it,
// and would hang for ever, unreported, if nobody answered.
func (w *watcher) linger(id ident, known map[int]bool) {
	for !w.stood() {
		if now, err := identify(w.d.Path); err != nil || !now.same(id) {
			if err == nil || errors.Is(err, os.ErrNotExist) || errors.Is(err, errNotOurs) {
				return // nothing of ours is left there
			}
			time.Sleep(time.Second)
			continue
		}
		// While an earlier reader still has it open, waiting for the next one is
		// not possible: look again and again instead.
		fd, err := syscall.Open(w.d.Path, openPipe|syscall.O_NONBLOCK, 0)
		waited := err == syscall.ENXIO // nobody has it open
		if waited {
			known = nil
			fd, err = syscall.Open(w.d.Path, openPipe, 0)
		}
		if err != nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		w.s.busy.Add(1)
		if w.stood() {
			w.leave(fd)
			return
		}
		var st syscall.Stat_t
		if e := syscall.Fstat(fd, &st); e == nil {
			if now, e := identOf(&st); e != nil || !now.same(id) {
				syscall.Close(fd)
				w.s.busy.Add(-1)
				continue
			}
		}
		if !waited {
			time.Sleep(20 * time.Millisecond) // our opening lets a waiting one in
			someone := false
			now := map[int]bool{}
			look := func() {
				for _, p := range listReaders(id) {
					now[p] = true
					someone = someone || !known[p]
				}
			}
			if look(); !someone {
				time.Sleep(20 * time.Millisecond)
				look()
			}
			if !someone {
				syscall.Close(fd)
				w.s.busy.Add(-1)
				known = now
				time.Sleep(200 * time.Millisecond)
				continue
			}
		} else {
			_ = syscall.SetNonblock(fd, true) // never get stuck on a pipe nobody empties
		}
		w.limit.wait(w.stood)
		known = w.serve(fd, w.d.Path, id, known)
		w.s.busy.Add(-1)
	}
}

// owns says whether this open file is the very pipe we made.
func (d *Decoy) owns(fd int) (ident, bool) {
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		return ident{}, false
	}
	id, err := identOf(&st)
	d.mu.Lock()
	defer d.mu.Unlock()
	return id, err == nil && id.same(d.id)
}

// takeAside moves the pipe being read to a unique name and puts a fresh one in
// its place, in one step, so these readers get exactly one copy and nobody else
// can join them. If that fails, whatever the reason, it says so and the caller
// still has readers to report.
func (d *Decoy) takeAside() (aside, problem string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.checkLocked(); p != "" || d.lost != "" {
		return "", p
	}
	aside, err := d.renewLocked()
	if err == nil {
		return aside, ""
	}
	if errors.Is(err, errMisplaced) {
		return "", d.failLocked("replaced", err)
	}
	if p := d.checkLocked(); p != "" { // it went, or was replaced, meanwhile
		return "", p
	}
	return "", d.failLocked("stuck", err)
}

var errMisplaced = errors.New("a file that was put there at the last moment could not be put back")

// renewLocked makes the new pipe in the client's own folder and swaps it into
// place from there. So the old one leaves the decoy's folder in the same step,
// and a program reading that whole folder can't come across it. If the two are
// on different disks it has to be done beside the decoy instead.
func (d *Decoy) renewLocked() (aside string, err error) {
	name := asideMark + randFrom(alnum, 12)
	if d.old != "" && os.MkdirAll(d.old, 0o700) == nil {
		aside = filepath.Join(d.old, filepath.Base(d.Path)+name)
		if err = d.swapIn(aside); err == nil || errors.Is(err, errNotOurs) || errors.Is(err, errMisplaced) {
			return aside, err
		}
	}
	aside = d.Path + name
	return aside, d.swapIn(aside)
}

func (d *Decoy) swapIn(aside string) error {
	make := makePipe
	if d.Plain {
		make = func(p string) error { return writePlain(p, d.body) }
	}
	if err := make(aside); err != nil {
		return err
	}
	fresh, err := d.look(aside)
	if err != nil {
		_ = os.Remove(aside)
		return err
	}
	if err := swapFiles(aside, d.Path); err != nil {
		_ = os.Remove(aside)
		return err
	}
	if id, err := d.look(aside); err != nil || !id.same(d.id) {
		// Theirs was swapped in at the last instant: give it back untouched.
		if err := swapFiles(aside, d.Path); err != nil {
			return fmt.Errorf("%w: it is now %s (%v)", errMisplaced, aside, err)
		}
		if id, err := d.look(aside); err == nil && id.same(fresh) {
			_ = os.Remove(aside)
		}
		return errNotOurs
	}
	d.id = fresh
	return nil
}

// renew tries again to replace a pipe that got stuck. It returns false if the
// pipe at the path is not ours, so there is nothing to renew.
func (d *Decoy) renew() (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id, err := d.look(d.Path); err != nil || !id.same(d.id) {
		return false, nil
	}
	aside, err := d.renewLocked()
	if err != nil {
		return true, err
	}
	d.gen++
	d.lost, d.why = "", ""
	let := wake(aside) // the old watcher waits on the old pipe
	_ = os.Remove(aside)
	let()
	return true, nil
}

// readersOf names the programs that have this pipe open for reading. They were
// woken a moment ago and may still be on their way out of open(), when their new
// file is not listed yet, so it stops once two looks in a row agree. While nobody
// is listed but someone still has the pipe open, it keeps looking for two seconds.
func readersOf(path string, id ident) []int {
	var last []int
	begin := time.Now()
	for wait := 3 * time.Millisecond; ; wait = min(wait*2, 50*time.Millisecond) {
		time.Sleep(wait)
		pids := listReaders(id)
		slices.Sort(pids)
		if len(pids) > 0 && slices.Equal(pids, last) {
			return pids
		}
		if over := time.Since(begin) > 2*time.Second; over || len(pids) == 0 && !hasReader(path, id) {
			if len(pids) == 0 && !over { // it may have been listed just now
				pids = listReaders(id)
			}
			return pids
		}
		last = pids
	}
}

// hasReader says whether anyone at all has this pipe open for reading, listed or
// not. Opening it once more without waiting is refused only when nobody has. If
// the pipe can't be reached it can't tell, and says yes.
func hasReader(path string, id ident) bool {
	if now, err := identify(path); err != nil || !now.same(id) {
		return true
	}
	fd, err := syscall.Open(path, openPipe|syscall.O_NONBLOCK, 0)
	if err == nil {
		syscall.Close(fd)
	}
	return err != syscall.ENXIO
}

func watchSession(func()) {} // the system sends a signal instead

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
	return "ok", "Every pipe decoy identifies the exact process that opens it. The ordinary files only show that somebody read them."
}
func enableDeepWatch(*App) error { return nil }

const sensorLimits = "Each decoy is a named pipe, not an ordinary file. The program that opens it has to wait until this app answers, which is how the app sees who it is first. No administrator rights are needed. A careful attacker can tell: a file listing shows the decoy as a pipe with no size, and a program that only reads ordinary files will skip it. For those there are ordinary files next to the pipes. The app sees that one was read, about a second later, but never by whom, so it says \"Unknown program\" and never pauses anything for it. It can't see a program that switches off its own read times first, a second read within the same second, or anything on a disk that does not record reads. A program that puts the read time back, or clones the file, is seen. A backup, a search tool or a preview that reads these files looks the same as a thief. Alerts still hand over the fake contents."
