// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func plantPlain(t *testing.T) (*DecoySet, *Decoy) {
	t.Helper()
	s := &DecoySet{dir: t.TempDir()}
	d, err := s.plantAs(plainRecipes[0], t.TempDir(), false, true)
	if err != nil {
		t.Fatal(err)
	}
	d.startPlain()
	t.Cleanup(func() { s.removeAll(); s.settle(5 * time.Second) })
	return s, d
}

func sh(t *testing.T, script, path string) {
	t.Helper()
	if b, err := exec.Command("/bin/sh", "-c", script, path).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v %s", script, err, b)
	}
}

func TestOrdinaryDecoyShowsWhatHappened(t *testing.T) {
	s, d := plantPlain(t)
	if armed, lost := d.status(); !armed || lost != "" {
		t.Fatalf("armed %v, problem %q", armed, lost)
	}
	type step struct {
		name, script string
		want         plainSeen
	}
	linux := runtime.GOOS != "darwin" // there the change time moves as well
	steps := []step{
		{"nothing", `true`, plainSeen{}},
		{"listing it", `ls -la "$0"`, plainSeen{}},
		{"cat", `cat "$0"`, plainSeen{read: true}},
		{"cat again", `cat "$0"`, plainSeen{read: true}},
		{"one byte", `head -c 1 "$0"`, plainSeen{read: true}},
		{"nothing after that", `true`, plainSeen{}},
		{"other settings", `chmod 644 "$0"`, plainSeen{touched: true}},
		// macOS can't tell this from a read with mmap: both leave the present time.
		// It is reported all the same, as a read.
		{"the read time set to now", `touch -a "$0"`, plainSeen{read: true, touched: linux}},
		{"mmap", `python3 -c 'import sys,mmap; f=open(sys.argv[1],"rb"); mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)[:]' "$0"`, plainSeen{read: true}},
		{"a read, with the time set to another day", `cat "$0"; touch -a -t 202001010000 "$0"`, plainSeen{read: true, touched: true}},
		{"a read after a time set by hand", `touch -a "$0"; cat "$0"`, plainSeen{read: true, touched: linux}},
		{"a read, with only the read time put back", `python3 e2e/readback.py "$0"`, plainSeen{touched: true}},
		{"and again", `python3 e2e/readback.py "$0"`, plainSeen{touched: true}},
		{"nothing in the end", `true`, plainSeen{}},
	}
	if runtime.GOOS == "darwin" {
		steps = append(steps, step{"a clone, deleted at once", `cp -c "$0" "$0.x" && rm "$0.x"`, plainSeen{copied: true}},
			step{"cat after the clone", `cat "$0"`, plainSeen{read: true}},
			step{"another clone", `cp -c "$0" "$0.x" && rm "$0.x"`, plainSeen{copied: true}},
			step{"nothing after the clones", `true`, plainSeen{}})
	}
	for _, c := range steps {
		sh(t, c.script, d.Path)
		if seen, problem := s.lookPlain(d); seen != c.want || problem != "" {
			t.Errorf("%s: saw %+v, not %+v; problem %q", c.name, seen, c.want, problem)
		}
	}
	// put back to exactly what it was before the read
	st, _ := os.Stat(d.Path)
	sh(t, `cat "$0"`, d.Path)
	if err := os.Chtimes(d.Path, st.ModTime().Add(-time.Hour), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if seen, _ := s.lookPlain(d); seen != (plainSeen{touched: true}) {
		t.Errorf("a read time that was put back: saw %+v", seen)
	}
}

func TestOrdinaryDecoyThatIsLost(t *testing.T) {
	for script, want := range map[string]string{
		`rm "$0"`:                            "removed",
		`mv "$0" "$0.x"`:                     "removed",
		`echo mine > "$0.n"; mv "$0.n" "$0"`: "replaced",
		`echo more >> "$0"`:                  "changed",
		`touch "$0"`:                         "changed",
		`rm "$0"; ln -s /etc/hosts "$0"`:     "replaced",
	} {
		s, d := plantPlain(t)
		sh(t, script, d.Path)
		if _, problem := s.lookPlain(d); problem != want {
			t.Errorf("%s: %q, not %q", script, problem, want)
		}
		if armed, _ := d.status(); armed {
			t.Errorf("%s: it still counts as watched", script)
		}
		if _, problem := s.lookPlain(d); problem != "" {
			t.Errorf("%s: reported twice", script)
		}
	}
}

func TestOrdinaryDecoyOnADiskWithoutReadTimes(t *testing.T) {
	keep := readByte
	defer func() { readByte = keep }()
	readByte = func(*os.File) error { return nil }
	s, d := plantPlain(t)
	if armed, lost := d.status(); armed || lost != "blind" {
		t.Fatalf("armed %v, problem %q", armed, lost)
	}
	if seen, problem := s.lookPlain(d); seen != (plainSeen{}) || problem != "" {
		t.Errorf("saw %+v, %q", seen, problem)
	}
	readByte = keep
	if ours, err := d.renew(); !ours || err != nil {
		t.Fatalf("not renewed: %v %v", ours, err)
	}
	if seen, problem := s.lookPlain(d); seen != (plainSeen{}) || problem != "" {
		t.Errorf("halfway through being put back: saw %+v, %q", seen, problem)
	}
	d.startPlain()
	sh(t, `cat "$0"`, d.Path)
	if seen, _ := s.lookPlain(d); !seen.read {
		t.Error("not watched after it was put back")
	}
}

func TestOrdinaryDecoysAreCleanedUp(t *testing.T) {
	s, d := plantPlain(t)
	other := filepath.Join(filepath.Dir(d.Path), "mine")
	if err := os.WriteFile(other, []byte("a real file"), 0o600); err != nil {
		t.Fatal(err)
	}
	// what a crash in the middle of a swap leaves
	old := filepath.Join(s.dir, oldFolder)
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(old, "credentials.old"+asideMark+"abc")
	theirs := filepath.Join(old, "credentials.old"+asideMark+"def")
	if err := os.WriteFile(left, d.body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(theirs, []byte("somebody's own file, moved here by accident"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := cleanManifest(s.dir); len(p) > 0 {
		t.Error(p)
	}
	for _, p := range []string{d.Path, left} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("left behind: %s", p)
		}
	}
	for _, p := range []string{other, theirs} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("deleted something that is not ours: %s", p)
		}
	}
}

func TestOrdinaryDecoysAreHiddenAndNeverOverwrite(t *testing.T) {
	home := t.TempDir()
	taken := map[string]bool{}
	for _, r := range homeRecipes {
		taken[r.rel] = true
	}
	for _, r := range plainRecipes {
		if !strings.HasPrefix(r.rel, ".") || taken[r.rel] {
			t.Errorf("%s: not hidden, or already used", r.rel)
		}
		if body, marks := r.make(); !bytes.Contains([]byte(body), []byte(marks[0])) {
			t.Errorf("%s: could not be recognised again", r.rel)
		}
		p := filepath.Join(home, r.rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("real"), 0o600); err != nil {
			t.Fatal(err)
		}
		s := &DecoySet{dir: t.TempDir()}
		if _, err := s.plantAs(r, home, false, true); err == nil {
			t.Errorf("%s: planted over a real file", r.rel)
		}
		s.removeAll()
		if b, _ := os.ReadFile(p); string(b) != "real" {
			t.Errorf("%s: a real file was changed", r.rel)
		}
	}
}

func TestNamelessReadsAreNeverBlamedOrPaused(t *testing.T) {
	a := testApp(t)
	defer close(a.quit)
	a.cfg.Mode = "protect"
	at := time.Now()
	a.plainRead(&Decoy{Path: "/x/one"}, plainSeen{read: true}, at)
	if len(a.incidents) != 1 || a.incidents[0].Name != "Unknown program" || a.incidents[0].Actor.PID != 0 {
		t.Fatalf("%+v", a.incidents)
	}
	a.mu.Lock()
	a.cluster("77/1", "cat", "/x/pipe", at.Add(6*time.Minute))
	n := len(a.incidents)
	a.cluster("77/1", "cat", "/x/pipe", at.Add(10*time.Minute)) // it comes back to the same pipe
	a.mu.Unlock()
	if n != 1 {
		t.Errorf("combined after more than five minutes")
	}
	a.plainRead(&Decoy{Path: "/x/two"}, plainSeen{read: true}, at.Add(14*time.Minute))
	last := a.incidents[len(a.incidents)-1]
	if last.Name != "Several decoys were read" || last.Status != "alert" || last.Actor.PID != 0 {
		t.Errorf("no combined alert: %+v", last)
	}
	for _, in := range a.incidents {
		if in.Status == "paused" || len(in.paused) > 0 {
			t.Errorf("paused: %+v", in)
		}
	}
}
