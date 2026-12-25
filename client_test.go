// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func table(ps ...Proc) map[int]Proc {
	m := map[int]Proc{}
	for i, p := range ps {
		p.Start = int64(1000 * (i + 1))
		if p.Path == "" {
			p.Path = p.Name
		}
		m[p.PID] = p
	}
	return m
}

func TestActor(t *testing.T) {
	cases := []struct {
		name string
		pid  int
		tab  map[int]Proc
		want int
	}{
		{"agent behind cat", 14, table(Proc{PID: 1, Name: "launchd"}, Proc{PID: 10, PPID: 1, Name: "Terminal", Path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"},
			Proc{PID: 11, PPID: 10, Name: "login"}, Proc{PID: 12, PPID: 11, Name: "-zsh"}, Proc{PID: 13, PPID: 12, Name: "claude"}, Proc{PID: 14, PPID: 13, Name: "cat"}), 13},
		{"person typing cat", 14, table(Proc{PID: 1, Name: "launchd"}, Proc{PID: 11, PPID: 1, Name: "login"}, Proc{PID: 12, PPID: 11, Name: "-zsh"}, Proc{PID: 14, PPID: 12, Name: "cat"}), 14},
		{"background script", 14, table(Proc{PID: 1, Name: "launchd"}, Proc{PID: 12, PPID: 1, Name: "bash"}, Proc{PID: 14, PPID: 12, Name: "cat"}), 12},
		{"windows agent", 34, table(Proc{PID: 8, Name: "explorer.exe", Path: `C:\Windows\explorer.exe`}, Proc{PID: 30, PPID: 8, Name: "WindowsTerminal.exe"}, Proc{PID: 31, PPID: 30, Name: "powershell.exe"},
			Proc{PID: 32, PPID: 31, Name: "codex.exe"}, Proc{PID: 33, PPID: 32, Name: "cmd.exe"}, Proc{PID: 34, PPID: 33, Name: "type.exe"}), 32},
	}
	for _, c := range cases {
		a, _, ok := findActor(c.pid, 999, c.tab)
		if !ok || a.PID != c.want {
			t.Errorf("%s: got %d, want %d", c.name, a.PID, c.want)
		}
	}
	// Whatever started both the client and the attacker is never blamed, and
	// neither is an ordinary program further up.
	h := table(Proc{PID: 5, Name: "claude"}, Proc{PID: 6, PPID: 5, Name: "python3"}, Proc{PID: 999, PPID: 6, Name: "lurewall-client"}, Proc{PID: 7, PPID: 6, Name: "thief"}, Proc{PID: 9, PPID: 7, Name: "cat"})
	if a, _, _ := findActor(9, 999, h); a.PID != 7 {
		t.Errorf("harness: blamed %d", a.PID)
	}
	n := table(Proc{PID: 50, Name: "npm"}, Proc{PID: 51, PPID: 50, Name: "sh"}, Proc{PID: 52, PPID: 51, Name: "node"}, Proc{PID: 53, PPID: 52, Name: "sh"}, Proc{PID: 54, PPID: 53, Name: "cat"})
	if a, _, _ := findActor(54, 999, n); a.PID != 52 {
		t.Errorf("install script: blamed %d", a.PID)
	}
	reused := table(Proc{PID: 20, PPID: 21, Name: "evil"}, Proc{PID: 21, Name: "innocent"})
	p := reused[21]
	p.Start = 90000
	reused[21] = p
	if a, _, _ := findActor(20, 999, reused); a.PID != 20 {
		t.Error("blamed a process that only reused the parent's ID")
	}
}

func TestSystemReaderNeedsRealPath(t *testing.T) {
	if systemReader("/tmp/mds") || systemReader("mds") {
		t.Error("a look-alike name was given a pass")
	}
}

func TestLogTamper(t *testing.T) {
	fresh := func() (string, *EventLog) {
		dir := t.TempDir()
		l, _, err := openLog(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"plain", "quote\" \\ \n\x00\x7f", "zażółć 🪝", "bad\xffutf8"} {
			if err := l.Append("decoy_read", s, map[string]any{"decoy": s, "n": 1, "list": []string{s}}); err != nil {
				t.Fatal(err)
			}
		}
		return dir, l
	}
	dir, l := fresh()
	if r := l.Verify(); !r.OK || r.Entries != 4 {
		t.Fatalf("clean log: %+v", r)
	}
	l.Close()
	if l2, bad, err := openLog(dir); err != nil || bad != "" || l2.seq != 4 {
		t.Fatalf("reopen: %v %q", err, bad)
	} else {
		l2.Close()
	}
	for name, f := range map[string]func([][]byte) [][]byte{
		"edit":     func(x [][]byte) [][]byte { x[1] = bytes.Replace(x[1], []byte(`"n":1`), []byte(`"n":2`), 1); return x },
		"delete":   func(x [][]byte) [][]byte { return append(x[:1], x[2:]...) },
		"reorder":  func(x [][]byte) [][]byte { x[1], x[2] = x[2], x[1]; return x },
		"truncate": func(x [][]byte) [][]byte { return x[:2] },
	} {
		dir, l := fresh()
		l.Close()
		p := filepath.Join(dir, "events.jsonl")
		b, _ := os.ReadFile(p)
		lines := f(bytes.SplitAfter(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")))
		os.WriteFile(p, append(bytes.TrimSuffix(bytes.Join(lines, nil), []byte("\n")), '\n'), 0o600)
		if verifyLog(dir, l.key.Public().(ed25519.PublicKey)).OK {
			t.Errorf("%s was not detected", name)
		}
		l2, bad, err := openLog(dir)
		if err != nil || bad == "" {
			t.Errorf("%s: damaged log was extended", name)
		} else {
			l2.Close()
		}
	}
}

func TestDecoysNeverOverwriteOrDeleteRealFiles(t *testing.T) {
	home, data := t.TempDir(), t.TempDir()
	real := filepath.Join(home, ".npmrc.bak")
	os.WriteFile(real, []byte("mine"), 0o600)
	s := &DecoySet{dir: data}
	n := 0
	for _, r := range homeRecipes {
		if _, err := s.plant(r, home, false); err == nil {
			n++
		}
	}
	if n != len(homeRecipes)-1 {
		t.Fatalf("planted %d", n)
	}
	mine := s.list[0].Path // someone replaces a decoy with a real file
	os.Remove(mine)
	os.WriteFile(mine, []byte("also mine"), 0o600)
	s.removeAll()
	for _, p := range []string{real, mine} {
		if b, _ := os.ReadFile(p); !strings.Contains(string(b), "mine") {
			t.Errorf("%s was lost", p)
		}
	}
	left, _ := os.ReadDir(home)
	if len(left) != 2 {
		t.Errorf("leftovers: %v", left)
	}
}

func TestNeverPauseList(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	for _, p := range []Proc{{PID: 1, Name: "launchd"}, {PID: 90, Name: "WindowServer"}, {PID: 90, Name: "Finder"}, {PID: 90, Name: "explorer.exe"}, {PID: 90, Name: "CSRSS.EXE"},
		{PID: 90, Name: "MsMpEng.exe"}, {PID: 90, Name: "falcon-sensor"}, {PID: 90, Name: "santad"}, {PID: 90, Name: "x", Path: "/System/Library/x"}, {PID: 90, Name: "x", Path: "/usr/libexec/x"},
		{PID: 90, Name: "x.exe", Path: `C:\Windows\System32\x.exe`}, {PID: 90, Name: "Safari", Path: "/Applications/Safari.app/Contents/MacOS/Safari"}, {PID: 90, Name: "lurewall-client"}} {
		if !protected(p) {
			t.Errorf("%s %s could be paused", p.Name, p.Path)
		}
	}
	for _, p := range []Proc{{PID: 90, Name: "claude"}, {PID: 90, Name: "node", Path: "/opt/homebrew/bin/node"}, {PID: 90, Name: "cat", Path: "/bin/cat"},
		{PID: 90, Name: "powershell.exe", Path: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`}, {PID: 90, Name: "evil.exe", Path: `C:\Users\p\evil.exe`}} {
		if protected(p) {
			t.Errorf("%s could never be paused", p.Name)
		}
	}
}

func TestPauseIsOptInAndLocked(t *testing.T) {
	a := testApp(t)
	a.cfg.Mode = "alert"
	in := &Incident{Status: "watching", Actor: Proc{PID: 1 << 30}, decoys: map[string]bool{"d": true}, signals: map[string]bool{"x": true}}
	a.decide(in)
	if in.Status != "alert" {
		t.Errorf("status %s", in.Status)
	}
	pauseProven["linux"], pauseProven["darwin"], pauseProven["windows"] = false, false, false
	defer func() { pauseProven["linux"] = true }()
	if a.command("mode", "", "protect") == nil {
		t.Error("pausing was unlocked on an unproven system")
	}
}

func testApp(t *testing.T) *App {
	dir := t.TempDir()
	l, _, err := openLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	return &App{dir: dir, home: dir, log: l, cfg: Config{Mode: "protect"}, procs: newProcTable(), decoys: &DecoySet{dir: dir}, quit: make(chan struct{})}
}

func TestNoPauseWithoutTwoSigns(t *testing.T) {
	a := testApp(t)
	one := &Incident{Status: "watching", decoys: map[string]bool{"d": true}, signals: map[string]bool{}}
	a.decide(one)
	two := &Incident{Status: "watching", decoys: map[string]bool{}, signals: map[string]bool{"new_connection": true}}
	a.decide(two)
	if one.Status != "watching" || two.Status != "watching" {
		t.Error("acted on a single sign")
	}
}

func TestNoPauseWithoutSignedIntent(t *testing.T) {
	a := testApp(t)
	a.log.Close()
	in := &Incident{Status: "watching", Actor: Proc{PID: 1 << 30}, decoys: map[string]bool{"d": true}, signals: map[string]bool{"x": true}}
	a.decide(in)
	if in.Status != "watching" || in.Held != 0 || a.logNote == "" {
		t.Errorf("status %s", in.Status)
	}
	if _, err := json.Marshal(in); err != nil {
		t.Fatal(err)
	}
}
