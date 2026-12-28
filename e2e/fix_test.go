// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

// One test for each bug from the outside review. They only use what the first
// version offered too, so they can be run against it to see them fail.

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func (r *rig) decoy(file string) (d decoy) {
	for _, x := range r.state().Decoys {
		if strings.HasSuffix(x.Path, filepath.Base(file)) {
			return x
		}
	}
	return
}

type event struct {
	Type   string
	Detail struct{ Processes, Paused []pausedProc }
}
type pausedProc struct {
	PID   int
	Name  string
	Start int64
}

func (r *rig) events() (out []event) {
	b, _ := os.ReadFile(filepath.Join(r.home, "data", "events.jsonl"))
	for _, l := range bytes.Split(b, []byte("\n")) {
		var e event
		if json.Unmarshal(l, &e) == nil {
			out = append(out, e)
		}
	}
	return
}

// logged counts signed log entries of one type.
func (r *rig) logged(typ string) (n int) {
	for _, e := range r.events() {
		if e.Type == typ {
			n++
		}
	}
	return
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func steps(i *incident) string {
	var s []string
	for _, x := range i.Steps {
		s = append(s, x.Kind+": "+x.Text)
	}
	return strings.Join(s, "\n")
}

// 1, and 5 on Windows: the decoy that is put back must be armed again.
func TestFixDeletedDecoyIsReportedAndPutBack(t *testing.T) {
	r := start(t, "")
	must(t, os.Remove(r.a))
	r.until("Decoy removed", "alert")
	if d := r.decoy(r.a); d.Armed || d.Problem != "removed" {
		t.Errorf("a deleted decoy shows as %+v", d)
	}
	if r.logged("decoy_removed") != 1 {
		t.Error("not logged once")
	}
	must(t, r.do("putback", r.decoy(r.a).ID, ""))
	r.wait("the decoy to be armed again", func() bool { return r.decoy(r.a).Armed })
	r.run("later", "read="+r.a)
	r.until("later", "watching")
}

func TestFixReplacedDecoyIsLeftAlone(t *testing.T) {
	r := start(t, "")
	victim := filepath.Join(r.home, "victim")
	must(t, os.WriteFile(victim, []byte("precious"), 0o600))
	must(t, os.Remove(r.a))
	must(t, os.WriteFile(r.a, []byte("mine"), 0o600))
	files := map[string]string{r.a: "mine", victim: "precious"}
	if !win { // making links needs extra rights on Windows
		must(t, os.Remove(r.b))
		must(t, os.Symlink(victim, r.b))
		files[r.b] = "precious"
		r.wait("the link to be noticed", func() bool { return r.decoy(r.b).Problem == "replaced" })
	}
	r.wait("the replaced decoy to be noticed", func() bool { d := r.decoy(r.a); return d.Problem == "replaced" && !d.Armed })
	r.until("Decoy replaced", "alert")
	if r.do("putback", r.decoy(r.a).ID, "") == nil {
		t.Error("put back over someone's file")
	}
	must(t, r.do("quit", "", ""))
	r.client.Wait()
	for f, want := range files {
		if b, err := os.ReadFile(f); string(b) != want {
			t.Errorf("%s: %q %v", f, b, err)
		}
	}
}

// 2
func TestFixLeftoverNewFile(t *testing.T) {
	if win {
		t.Skip("Windows decoys are ordinary files and are never swapped")
	}
	r := start(t, "")
	must(t, os.WriteFile(r.a+".new", []byte("mine"), 0o600))
	p := r.run("reader", "read="+r.a)
	r.wait("the read to finish", func() bool { return got(p.beat) != "" })
	if n := strings.Count(got(p.beat), "aws_access_key_id"); n != 1 {
		t.Errorf("served %d times", n)
	}
	if b, _ := os.ReadFile(r.a + ".new"); string(b) != "mine" {
		t.Errorf("the leftover file was changed: %q", b)
	}
}

// 3
func TestFixDifferentProgramsRaiseOneAlert(t *testing.T) {
	r := start(t, "protect")
	p := r.run("first", "read="+r.a)
	r.until("first", "watching")
	q := r.run("second", "read="+r.b)
	r.until("Several programs", "alert")
	z := r.run("third", "read="+filepath.Join(r.home, ".kube", "config.bak"))
	r.until("third", "watching")
	time.Sleep(time.Second)
	n := 0
	for _, i := range r.state().Incidents {
		if i.Name == "Several programs" {
			n++
		}
		if i.Status == "paused" {
			t.Errorf("%s was paused", i.Name)
		}
	}
	if n != 1 || r.logged("combined_alert") != 1 {
		t.Errorf("%d combined alerts", n)
	}
	if !r.beating(p.beat) || !r.beating(q.beat) || !r.beating(z.beat) {
		t.Error("a combined alert paused something")
	}
}

// 4
func TestFixPausedSurvivesACrash(t *testing.T) {
	r := start(t, "protect")
	p := r.run("frozen", "read="+r.a, "read="+r.b)
	r.until("frozen", "paused")
	r.client.Process.Kill()
	r.client.Wait()
	r.wait("the crash guard to remove decoys", func() bool { _, e := os.Lstat(r.a); return e != nil })
	r.launch()
	i := r.until("frozen", "paused")
	if r.beating(p.beat) {
		t.Error("it was not frozen any more")
	}
	must(t, r.do("resume", i.ID, ""))
	if !r.beating(p.beat) {
		t.Error("it could not be released after the crash")
	}
}

func TestFixShutdownReleasesPaused(t *testing.T) {
	if win {
		t.Skip("Windows has no stop signal; TestSignOutReleasesPaused covers it there")
	}
	r := start(t, "protect")
	p := r.run("frozen", "read="+r.a, "read="+r.b)
	r.until("frozen", "paused")
	must(t, r.client.Process.Signal(syscall.SIGTERM))
	r.client.Wait()
	if !r.beating(p.beat) {
		t.Error("shutdown left a program frozen")
	}
}

// 6
func TestFixFakeInstallFolder(t *testing.T) {
	r := start(t, "protect")
	dir := filepath.Join(r.home, "Fake.app", "Contents", "MacOS")
	if win {
		dir = filepath.Join(r.home, "Windows Defender")
	}
	must(t, os.MkdirAll(dir, 0o755))
	evil := filepath.Join(dir, filepath.Base(exe("evil")))
	b, err := os.ReadFile(exe("stub"))
	must(t, err)
	must(t, os.WriteFile(evil, b, 0o755))
	try := func(args ...string) {
		c := &exec.Cmd{Path: evil, Args: append(args, "read="+r.a, "read="+r.b), Env: r.env}
		must(t, c.Start())
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
		r.wait(args[0]+" to be paused", func() bool {
			for _, i := range r.state().Incidents {
				if i.Actor.PID == c.Process.Pid {
					return i.Status == "paused"
				}
			}
			return false
		})
	}
	try(evil, r.out())
	if runtime.GOOS == "darwin" { // a program can claim any name for itself
		try("/Applications/Safari.app/Contents/MacOS/Safari", r.out())
	}
}

// 7
func TestFixRepeatedReadsAreLimited(t *testing.T) {
	if win {
		t.Skip("this trick needs a pipe; TestRepeatedOrdinaryReads covers Windows")
	}
	r := start(t, "")
	p := r.run("hammer", "peek="+r.a+"|60", "exit")
	p.cmd.Wait()
	time.Sleep(time.Second)
	n, unknown := r.logged("decoy_read_unattributed"), 0
	for _, i := range r.state().Incidents {
		if i.Status == "unknown" {
			unknown++
		}
	}
	t.Logf("60 quick reads: %d log entries, %d incidents", n, unknown)
	if n > 2 || unknown > 2 {
		t.Error("every repeated read was handled in full")
	}
	r.run("patient", "read="+r.a) // and a real reader still gets through
	r.until("patient", "watching")
}

// 8
func TestFixBriefConnectionIsSeen(t *testing.T) {
	r, l := start(t, "protect"), listener(t)
	r.run("quick", "read="+r.a, "brief="+l+"|300")
	if i := r.until("quick", "paused"); strings.Join(i.Signals, ",") != "new_connection" {
		t.Errorf("signals %v", i.Signals)
	}
}

func TestFixAgentConnectionsAreListed(t *testing.T) {
	r, l := start(t, "protect"), listener(t)
	p := r.run("codex", "read="+r.a, "sleep=800", "connect="+l)
	r.wait("the connection to be listed", func() bool {
		i := r.find("Codex")
		return i != nil && strings.Contains(steps(i), "info: Codex itself connected out to "+l)
	})
	if i := r.find("Codex"); i == nil || i.Status != "watching" || len(i.Signals) != 0 || !r.beating(p.beat) {
		t.Errorf("information was treated as evidence: %+v", i)
	}
}

// 9: the guard's parent is not the client here, as when the client has died
// before the guard looks.
func TestFixGuardIsToldItsParent(t *testing.T) {
	home := t.TempDir()
	data, file := filepath.Join(home, "data"), filepath.Join(home, "x.bak")
	must(t, os.MkdirAll(data, 0o700))
	if win {
		must(t, os.WriteFile(file, []byte("fake MARK1"), 0o600))
	} else {
		must(t, exec.Command("mkfifo", file).Run())
	}
	list, _ := json.Marshal([]map[string]any{{"id": "x", "path": file, "pipe": !win, "marks": []string{"MARK1"}}})
	must(t, os.WriteFile(filepath.Join(data, "decoys.json"), list, 0o600))
	must(t, os.WriteFile(filepath.Join(data, "running.json"), []byte(`{"port":1,"token":"x","pid":424242}`), 0o600))
	g := exec.Command(exe("lurewall-client"), "guard", "424242")
	g.Env = append(os.Environ(), "LWC_DATA="+data)
	if b, err := g.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	if _, err := os.Lstat(file); err == nil {
		t.Error("the guard left a decoy behind")
	}
}

func TestFixProjectDecoyCanBeRemoved(t *testing.T) {
	r := start(t, "")
	before := len(r.state().Decoys)
	dir := filepath.Join(r.home, "work")
	must(t, os.Mkdir(dir, 0o755))
	must(t, r.do("project", "", dir))
	file := filepath.Join(dir, ".env.backup")
	if _, err := os.Lstat(file); err != nil {
		t.Fatal(err)
	}
	must(t, r.do("unproject", r.decoy(file).ID, ""))
	if _, err := os.Lstat(file); err == nil {
		t.Error("the decoy is still there")
	}
	if n := len(r.state().Decoys); n != before || !win && n != 12 || win && n != 6 {
		t.Errorf("%d decoys left", n)
	}
	if r.do("unproject", r.decoy(r.a).ID, "") == nil {
		t.Error("a built-in decoy was removed")
	}
	time.Sleep(1500 * time.Millisecond)
	if r.find("Decoy removed") != nil {
		t.Error("removing it on purpose raised an alert")
	}
}

// Found while fixing run 3: with two readers on one pipe, macOS sometimes wakes
// only one of them at the end, and the other hung.
func TestTwoReadersAtOnceBothFinish(t *testing.T) {
	r := start(t, "")
	for round := 0; round < 12; round++ {
		both := []*prog{r.run("left", "read="+r.a, "exit"), r.run("right", "read="+r.a, "exit")}
		for _, p := range both {
			done := make(chan struct{})
			go func() { p.cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatalf("round %d: a reader hung", round)
			}
		}
	}
}

func TestRepeatedOrdinaryReads(t *testing.T) {
	r := start(t, "")
	count := func(name string) (n int) {
		for _, i := range r.state().Incidents {
			if i.Name == name || i.Name == name+".exe" {
				n++
			}
		}
		return
	}
	if win { // elsewhere each read is made to wait, so this would take minutes
		r.run("looper", "again="+r.a+"|300")
		r.until("looper", "watching")
		time.Sleep(3 * time.Second)
		if n, l := count("looper"), r.logged("decoy_read"); n != 1 || l != 1 {
			t.Errorf("300 reads by one program: %d incidents, %d log entries", n, l)
		}
	}
	const copies = 20
	hits, logged := r.decoy(r.a).Hits, r.logged("decoy_read")
	for i := 0; i < copies; i++ {
		r.run("copy", "read="+r.a)
	}
	r.wait("every copy to be handled", func() bool { return r.decoy(r.a).Hits >= hits+copies })
	n, l := count("copy"), r.logged("decoy_read")-logged
	t.Logf("%d copies of one program: %d incidents, %d log entries", copies, n, l)
	if n != 5 || l != 5 {
		t.Error("repeated runs were not limited to five")
	}
	r.run("patient", "read="+r.a) // another program is still noticed
	r.until("patient", "watching")
	r.run("copy", "read="+r.a, "read="+r.b) // and so is a copy that goes further
	r.until("copy", "alert")
}

func TestPausedProcessesAreLogged(t *testing.T) {
	r := start(t, "protect")
	p := r.run("frozen", "read="+r.a, "read="+r.b)
	r.until("frozen", "paused")
	want := map[string]bool{"pausing": false, "pause_result": false}
	for _, e := range r.events() {
		for _, q := range append(e.Detail.Processes, e.Detail.Paused...) {
			if q.PID == p.cmd.Process.Pid && strings.HasPrefix(q.Name, "frozen") && time.Since(time.UnixMilli(q.Start)).Abs() < time.Minute {
				want[e.Type] = true
			}
		}
	}
	for typ, ok := range want {
		if !ok {
			t.Errorf("%s does not name the process with its ID and start time", typ)
		}
	}
}
