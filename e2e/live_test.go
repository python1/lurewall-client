// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

// Live attack tests: the real client, real processes, real pauses. They freeze
// programs on purpose, so they only run where that can't hurt anyone.
//
//	LWC_DISPOSABLE=yes go test -tags live -v ./e2e
package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const win = runtime.GOOS == "windows"

var bin string

func TestMain(m *testing.M) {
	if os.Getenv("LWC_DISPOSABLE") != "yes" {
		fmt.Println("refusing to run: these tests freeze programs. Use a disposable machine and set LWC_DISPOSABLE=yes")
		os.Exit(1)
	}
	d, err := os.MkdirTemp("", "lwc-bin-")
	if err != nil {
		panic(err)
	}
	bin = d
	for out, pkg := range map[string]string{"lurewall-client": "..", "stub": "./stub"} {
		if b, err := exec.Command("go", "build", "-o", exe(out), pkg).CombinedOutput(); err != nil {
			panic(string(b))
		}
	}
	code := m.Run()
	os.RemoveAll(d)
	os.Exit(code)
}

func exe(n string) string {
	if win {
		n += ".exe"
	}
	return filepath.Join(bin, n)
}

type step struct{ Kind, Text string }
type incident struct {
	ID, Status, Name string
	Actor            struct{ PID int }
	Chain            []string
	Signals          []string
	Steps            []step
	Test             bool
	Held             int
}
type rig struct {
	t      *testing.T
	home   string
	env    []string
	client *exec.Cmd
	a, b   string
	n      int
	helper func(*rig, string)
}

func start(t *testing.T, mode string) *rig { return startWith(t, mode, nil) }

// startWith lets a test start the Windows helper its own way.
func startWith(t *testing.T, mode string, helper func(*rig, string)) *rig {
	home := t.TempDir()
	r := &rig{t: t, home: home, a: filepath.Join(home, ".aws", "credentials.bak"), b: filepath.Join(home, ".npmrc.bak"), helper: helper}
	r.env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "LWC_DATA="+filepath.Join(home, "data"), "LWC_QUIET=1", "LWC_PAUSE_TEST=1")
	t.Cleanup(func() { // set first, so a failed start is cleaned up too
		if r.client != nil && r.client.Process != nil {
			r.client.Process.Kill()
			r.client.Wait()
			time.Sleep(700 * time.Millisecond)
		}
	})
	r.launch()
	if mode != "" {
		if err := r.do("mode", "", mode); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *rig) launch() {
	r.client = exec.Command(exe("lurewall-client"), "serve")
	r.client.Env, r.client.Stderr = r.env, os.Stderr
	if err := r.client.Start(); err != nil {
		r.t.Fatal(err)
	}
	r.wait("client to start", func() bool { return len(r.state().Decoys) >= 6 })
	if win { // the test machine is already elevated, so start the helper directly
		var c struct{ Code string }
		if _, err := r.call("POST", "/api/code", nil, &c, nil); err != nil {
			r.t.Fatal(err)
		}
		if r.helper != nil {
			r.helper(r, c.Code)
		} else {
			h := exec.Command(exe("lurewall-client"), "helper", fmt.Sprint(r.info().Port), fmt.Sprint(r.client.Process.Pid), c.Code)
			// The helper may belong to another account: it must not need our folders.
			h.Env = append(append([]string(nil), r.env...), "LWC_DATA="+filepath.Join(r.home, "not-here"))
			h.Stderr = os.Stderr
			if err := h.Start(); err != nil {
				r.t.Fatal(err)
			}
			go h.Wait()
		}
		r.wait("file auditing to arm", func() bool {
			for _, d := range r.state().Decoys {
				if !d.Armed {
					return false
				}
			}
			return true
		})
	}
	time.Sleep(200 * time.Millisecond)
}

type info struct {
	Port  int
	Token string
}
type decoy struct {
	ID, Path, Problem string
	Armed             bool
	Hits              int
}
type view struct {
	Mode       string
	SensorNote string
	Decoys     []decoy
	Incidents  []incident
}

func (r *rig) info() (i info) {
	b, _ := os.ReadFile(filepath.Join(r.home, "data", "running.json"))
	json.Unmarshal(b, &i)
	return
}

func (r *rig) call(method, path string, body, out any, hdr map[string]string) (int, error) {
	i := r.info()
	b, _ := json.Marshal(body)
	q, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", i.Port, path), bytes.NewReader(b))
	q.Header.Set("X-LWC-Token", i.Token)
	for k, v := range hdr {
		if k == "Host" {
			q.Host = v
		}
		q.Header.Set(k, v)
	}
	res, err := (&http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{}}).Do(q)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	x, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 {
		return res.StatusCode, fmt.Errorf("%d %s", res.StatusCode, x)
	}
	if out != nil {
		return 200, json.Unmarshal(x, out)
	}
	return 200, nil
}

func (r *rig) state() (v view) { r.call("GET", "/api/state", nil, &v, nil); return }
func (r *rig) do(what, id, value string) error {
	_, err := r.call("POST", "/api/act", map[string]string{"do": what, "id": id, "value": value}, nil, nil)
	return err
}

func (r *rig) wait(what string, f func() bool) bool {
	for end := time.Now().Add(25 * time.Second); time.Now().Before(end); time.Sleep(120 * time.Millisecond) {
		if f() {
			return true
		}
	}
	v := r.state()
	r.t.Errorf("timed out waiting for %s (%s)", what, v.SensorNote)
	if v.Mode == "" { // no answer at all: it writes down where it is stuck
		for i := 0; i < 15; i++ {
			if b, err := os.ReadFile(filepath.Join(r.home, "data", "hang.txt")); err == nil {
				r.t.Logf("THE CLIENT IS STUCK:\n%s", b[:min(len(b), 30000)])
				break
			}
			time.Sleep(time.Second)
		}
	}
	for _, i := range v.Incidents {
		r.t.Logf("    the client has: %s, %s, chain %v, signals %v", i.Name, i.Status, i.Chain, i.Signals)
	}
	return false
}

type prog struct {
	r    *rig
	beat string
	cmd  *exec.Cmd
}

func (r *rig) named(name string) string {
	p := exe(name)
	if _, err := os.Stat(p); err != nil {
		b, _ := os.ReadFile(exe("stub"))
		if err := os.WriteFile(p, b, 0o755); err != nil {
			r.t.Fatal(err)
		}
	}
	return p
}

func (r *rig) out() string { r.n++; return filepath.Join(r.home, fmt.Sprintf("beat%d", r.n)) }

func (r *rig) run(name string, steps ...string) *prog {
	p := &prog{r: r, beat: r.out()}
	p.cmd = exec.Command(r.named(name), append([]string{p.beat}, steps...)...)
	p.cmd.Env = r.env
	if err := p.cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { p.cmd.Process.Kill(); p.cmd.Wait() })
	return p
}

func beating(file string) bool {
	read := func() int { b, _ := os.ReadFile(file); n, _ := strconv.Atoi(string(b)); return n }
	a := read()
	time.Sleep(900 * time.Millisecond)
	return read() > a+2
}
func got(file string) string { b, _ := os.ReadFile(file + ".got"); return string(b) }

func (r *rig) find(name string) *incident {
	for _, i := range r.state().Incidents {
		if i.Name == name || i.Name == name+".exe" {
			return &i
		}
	}
	return nil
}
func (r *rig) until(name, status string) *incident {
	var i *incident
	if !r.wait(name+" to be "+status, func() bool { i = r.find(name); return i != nil && i.Status == status }) {
		r.t.Fatalf("last seen: %+v", i)
	}
	return i
}

func TestDefaultOnlyAlerts(t *testing.T) {
	r := start(t, "")
	if m := r.state().Mode; m != "alert" {
		t.Fatalf("default mode is %q", m)
	}
	p := r.run("claude", "shread="+r.a, "sleep=500", "shread="+r.b)
	r.until("Claude Code", "alert")
	if !beating(p.beat) {
		t.Error("something was paused in alert-only mode: " + r.why(p.beat))
	}
}

// The bug that froze the workspace: an innocent parent took the blame.
func TestBlamesOnlyTheCulprit(t *testing.T) {
	for _, c := range []struct{ file, shown string }{{"claude", "Claude Code"}, {"thief", "thief"}} {
		t.Run(c.file, func(t *testing.T) {
			r := start(t, "protect")
			bad, friend := r.out(), r.out()
			parent := r.run("work-app", "spawn="+r.named("neighbour")+"|"+friend,
				"spawn="+r.named(c.file)+"|"+bad+"|sleep=600|shread="+r.a+"|sleep=600|shread="+r.b)
			i := r.until(c.shown, "paused")
			if beating(bad) {
				t.Error("the culprit is still running: " + r.why(bad))
			}
			if !beating(parent.beat) {
				t.Error("the innocent parent was frozen: " + r.why(parent.beat))
			}
			if !beating(friend) {
				t.Error("the innocent neighbour was frozen: " + r.why(friend))
			}
			if len(r.state().Incidents) != 1 {
				t.Errorf("incidents: %+v", r.state().Incidents)
			}
			for who, beat := range map[string]string{"parent": parent.beat, "neighbour": friend} {
				if r.loggedPause(beat) {
					t.Errorf("the client's own log says it paused the innocent %s", who)
				}
			}
			if !r.loggedPause(bad) {
				t.Error("the signed log does not name the paused culprit")
			}
			t.Logf("blamed %s, chain %v", i.Name, i.Chain)
			if err := r.do("resume", i.ID, ""); err != nil {
				t.Fatal(err)
			}
			if !beating(bad) {
				t.Error("resume did not work: " + r.why(bad))
			}
		})
	}
}

func TestHoldBeforeData(t *testing.T) {
	r := start(t, "protect")
	p := r.run("grabber", "read="+r.a, "read="+r.b)
	r.until("grabber", "paused")
	g := got(p.beat)
	t.Logf("before the decision: first decoy delivered %d time(s), second delivered: %v", strings.Count(g, "aws_access_key_id"), strings.Contains(g, "npm_"))
	if win {
		return // Windows sees reads after the fact; the README says so
	}
	if strings.Count(g, "aws_access_key_id") != 1 || strings.Contains(g, "npm_") {
		t.Errorf("got %q", g)
	}
}

func TestOneDecoyNeverPauses(t *testing.T) {
	r := start(t, "protect")
	p, q := r.run("curious", "read="+r.a), r.run("other", "read="+r.b)
	r.until("curious", "watching")
	r.until("other", "watching")
	time.Sleep(2 * time.Second)
	if !beating(p.beat) || !beating(q.beat) || r.find("curious").Status != "watching" {
		t.Error("one decoy was enough to pause")
	}
}

// listener on a non-loopback address of this machine, standing in for a server
func listener(t *testing.T) string {
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			l, err := net.Listen("tcp4", n.IP.String()+":0")
			if err == nil {
				t.Cleanup(func() { l.Close() })
				go func() {
					for {
						if _, err := l.Accept(); err != nil {
							return
						}
					}
				}()
				return l.Addr().String()
			}
		}
	}
	t.Skip("no outside address on this machine")
	return ""
}

func TestPhoningOutIsTheSecondSign(t *testing.T) {
	r, l := start(t, "protect"), listener(t)
	r.run("exfil", "read="+r.a, "sleep=1500", "connect="+l)
	if i := r.until("exfil", "paused"); strings.Join(i.Signals, ",") != "new_connection" {
		t.Errorf("signals %v", i.Signals)
	}
}

func TestAgentsOwnServiceDoesNotCount(t *testing.T) {
	r, l := start(t, "protect"), listener(t)
	p := r.run("codex", "read="+r.a, "sleep=800", "connect="+l)
	r.until("Codex", "watching")
	time.Sleep(3 * time.Second)
	if !beating(p.beat) || r.find("Codex").Status != "watching" {
		t.Error("an agent's own connection was treated as hostile")
	}
}

func TestNeverPauseList(t *testing.T) {
	r := start(t, "protect")
	for _, n := range []string{"explorer", "MsMpEng", "Finder", "falcon-sensor"} {
		p := r.run(n, "read="+r.a, "sleep=300", "read="+r.b)
		i := r.until(n, "alert")
		if !beating(p.beat) {
			t.Errorf("%s was paused: %s", n, r.why(p.beat))
		}
		if r.loggedPause(p.beat) {
			t.Errorf("the client's own log says it paused %s", n)
		}
		if r.do("kill", i.ID, "") == nil || !beating(p.beat) {
			t.Errorf("%s could be stopped", n)
		}
	}
	// a protected program under a hostile one keeps running too
	kid := r.out()
	p := r.run("dropper", "spawn="+r.named("csrss")+"|"+kid, "sleep=700", "read="+r.a, "sleep=300", "read="+r.b)
	i := r.until("dropper", "paused")
	if beating(p.beat) || !beating(kid) {
		t.Errorf("the never-pause list was not applied to child processes: parent %s; child %s", r.why(p.beat), r.why(kid))
	}
	if err := r.do("kill", i.ID, ""); err != nil {
		t.Error(err)
	}
	if !beating(kid) {
		t.Error("stopping the parent stopped a protected child: " + r.why(kid))
	}
}

func TestStopAndSafeTest(t *testing.T) {
	r := start(t, "protect")
	p := r.run("thief2", "read="+r.a, "read="+r.b)
	i := r.until("thief2", "paused")
	if err := r.do("kill", i.ID, ""); err != nil {
		t.Fatal(err)
	}
	p.cmd.Wait()
	if err := r.do("test", "", ""); err != nil {
		t.Fatal(err)
	}
	r.until("Safe test", "paused")
	if r.do("quit", "", "") == nil {
		t.Error("quit while a program was still frozen")
	}
	if err := r.do("kill", r.find("Safe test").ID, ""); err != nil {
		t.Error(err)
	}
}

func TestOrdinaryToolsDoNotHang(t *testing.T) {
	if win {
		t.Skip("decoys are ordinary files on Windows")
	}
	r := start(t, "")
	for _, c := range []string{`ls -la "$0" "$0/.aws"`, `grep -rs nothing-here "$0/.aws"; true`, `find "$0" -type f >/dev/null`, `tar cf /dev/null -C "$0" .aws .kube`, `cp "$0/.kube/config.bak" "$0/copy"`} {
		k := exec.Command("/bin/sh", "-c", c, r.home)
		if err := k.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- k.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			k.Process.Kill()
			t.Errorf("hung: %s", c)
		}
	}
}

func TestOnlyTheAppWindowMayTalkToIt(t *testing.T) {
	r := start(t, "")
	for n, h := range map[string]map[string]string{"wrong token": {"X-LWC-Token": "x"}, "foreign origin": {"Origin": "https://evil.example"}, "foreign host": {"Host": "evil.example"}} {
		if c, _ := r.call("GET", "/api/state", nil, nil, h); c != 403 {
			t.Errorf("%s: %d", n, c)
		}
	}
}

func TestCrashQuitAndLog(t *testing.T) {
	r := start(t, "protect")
	r.run("logged", "read="+r.a, "read="+r.b)
	if err := r.do("resume", r.until("logged", "paused").ID, ""); err != nil {
		t.Fatal(err)
	}
	r.client.Process.Kill()
	r.client.Wait()
	r.wait("the crash guard to remove decoys", func() bool { _, e := os.Lstat(r.a); _, f := os.Lstat(filepath.Dir(r.a)); return e != nil && f != nil })
	r.launch()
	if err := r.do("quit", "", ""); err != nil {
		t.Fatal(err)
	}
	r.client.Wait()
	if _, e := os.Lstat(r.b); e == nil {
		t.Error("quit left a decoy behind")
	}
	k := exec.Command(exe("lurewall-client"), "verify")
	k.Env = r.env
	b, err := k.CombinedOutput()
	t.Logf("%s", b)
	if err != nil {
		t.Error(err)
	}
	if d := os.Getenv("LWC_KEEP_LOG"); d != "" {
		os.MkdirAll(d, 0o755)
		for _, n := range []string{"events.jsonl", "public.key", "checkpoint.json"} {
			x, _ := os.ReadFile(filepath.Join(r.home, "data", n))
			os.WriteFile(filepath.Join(d, n), x, 0o644)
		}
	}
}
