// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/subtle"
	_ "embed"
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
	"sync"
	"time"
)

//go:embed ui/index.html
var page []byte

type State struct {
	Port  int    `json:"port"`
	Token string `json:"token"`
	PID   int    `json:"pid"`
}

func readState(dir string) (State, error) {
	var s State
	b, err := os.ReadFile(filepath.Join(dir, "running.json"))
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	return s, err
}

// codes are single-use: only a short-lived code ever appears on a command line.
type codes struct {
	mu sync.Mutex
	m  map[string]time.Time
}

func (c *codes) issue(good time.Duration) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := randFrom(alnum, 32)
	if c.m == nil {
		c.m = map[string]time.Time{}
	}
	c.m[k] = time.Now().Add(good)
	return k
}

func (c *codes) redeem(k string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.m[k]
	delete(c.m, k)
	return ok && time.Now().Before(t)
}

func (a *App) serve(ln net.Listener) {
	host := fmt.Sprintf("127.0.0.1:%d", a.port)
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, err error) {
		w.WriteHeader(400)
		reply(w, map[string]string{"error": err.Error()})
	}
	mux := http.NewServeMux()
	api := func(pattern string, f http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-LWC-Token")), []byte(a.token)) != 1 {
				w.WriteHeader(403)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 9<<20)
			f(w, r)
		})
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_, _ = w.Write(page)
	})
	mux.HandleFunc("POST /session", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 100))
		if !a.codes.redeem(string(b)) {
			w.WriteHeader(403)
			return
		}
		reply(w, map[string]string{"token": a.token})
	})
	api("POST /api/code", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]string{"code": a.codes.issue(time.Minute)})
	})
	api("GET /api/state", func(w http.ResponseWriter, r *http.Request) { reply(w, a.view()) })
	api("GET /api/verify", func(w http.ResponseWriter, r *http.Request) { reply(w, a.log.Verify()) })
	api("POST /api/act", func(w http.ResponseWriter, r *http.Request) {
		var q struct{ Do, ID, Value string }
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			fail(w, err)
			return
		}
		if err := a.command(q.Do, q.ID, q.Value); err != nil {
			fail(w, err)
			return
		}
		reply(w, a.view())
	})
	api("GET /api/helper", func(w http.ResponseWriter, r *http.Request) {
		paths := []string{}
		for _, d := range a.decoys.all() {
			paths = append(paths, d.Path)
		}
		reply(w, paths)
	})
	api("POST /api/helper", func(w http.ResponseWriter, r *http.Request) {
		var m struct{ T, PID, PPID, Exe, Path, Msg, TS string }
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			fail(w, err)
			return
		}
		a.fromHelper(m.T, m.PID, m.PPID, m.Exe, m.Path, m.Msg, m.TS)
		reply(w, true)
	})
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Exact host and origin only: no web page can reach this through DNS tricks.
		if o := r.Header.Get("Origin"); r.Host != host || o != "" && o != "http://"+host {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})}
	_ = srv.Serve(ln)
}

func (a *App) fromHelper(t, pid, ppid, exe, path, msg, ts string) {
	num := func(s string) int { n, _ := strconv.ParseInt(s, 0, 64); return int(n) }
	at, _ := strconv.ParseInt(ts, 10, 64)
	switch t {
	case "alive":
		a.helperSeen.Store(now())
	case "armed":
		if d := a.decoys.byPath(path); d != nil {
			d.setArmed(true)
		}
	case "error":
		if path != "" {
			msg = path + ": " + msg
		}
		a.helperErr.Store(msg)
	case "proc":
		a.procs.add(Proc{PID: num(pid), PPID: num(ppid), Name: exe[strings.LastIndex(exe, `\`)+1:], Path: exe, Start: at})
	case "read":
		if d := a.decoys.byPath(path); d != nil && num(pid) != os.Getpid() {
			if at == 0 {
				at = now()
			}
			// Reading one file sets off several records.
			if k := pid + " " + d.ID; a.newRead(k, at) {
				a.decoyRead(d, []int{num(pid)}, "windows audit", at)
			}
		}
	}
}

func (a *App) newRead(k string, at int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if k == a.lastRead && at >= a.lastReadAt && at-a.lastReadAt <= 2000 {
		return false
	}
	a.lastRead, a.lastReadAt = k, at
	return true
}

func (a *App) view() map[string]any {
	st, note := sensorNote(a)
	auto := autostartOn()
	a.mu.Lock()
	defer a.mu.Unlock()
	type dv struct {
		ID      string `json:"id"`
		Kind    string `json:"kind"`
		Path    string `json:"path"`
		Armed   bool   `json:"armed"`
		Project bool   `json:"project"`
		Hits    int    `json:"hits"`
		Problem string `json:"problem"`
		Plain   bool   `json:"plain"`
	}
	ds := []dv{}
	for _, d := range a.decoys.all() {
		armed, lost := d.status()
		ds = append(ds, dv{d.ID, d.Kind, tilde(d.Path, a.home), armed && st == "ok", d.Project, d.Hits, lost, d.Plain})
	}
	inc := []Incident{}
	for i := len(a.incidents) - 1; i >= 0; i-- {
		if !a.incidents[i].quiet {
			inc = append(inc, *a.incidents[i])
		}
	}
	b, _ := json.Marshal(inc) // copy while locked
	return map[string]any{"mode": a.cfg.Mode, "sensor": st, "sensorNote": note, "decoys": ds, "incidents": json.RawMessage(b),
		"trusted": a.cfg.Trusted, "projects": a.cfg.Projects, "autostart": auto, "pauseAllowed": pauseAllowed(), "limits": sensorLimits,
		"logNote": a.logNote, "os": runtime.GOOS, "version": version, "testing": a.testPID != 0, "logDir": tilde(a.dir, a.home)}
}

func (a *App) command(do, id, value string) error {
	switch do {
	case "resume", "trust", "kill":
		return a.act(id, do)
	case "mode":
		if !pausing {
			return fmt.Errorf("this version only alerts")
		}
		if value != "protect" && value != "alert" {
			return fmt.Errorf("unknown mode")
		}
		if value == "protect" && !pauseAllowed() {
			return fmt.Errorf("pausing is locked off on this system until it passes the live tests here")
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.cfg.Mode = value
		a.noteLogErr(a.log.Append("mode_changed", "", map[string]any{"mode": value}))
		return a.saveConfig()
	case "untrust":
		a.mu.Lock()
		defer a.mu.Unlock()
		for i, t := range a.cfg.Trusted {
			if t.Name+"\x00"+t.Path == value {
				a.cfg.Trusted = append(a.cfg.Trusted[:i:i], a.cfg.Trusted[i+1:]...)
				a.noteLogErr(a.log.Append("trust_removed", "", map[string]any{"name": t.Name, "exe": t.Path}))
				return a.saveConfig()
			}
		}
		return nil
	case "project":
		return a.addProject(value)
	case "unproject":
		return a.removeProject(id)
	case "putback":
		return a.putBack(id)
	case "autostart":
		return setAutostart(value == "on")
	case "deepwatch":
		a.helperErr.Store("")
		return enableDeepWatch(a)
	case "test":
		return a.runTest()
	case "uninstall":
		if runtime.GOOS == "windows" {
			return fmt.Errorf("use Apps in Windows Settings")
		}
		if err := a.command("quit", "", ""); err != nil {
			return err
		}
		a.leave.Store(true)
		return nil
	case "quit":
		a.mu.Lock()
		for _, in := range a.incidents {
			if in.Status == "paused" {
				a.mu.Unlock()
				return fmt.Errorf("a program is still paused. Decide what to do with it first")
			}
		}
		a.mu.Unlock()
		time.AfterFunc(200*time.Millisecond, a.stop)
		return nil
	}
	return fmt.Errorf("unknown command")
}

func (a *App) addProject(dir string) error {
	dir = strings.TrimSpace(dir)
	if strings.HasPrefix(dir, "~") {
		dir = filepath.Join(a.home, dir[1:])
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() || !filepath.IsAbs(dir) {
		return fmt.Errorf("that folder was not found. Use its full path")
	}
	dir = filepath.Clean(dir)
	d, err := a.decoys.plant(recipe{"Project secrets", ".env.backup", envBody}, dir, true)
	if err != nil {
		return err
	}
	watchDecoy(a.decoys, d, a.onPipe, a.decoyLost)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cfg.Projects = append(a.cfg.Projects, dir)
	a.noteLogErr(a.log.Append("decoy_planted", "", map[string]any{"decoy": d.Path, "kind": d.Kind}))
	return a.saveConfig()
}

func (a *App) onPipe(d *Decoy, pids []int) { a.decoyRead(d, pids, "pipe", now()) }

// runTest starts a harmless copy of this program that reads two decoys. It
// goes through the real sensor, rule and pause: nothing is faked.
func (a *App) runTest() error {
	if st, note := sensorNote(a); st != "ok" {
		return fmt.Errorf("%s", note)
	}
	ds := a.decoys.all()
	if len(ds) < 2 {
		return fmt.Errorf("the test needs at least two decoys")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.testPID != 0 {
		return fmt.Errorf("a test is already running")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	c := detach(exec.Command(exe, "simulate", ds[0].Path, ds[1].Path))
	if err := c.Start(); err != nil {
		return err
	}
	a.testPID = c.Process.Pid
	go func() {
		_ = c.Wait()
		a.mu.Lock()
		defer a.mu.Unlock()
		a.testPID = 0
	}()
	return nil
}
