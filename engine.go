// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// pauseProven lists the systems where pausing may be switched on. Everywhere
// else it is locked off, whatever the settings say. Linux is only a test
// platform, so it stays off. Add a system here only together with the live test
// run that earned it.
var pauseProven = map[string]bool{"linux": false, "darwin": false, "windows": false}

// LWC_PAUSE_TEST exists so those tests can run in a disposable machine.
func pauseAllowed() bool { return pauseProven[runtime.GOOS] || os.Getenv("LWC_PAUSE_TEST") == "1" }

// The rule, carried over from Lurewall: touching a decoy never stops anything
// by itself. A second, different sign must agree, and the decision must be on
// disk, signed, before anything is paused.

type Step struct {
	TS   int64  `json:"ts"`
	Kind string `json:"kind"` // decoy, signal, action, info
	Text string `json:"text"`
}

type Incident struct {
	ID      string   `json:"id"`
	Status  string   `json:"status"` // watching, paused, alert, resumed, killed, trusted, ended, unknown
	Name    string   `json:"name"`
	Actor   Proc     `json:"actor"`
	Chain   []string `json:"chain"`
	AI      bool     `json:"ai"`
	Test    bool     `json:"test"`
	Opened  int64    `json:"opened"`
	Steps   []Step   `json:"steps"`
	Signals []string `json:"signals"`
	Held    int      `json:"held"`

	// Protected programs are on the hard never-pause list.
	Protected bool `json:"protected"`

	decoys   map[string]bool
	signals  map[string]bool
	baseline map[string]bool
	paused   []Proc
	exempt   bool
	quiet    bool // one of many copies: watched, but counted instead of shown

	readAt  int64 // when the first decoy was read
	netFrom time.Time
	netNext time.Time
	netDone bool
	listed  int
}

type App struct {
	mu        sync.Mutex
	dir       string
	home      string
	cfg       Config
	log       *EventLog
	logNote   string
	decoys    *DecoySet
	procs     *ProcTable
	incidents []*Incident
	port      int
	token     string
	started   time.Time
	testPID   int
	quit      chan struct{}
	quitOnce  sync.Once

	stopping   bool // shutting down: nothing may be paused any more
	kick       chan struct{}
	codes      codes
	repeats    map[string]*repeat
	visits     []visit
	combined   *Incident
	combinedAt time.Time
	ignored    map[string]time.Time

	helperSeen atomic.Int64
	helperErr  atomic.Value
	lastRead   string // both guarded by mu
	lastReadAt int64
}

type Trust struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type Config struct {
	Mode     string   `json:"mode"` // alert (default) or protect
	Trusted  []Trust  `json:"trusted"`
	Projects []string `json:"projects"`
}

func now() int64 { return time.Now().UnixMilli() }

func outside(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Split(h, "%")[0])
	return ip != nil && !ip.IsLoopback() && !ip.IsUnspecified()
}

// Backup, search and antivirus readers that belong to the operating system.
// The full path must match: a program merely named like one gets no pass.
func systemReader(p string) bool {
	if runtime.GOOS == "windows" {
		l, root := strings.ToLower(p), strings.ToLower(os.Getenv("SystemRoot"))
		if root != "" && strings.HasPrefix(l, root+`\system32\`) {
			switch baseName(l) {
			case "searchindexer", "searchprotocolhost", "searchfilterhost", "wbengine", "vssvc", "filehistory", "svchost", "compattelrunner":
				return true
			}
		}
		return under(p, os.Getenv("ProgramFiles")+`\Windows Defender\`, true) || under(p, os.Getenv("ProgramData")+`\Microsoft\Windows Defender\`, true)
	}
	return strings.HasPrefix(p, "/System/Library/Frameworks/CoreServices.framework/") || p == "/usr/libexec/syspolicyd" ||
		strings.HasPrefix(p, "/System/Library/CoreServices/backupd") || strings.HasPrefix(p, "/Library/Apple/System/Library/CoreServices/XProtect.app/")
}

func (a *App) write(typ string, in *Incident, detail map[string]any) error {
	src := ""
	if in != nil {
		src = fmt.Sprintf("pid:%d %s", in.Actor.PID, in.Name)
		detail["incident"] = in.ID
	}
	return a.log.Append(typ, src, detail)
}

func (in *Incident) step(kind, f string, v ...any) {
	in.Steps = append(in.Steps, Step{now(), kind, fmt.Sprintf(f, v...)})
	if len(in.Steps) > 200 {
		in.Steps = in.Steps[len(in.Steps)-200:]
	}
}

// decoyRead handles one read of a decoy. On macOS the reader is still blocked
// while this runs, so a pause lands before it receives anything.
func (a *App) decoyRead(d *Decoy, pids []int, via string, at int64) {
	table := a.procs.lookup(pids)
	handled, missed := false, false
	for _, pid := range pids {
		p, ok := table[pid]
		if !ok || p.Start > at+1500 { // it started after the read: a reused ID
			missed = true
			continue
		}
		handled = true
		if systemReader(p.Path) {
			a.ignoredReader(d, p)
			continue
		}
		a.touch(d, pid, table, via, at)
	}
	if !handled || missed { // nobody may be left out
		a.unattributed(d, time.Now())
	}
}

// ignoredReader logs a system reader once per decoy every ten minutes.
func (a *App) ignoredReader(d *Decoy, p Proc) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := p.Path + "\x00" + d.Path
	if time.Since(a.ignored[k]) < 10*time.Minute {
		return
	}
	if a.ignored == nil || len(a.ignored) > 500 {
		a.ignored = map[string]time.Time{}
	}
	a.ignored[k] = time.Now()
	a.noteLogErr(a.log.Append("system_reader_ignored", fmt.Sprintf("pid:%d %s", p.PID, displayName(p)), map[string]any{"decoy": d.Path}))
}

func (a *App) addIncident(in *Incident) {
	a.incidents = append(a.incidents, in)
	if len(a.incidents) > 200 { // forget old closed ones; the signed log keeps them all
		for i, x := range a.incidents {
			if x.Status != "paused" && x.Status != "watching" {
				a.incidents = append(a.incidents[:i:i], a.incidents[i+1:]...)
				break
			}
		}
	}
}

// incidentFor finds or opens the incident for whatever is behind pid.
func (a *App) incidentFor(pid int, table map[int]Proc) (*Incident, bool) {
	actor, chain, ok := findActor(pid, os.Getpid(), table)
	if !ok {
		return nil, false
	}
	for _, in := range a.incidents {
		if in.Actor.same(actor) && in.Status != "killed" {
			return in, false
		}
	}
	in := &Incident{ID: randFrom(alnum, 8), Status: "watching", Name: displayName(actor), Actor: actor, Opened: now(),
		decoys: map[string]bool{}, signals: map[string]bool{}, baseline: map[string]bool{}}
	_, in.AI = aiAgents[baseName(actor.Name)]
	for _, p := range chain {
		in.Chain = append(in.Chain, displayName(p))
	}
	if a.testPID != 0 && actor.PID == a.testPID {
		in.Test, in.Name = true, "Safe test"
	}
	for _, t := range a.cfg.Trusted {
		if t.Path == actor.Path && t.Name == in.Name {
			in.Status, in.exempt = "trusted", true
		}
	}
	in.Protected = a.untouchable(actor)
	return in, true
}

func (a *App) touch(d *Decoy, pid int, table map[int]Proc, via string, at int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	in, fresh := a.incidentFor(pid, table)
	if in == nil {
		return
	}
	if in.decoys[d.Path] { // the same decoy twice is still one decoy
		if !in.exempt && !in.Test { // but it counts again for the five minutes
			a.cluster(fmt.Sprintf("%d/%d", in.Actor.PID, in.Actor.Start), in.Name, d.Path, time.Now())
		}
		return
	}
	d.Hits++
	if fresh {
		a.addIncident(in)
		in.quiet = !in.exempt && !in.Test && a.crowd(in.Name+"\x00"+d.Path, d.Path, sameProgram, in, time.Now())
	} else {
		a.speakUp(in)
	}
	in.decoys[d.Path] = true
	in.step("decoy", "Read the decoy %s (%s)", tilde(d.Path, a.home), d.Kind)
	if !in.quiet {
		a.noteLogErr(a.write("decoy_read", in, map[string]any{"decoy": d.Path, "kind": d.Kind, "via": via, "exe": in.Actor.Path, "chain": in.Chain}))
	}
	if in.Status == "ended" { // it was quick, but its reads still add up
		in.Status = "watching"
	}
	if !in.exempt && !in.Test {
		a.cluster(fmt.Sprintf("%d/%d", in.Actor.PID, in.Actor.Start), in.Name, d.Path, time.Now())
	}
	if fresh && !in.exempt {
		for _, r := range netBefore(descendants(in.Actor.PID, table), at) {
			for _, x := range r {
				in.baseline[x] = true
			}
		}
		in.readAt, in.netFrom, in.netNext = at, time.Now(), time.Now()
		defer a.kickNetwork() // look at once, not at the next turn
		if in.quiet {
			return
		}
		go notify(in.Name+" read a decoy", "Watching for a second sign. Nothing has been stopped.")
	}
	if len(in.decoys) >= 2 {
		a.signal(in, "second_decoy", "Went after a second kind of secret")
		return
	}
	a.decide(in)
}

// untouchable applies the never-pause list. The one exception is the exact
// process this client started for its own safe test.
func (a *App) untouchable(p Proc) bool {
	return protected(p) && (a.testPID == 0 || p.PID != a.testPID)
}

// signal records one kind of supporting evidence, once per incident.
func (a *App) signal(in *Incident, kind, text string) {
	if in.signals[kind] {
		return
	}
	a.speakUp(in)
	in.signals[kind] = true
	in.Signals = append(in.Signals, kind)
	in.step("signal", "%s", text)
	a.noteLogErr(a.write("signal", in, map[string]any{"signal": kind, "text": text}))
	a.decide(in)
}

func (a *App) decide(in *Incident) {
	if in.exempt || in.Status != "watching" || len(in.decoys) == 0 || len(in.signals) == 0 {
		return
	}
	if in.Protected || a.cfg.Mode != "protect" || a.stopping {
		why, body := "alert_only", "Alert-only mode: it was reported, not paused."
		if in.Protected {
			why, body = "never_pause_list", "It is on the never-pause list, so it was only reported."
		}
		in.Status = "alert"
		in.step("action", "%s", body)
		a.noteLogErr(a.write("alert", in, map[string]any{"signals": in.Signals, "reason": why}))
		go notify(in.Name+" looks hostile", body)
		return
	}
	a.pause(in)
}

// pause freezes the actor and everything under it. No signed intent on disk,
// no pause: the same rule Lurewall applies to a block.
func (a *App) pause(in *Incident) {
	if err := a.write("pause_intent", in, map[string]any{"signals": in.Signals, "exe": in.Actor.Path}); err != nil {
		in.step("action", "Not paused: the decision could not be written to the signed log (%v)", err)
		a.noteLogErr(err)
		go notifyUrgent(in.Name+" was NOT paused", "The signed log could not be written.")
		return
	}
	var failed []string
	done, own := map[int]bool{}, map[int]bool{}
	for round := 0; round < 4; round++ { // repeat: children may appear while we work
		table := listProcs()
		if p, ok := table[in.Actor.PID]; !ok || !p.same(in.Actor) {
			break
		}
		own = ownLine(os.Getpid(), table)
		var batch []Proc
		for _, pid := range descendants(in.Actor.PID, table) {
			p := table[pid]
			if done[pid] || own[pid] || a.untouchable(p) {
				continue
			}
			done[pid] = true
			batch = append(batch, p)
		}
		if len(batch) == 0 {
			break
		}
		// On disk first. If this client dies, the next one can still find them.
		before := in.paused
		in.paused = append(append([]Proc(nil), before...), batch...)
		in.Held = len(in.paused)
		if err := a.savePaused(); err != nil {
			in.paused = before
			failed = append(failed, fmt.Sprintf("the list of paused programs could not be saved (%v)", err))
			break
		}
		in.paused = before
		if err := a.write("pausing", in, map[string]any{"processes": inLog(batch)}); err != nil {
			failed = append(failed, fmt.Sprintf("the signed log could not be written (%v)", err))
			break
		}
		for _, p := range batch {
			if err := suspend(p.PID); err == nil {
				in.paused = append(in.paused, p)
			} else if !gone(err) {
				failed = append(failed, fmt.Sprintf("%s (%v)", displayName(p), err))
			}
		}
	}
	in.Held = len(in.paused)
	a.noteLogErr(a.savePaused())
	switch {
	case in.Held == 0 && len(failed) == 0:
		in.Status = "ended"
		in.step("action", "It exited before it could be paused")
	case len(failed) > 0:
		if in.Held > 0 {
			in.Status = "paused"
		} else {
			in.Status = "alert"
		}
		in.step("action", "Could not fully pause it: %s", strings.Join(failed, ", "))
		go notifyUrgent(in.Name+" could not be fully paused", "Open Lurewall Client to decide what to do.")
	default:
		in.Status = "paused"
		in.step("action", "Paused %s", plural(in.Held, "process", "processes"))
		go notifyUrgent(in.Name+" is paused", "It read a decoy and then showed a second sign. Open Lurewall Client to decide.")
	}
	a.noteLogErr(a.write("pause_result", in, map[string]any{"status": in.Status, "held": in.Held, "failed": failed, "paused": inLog(in.paused)}))
}

// inLog lists processes for the signed log: which ones, exactly.
func inLog(list []Proc) []any {
	out := []any{}
	for _, p := range list {
		out = append(out, map[string]any{"pid": p.PID, "name": displayName(p), "start": p.Start})
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func tilde(p, home string) string {
	if r, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(r, "..") {
		return "~" + string(filepath.Separator) + r
	}
	return p
}

// act carries out the person's decision on an incident.
func (a *App) act(id, what string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var in *Incident
	for _, x := range a.incidents {
		if x.ID == id {
			in = x
		}
	}
	if in == nil {
		return fmt.Errorf("that incident is gone")
	}
	live := listProcs()
	each := func(list []Proc, fn func(int) error) (errs []string) {
		for i := len(list) - 1; i >= 0; i-- {
			if p := live[list[i].PID]; p.same(list[i]) {
				if err := fn(p.PID); err != nil {
					errs = append(errs, err.Error())
				}
			}
		}
		return
	}
	switch what {
	case "resume", "trust":
		if what == "trust" && in.Actor.PID == 0 {
			return fmt.Errorf("an unidentified program can't be trusted")
		}
		if e := each(in.paused, resume); len(e) > 0 {
			return fmt.Errorf("could not resume: %s", strings.Join(e, ", "))
		}
		in.paused, in.Held, in.exempt = nil, 0, true
		in.Status = "resumed"
		a.noteLogErr(a.savePaused())
		msg := "You let it continue"
		if what == "trust" {
			in.Status, msg = "trusted", "You marked it as trusted"
			t := Trust{in.Name, in.Actor.Path}
			dup := false
			for _, x := range a.cfg.Trusted {
				dup = dup || x == t
			}
			if !dup {
				a.cfg.Trusted = append(a.cfg.Trusted, t)
			}
			if err := a.saveConfig(); err != nil {
				return err
			}
		}
		in.step("action", "%s", msg)
		a.noteLogErr(a.write(in.Status, in, map[string]any{}))
	case "kill":
		if in.Actor.PID == 0 {
			return fmt.Errorf("there is no known process to stop")
		}
		if in.Protected {
			return fmt.Errorf("%s is on the never-pause list, so this client won't stop it", in.Name)
		}
		list := in.paused
		if len(list) == 0 {
			for _, pid := range descendants(in.Actor.PID, live) {
				if p := live[pid]; !a.untouchable(p) && !ownLine(os.Getpid(), live)[pid] {
					list = append(list, p)
				}
			}
			if p := live[in.Actor.PID]; !p.same(in.Actor) {
				list = nil
			}
		}
		if e := each(list, kill); len(e) > 0 {
			return fmt.Errorf("could not stop it: %s", strings.Join(e, ", "))
		}
		in.paused, in.Held, in.Status, in.exempt = nil, 0, "killed", true
		a.noteLogErr(a.savePaused())
		in.step("action", "You stopped it")
		a.noteLogErr(a.write("killed", in, map[string]any{}))
	default:
		return fmt.Errorf("unknown action")
	}
	return nil
}

func (a *App) noteLogErr(err error) {
	if err != nil {
		a.logNote = "The signed log could not be written: " + err.Error()
	}
}
