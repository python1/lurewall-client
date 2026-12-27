// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	netWatchFor   = time.Hour
	clusterWindow = 5 * time.Minute
	repeatWindow  = time.Minute
	sameProgram   = 5 // incidents a minute for one program and one decoy
)

// ---- decoys that go missing

func (a *App) checkDecoys() {
	for {
		select {
		case <-a.quit:
			return
		case <-time.After(time.Second):
		}
		for _, d := range a.decoys.all() {
			if d.Plain {
				a.checkPlain(d)
			} else if p := d.check(); p != "" {
				a.decoyLost(d, p)
			}
		}
		a.flushRepeats(time.Now())
	}
}

// plainSeen is what happened to an ordinary decoy since the last look.
type plainSeen struct{ read, copied, touched bool }

// checkPlain reports what the file's times show. They never show who it was.
func (a *App) checkPlain(d *Decoy) {
	seen, problem := a.decoys.lookPlain(d)
	if seen != (plainSeen{}) {
		a.plainRead(d, seen, time.Now())
	}
	if problem != "" {
		a.decoyLost(d, problem)
	}
}

func (a *App) plainRead(d *Decoy, seen plainSeen, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	in := &Incident{ID: randFrom(alnum, 8), Status: "unknown", Name: "Unknown program", Opened: now()}
	key, what := "?"+d.Path, []string{}
	if seen.read {
		what = append(what, "read")
		in.step("decoy", "The ordinary decoy %s was read. This kind can't show which program it was.", tilde(d.Path, a.home))
	}
	if seen.copied {
		what = append(what, "cloned")
		in.step("decoy", "The ordinary decoy %s was copied by cloning, which does not count as a read. This kind can't show which program it was.", tilde(d.Path, a.home))
	}
	if seen.touched {
		what = append(what, "times changed")
		key, in.Status = "!"+d.Path, "alert"
		in.step("signal", "Something changed the times or settings of %s. That can be done to hide a read.", tilde(d.Path, a.home))
	}
	d.Hits++
	if a.crowd(key, d.Path, 1, in, at) {
		return
	}
	a.addIncident(in)
	a.noteLogErr(a.log.Append("plain_decoy_read", "", map[string]any{"decoy": d.Path, "kind": d.Kind, "incident": in.ID, "seen": what}))
	go notify("A decoy was read", "It was an ordinary file, so nobody can say by which program.")
	a.cluster(unnamed+in.ID, in.Name, d.Path, at)
}

func (a *App) decoyLost(d *Decoy, problem string) {
	if a.decoys.stop.Load() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	d.mu.Lock()
	why := d.why
	d.mu.Unlock()
	where := tilde(d.Path, a.home)
	name, text := "Decoy "+problem, fmt.Sprintf("The decoy %s was %s. It is not being watched any more, and this client can't tell who did it.", where, problem)
	switch problem {
	case "replaced":
		if why != "" {
			text += " Also, " + why + "."
		}
	case "changed":
		text = fmt.Sprintf("The contents or the last-change time of the decoy %s were changed. It is not being watched any more, and this client can't tell who did it.", where)
	case "stuck":
		name, text = "Decoy can't be renewed", fmt.Sprintf("The decoy %s was read, and a fresh one could not be put in its place (%s). It counts as not watched. While this client runs it still tries to report who reads it.", where, why)
	case "unreachable":
		name, text = "Decoy can't be watched", fmt.Sprintf("The decoy %s can't be reached (%s). It is not being watched.", where, why)
	}
	in := &Incident{ID: randFrom(alnum, 8), Status: "alert", Name: name, Opened: now()}
	in.step("signal", "%s", text)
	a.addIncident(in)
	a.noteLogErr(a.log.Append("decoy_"+problem, "", map[string]any{"decoy": d.Path, "kind": d.Kind, "incident": in.ID, "reason": why}))
	go notify(name, text)
}

// putBack plants a lost decoy again, only if nothing is in its place.
func (a *App) putBack(id string) error {
	d := a.decoys.byID(id)
	if d == nil {
		return fmt.Errorf("that decoy is gone")
	}
	if _, lost := d.status(); lost == "" {
		return fmt.Errorf("that decoy is still in place")
	}
	if still, err := d.renew(); err != nil {
		return fmt.Errorf("it still can't be renewed: %v", err)
	} else if still {
		return a.watchAgain(d)
	}
	if err := os.MkdirAll(filepath.Dir(d.Path), 0o700); err != nil {
		return err
	}
	if err := d.create(); errors.Is(err, os.ErrExist) {
		return fmt.Errorf("something else is at %s now, so it was left alone", d.Path)
	} else if err != nil {
		return err
	}
	return a.watchAgain(d)
}

func (a *App) watchAgain(d *Decoy) error {
	watchDecoy(a.decoys, d, a.onPipe, a.decoyLost)
	if _, lost := d.status(); lost == "blind" {
		return errors.New("this disk does not record when a file is read, so this decoy can't be watched")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.noteLogErr(a.log.Append("decoy_planted", "", map[string]any{"decoy": d.Path, "kind": d.Kind}))
	return nil
}

func (a *App) removeProject(id string) error {
	d := a.decoys.byID(id)
	if d == nil || !d.Project {
		return fmt.Errorf("only a project decoy can be removed")
	}
	problem := a.decoys.drop(d)
	if a.decoys.byID(id) != nil { // it could not be removed: keep answering it
		watchDecoy(a.decoys, d, a.onPipe, a.decoyLost)
		return problem
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := []string{}
	for _, p := range a.cfg.Projects {
		if p != filepath.Dir(d.Path) {
			keep = append(keep, p)
		}
	}
	a.cfg.Projects = keep
	a.noteLogErr(a.log.Append("decoy_unplanted", "", map[string]any{"decoy": d.Path, "kind": d.Kind}))
	if err := a.saveConfig(); err != nil {
		return err
	}
	return problem
}

// ---- reads nobody can be named for

type repeat struct {
	in          *Incident // where further reads are counted
	decoy       string
	from        time.Time
	seen, extra int
}

// crowd counts reads of one kind within a minute. Once there are more than
// limit it returns true, and the read is only added to the last incident.
func (a *App) crowd(key, decoy string, limit int, in *Incident, at time.Time) bool {
	r := a.repeats[key]
	if r != nil && at.Sub(r.from) >= repeatWindow {
		a.flushLocked(key)
		r = nil
	}
	if r == nil {
		r = &repeat{decoy: decoy, from: at}
		if a.repeats == nil {
			a.repeats = map[string]*repeat{}
		}
		a.repeats[key] = r
	}
	if r.seen++; r.seen <= limit {
		r.in = in
		return false
	}
	r.extra++
	verb := "Read"
	if strings.HasPrefix(key, "!") {
		verb = "Changed"
	}
	text := Step{now(), "repeat", fmt.Sprintf("%s %s more within a minute", verb, plural(r.extra, "time", "times"))}
	for i, s := range r.in.Steps {
		if s.Kind == "repeat" {
			r.in.Steps[i] = text
			return true
		}
	}
	r.in.Steps = append(r.in.Steps, text)
	return true
}

// unattributed opens one incident per decoy per minute, however many reads
// there are, and counts the rest.
func (a *App) unattributed(d *Decoy, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	d.Hits++
	in := &Incident{ID: randFrom(alnum, 8), Status: "unknown", Name: "Unknown program", Opened: now()}
	if a.crowd("?"+d.Path, d.Path, 1, in, at) {
		return
	}
	in.step("decoy", "Something read the decoy %s but closed before it could be identified.", d.Path)
	a.addIncident(in)
	a.noteLogErr(a.log.Append("decoy_read_unattributed", "", map[string]any{"decoy": d.Path, "kind": d.Kind, "incident": in.ID}))
	go notify("A decoy was read", "The program closed before it could be identified.")
	a.cluster(unnamed+in.ID, in.Name, d.Path, at)
}

// speakUp shows and logs an incident that was only being counted. It was
// watched all along, so a program can't hide in a crowd of its own copies.
func (a *App) speakUp(in *Incident) {
	if !in.quiet {
		return
	}
	in.quiet = false
	for _, d := range keys(in.decoys) {
		a.noteLogErr(a.write("decoy_read", in, map[string]any{"decoy": d, "via": "counted earlier", "exe": in.Actor.Path, "chain": in.Chain}))
	}
}

func (a *App) flushRepeats(at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for p, r := range a.repeats {
		if at.Sub(r.from) >= repeatWindow {
			a.flushLocked(p)
		}
	}
}

func (a *App) flushLocked(key string) {
	if r := a.repeats[key]; r != nil {
		if r.extra > 0 {
			a.noteLogErr(a.log.Append("decoy_read_repeats", "", map[string]any{"decoy": r.decoy, "incident": r.in.ID, "count": r.extra}))
		}
		delete(a.repeats, key)
	}
}

// ---- different programs, different decoys

type visit struct {
	who, name, decoy string
	at               time.Time
}

// unnamed starts the key of a visit by a program that could not be identified.
const unnamed = "unknown "

// cluster raises one combined alert when different programs read different
// decoys close together. It only ever alerts: no single program has shown two
// signs, so there is nobody it would be fair to pause.
func (a *App) cluster(who, name, decoy string, at time.Time) {
	recent := a.visits[:0]
	for _, v := range a.visits {
		if at.Sub(v.at) <= clusterWindow {
			recent = append(recent, v)
		}
	}
	a.visits = recent
	pair := false
	for i, v := range a.visits {
		if v.who == who && v.decoy == decoy {
			a.visits[i].at = at
			return
		}
		pair = pair || v.who != who && v.decoy != decoy
	}
	if len(a.visits) < 500 {
		a.visits = append(a.visits, visit{who, name, decoy, at})
	}
	line := func(v visit) string { return fmt.Sprintf("%s read %s", v.name, tilde(v.decoy, a.home)) }
	if c := a.combined; c != nil && c.Status == "alert" && at.Sub(a.combinedAt) <= clusterWindow {
		a.combinedAt = at
		c.step("decoy", "%s", line(visit{who, name, decoy, at}))
		return
	}
	if !pair {
		return
	}
	in := &Incident{ID: randFrom(alnum, 8), Status: "alert", Name: "Several programs", Opened: now()}
	names, paths, nameless := map[string]bool{}, map[string]bool{}, false
	for _, v := range a.visits {
		nameless = nameless || strings.HasPrefix(v.who, unnamed)
		in.step("decoy", "%s", line(v))
		names[v.name], paths[v.decoy] = true, true
	}
	if nameless { // it could all be the same one
		in.Name = "Several decoys were read"
		in.step("signal", "Different decoys were read within five minutes, and not every program could be named. It may be one program or several. This is an alert only: nothing was paused for it.")
	} else {
		in.step("signal", "Different programs read different decoys within five minutes. They may be working together. This is an alert only: nothing was paused for it.")
	}
	a.combined, a.combinedAt = in, at
	a.addIncident(in)
	a.noteLogErr(a.log.Append("combined_alert", "", map[string]any{"incident": in.ID, "programs": keys(names), "decoys": keys(paths)}))
	go notify("Several programs read decoys", "Different programs read different decoys within five minutes.")
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- paused programs outlive this client, so they are written down first

type savedPause struct {
	Incident Incident `json:"incident"`
	Paused   []Proc   `json:"paused"`
}

func (a *App) pauseFile() string { return filepath.Join(a.dir, "paused.json") }

// savePaused must succeed before anything is suspended.
func (a *App) savePaused() error {
	list := []savedPause{}
	for _, in := range a.incidents {
		if len(in.paused) > 0 {
			list = append(list, savedPause{*in, in.paused})
		}
	}
	if len(list) == 0 {
		if err := os.Remove(a.pauseFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return writeAtomic(a.pauseFile(), b, 0o600)
}

// restorePaused shows programs that a crashed client left frozen.
func (a *App) restorePaused() {
	b, err := os.ReadFile(a.pauseFile())
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var list []savedPause
	if err := json.Unmarshal(b, &list); err != nil {
		a.logNote = "The list of paused programs could not be read. A program may still be frozen: " + a.pauseFile()
		_ = os.Rename(a.pauseFile(), a.pauseFile()+".damaged")
		return
	}
	live := listProcs()
	for _, s := range list {
		in := s.Incident
		for _, p := range s.Paused {
			if live[p.PID].same(p) {
				in.paused = append(in.paused, p)
			}
		}
		if len(in.paused) == 0 {
			continue
		}
		in.Status, in.Held = "paused", len(in.paused)
		in.decoys, in.signals, in.baseline = map[string]bool{}, map[string]bool{}, map[string]bool{}
		in.step("info", "This client stopped without letting it go. It may still be frozen: decide what to do with it.")
		a.incidents = append(a.incidents, &in)
		a.noteLogErr(a.write("pause_restored", &in, map[string]any{"held": in.Held}))
		go notifyUrgent(in.Name+" is still paused", "Lurewall Client stopped while it was frozen. Open it to decide.")
	}
	a.noteLogErr(a.savePaused())
}

// releaseAll lets every paused program go when this client is shut down, and
// makes sure nothing is paused after that.
func (a *App) releaseAll() (left int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopping = true
	live := listProcs()
	for _, in := range a.incidents {
		if len(in.paused) == 0 {
			continue
		}
		var stuck []Proc
		for i := len(in.paused) - 1; i >= 0; i-- {
			if p := in.paused[i]; live[p.PID].same(p) && resume(p.PID) != nil {
				stuck = append(stuck, p)
			}
		}
		in.paused, in.Held = stuck, len(stuck)
		if len(stuck) > 0 {
			left += len(stuck)
			continue
		}
		in.Status, in.exempt = "resumed", true
		in.step("action", "Let go because Lurewall Client was shut down")
		a.noteLogErr(a.write("resumed", in, map[string]any{"reason": "client_shutdown"}))
	}
	a.noteLogErr(a.savePaused())
	return left
}

// ---- connections that follow a decoy read

func (a *App) kickNetwork() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// watchNetwork is one loop for every open incident, so many readers cost no
// more lookups than one.
func (a *App) watchNetwork() {
	for {
		var again <-chan time.Time
		if d := a.netTick(time.Now()); d >= 0 {
			again = time.After(d)
		}
		select {
		case <-a.quit:
			return
		case <-a.kick:
		case <-again:
		}
	}
}

// netTick looks for connections that began after a decoy was read, and returns
// how long to wait before looking again (negative: nothing to watch). An AI
// agent talks to its own service all day, so for a known agent only what it
// launches counts; its own new connections are listed for information.
func (a *App) netTick(at time.Time) time.Duration {
	a.mu.Lock()
	var due []*Incident
	for _, in := range a.incidents {
		if in.Status != "watching" || in.netDone || in.exempt {
			continue
		}
		if at.Sub(in.netFrom) >= netWatchFor {
			in.netDone = true
			if in.quiet {
				continue
			}
			in.step("info", "The one-hour network watch has ended. New connections it makes are no longer checked. Another decoy still counts.")
			a.noteLogErr(a.write("network_watch_ended", in, map[string]any{}))
			continue
		}
		if !at.Before(in.netNext) {
			due = append(due, in)
		}
	}
	a.mu.Unlock()
	if len(due) > 0 {
		table := listProcs()
		kin := map[*Incident][]int{}
		var all []int
		for _, in := range due {
			kin[in] = descendants(in.Actor.PID, table)
			all = append(all, kin[in]...)
		}
		open := remotes(all)
		a.mu.Lock()
		for _, in := range due {
			if in.Status != "watching" {
				continue
			}
			p, ok := table[in.Actor.PID]
			alive := ok && p.same(in.Actor)
			if alive || !usePipes {
				past := netHistory(kin[in], in.readAt)
				for _, pid := range kin[in] {
					who := in.Name
					if q, ok := table[pid]; ok && pid != in.Actor.PID {
						who = displayName(q)
					}
					list := past[pid]
					if alive {
						list = append(append([]string(nil), list...), open[pid]...)
					}
					a.connections(in, pid, who, list)
				}
			}
			if !alive && in.Status == "watching" {
				in.Status = "ended"
				in.step("info", "It exited on its own")
			}
			switch age := at.Sub(in.netFrom); {
			case age < 2*time.Second:
				in.netNext = at
			case age < 2*time.Minute:
				in.netNext = at.Add(400 * time.Millisecond)
			default:
				in.netNext = at.Add(5 * time.Second)
			}
		}
		a.mu.Unlock()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	wait := time.Duration(-1)
	for _, in := range a.incidents {
		if in.Status == "watching" && !in.netDone && !in.exempt {
			if d := max(10*time.Millisecond, time.Until(in.netNext)); wait < 0 || d < wait {
				wait = d
			}
		}
	}
	return wait
}

func (a *App) connections(in *Incident, pid int, who string, list []string) {
	for _, r := range list {
		if in.baseline[r] || in.Status != "watching" {
			continue
		}
		if in.AI && pid == in.Actor.PID {
			in.baseline[r] = true
			if in.listed++; in.listed <= 20 {
				in.step("info", "%s itself connected to %s. For information only: agents talk to their own service.", who, r)
			} else if in.listed == 21 {
				in.step("info", "It made more connections of its own, which are not listed.")
			}
			continue
		}
		a.signal(in, "new_connection", fmt.Sprintf("%s then connected out to %s", who, r))
		return
	}
}

// ---- noticing when this client itself is stuck

func (a *App) hangFile() string { return filepath.Join(a.dir, "hang.txt") }

// watchForHang writes down what every part of the client is doing if it stops
// making progress. A stuck client sees nothing, and this says where it stuck.
func (a *App) watchForHang(limit time.Duration) {
	for {
		alive := make(chan struct{})
		go func() {
			a.mu.Lock()
			a.mu.Unlock()
			a.procs.mu.Lock()
			a.procs.mu.Unlock()
			close(alive)
		}()
		select {
		case <-a.quit:
			return
		case <-alive:
		case <-time.After(limit):
			b := make([]byte, 1<<20)
			b = b[:runtime.Stack(b, true)]
			_ = os.WriteFile(a.hangFile(), append([]byte(time.Now().UTC().Format(time.RFC3339)+" no progress for "+limit.String()+"\n\n"), b...), 0o600)
			fmt.Fprintln(os.Stderr, "this client is stuck; see", a.hangFile())
			<-alive
		}
		select {
		case <-a.quit:
			return
		case <-time.After(limit / 5):
		}
	}
}

// ---- install locations

// under reports whether p is inside dir. Both are full paths.
func under(p, dir string, fold bool) bool {
	if dir == "" {
		return false
	}
	if fold {
		p, dir = strings.ToLower(p), strings.ToLower(dir)
	}
	return strings.HasPrefix(p, dir)
}

// vendorFolder matches programs by where they are really installed. Text
// elsewhere in a path proves nothing: anyone can make a folder with any name.
func vendorFolder(p string) bool {
	if rest, ok := strings.CutPrefix(p, "/Applications/"); ok {
		return strings.Contains(rest, ".app/Contents/")
	}
	for _, v := range []struct{ env, dir string }{
		{"ProgramFiles", `\Windows Defender\`}, {"ProgramData", `\Microsoft\Windows Defender\`},
		{"ProgramFiles", `\WindowsApps\Claude`}, {"LOCALAPPDATA", `\AnthropicClaude\`},
	} {
		if root := os.Getenv(v.env); root != "" && under(p, root+v.dir, true) {
			return true
		}
	}
	return false
}
