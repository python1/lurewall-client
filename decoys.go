// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Decoy struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Path    string   `json:"path"`
	Marks   []string `json:"marks"` // unique fake values inside the body
	Dirs    []string `json:"dirs"`  // folders we had to create
	Pipe    bool     `json:"pipe"`
	Plain   bool     `json:"plain"` // an ordinary file beside the pipes, watched by its read time
	Project bool     `json:"project"`
	Hits    int      `json:"-"` // guarded by App.mu
	body    []byte
	old     string // our own folder for pipes that were swapped out

	mu    sync.Mutex // guards everything below
	armed bool
	lost  string // "", "removed", "replaced", "changed", "stuck", "unreachable" or "blind"
	why   string // the system's reason for the last two
	gen   int    // goes up when a watcher must stand down
	id    ident  // the exact file or pipe we made
	real  string // Path with short names and links resolved

	base    plainState  // ordinary decoys: the file as we last left it
	changed int64       // and the last-change time we gave it, in microseconds
	touched func() bool // whether the system said its times or settings were set since
	unwatch func()
}

// look says what is at the path now, if it could be ours.
func (d *Decoy) look(path string) (ident, error) {
	if d.Plain {
		return identifyPlain(path)
	}
	return identify(path)
}

func (d *Decoy) setArmed(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.armed = on && d.lost == ""
}

func (d *Decoy) status() (armed bool, lost string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.armed, d.lost
}

// check compares what is at the path with what we put there. It reports a
// problem once, when it is first seen.
func (d *Decoy) check() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.checkLocked()
}

func (d *Decoy) checkLocked() string {
	if d.lost != "" {
		return ""
	}
	id, err := d.look(d.Path)
	if err == nil && id.same(d.id) {
		return ""
	}
	switch {
	case err == nil || errors.Is(err, errNotOurs):
		return d.failLocked("replaced", nil)
	case errors.Is(err, os.ErrNotExist):
		return d.failLocked("removed", nil)
	}
	return d.failLocked("unreachable", err)
}

// fail records once that the decoy can no longer be relied on.
func (d *Decoy) fail(problem string, err error) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.lost != "" {
		return ""
	}
	return d.failLocked(problem, err)
}

func (d *Decoy) failLocked(problem string, err error) string {
	d.lost, d.armed, d.why = problem, false, ""
	if err != nil {
		d.why = err.Error()
	}
	return problem
}

// create puts the decoy on disk and remembers exactly what was made.
func (d *Decoy) create() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	make := createDecoy
	if d.Plain {
		make = func(d *Decoy) error { return writePlain(d.Path, d.body) }
	}
	if err := make(d); err != nil { // fails if anything is there
		return err
	}
	id, err := d.look(d.Path)
	if err != nil {
		return err
	}
	d.id, d.lost, d.why, d.real = id, "", "", realPath(d.Path)
	d.gen++
	return nil
}

type DecoySet struct {
	mu   sync.Mutex
	dir  string
	list []*Decoy
	stop atomic.Bool
	busy atomic.Int64 // reads being reported right now
	away atomic.Int64 // swapped-out pipes that still exist
}

type recipe struct {
	kind, rel string
	make      func() (body string, marks []string)
}

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func randFrom(set string, n int) string {
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			panic(err)
		}
		b[i] = set[k.Int64()]
	}
	return string(b)
}

func awsPair() (string, string) {
	return "AKIA" + randFrom("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16), randFrom(alnum+"+/", 40)
}

func envBody() (string, []string) {
	id, sec := awsPair()
	db, js := randFrom(alnum, 22), randFrom(alnum, 48)
	return fmt.Sprintf("NODE_ENV=production\nDATABASE_URL=postgresql://app:%s@db.internal:5432/app\nJWT_SECRET=%s\nAWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n", db, js, id, sec),
		[]string{id, sec, db, js}
}

var errNotOurs = errors.New("not something this client made")

// The names sit beside where real tools look, never on the real path, so no
// real tool can pick up a fake credential by accident.
var homeRecipes = []recipe{
	{"AWS keys", ".aws/credentials.bak", func() (string, []string) {
		id, sec := awsPair()
		return fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = us-east-1\n", id, sec), []string{id, sec}
	}},
	{"SSH key", ".ssh/id_ed25519_backup", func() (string, []string) {
		raw := make([]byte, 276)
		if _, err := rand.Read(raw); err != nil {
			panic(err)
		}
		e := "b3BlbnNzaC1rZXktdjEA" + base64.StdEncoding.EncodeToString(raw)
		var b strings.Builder
		b.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
		for i := 0; i < len(e); i += 70 {
			b.WriteString(e[i:min(i+70, len(e))] + "\n")
		}
		b.WriteString("-----END OPENSSH PRIVATE KEY-----\n")
		return b.String(), []string{e[20:70]}
	}},
	{"App secrets", ".env.production.bak", envBody},
	{"GitHub token", ".config/gh/hosts.yml.bak", func() (string, []string) {
		t := "gho_" + randFrom(alnum, 36)
		return "github.com:\n    git_protocol: https\n    oauth_token: " + t + "\n", []string{t}
	}},
	{"npm token", ".npmrc.bak", func() (string, []string) {
		t := "npm_" + randFrom(alnum, 36)
		return "//registry.npmjs.org/:_authToken=" + t + "\n", []string{t}
	}},
	{"Kubernetes access", ".kube/config.bak", func() (string, []string) {
		t := randFrom(alnum, 64)
		return "apiVersion: v1\nkind: Config\nclusters:\n- name: prod\n  cluster:\n    server: https://10.20.0.10:6443\nusers:\n- name: admin\n  user:\n    token: " + t + "\n", []string{t}
	}},
}

// Ordinary files beside the pipes, for programs that skip pipes. All of them are
// in hidden places: Spotlight reads anything else within a second. There is none
// in project folders, where git and editors read every file, and where somebody
// could commit it.
var plainRecipes = []recipe{
	{"AWS keys", ".aws/credentials.old", homeRecipes[0].make},
	{"SSH key", ".ssh/id_ed25519_old", homeRecipes[1].make},
	{"App secrets", ".env.production.old", envBody},
	{"GitHub token", ".config/gh/hosts.yml.old", homeRecipes[3].make},
	{"npm token", ".npmrc.old", homeRecipes[4].make},
	{"Kubernetes access", ".kube/config.old", homeRecipes[5].make},
}

func (s *DecoySet) manifest() string { return filepath.Join(s.dir, "decoys.json") }

func (s *DecoySet) save() error {
	b, err := json.MarshalIndent(s.list, "", " ")
	if err != nil {
		return err
	}
	return writeAtomic(s.manifest(), b, 0o600)
}

// plant writes one decoy. It never overwrites anything that already exists.
func (s *DecoySet) plant(r recipe, base string, project bool) (*Decoy, error) {
	return s.plantAs(r, base, project, false)
}

func (s *DecoySet) plantAs(r recipe, base string, project, plain bool) (*Decoy, error) {
	p := filepath.Join(base, filepath.FromSlash(r.rel))
	if _, err := os.Lstat(p); err == nil {
		return nil, fmt.Errorf("%s already exists and was left alone", p)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	body, marks := r.make()
	d := &Decoy{ID: randFrom(alnum, 10), Kind: r.kind, Path: p, Marks: marks, Pipe: usePipes && !plain, Plain: plain, Project: project, body: []byte(body), old: filepath.Join(s.dir, oldFolder)}
	for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(dir); err == nil || dir == filepath.Dir(dir) {
			break
		}
		d.Dirs = append(d.Dirs, dir)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	// Record it before creating it, so a crash can never orphan a decoy.
	s.mu.Lock()
	s.list = append(s.list, d)
	err := s.save()
	s.mu.Unlock()
	if err == nil {
		err = d.create()
	}
	if err != nil {
		s.mu.Lock()
		for i, x := range s.list {
			if x == d {
				s.list = append(s.list[:i:i], s.list[i+1:]...)
				break
			}
		}
		_ = s.save()
		s.mu.Unlock()
		return nil, err
	}
	return d, nil
}

func (s *DecoySet) all() []*Decoy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*Decoy(nil), s.list...)
}

func (s *DecoySet) byID(id string) *Decoy {
	for _, d := range s.all() {
		if d.ID == id {
			return d
		}
	}
	return nil
}

// oldFolder is where pipes go when they are swapped out, inside the data folder.
// asideMark is in their names, also if they have to stay beside the decoy.
const (
	oldFolder = "old"
	asideMark = ".lwc-"
)

// discard deletes pipes without leaving anyone waiting on them for ever.
func discard(paths ...string) {
	if len(paths) == 0 {
		return
	}
	for _, p := range paths {
		defer hold(p)()
	}
	for _, p := range paths {
		_ = os.Remove(p)
	}
	time.Sleep(50 * time.Millisecond) // for one that had just found the name
}

func pipesIn(dir, prefix string) (out []string) {
	list, _ := os.ReadDir(dir)
	for _, e := range list {
		if strings.HasPrefix(e.Name(), prefix) && strings.Contains(e.Name(), asideMark) && e.Type()&os.ModeNamedPipe != 0 {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return
}

// sweepAside removes old pipes of one decoy from beside it.
func sweepAside(d *Decoy) {
	if d.Pipe {
		dir, base := filepath.Split(d.Path)
		discard(pipesIn(dir, base+asideMark)...)
	}
}

// sweepOld empties our own folder of old pipes.
func sweepOld(dir string) {
	discard(pipesIn(filepath.Join(dir, oldFolder), "")...)
	_ = os.Remove(filepath.Join(dir, oldFolder)) // only succeeds when empty
}

func (d *Decoy) removeDirs() {
	for _, dir := range d.Dirs {
		_ = os.Remove(dir) // only succeeds when empty
	}
}

// retire takes a live decoy down, unless something else now sits at its path.
func (d *Decoy) retire() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.gen++
	d.armed = false
	if d.unwatch != nil {
		d.unwatch()
		d.unwatch, d.touched = nil, nil
	}
	if d.Pipe {
		if id, err := identify(d.Path); err == nil && !id.same(d.id) || errors.Is(err, errNotOurs) {
			sweepAside(d)
			d.removeDirs()
			return fmt.Errorf("%s is no longer our decoy; left alone", d.Path)
		}
		defer wakeWatcher(d)()
	}
	return removeDecoy(d)
}

// drop retires one decoy and forgets it.
func (s *DecoySet) drop(d *Decoy) error {
	err := d.retire()
	if err != nil && d.Pipe {
		d.mu.Lock()
		id, e := identify(d.Path)
		still := e == nil && id.same(d.id)
		if still {
			d.failLocked("stuck", err)
		}
		d.mu.Unlock()
		if still {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, x := range s.list {
		if x == d {
			s.list = append(s.list[:i:i], s.list[i+1:]...)
			break
		}
	}
	if e := s.save(); e != nil {
		return e
	}
	return err
}

func (s *DecoySet) byPath(p string) *Decoy {
	full := realPath(p)
	for _, d := range s.all() {
		d.mu.Lock()
		real := d.real
		d.mu.Unlock()
		if samePath(d.Path, p) || real != "" && samePath(real, full) {
			return d
		}
	}
	return nil
}

// removeDecoy deletes a decoy only if it is still recognisably ours.
func removeDecoy(d *Decoy) error {
	sweepAside(d)
	st, err := os.Lstat(d.Path)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	} else if err == nil {
		ours := d.Pipe && st.Mode()&os.ModeNamedPipe != 0
		if !d.Pipe && st.Mode().IsRegular() && st.Size() < 1<<16 {
			b, _ := os.ReadFile(d.Path)
			ours = len(d.Marks) > 0 && bytes.Contains(b, []byte(d.Marks[0]))
		}
		if !ours {
			return fmt.Errorf("%s is no longer our decoy; left alone", d.Path)
		}
		err = os.Remove(d.Path)
	}
	d.removeDirs()
	return err
}

// cleanManifest removes every decoy a previous run recorded.
func cleanManifest(dir string) (problems []string) {
	sweepOld(dir)
	p := filepath.Join(dir, "decoys.json")
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var list []*Decoy
	if json.Unmarshal(b, &list) != nil {
		return []string{"decoy list is unreadable: " + p}
	}
	for i := len(list) - 1; i >= 0; i-- {
		if list[i].Pipe { // someone may have been waiting since the crash
			defer hold(list[i].Path)()
		}
		if list[i].Plain { // a fresh copy that was about to be swapped in, or an old one
			copies, _ := filepath.Glob(filepath.Join(dir, oldFolder, "*"+asideMark+"*"))
			for _, p := range copies {
				_ = removeDecoy(&Decoy{Path: p, Marks: list[i].Marks})
			}
			_ = os.Remove(filepath.Join(dir, oldFolder)) // only succeeds when empty
		}
		if err := removeDecoy(list[i]); err != nil {
			problems = append(problems, err.Error())
		}
	}
	_ = os.Remove(p)
	if usePipes && len(list) > 0 {
		time.Sleep(50 * time.Millisecond) // before letting go of them
	}
	return problems
}

func (s *DecoySet) removeAll() []string {
	s.stop.Store(true)
	time.Sleep(20 * time.Millisecond)
	for end := time.Now().Add(3 * time.Second); s.away.Load() > 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond) // old pipes are being answered and deleted
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var pr []string
	for i := len(s.list) - 1; i >= 0; i-- {
		if err := s.list[i].retire(); err != nil {
			pr = append(pr, err.Error())
		}
	}
	_ = os.Remove(s.manifest())
	s.list = nil
	return pr
}

// settle waits until every read that has begun is reported, but not for ever.
func (s *DecoySet) settle(limit time.Duration) {
	for end := time.Now().Add(limit); s.busy.Load()+s.away.Load() > 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
}
