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
	Project bool     `json:"project"`
	Armed   bool     `json:"-"`
	Hits    int      `json:"-"`
	body    []byte
	real    string // Path with short names and links resolved
}

type DecoySet struct {
	mu   sync.Mutex
	dir  string
	list []*Decoy
	stop atomic.Bool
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
	p := filepath.Join(base, filepath.FromSlash(r.rel))
	if _, err := os.Lstat(p); err == nil {
		return nil, fmt.Errorf("%s already exists and was left alone", p)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	body, marks := r.make()
	d := &Decoy{ID: randFrom(alnum, 10), Kind: r.kind, Path: p, Marks: marks, Pipe: usePipes, Project: project, body: []byte(body)}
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
		err = createDecoy(d)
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
	s.mu.Lock()
	d.real = realPath(p) // now, while the file is sure to exist
	s.mu.Unlock()
	return d, nil
}

func (s *DecoySet) all() []*Decoy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*Decoy(nil), s.list...)
}

func (s *DecoySet) byPath(p string) *Decoy {
	full := realPath(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.list {
		if samePath(d.Path, p) || d.real != "" && samePath(d.real, full) {
			return d
		}
	}
	return nil
}

// removeDecoy deletes a decoy only if it is still recognisably ours.
func removeDecoy(d *Decoy) error {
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
	for _, dir := range d.Dirs {
		_ = os.Remove(dir) // only succeeds when empty
	}
	return err
}

// cleanManifest removes every decoy a previous run recorded.
func cleanManifest(dir string) (problems []string) {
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
		if err := removeDecoy(list[i]); err != nil {
			problems = append(problems, err.Error())
		}
	}
	_ = os.Remove(p)
	return problems
}

func (s *DecoySet) removeAll() []string {
	s.stop.Store(true)
	time.Sleep(20 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	pr := cleanManifest(s.dir)
	s.list = nil
	return pr
}
