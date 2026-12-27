// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The uninstaller's cleanup, against somebody who prepared the data folder.

type person struct {
	t             *testing.T
	home, dir     string
	other         string // a folder that has nothing to do with this person
	set           *DecoySet
	mustStay      map[string]string
	mustStayEmpty []string
}

func newPerson(t *testing.T) *person {
	t.Helper()
	home, err := longPath(t.TempDir())
	ok(t, err)
	other, err := longPath(t.TempDir())
	ok(t, err)
	p := &person{t: t, home: home, dir: dataFolder(home), other: other, mustStay: map[string]string{}}
	ok(t, os.MkdirAll(p.dir, 0o700))
	p.set = &DecoySet{dir: p.dir}
	return p
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (p *person) plant(r recipe, base string, project bool) *Decoy {
	p.t.Helper()
	d, err := p.set.plant(r, base, project)
	ok(p.t, err)
	return d
}

// keep writes a file that the cleanup must not touch.
func (p *person) keep(path, text string) string {
	p.t.Helper()
	ok(p.t, os.MkdirAll(filepath.Dir(path), 0o700))
	ok(p.t, os.WriteFile(path, []byte(text), 0o600))
	p.mustStay[path] = text
	return path
}

func (p *person) list(v any) {
	p.t.Helper()
	b, err := json.Marshal(v)
	ok(p.t, err)
	ok(p.t, os.WriteFile(filepath.Join(p.dir, "decoys.json"), b, 0o600))
}

func (p *person) check(left []string, named ...string) {
	p.t.Helper()
	for path, text := range p.mustStay {
		if b, err := os.ReadFile(path); err != nil || string(b) != text {
			p.t.Errorf("%s was touched: %v", path, err)
		}
	}
	for _, d := range p.mustStayEmpty {
		if _, err := os.Lstat(d); err != nil {
			p.t.Errorf("the folder %s was deleted", d)
		}
	}
	for _, n := range named {
		if !strings.Contains(strings.ToLower(strings.Join(left, "\n")), strings.ToLower(n)) {
			p.t.Errorf("does not say that %s was left: %q", n, left)
		}
	}
}

func junction(t *testing.T, at, to string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", at, to).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}

func absent(p string) bool { _, err := os.Lstat(p); return os.IsNotExist(err) }

func TestCleanupRemovesEverythingOfOurs(t *testing.T) {
	p := newPerson(t)
	for _, r := range homeRecipes {
		p.plant(r, p.home, false)
	}
	project := p.plant(recipe{"Project secrets", projectDecoy, envBody}, p.other, true)
	for _, n := range []string{"running.json", "config.json", "config.json.tmp", "signing.key", "public.key", "events.jsonl", "checkpoint.json", "hang.txt",
		"events.damaged-17.jsonl", "events.damaged-17.jsonl.checkpoint.json", "checkpoint.orphan-17.json"} {
		ok(t, os.WriteFile(filepath.Join(p.dir, n), []byte("x"), 0o600))
	}
	if left := forgetPerson(p.home); len(left) > 0 {
		t.Error(left)
	}
	if !absent(project.Path) || !absent(p.dir) {
		t.Error("the project's decoy or the data folder is still there")
	}
	rest, err := os.ReadDir(p.home)
	ok(t, err)
	for _, e := range rest {
		if e.Name() != "AppData" {
			t.Errorf("left behind: %s", e.Name())
		}
	}
	if left := forgetPerson(p.home); len(left) > 0 {
		t.Errorf("with nothing there: %q", left)
	}
}

func TestCleanupCraftedList(t *testing.T) {
	p := newPerson(t)
	body, marks := homeRecipes[0].make()
	env, envMarks := envBody()
	type entry struct {
		Path        string   `json:"path"`
		Marks, Dirs []string `json:",omitempty"`
	}
	empty := filepath.Join(p.other, "empty")
	ok(t, os.Mkdir(empty, 0o700))
	p.mustStayEmpty = append(p.mustStayEmpty, empty)
	honest := p.plant(homeRecipes[4], p.home, false)

	outside := p.keep(filepath.Join(p.other, ".aws", "credentials.bak"), body)              // our name and contents, not this home
	system := p.keep(filepath.Join(p.other, "important.dll"), "important")                  // any file, with a mark that fits
	inside := p.keep(filepath.Join(p.home, "Documents", "thesis.txt"), body)                // in the home, not our name
	notFake := p.keep(filepath.Join(p.home, ".kube", "config.bak"), "my own config, token") // our name, not our contents
	realEnv := p.keep(filepath.Join(p.other, "work", projectDecoy), "DB=real\n"+env)        // a real one that has the marks in it
	noMarks := p.keep(filepath.Join(p.other, "work2", projectDecoy), env)                   // the marks are not known
	dotted := p.home + `\x\..\..\` + filepath.Base(p.other) + `\important.dll`
	stream := system + ":x"
	list := []any{
		nil, entry{}, entry{Path: outside, Marks: marks, Dirs: []string{empty, p.other}}, entry{Path: system, Marks: []string{"important"}},
		entry{Path: system, Marks: []string{""}}, entry{Path: inside, Marks: marks}, entry{Path: notFake, Marks: []string{"token"}},
		entry{Path: realEnv, Marks: envMarks}, entry{Path: noMarks, Marks: []string{"", "", "", ""}}, entry{Path: dotted, Marks: []string{"important"}},
		entry{Path: stream, Marks: []string{""}}, entry{Path: `\\127.0.0.1\C$\x`, Marks: []string{""}}, entry{Path: `\\?\` + system, Marks: []string{"important"}},
		entry{Path: honest.Path, Marks: honest.Marks, Dirs: []string{empty, p.other, p.home}},
	}
	p.list(list)
	extra := p.keep(filepath.Join(p.dir, "holiday.jpg"), "a photo")
	left := forgetPerson(p.home)
	p.check(left, outside, system, inside, notFake, realEnv, noMarks, dotted, stream, extra)
	if !absent(honest.Path) {
		t.Error("the real decoy in the list was not removed")
	}
	if !absent(filepath.Join(p.dir, "decoys.json")) {
		t.Error("our own list was not removed")
	}
	if err := inShort(left); err == nil || !strings.Contains(err.Error(), "more.") {
		t.Errorf("the message is not kept short: %v", err)
	}

	ok(t, os.WriteFile(filepath.Join(p.dir, "decoys.json"), []byte("{not a list"), 0o600))
	p.check(forgetPerson(p.home), "can't be read")
}

func TestCleanupJunctionAsDataFolder(t *testing.T) {
	for _, at := range []string{"the folder itself", "a folder above it"} {
		t.Run(at, func(t *testing.T) {
			p := newPerson(t)
			target := p.other
			link := p.dir
			if at == "a folder above it" {
				link, target = filepath.Dir(p.dir), filepath.Join(p.other, filepath.Base(p.dir))
			}
			d := p.plant(homeRecipes[0], p.home, false) // on a list that is reached through the junction
			b, err := os.ReadFile(filepath.Join(p.dir, "decoys.json"))
			ok(t, err)
			body, err := os.ReadFile(d.Path)
			ok(t, err)
			p.mustStay[d.Path] = string(body)
			p.keep(filepath.Join(target, "decoys.json"), string(b))
			for _, n := range []string{"config.json", "signing.key", "events.jsonl", "other.txt"} {
				p.keep(filepath.Join(target, n), "somebody else's")
			}
			ok(t, os.RemoveAll(link))
			junction(t, link, p.other)
			p.check(forgetPerson(p.home), p.dir)
			if absent(link) {
				t.Error("the junction was deleted")
			}
			if _, err := readExact(filepath.Join(p.dir, "config.json"), 100); err != errLink {
				t.Errorf("reads through the junction: %v", err)
			}
		})
	}
}

func TestCleanupJunctionOnADecoysPath(t *testing.T) {
	p := newPerson(t)
	aws := p.plant(homeRecipes[0], p.home, false)
	gh := p.plant(homeRecipes[3], p.home, false)
	work := filepath.Join(p.other, "work")
	ok(t, os.Mkdir(work, 0o700))
	env := p.plant(recipe{"Project secrets", projectDecoy, envBody}, work, true)

	// Each decoy moves elsewhere, contents and all, and a junction leads to it.
	for i, folder := range []string{filepath.Dir(aws.Path), filepath.Dir(filepath.Dir(gh.Path)), work} {
		to := filepath.Join(p.other, "moved"+string(rune('0'+i)))
		ok(t, os.Rename(folder, to))
		junction(t, folder, to)
	}
	for _, f := range []string{filepath.Join(p.other, "moved0", "credentials.bak"), filepath.Join(p.other, "moved1", "gh", "hosts.yml.bak"), filepath.Join(p.other, "moved2", projectDecoy)} {
		b, err := os.ReadFile(f)
		ok(t, err)
		p.mustStay[f] = string(b)
	}
	p.check(forgetPerson(p.home), aws.Path, gh.Path, env.Path)
	for _, l := range []string{filepath.Dir(aws.Path), work} {
		if absent(l) {
			t.Errorf("the junction %s was deleted", l)
		}
	}
}

// While the uninstaller has a file open to check it, nobody can change or swap it.
func TestCleanupNoSwapAfterTheCheck(t *testing.T) {
	p := newPerson(t)
	d := p.plant(homeRecipes[4], p.home, false)
	checked := false
	ok(t, deleteExact(d.Path, func([]byte) bool {
		checked = true
		if os.WriteFile(d.Path, []byte("mine"), 0o600) == nil {
			t.Error("it could be changed after the check")
		}
		if os.Rename(d.Path, d.Path+"2") == nil {
			t.Error("it could be swapped after the check")
		}
		return true
	}))
	if !checked || !absent(d.Path) {
		t.Error("not checked, or not deleted")
	}
}
