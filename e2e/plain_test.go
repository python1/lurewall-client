// SPDX-License-Identifier: AGPL-3.0-only

//go:build live && !windows

package e2e

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const mac = runtime.GOOS == "darwin"

func (r *rig) plainOnes() (out []decoy) {
	for _, d := range r.state().Decoys {
		if d.Plain {
			out = append(out, d)
		}
	}
	return
}

func (r *rig) old(rel string) string { return filepath.Join(r.home, filepath.FromSlash(rel)) }

// sh runs an ordinary tool. $0 is the file or folder.
func (r *rig) sh(script, arg string) {
	r.t.Helper()
	c := exec.Command("/bin/sh", "-c", script, arg)
	c.Dir = r.home
	if b, err := c.CombinedOutput(); err != nil {
		r.t.Fatalf("%s: %v %s", script, err, b)
	}
}

// Malware that only reads ordinary files walks past every pipe. The version
// before this one never saw it.
func TestPlainCatchesPipeSkippers(t *testing.T) {
	r := start(t, "protect")
	// Something real to steal, so that not noticing it is a theft nobody saw.
	must(t, os.WriteFile(r.old(".netrc"), []byte("password my-own-real-secret"), 0o600))
	p := r.run("skimmer", "skim="+r.home)
	r.wait("the malware that skips pipes to finish", func() bool { return strings.Contains(got(p.beat), "SKIMMED") })
	t.Logf("the malware stole the real secret: %v", strings.Contains(got(p.beat), "my-own-real-secret"))
	r.wait("the malware that skips pipes to be reported", func() bool { return r.find("Unknown program") != nil })
	r.wait("the combined alert", func() bool { i := r.find("Several decoys were read"); return i != nil && i.Status == "alert" })
	r.wait("every ordinary decoy to count its read", func() bool {
		n := 0
		for _, d := range r.plainOnes() {
			if d.Hits > 0 {
				n++
			}
		}
		return n == 6
	})
	for _, secret := range []string{"aws_secret_access_key", "OPENSSH PRIVATE KEY", "oauth_token", "_authToken", "JWT_SECRET", "clusters:"} {
		if !strings.Contains(got(p.beat), secret) {
			t.Errorf("the malware did not get %q, so this proves less", secret)
		}
	}
	if !r.beating(p.beat) {
		t.Error("it was paused: " + r.why(p.beat))
	}
	for _, i := range r.state().Incidents {
		if i.Actor.PID != 0 || i.Status == "paused" || i.Held > 0 {
			t.Errorf("somebody was named or paused on a guess: %+v", i)
		}
	}
	if n := r.logged("pausing"); n != 0 {
		t.Errorf("%d pauses in the log", n)
	}
	for _, d := range r.plainOnes() {
		if !d.Armed || d.Problem != "" {
			t.Errorf("not watched any more: %+v", d)
		}
	}
}

func TestPlainReadWithANamedProgram(t *testing.T) {
	for _, first := range []string{"the pipe", "the file"} {
		t.Run(first+" first", func(t *testing.T) {
			r := start(t, "protect")
			var named *prog
			pipe := func() {
				named = r.run("name-known", "read="+r.b)
				r.wait("the named program", func() bool { return r.find("name-known") != nil })
			}
			file := func() {
				r.sh(`cat "$0" >/dev/null`, r.old(".aws/credentials.old"))
				r.wait("the read of the file", func() bool { return r.find("Unknown program") != nil })
			}
			if first == "the pipe" {
				pipe()
				if r.find("Several decoys were read") != nil {
					t.Error("one read raised the combined alert")
				}
				file()
			} else {
				file()
				if r.find("Several decoys were read") != nil {
					t.Error("one read raised the combined alert")
				}
				pipe()
			}
			r.wait("the combined alert", func() bool { i := r.find("Several decoys were read"); return i != nil && i.Status == "alert" })
			if s := steps(r.find("Several decoys were read")); !strings.Contains(s, "name-known") || !strings.Contains(s, "Unknown program") {
				t.Errorf("it does not say who was involved: %s", s)
			}
			if i := r.find("name-known"); i.Status != "watching" {
				t.Errorf("the named program got the blame for the file: %+v", i)
			}
			if !r.beating(named.beat) {
				t.Error("paused: " + r.why(named.beat))
			}
		})
	}
}

func TestPlainOrdinaryToolsAreSeen(t *testing.T) {
	r := start(t, "")
	file := r.old(".aws/credentials.old")
	tools := []string{`cat "$0"`, `grep -r aws "$(dirname "$0")"`, `tar cf - "$0" | cat`, `cp "$0" copy1`, `head -c 1 "$0"`, `python3 -c 'import sys; open(sys.argv[1]).read()' "$0"`,
		`python3 -c 'import sys,mmap; f=open(sys.argv[1],"rb"); mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)[:]' "$0"`, `node -e 'require("fs").readFileSync(process.argv[1])' "$0"`}
	if mac {
		// Twice: a clone leaves its mark for good, so the file has to be renewed.
		tools = append(tools, `rsync "$0" copy5`, `cp -c "$0" copy2`, `cat "$0"`, `cp -c "$0" copy3 && rm copy3`, `ditto "$0" copy4`, `cat "$0"`)
	}
	hits := func() int {
		for _, d := range r.plainOnes() {
			if strings.HasSuffix(d.Path, "credentials.old") {
				return d.Hits
			}
		}
		return -1
	}
	for _, c := range tools {
		before := hits()
		r.sh("("+c+") >/dev/null", file)
		if !r.wait("a sign of "+c, func() bool { return hits() > before }) {
			continue
		}
		time.Sleep(1300 * time.Millisecond)
		// Two if the client looked while the tool was halfway through the file.
		if n := hits(); n > before+2 {
			t.Errorf("%s: counted %d times", c, n-before)
		}
	}
	for _, i := range r.state().Incidents {
		if strings.Contains(steps(&i), "changed the times or settings") { // the combined alert is right: grep -r reads a pipe too
			t.Errorf("an ordinary read was taken for a hidden one: %+v", i)
		}
	}
	if mac {
		b, err := exec.Command("/usr/bin/tmutil", "isexcluded", file).CombinedOutput()
		if err != nil || !strings.Contains(string(b), "[Excluded]") {
			t.Errorf("not kept out of Time Machine: %v %s", err, b)
		}
	}
}

func TestPlainQuietWhenNobodyReads(t *testing.T) {
	r := start(t, "")
	r.sh(`ls -laR "$0" >/dev/null; find "$0" -type f >/dev/null; du -a "$0" >/dev/null; stat "$0/.aws/credentials.old" >/dev/null`, r.home)
	if mac {
		r.sh(`mdls "$0/.aws/credentials.old" >/dev/null; mdimport "$0" >/dev/null 2>&1; true`, r.home)
	}
	time.Sleep(8 * time.Second)
	if v := r.state(); len(v.Incidents) != 0 {
		t.Errorf("a false alarm: %+v", v.Incidents)
	}
	if n := len(r.plainOnes()); n != 6 {
		t.Errorf("%d ordinary decoys, not 6", n)
	}
	for _, d := range r.plainOnes() {
		if !d.Armed || d.Hits != 0 {
			t.Errorf("%+v", d)
		}
	}
}

func TestPlainTampering(t *testing.T) {
	r := start(t, "")
	aws, ssh, env, npm := r.old(".aws/credentials.old"), r.old(".ssh/id_ed25519_old"), r.old(".env.production.old"), r.old(".npmrc.old")
	about := func(what, status, words string) {
		t.Helper()
		r.wait(what, func() bool {
			for _, i := range r.state().Incidents {
				if i.Status == status && strings.Contains(steps(&i), words) {
					return true
				}
			}
			return false
		})
	}
	p := r.run("sneaky", "sneak="+aws)
	about("a read time that was put back", "alert", "changed the times or settings of ~/.aws/credentials.old")
	if g := got(p.beat); !strings.Contains(g, "SNEAKED <nil>") || !strings.Contains(g, "aws_secret_access_key") {
		t.Errorf("the thief failed, so this proves nothing: %s", g)
	}
	must(t, os.Remove(ssh))
	about("a deleted decoy", "alert", "~/.ssh/id_ed25519_old was removed")
	must(t, os.WriteFile(env+".mine", []byte("my own file"), 0o600))
	must(t, os.Rename(env+".mine", env))
	about("a replaced decoy", "alert", "~/.env.production.old was replaced")
	r.sh(`echo more >> "$0"`, npm)
	about("a changed decoy", "alert", "the decoy ~/.npmrc.old were changed")
	for _, d := range r.plainOnes() {
		lost := map[string]string{"id_ed25519_old": "removed", ".env.production.old": "replaced", ".npmrc.old": "changed"}[filepath.Base(d.Path)]
		if d.Problem != lost || d.Armed != (lost == "") {
			t.Errorf("%+v, expected problem %q", d, lost)
		}
		if lost == "removed" || lost == "changed" {
			must(t, r.do("putback", d.ID, ""))
		} else if lost == "replaced" && r.do("putback", d.ID, "") == nil {
			t.Error("put back over somebody's own file")
		}
	}
	r.sh(`cat "$0" >/dev/null`, ssh)
	about("a read after it was put back", "unknown", "~/.ssh/id_ed25519_old was read")
	must(t, r.do("quit", "", ""))
	r.client.Wait()
	if b, _ := os.ReadFile(env); string(b) != "my own file" {
		t.Errorf("somebody's own file was touched: %q", b)
	}
}

// The hardest one to see: only the read time is put back, exactly. On macOS that
// does not even move the change time.
func TestPlainOnlyTheReadTimePutBack(t *testing.T) {
	r := start(t, "")
	file := r.old(".aws/credentials.old")
	for n := 1; n <= 3; n++ {
		b, err := exec.Command("python3", "readback.py", file).CombinedOutput()
		if err != nil {
			t.Fatalf("the thief failed, so this proves nothing: %v %s", err, b)
		}
		t.Logf("read time put back exactly; %s", strings.TrimSpace(string(b)))
		r.wait("the reset to be reported", func() bool {
			for _, d := range r.plainOnes() {
				if d.Path == file || strings.HasSuffix(d.Path, "credentials.old") {
					return d.Hits >= n && d.Armed
				}
			}
			return false
		})
	}
	for _, i := range r.state().Incidents {
		if i.Status == "alert" && strings.Contains(steps(&i), "changed the times or settings of ~/.aws/credentials.old") {
			return
		}
	}
	t.Errorf("no alert says so: %+v", r.state().Incidents)
}

// fakes lists every file that still holds one of our fake secrets.
func (r *rig) fakes() (out []string) {
	_ = filepath.WalkDir(r.home, func(p string, e fs.DirEntry, err error) error {
		if err != nil || !e.Type().IsRegular() || strings.HasPrefix(e.Name(), "beat") || e.Name() == "decoys.json" {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, s := range []string{"aws_secret_access_key", "OPENSSH PRIVATE KEY", "oauth_token", "_authToken", "JWT_SECRET", "clusters:"} {
			if strings.Contains(string(b), s) {
				out = append(out, p)
				return nil
			}
		}
		return nil
	})
	return
}

func TestPlainLeavesNothingBehind(t *testing.T) {
	r := start(t, "")
	use := func() { // a clone makes the client swap in a fresh file
		if mac {
			r.sh(`cp -c "$0" c && rm c`, r.old(".aws/credentials.old"))
		}
		r.sh(`cat "$0" >/dev/null`, r.old(".npmrc.old"))
		r.wait("a sign of it", func() bool { return r.find("Unknown program") != nil })
	}
	none := func(when string) {
		t.Helper()
		if left := r.fakes(); len(left) > 0 {
			t.Errorf("left %s: %v", when, left)
		}
		if _, err := os.Lstat(filepath.Dir(r.a)); err == nil {
			t.Errorf("the folder made for the decoys is still there %s", when)
		}
	}
	use()
	must(t, r.do("quit", "", ""))
	r.client.Wait()
	none("after quitting")

	r.launch()
	use()
	r.client.Process.Kill()
	r.client.Wait()
	r.wait("the guard to clean up", func() bool { _, err := os.Lstat(filepath.Dir(r.a)); return err != nil && len(r.fakes()) == 0 })
	none("after a crash")

	r.launch()
	use()
	for _, x := range r.leftovers() { // the guard first, or it would clean up
		if f := strings.Fields(x.what); len(f) > 4 && filepath.Base(f[2]) == "lurewall-client" && f[3] == "guard" && f[4] == strconv.Itoa(r.client.Process.Pid) {
			if p, err := os.FindProcess(x.pid); err == nil {
				p.Kill()
			}
		}
	}
	time.Sleep(200 * time.Millisecond)
	r.client.Process.Kill()
	r.client.Wait()
	if len(r.fakes()) < 6 {
		t.Fatal("the guard was still there, so this proves nothing")
	}
	r.launch()
	r.wait("six ordinary decoys and no more", func() bool { return len(r.fakes()) == 6 })
	must(t, r.do("quit", "", ""))
	r.client.Wait()
	none("after a crash of both, a new start and quitting")
}

func TestPlainNeverOverwrites(t *testing.T) {
	home := t.TempDir()
	mine := filepath.Join(home, ".aws", "credentials.old")
	must(t, os.MkdirAll(filepath.Dir(mine), 0o700))
	must(t, os.WriteFile(mine, []byte("my own old keys"), 0o600))
	r := startIn(t, home, "", nil)
	if n := len(r.plainOnes()); n != 5 {
		t.Errorf("%d ordinary decoys, not 5", n)
	}
	r.sh(`cat "$0" >/dev/null`, mine)
	time.Sleep(2500 * time.Millisecond)
	if n := len(r.state().Incidents); n != 0 {
		t.Errorf("reading my own file raised %d incidents", n)
	}
	must(t, r.do("quit", "", ""))
	r.client.Wait()
	if b, _ := os.ReadFile(mine); string(b) != "my own old keys" {
		t.Errorf("my own file was changed: %q", b)
	}
}

// On a disk that does not record reads the decoys must not look watched.
func TestPlainOnADiskWithoutReadTimes(t *testing.T) {
	home := filepath.Join(t.TempDir(), "disk")
	must(t, os.Mkdir(home, 0o700))
	run := func(name string, arg ...string) {
		t.Helper()
		if b, err := exec.Command(name, arg...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v %s", name, arg, err, b)
		}
	}
	if mac {
		img := filepath.Join(filepath.Dir(home), "d.dmg")
		run("hdiutil", "create", "-quiet", "-size", "40m", "-fs", "APFS", "-volname", "lwc", img)
		run("hdiutil", "attach", "-quiet", "-nobrowse", "-owners", "on", "-mountpoint", home, img)
		t.Cleanup(func() { run("hdiutil", "detach", "-quiet", "-force", home) })
		run("sudo", "-n", "mount", "-u", "-o", "noatime", home)
		run("sudo", "-n", "chown", strconv.Itoa(os.Getuid()), home)
	} else {
		run("sudo", "-n", "mount", "-t", "tmpfs", "-o", "noatime,mode=700,uid="+strconv.Itoa(os.Getuid()), "tmpfs", home)
		t.Cleanup(func() { run("sudo", "-n", "umount", home) })
	}
	r := startIn(t, home, "", nil)
	ones := r.plainOnes()
	if len(ones) != 6 {
		t.Errorf("%d ordinary decoys, not 6", len(ones))
	}
	for _, d := range ones {
		if d.Armed || d.Problem != "blind" {
			t.Errorf("looks watched: %+v", d)
		}
		if r.do("putback", d.ID, "") == nil {
			t.Errorf("claims to watch it after all: %s", d.Path)
		}
	}
	r.run("pipe-reader", "read="+r.a)
	r.wait("the pipes to work as before", func() bool { return r.find("pipe-reader") != nil })
	must(t, r.do("quit", "", ""))
	r.client.Wait()
	if left := r.fakes(); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}
