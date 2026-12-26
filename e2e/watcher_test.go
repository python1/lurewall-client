// SPDX-License-Identifier: AGPL-3.0-only

//go:build live && !windows

package e2e

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A decoy in a folder nobody may change can't be renewed after a read. The
// reads must be reported all the same, and the decoy must not look watched.
func TestFixReadOnlyFolderIsReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("this test proves nothing as root, who may write anywhere: run it as an ordinary user")
	}
	r := start(t, "")
	dir := filepath.Dir(r.a)
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	must(t, os.Chmod(dir, 0o500))
	if f, err := os.Create(filepath.Join(dir, "x")); err == nil {
		f.Close()
		t.Fatal("the folder is still writable, so this proves nothing")
	}
	first := r.run("reader-one", "read="+r.a)
	r.wait("the first read to be reported", func() bool { return r.find("reader-one") != nil })
	r.wait("the decoy to show as not watched", func() bool { d := r.decoy(r.a); return !d.Armed && d.Problem == "stuck" })
	r.wait("an alert about the decoy", func() bool { i := r.find("Decoy can't be renewed"); return i != nil && i.Status == "alert" })
	r.wait("the first reader to get its answer", func() bool { return strings.Contains(got(first.beat), "aws_access_key_id") })
	second := r.run("reader-two", "read="+r.a)
	r.wait("the second read to be reported", func() bool { return r.find("reader-two") != nil })
	r.wait("the second reader to get its answer", func() bool { return strings.Contains(got(second.beat), "aws_access_key_id") })
	if n := r.logged("decoy_stuck"); n != 1 {
		t.Errorf("%d log entries say the decoy is not watched, not 1", n)
	}
	if n := r.logged("decoy_read"); n != 2 {
		t.Errorf("%d reads in the signed log, not 2", n)
	}
	if r.do("putback", r.decoy(r.a).ID, "") == nil || r.decoy(r.a).Armed {
		t.Error("it claims to be watching again while the folder is still locked")
	}
	must(t, os.Chmod(dir, 0o700))
	must(t, r.do("putback", r.decoy(r.a).ID, ""))
	if d := r.decoy(r.a); !d.Armed || d.Problem != "" {
		t.Errorf("not watched again: %+v", d)
	}
	r.run("reader-three", "read="+r.a)
	r.wait("a read after that to be reported", func() bool { return r.find("reader-three") != nil })
	if !r.decoy(r.a).Armed {
		t.Error("the decoy was not renewed after the folder was unlocked")
	}
}

// A program can have the pipe open for a while before the system lists it. It
// must still be named, not written off as unknown.
func TestFixSlowReaderIsNamed(t *testing.T) {
	r := start(t, "")
	p := r.run("slow-reader", "slow="+r.a+"|400")
	r.wait("the slow reader to be named", func() bool { return r.find("slow-reader") != nil })
	r.wait("the slow reader to get its answer", func() bool { return got(p.beat) != "" })
	if g := got(p.beat); !strings.Contains(g, "aws_access_key_id") {
		t.Errorf("the slow reader got %q", g)
	}
	if r.find("Unknown program") != nil || r.logged("decoy_read_unattributed") != 0 {
		t.Error("it was written off as an unknown program")
	}
	// One that has gone is still reported, and soon: nobody is left to wait for.
	begin := time.Now()
	r.run("passer-by", "peek="+r.b+"|1")
	r.wait("a read by a program that left", func() bool {
		return r.find("Unknown program") != nil || r.find("passer-by") != nil
	})
	if took := time.Since(begin); took > 1500*time.Millisecond {
		t.Errorf("it took %s to give up on a program that had gone", took)
	}
}

// pipes lists every pipe anywhere under the test's home, data folder included.
func (r *rig) pipes() (out []string) {
	_ = filepath.WalkDir(r.home, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.Type()&os.ModeNamedPipe != 0 {
			out = append(out, p)
		}
		return nil
	})
	return
}

func (r *rig) readBoth(name string) {
	r.run(name, "read="+r.a, "read="+r.b)
	r.wait(name+" to be reported", func() bool { return r.find(name) != nil })
}

func TestFixNoOldPipesLeft(t *testing.T) {
	r := start(t, "")
	r.readBoth("before-quit")
	must(t, r.do("quit", "", ""))
	r.client.Wait()
	if left := r.pipes(); len(left) > 0 {
		t.Errorf("left after quitting: %v", left)
	}

	r.launch()
	r.readBoth("before-crash")
	r.client.Process.Kill()
	r.client.Wait()
	r.wait("the guard to remove every pipe", func() bool { return len(r.pipes()) == 0 })

	r.launch()
	r.readBoth("before-both-crash")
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
	time.Sleep(500 * time.Millisecond)
	if n := len(r.pipes()); n < 6 {
		t.Fatalf("only %d pipes are left, so the guard was still there and this proves nothing", n)
	}
	r.launch()
	if left := r.pipes(); len(left) != 6 {
		t.Errorf("after a fresh start there should be six decoys and nothing else: %v", left)
	}
	must(t, r.do("quit", "", ""))
	r.client.Wait()
	if left := r.pipes(); len(left) > 0 {
		t.Errorf("left after quitting: %v", left)
	}
}
