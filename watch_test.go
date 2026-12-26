// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func watching() *Incident {
	return &Incident{Status: "watching", Name: "x", decoys: map[string]bool{}, signals: map[string]bool{}, baseline: map[string]bool{}}
}

func TestNetworkWatchSaysWhenItEnds(t *testing.T) {
	a, in, at := testApp(t), watching(), time.Now()
	in.netFrom, in.netNext = at.Add(-time.Hour), at
	a.incidents = []*Incident{in}
	if d := a.netTick(at); d >= 0 || !in.netDone || in.Status != "watching" || len(in.Steps) != 1 || !strings.Contains(in.Steps[0].Text, "has ended") {
		t.Errorf("%v %+v", d, in)
	}
}

func TestCombinedAlertRule(t *testing.T) {
	for name, c := range map[string]struct {
		who2, decoy2 string
		gap          time.Duration
		want         int
	}{"different": {"2", "b", 4 * time.Minute, 1}, "too late": {"2", "b", 6 * time.Minute, 0}, "same program": {"1", "b", 0, 0}, "same decoy": {"2", "a", 0, 0}} {
		a, at := testApp(t), time.Now()
		a.cluster("1", "one", "a", at)
		a.cluster(c.who2, "two", c.decoy2, at.Add(c.gap))
		if len(a.incidents) != c.want {
			t.Errorf("%s: %d alerts", name, len(a.incidents))
		}
		for _, in := range a.incidents {
			if in.Status != "alert" || len(in.paused) != 0 {
				t.Errorf("%s: %+v", name, in)
			}
		}
	}
}

func TestLimits(t *testing.T) {
	at := time.Now()
	b := &bucket{burst: 3, every: time.Second}
	n := 0
	for i := 0; i < 50; i++ {
		if b.allow(at) {
			n++
		}
	}
	if n != 3 || !b.allow(at.Add(1100*time.Millisecond)) || b.allow(at.Add(1200*time.Millisecond)) {
		t.Errorf("bucket let %d through", n)
	}
	s := &notifier{b: bucket{burst: 1, every: time.Minute}}
	s.take(at)
	s.take(at)
	s.take(at)
	if ok, held := s.take(at.Add(2 * time.Minute)); !ok || held != 2 {
		t.Errorf("held back %d", held)
	}
}

func TestDecoyStateIsRaceSafe(t *testing.T) {
	s := &DecoySet{dir: t.TempDir()}
	d, err := s.plant(homeRecipes[0], t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				d.setArmed(j%2 == 0)
				d.status()
				if p := d.check(); p != "" {
					t.Errorf("untouched decoy reported as %s", p)
				}
			}
		}()
	}
	wg.Wait()
	if err := s.drop(d); err != nil {
		t.Error(err)
	}
}

func TestReusedIDsAreToldApart(t *testing.T) {
	pt := newProcTable()
	pt.add(Proc{PID: 5, Name: "old", Start: 100000})
	pt.add(Proc{PID: 5, Name: "late news of an older one", Start: 50000})
	if n := pt.m[5].Name; n != "old" {
		t.Errorf("replaced by %q", n)
	}
	pt.add(Proc{PID: 5, Name: "new", Start: 200000})
	if n := pt.m[5].Name; n != "new" {
		t.Errorf("a new program is still taken for %q", n)
	}
}

func TestAStuckClientSaysWhere(t *testing.T) {
	a := testApp(t)
	defer close(a.quit)
	a.mu.Lock()
	defer a.mu.Unlock()
	go a.watchForHang(100 * time.Millisecond)
	for i := 0; i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		if b, _ := os.ReadFile(a.hangFile()); strings.Contains(string(b), "TestAStuckClientSaysWhere") {
			return
		}
	}
	t.Error("nothing was written down")
}

// TestSleeper is not a test: it is the program the next one tries to pause.
func TestSleeper(t *testing.T) {
	if os.Getenv("LWC_SLEEPER") != "" {
		time.Sleep(20 * time.Second)
	}
}

func TestNoPauseUnlessItIsSavedFirst(t *testing.T) {
	a := testApp(t)
	// Something that can't be replaced sits where the list would go.
	if err := os.MkdirAll(filepath.Join(a.pauseFile(), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Under its own name it would be on the never-pause list, like the client.
	self, _ := os.Executable()
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "sleeper.exe")
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(exe, "-test.run=^TestSleeper$")
	c.Env = append(os.Environ(), "LWC_SLEEPER=1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	time.Sleep(300 * time.Millisecond)
	in := watching()
	in.Actor = listProcs()[c.Process.Pid]
	in.decoys["d"], in.signals["x"] = true, true
	a.decide(in)
	if in.Held != 0 || in.Status != "alert" || !strings.Contains(steps(in), "could not be saved") {
		t.Errorf("%+v", in)
	}
}

func steps(in *Incident) (s string) {
	for _, x := range in.Steps {
		s += x.Text + "\n"
	}
	return
}
