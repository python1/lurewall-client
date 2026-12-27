// SPDX-License-Identifier: AGPL-3.0-only

//go:build pausetest

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNoPauseWithoutSignedIntent(t *testing.T) {
	a := testApp(t)
	a.log.Close()
	in := &Incident{Status: "watching", Actor: Proc{PID: 1 << 30}, decoys: map[string]bool{"d": true}, signals: map[string]bool{"x": true}}
	a.decide(in)
	if in.Status != "watching" || in.Held != 0 || a.logNote == "" {
		t.Errorf("status %s", in.Status)
	}
	if _, err := json.Marshal(in); err != nil {
		t.Fatal(err)
	}
}

func TestFixPausingIsLockedEverywhere(t *testing.T) {
	for os, on := range pauseProven {
		if on {
			t.Errorf("pausing is unlocked on %s", os)
		}
	}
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
