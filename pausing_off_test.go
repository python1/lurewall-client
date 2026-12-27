// SPDX-License-Identifier: AGPL-3.0-only

//go:build !pausetest

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// In the version people get, nothing switches pausing on.
func TestThisVersionOnlyAlerts(t *testing.T) {
	t.Setenv("LWC_PAUSE_TEST", "1")
	a := testApp(t)
	a.cfg.Mode = "protect" // as if somebody had edited the settings file
	if pausing || pauseAllowed() || a.command("mode", "", "protect") == nil {
		t.Error("pausing could be switched on")
	}
	in := &Incident{Status: "watching", Actor: Proc{PID: 1 << 30}, decoys: map[string]bool{"d": true}, signals: map[string]bool{"x": true}}
	a.decide(in)
	if in.Status != "alert" {
		t.Errorf("status %s", in.Status)
	}
}

func TestForgetLeavesOnlyWhatIsNotOurs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Lurewall Client")
	old := filepath.Join(dir, oldFolder)
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(old, "mine")
	for _, p := range []string{filepath.Join(dir, "config.json"), filepath.Join(dir, "events.jsonl"), mine} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if len(forget(dir)) == 0 {
		t.Error("did not say that something was left")
	}
	if _, err := os.Stat(mine); err != nil {
		t.Error("deleted a file that is not ours")
	}
	os.Remove(mine)
	if p := forget(dir); len(p) > 0 {
		t.Error(p)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("the folder is still there")
	}
}
