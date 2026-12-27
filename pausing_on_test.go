// SPDX-License-Identifier: AGPL-3.0-only

//go:build pausetest

package main

import (
	"encoding/json"
	"testing"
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
