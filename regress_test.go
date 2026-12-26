// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"
	"time"
)

// These also compile against the first version, to show they fail there.

func TestFixNeverPauseListUsesRealLocations(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	t.Setenv("ProgramFiles", `C:\Program Files`)
	t.Setenv("ProgramData", `C:\ProgramData`)
	t.Setenv("LOCALAPPDATA", `C:\Users\p\AppData\Local`)
	for _, p := range []string{"/tmp/Fake.app/Contents/MacOS/evil", "/Users/p/Downloads/Fake.app/Contents/MacOS/evil", "/tmp/Applications/Fake.app/Contents/MacOS/evil",
		`C:\Users\p\Windows Defender\evil.exe`, `C:\tmp\WindowsApps\Claude\evil.exe`, `C:\tmp\AnthropicClaude\evil.exe`} {
		if protected(Proc{PID: 90, Name: "evil", Path: p}) {
			t.Errorf("%s got a pass for its folder name", p)
		}
	}
	for _, p := range []string{"/Applications/Safari.app/Contents/MacOS/Safari", `C:\Program Files\Windows Defender\x.exe`, `C:\ProgramData\Microsoft\Windows Defender\Platform\4\x.exe`,
		`C:\Program Files\WindowsApps\Claude_1\x.exe`, `C:\Users\p\AppData\Local\AnthropicClaude\x.exe`} {
		if !protected(Proc{PID: 90, Name: "x", Path: p}) {
			t.Errorf("%s could be paused", p)
		}
	}
}

func TestFixPausingIsLockedEverywhere(t *testing.T) {
	for os, on := range pauseProven {
		if on {
			t.Errorf("pausing is unlocked on %s", os)
		}
	}
}

// Windows reuses process IDs. A record of a program that has exited can then
// make two processes look like each other's parent, and the walk never ended.
func TestParentWalkEnds(t *testing.T) {
	loop := map[int]Proc{100: {PID: 100, PPID: 90, Name: "lurewall-client", Start: 5e6}, 90: {PID: 90, PPID: 80, Name: "test", Start: 4e6},
		80: {PID: 80, PPID: 70, Name: "runner", Start: 1e6}, 70: {PID: 70, PPID: 100, Name: "reg.exe"},
		60: {PID: 60, PPID: 61, Name: "a"}, 61: {PID: 61, PPID: 60, Name: "b"}}
	done := make(chan string, 1)
	go func() {
		ownLine(100, loop)
		_, chain, _ := findActor(60, 100, loop)
		if len(chain) > 2 {
			done <- "a program was listed twice in the chain"
		}
		done <- ""
	}()
	select {
	case problem := <-done:
		if problem != "" {
			t.Error(problem)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the walk never ended")
	}
}
