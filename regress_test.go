// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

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
