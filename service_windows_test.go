// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

func TestServiceOnlyMarksDecoys(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\Users\p\.aws\credentials.bak`: true, `D:\work\.env.backup`: true, `C:\Users\p\.SSH\id_ed25519_backup`: true,
		`C:\Windows\System32\config\SAM`: false, `\\server\share\.env.backup`: false, `\\?\C:\x\.env.backup`: false,
		`C:\Users\p\..\q\.env.backup`: false, `C:\x\.env.backup:stream`: false, `C:.env.backup`: false, `C:\x\my.env.backup`: false, "": false} {
		if mayWatch(p) != want {
			t.Errorf("%q: %v", p, !want)
		}
	}
}
