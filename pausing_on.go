// SPDX-License-Identifier: AGPL-3.0-only

//go:build pausetest

package main

import (
	"os"
	"runtime"
)

// Only for the live tests, on machines that are thrown away afterwards. This is
// never built into an installer.
const pausing = true

// pauseProven lists the systems where pausing may be switched on. Everywhere
// else it is locked off, whatever the settings say.
var pauseProven = map[string]bool{"linux": false, "darwin": false, "windows": false}

func pauseAllowed() bool { return pauseProven[runtime.GOOS] || os.Getenv("LWC_PAUSE_TEST") == "1" }
