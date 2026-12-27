// SPDX-License-Identifier: AGPL-3.0-only

//go:build !pausetest

package main

// Pausing is not part of this version. Because this is a constant, the code that
// freezes programs is left out when the program is built. No setting brings it back.
const pausing = false

func pauseAllowed() bool { return false }
