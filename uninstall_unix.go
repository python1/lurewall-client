// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const appName = "Lurewall Client.app"

// appBundle is the Mac app this program runs from, or "".
func appBundle(exe string) string {
	app := filepath.Dir(filepath.Dir(filepath.Dir(exe)))
	if runtime.GOOS != "darwin" || filepath.Base(app) != appName || filepath.Dir(exe) != filepath.Join(app, "Contents", "MacOS") {
		return ""
	}
	return app
}

// removeApp deletes the app itself. If macOS does not allow that, Finder shows it,
// ready to be dragged to the Trash.
func removeApp() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	app := appBundle(exe)
	if app == "" || strings.HasPrefix(app, "/Volumes/") {
		return
	}
	if b, err := os.ReadFile(filepath.Join(app, "Contents", "Info.plist")); err != nil || !strings.Contains(string(b), agentLabel) {
		return
	}
	if os.RemoveAll(app) != nil {
		_ = exec.Command("/usr/bin/open", "-R", app).Run()
	}
}

// watchForRemoval notices when the app is put in the Trash or deleted while it is
// running, and then removes everything else too. An app that was only moved, or
// replaced by a newer one, is not a removal.
func (a *App) watchForRemoval() {
	exe, err := os.Executable()
	if err != nil || appBundle(exe) == "" {
		return
	}
	for gone := 0; gone < 5; {
		select {
		case <-a.quit:
			return
		case <-time.After(2 * time.Second):
		}
		gone++
		if _, err := os.Stat(exe); err == nil {
			gone = 0
		} else if p := exePath(os.Getpid()); p != "" && !strings.Contains(p, "/.Trash") {
			if _, err := os.Stat(p); err == nil {
				gone = 0
			}
		}
	}
	a.leave.Store(true)
	a.stop()
}

func showProblem(text string) {
	if exe, err := os.Executable(); err == nil && appBundle(exe) != "" {
		_ = exec.Command("/usr/bin/osascript", "-e", "on run a", "-e", `display dialog (item 1 of a) with title "Lurewall Client" buttons {"OK"} default button 1`, "-e", "end run", "--", text).Run()
	}
}

func setup() error           { return nil }
func cleanup(string) error   { return nil }
func serviceMain() error     { return nil }
func (a *App) keepWatching() {}
