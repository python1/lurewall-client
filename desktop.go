// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func quiet(name string, env []string, arg ...string) *exec.Cmd {
	c := detach(exec.Command(name, arg...))
	c.Env = append(os.Environ(), env...)
	return c
}

// Pauses have their own allowance, so a flood of small warnings can't hide one.
var (
	notices = &notifier{b: bucket{burst: 4, every: 20 * time.Second}}
	urgent  = &notifier{b: bucket{burst: 6, every: 10 * time.Second}}
)

func notify(title, body string)       { show(notices, title, body) }
func notifyUrgent(title, body string) { show(urgent, title, body) }

// show passes text as data, never as script: program names are untrusted.
func show(n *notifier, title, body string) {
	if os.Getenv("LWC_QUIET") != "" {
		return
	}
	ok, held := n.take(time.Now())
	if !ok {
		return
	}
	if held > 0 {
		body += fmt.Sprintf(" (%d more were not shown.)", held)
	}
	switch runtime.GOOS {
	case "darwin":
		_ = quiet("/usr/bin/osascript", nil, "-e", "on run a", "-e", "display notification (item 2 of a) with title (item 1 of a) sound name \"Submarine\"", "-e", "end run", "--", title, body).Run()
	case "windows":
		ps := os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\powershell.exe`
		_ = quiet(ps, []string{"LWC_T=" + title, "LWC_B=" + body}, "-NoProfile", "-NonInteractive", "-Command",
			"Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $n=New-Object Windows.Forms.NotifyIcon; $n.Icon=[Drawing.SystemIcons]::Shield; $n.Visible=$true; $n.ShowBalloonTip(8000,$env:LWC_T,$env:LWC_B,'Warning'); Start-Sleep 9; $n.Dispose()").Run()
	}
}

// openWindow prefers a browser's app mode, which gives a plain window with no
// tabs or address bar, and falls back to the default browser.
func openWindow(url string) {
	if os.Getenv("LWC_QUIET") != "" {
		return
	}
	switch runtime.GOOS {
	case "darwin":
		for _, b := range []string{"Google Chrome", "Microsoft Edge", "Brave Browser"} {
			if _, err := os.Stat("/Applications/" + b + ".app"); err == nil {
				if quiet("/usr/bin/open", nil, "-na", b, "--args", "--app="+url, "--window-size=1080,780").Run() == nil {
					return
				}
			}
		}
		_ = quiet("/usr/bin/open", nil, url).Run()
	case "windows":
		for _, r := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
			p := filepath.Join(os.Getenv(r), `Microsoft\Edge\Application\msedge.exe`)
			if _, err := os.Stat(p); err == nil && exec.Command(p, "--app="+url, "--window-size=1080,780").Start() == nil {
				return
			}
		}
		_ = quiet(os.Getenv("SystemRoot")+`\System32\rundll32.exe`, nil, "url.dll,FileProtocolHandler", url).Start()
	default:
		fmt.Println(url)
	}
}

// stableExe refuses locations that vanish, such as macOS's temporary copy of
// an app opened straight from Downloads.
func stableExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if strings.Contains(exe, "/AppTranslocation/") || strings.HasPrefix(exe, "/Volumes/") {
		return "", fmt.Errorf("move Lurewall Client to your Applications folder, open it from there, then try again")
	}
	return exe, nil
}

const agentLabel = "org.lurewall.client"

func plistPath() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "Library", "LaunchAgents", agentLabel+".plist")
}

const runKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`

func reg(arg ...string) error {
	return quiet(os.Getenv("SystemRoot")+`\System32\reg.exe`, nil, arg...).Run()
}

func autostartOn() bool {
	if runtime.GOOS == "windows" {
		return reg("query", runKey, "/v", "LurewallClient") == nil
	}
	_, err := os.Stat(plistPath())
	return runtime.GOOS == "darwin" && err == nil
}

func setAutostart(on bool) error {
	exe, err := stableExe()
	if err != nil && on {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		if on {
			return reg("add", runKey, "/v", "LurewallClient", "/t", "REG_SZ", "/d", `"`+exe+`" serve`, "/f")
		}
		return reg("delete", runKey, "/v", "LurewallClient", "/f")
	case "darwin":
		if !on {
			return os.Remove(plistPath())
		}
		x := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(exe)
		if err := os.MkdirAll(filepath.Dir(plistPath()), 0o755); err != nil {
			return err
		}
		return os.WriteFile(plistPath(), []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>`+agentLabel+`</string>
<key>ProgramArguments</key><array><string>`+x+`</string><string>serve</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
`), 0o644)
	}
	return fmt.Errorf("starting at login is only supported on macOS and Windows")
}
