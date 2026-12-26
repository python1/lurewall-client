// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type leftover struct {
	pid  int
	what string
}

// leftovers asks the system which programs from this test are still running:
// anything started from the test's program folder, or that has its home folder
// on the command line. That includes programs started by other programs.
func (r *rig) leftovers() (out []leftover) {
	var b []byte
	if win {
		ps := os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\`
		c := exec.Command(ps+"powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			`Get-Process | ForEach-Object { $p=$_.Path; if($p -and ($env:T_DIRS -split '\|' | Where-Object { $p.StartsWith($_+'\',[StringComparison]::OrdinalIgnoreCase) })){ "$($_.Id) $p" } }`)
		dirs := []string{bin, r.home}
		for _, d := range []string{bin, r.home} { // Windows may report the long form
			if full, err := filepath.EvalSymlinks(d); err == nil {
				dirs = append(dirs, full)
			}
		}
		c.Env = append(os.Environ(), "PSModulePath="+ps+"Modules", "T_DIRS="+strings.Join(dirs, "|"))
		var err error
		if b, err = c.Output(); err != nil {
			r.t.Errorf("could not list what is still running: %v", err)
		}
	} else {
		var err error
		if b, err = exec.Command("ps", "-axww", "-o", "pid=,stat=,args=").Output(); err != nil {
			r.t.Errorf("could not list what is still running: %v", err)
		}
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil || pid == os.Getpid() {
			continue
		}
		if !win && (strings.HasPrefix(f[1], "Z") || !strings.Contains(l, bin) && !strings.Contains(l, r.home)) {
			continue // Z has exited and only waits to be collected
		}
		out = append(out, leftover{pid, strings.TrimSpace(l)})
	}
	return
}

// stopEverything ends all programs this test started and returns only when the
// system says they are gone, so nothing can write to the folder while it is
// deleted. The client's own guard and helper get time to finish their work.
func (r *rig) stopEverything() {
	if r.client != nil && r.client.Process != nil {
		r.client.Process.Kill()
		r.client.Wait()
	}
	begin := time.Now()
	for {
		left := r.leftovers()
		if len(left) == 0 {
			return
		}
		if time.Since(begin) > 20*time.Second {
			for _, x := range left {
				r.t.Errorf("still running after the test: %s", x.what)
			}
			return
		}
		for _, x := range left {
			own := strings.Contains(x.what, "lurewall-client")
			if own && time.Since(begin) < 3*time.Second {
				continue
			}
			if own {
				r.t.Logf("had to stop the client's helper or guard: %s", x.what)
			}
			if p, err := os.FindProcess(x.pid); err == nil {
				p.Kill()
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}
