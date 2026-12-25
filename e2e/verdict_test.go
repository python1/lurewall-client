// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func pidOf(beat string) int {
	b, _ := os.ReadFile(beat + ".pid")
	n, _ := strconv.Atoi(string(b))
	return n
}

// loggedPause says whether the client's signed log names this program among
// those it paused.
func (r *rig) loggedPause(beat string) bool {
	pid := pidOf(beat)
	for _, e := range r.events() {
		for _, p := range append(e.Detail.Processes, e.Detail.Paused...) {
			if pid != 0 && p.PID == pid {
				return true
			}
		}
	}
	return false
}

// systemState asks the system, not the client, whether a process is stopped.
func systemState(pid int) (stopped bool, text string) {
	if win {
		ps := os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\`
		c := exec.Command(ps+"powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			fmt.Sprintf(`(Get-Process -Id %d).Threads | ForEach-Object { "$($_.ThreadState)/$($_.WaitReason)" }`, pid))
		c.Env = append(os.Environ(), "PSModulePath="+ps+"Modules")
		b, _ := c.CombinedOutput()
		f := strings.Fields(string(b))
		n := 0
		for _, x := range f {
			if x == "Wait/Suspended" {
				n++
			}
		}
		return n > 0 && n == len(f), fmt.Sprintf("%d of %d threads suspended", n, len(f))
	}
	b, _ := exec.Command("ps", "-o", "stat=,etime=,time=", "-p", strconv.Itoa(pid)).Output()
	s := strings.Join(strings.Fields(string(b)), " ")
	return strings.HasPrefix(s, "T"), "ps says " + strconv.Quote(s)
}

// why explains a program that did not seem to be running (or not stopped). It
// never changes a result: the test has already failed when this is called.
func (r *rig) why(beat string) string {
	read := func() int { b, _ := os.ReadFile(beat); n, _ := strconv.Atoi(string(b)); return n }
	pid := pidOf(beat)
	stopped, state := systemState(pid)
	paused := r.loggedPause(beat)
	from := read()
	time.Sleep(2 * time.Second)
	moved := read() - from
	late, _ := os.ReadFile(beat + ".late")
	verdict := "TEST FLAW, or over before it could be looked at: the system says it runs, and it never stood still"
	switch {
	case paused && stopped:
		verdict = "REAL FREEZE by the client"
	case paused:
		verdict = "the client's log says it was paused, but the system says it runs"
	case stopped:
		verdict = "REAL FREEZE that the client's log does not own up to"
	case len(late) > 0:
		verdict = "SLOW MACHINE: it stood still without being stopped"
	}
	load := ""
	if !win {
		b, _ := exec.Command("uptime").Output()
		load = "; " + strings.TrimSpace(string(b))
	}
	return fmt.Sprintf("%s [process %d; %s; in the client's pause log: %v; %d beats in the next 2 s; standstills: %q%s]", verdict, pid, state, paused, moved, late, load)
}
