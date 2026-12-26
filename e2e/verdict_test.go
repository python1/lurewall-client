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
	look := r.seen[beat] // what the failed check saw
	pid := pidOf(beat)
	stopped, state := systemState(pid)
	paused := r.loggedPause(beat)
	from, e1 := readBeat(beat)
	time.Sleep(2 * time.Second)
	to, e2 := readBeat(beat)
	next := fmt.Sprintf("%d beats in the next 2 s", to-from)
	if e1 != nil || e2 != nil {
		next = fmt.Sprintf("the next 2 s could not be read: %v, %v", e1, e2)
	}
	late, _ := os.ReadFile(beat + ".late")
	still, length := stoodStill(string(late), look), time.Duration(0)
	if len(look) > 1 {
		length = look[len(look)-1].at.Sub(look[0].at)
	}
	verdict := "UNEXPLAINED: the system says it runs now, and standstills don't account for the missing beats"
	switch {
	case paused && stopped:
		verdict = "REAL FREEZE by the client"
	case paused:
		verdict = "the client's log says it was paused, but the system says it runs"
	case stopped:
		verdict = "REAL FREEZE that the client's log does not own up to"
	case length > 0 && length-still < 300*time.Millisecond: // no room left for three beats
		verdict = "SLOW MACHINE: it stood still without being stopped"
	}
	load := ""
	if !win {
		b, _ := exec.Command("uptime").Output()
		load = "; " + strings.TrimSpace(string(b))
	}
	return fmt.Sprintf("%s [process %d; %s; in the client's pause log: %v; %s; the check took %s, %s of it at a standstill; beats seen: %s; all standstills: %q%s]", verdict, pid, state, paused, next, length, still, look, late, load)
}
