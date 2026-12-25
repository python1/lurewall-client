// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"maps"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

type Proc struct {
	PID   int    `json:"pid"`
	PPID  int    `json:"ppid"`
	Name  string `json:"name"`
	Path  string `json:"path"`
	Start int64  `json:"start"` // ms; guards against reused process IDs
}

// same reports whether both describe one process, not a reused ID. Start times
// are only good to about a second on some systems.
func (p Proc) same(q Proc) bool {
	d := p.Start - q.Start
	return p.PID != 0 && p.PID == q.PID && d <= 1500 && d >= -1500
}

// ProcTable remembers recently exited processes, so a short-lived `cat` can
// still be traced to whatever launched it.
type ProcTable struct {
	mu   sync.Mutex
	m    map[int]Proc
	seen map[int]time.Time
	last time.Time
}

func newProcTable() *ProcTable { return &ProcTable{m: map[int]Proc{}, seen: map[int]time.Time{}} }

func (t *ProcTable) refresh() map[int]Proc {
	live := listProcs()
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.last = now
	for pid, p := range live {
		t.m[pid], t.seen[pid] = p, now
	}
	out := make(map[int]Proc, len(t.m))
	for pid, p := range t.m {
		if now.Sub(t.seen[pid]) > time.Minute {
			delete(t.m, pid)
			delete(t.seen, pid)
			continue
		}
		out[pid] = p
	}
	return out
}

// lookup is refresh, except that on Windows a burst of reads by programs we
// just listed does not list everything again. Elsewhere a program can change
// what it is without changing its ID, so it is always looked up afresh.
func (t *ProcTable) lookup(pids []int) map[int]Proc {
	t.mu.Lock()
	known := !usePipes && time.Since(t.last) < 250*time.Millisecond
	for _, p := range pids {
		_, ok := t.m[p]
		known = known && ok
	}
	if !known {
		t.mu.Unlock()
		return t.refresh()
	}
	defer t.mu.Unlock()
	return maps.Clone(t.m)
}

func (t *ProcTable) add(p Proc) {
	t.mu.Lock()
	defer t.mu.Unlock()
	old, ok := t.m[p.PID]
	if ok && p.Start != 0 && p.Start <= old.Start+1500 { // the same one, or an older one with its ID
		return
	}
	if ok && p.Start == 0 && old.Start != 0 && time.Since(t.seen[p.PID]) < time.Second {
		return
	}
	t.m[p.PID], t.seen[p.PID] = p, time.Now()
}

func baseName(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	n := strings.ToLower(path.Base(p))
	return strings.TrimPrefix(strings.TrimSuffix(n, ".exe"), "-")
}

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, x := range strings.Fields(s) {
		m[x] = true
	}
	return m
}

var (
	shells     = set("sh bash zsh fish dash ksh tcsh cmd powershell pwsh")
	smallTools = set("cat head tail less more cp mv grep egrep fgrep rg find fd xargs tar zip gzip base64 type findstr sudo env timeout nohup sed awk strings xxd od dd tee sort wc bat jq")

	// The hard never-pause list. Freezing any of these could lock up the
	// desktop, a terminal, or the computer's own protection.
	hosts = set("launchd kernel_task init systemd login sshd tmux screen terminal iterm2 warp ghostty alacritty kitty wezterm-gui " +
		"finder dock windowserver loginwindow systemuiserver controlcenter coreservicesd cfprefsd securityd trustd syspolicyd tccd opendirectoryd mds mds_stores mdworker mdworker_shared backupd " +
		"system registry memcompression explorer services svchost wininit winlogon csrss lsass lsaiso smss sihost taskhostw userinit runtimebroker dwm fontdrvhost " +
		"ctfmon spoolsv searchindexer searchhost startmenuexperiencehost shellexperiencehost textinputhost applicationframehost audiodg conhost openconsole windowsterminal wudfhost dllhost taskmgr consent logonui " +
		"code electron cursor windsurf devenv")
	security = set("msmpeng mpdefendercoreservice mpcmdrun nissrv securityhealthservice securityhealthsystray smartscreen mssense sensecncproxy wdavdaemon wdavdaemon_enterprise " +
		"csfalconservice csfalconcontainer falcon-sensor falcond com.crowdstrike.falcon.agent sentinelagent sentinelservicehost sentineld cb repmgr cbdefense cylancesvc xagt elastic-endpoint elastic-agent osqueryd santad santa " +
		"xprotect xprotectservice mrt blockblock lulu knockknock oversight littlesnitch com.objective-see.lulu.extension sophosd savservice sophosfilescanner mbamservice mbam mbamtray malwarebytes rtprotectiondaemon " +
		"avastsvc avastui avgsvc avgui avp bdservicehost vsserv bdagent ekrn egui nortonsecurity nsservice ccsvchst mcshield mfemms fortitray fortiesnac cyserver traps wrsa clamd freshclam " +
		"jamf jamfdaemon kandji-daemon intunemdmagent 1password keepassxc bitwarden lurewall-client")
	// Programs inside the Windows folder that an attacker commonly borrows.
	// Everything else in there is part of Windows and is never paused.
	borrowed = set("cmd powershell pwsh wscript cscript mshta rundll32 regsvr32 curl certutil bitsadmin tar findstr more sort ftp ssh scp robocopy xcopy timeout where")
	initLike = set("launchd init systemd services svchost wininit")
	aiAgents = map[string]string{"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI", "cursor-agent": "Cursor Agent",
		"opencode": "OpenCode", "aider": "Aider", "goose": "Goose", "copilot": "Copilot CLI", "hermes": "Hermes", "ollama": "Ollama", "qwen": "Qwen Code", "amp": "Amp"}
)

// protected reports whether a process is on the hard never-pause list. It is
// checked again for every single process immediately before it is suspended or
// stopped. A match on name alone is enough: a hostile program that borrows such
// a name escapes the pause, but is still reported.
func protected(p Proc) bool {
	if p.PID <= 4 || vendorFolder(p.Path) {
		return true
	}
	for _, n := range []string{baseName(p.Name), baseName(p.Path)} {
		if hosts[n] || security[n] {
			return true
		}
	}
	for _, d := range []string{"/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/Library/Apple/", "/Library/SystemExtensions/", "/Library/PrivilegedHelperTools/"} {
		if strings.HasPrefix(p.Path, d) {
			return true
		}
	}
	l := strings.ToLower(p.Path)
	if root := strings.ToLower(os.Getenv("SystemRoot")); root != "" && strings.HasPrefix(l, root+`\`) {
		return !borrowed[baseName(l)]
	}
	return false
}

// parentOf returns the real parent, or false if it is gone or its ID was reused.
func parentOf(p Proc, table map[int]Proc) (Proc, bool) {
	up, ok := table[p.PPID]
	if !ok || up.PID == p.PID || up.Start != 0 && p.Start != 0 && up.Start > p.Start+1500 {
		return Proc{}, false
	}
	return up, true
}

// ownLine is this client and everything it was started from.
func ownLine(self int, table map[int]Proc) map[int]bool {
	off := map[int]bool{self: true}
	p, ok := table[self]
	for ok {
		off[p.PID] = true
		// A reused ID can make two processes look like each other's parent.
		if p, ok = parentOf(p, table); off[p.PID] {
			break
		}
	}
	return off
}

// findActor walks up from the process that read a decoy to the program really
// behind it. For `claude -> zsh -> cat` that is claude, not cat. It is kept
// deliberately narrow, because everything under the actor may be paused:
//   - the nearest known AI agent above the reader, if there is one;
//   - otherwise the nearest real program, looking only past shells and
//     small command-line tools;
//   - never a terminal, desktop or system process, and never anything this
//     client itself was started from.
//
// The returned chain runs from the actor down to the reader.
func findActor(pid, self int, table map[int]Proc) (Proc, []Proc, bool) {
	cur, ok := table[pid]
	if !ok {
		return Proc{}, nil, false
	}
	off := ownLine(self, table)
	chain, above := []Proc{cur}, Proc{} // reader first, for now
	seen := map[int]bool{cur.PID: true}
	for len(chain) < 64 {
		up, ok := parentOf(cur, table)
		if !ok || seen[up.PID] {
			break
		}
		seen[up.PID] = true
		if off[up.PID] || protected(up) {
			above = up
			break
		}
		chain = append(chain, up)
		cur = up
	}
	pick := -1
	for i, p := range chain {
		if _, ai := aiAgents[baseName(p.Name)]; ai {
			pick = i
			break
		}
	}
	for i := 0; pick < 0 && i < len(chain); i++ {
		if n := baseName(chain[i].Name); !shells[n] && !smallTools[n] {
			pick = i
		}
	}
	if pick < 0 {
		pick = len(chain) - 1
		// Only shells and tools: leave out the shell a person typed into. A
		// shell started straight by the system is a script and stays.
		if pick > 0 && shells[baseName(chain[pick].Name)] && above.PID != 0 && !initLike[baseName(above.Name)] {
			pick--
		}
	}
	out := make([]Proc, 0, pick+1)
	for i := pick; i >= 0; i-- {
		out = append(out, chain[i])
	}
	return out[0], out, true
}

func descendants(root int, table map[int]Proc) []int {
	kids := map[int][]int{}
	for pid, p := range table {
		if up, ok := table[p.PPID]; ok && pid != p.PPID && !(up.Start != 0 && p.Start != 0 && up.Start > p.Start+1500) {
			kids[p.PPID] = append(kids[p.PPID], pid)
		}
	}
	out, seen := []int{root}, map[int]bool{root: true}
	for i := 0; i < len(out); i++ {
		for _, k := range kids[out[i]] {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out
}

func displayName(p Proc) string {
	if n, ok := aiAgents[baseName(p.Name)]; ok {
		return n
	}
	n := path.Base(strings.ReplaceAll(p.Name, `\`, "/"))
	return strings.TrimPrefix(n, "-")
}
