// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Windows decoys are ordinary files. A small elevated helper turns on Windows'
// own file auditing for those files only, and reports who read them.
const usePipes = false

func createDecoy(d *Decoy) error {
	f, err := os.OpenFile(d.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(d.body)
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

func samePath(a, b string) bool { return strings.EqualFold(a, b) }

// realPath expands short names (RUNNER~1) and links. One file can be spelled
// several ways, and the audit log need not use the spelling we planted it with.
// It reads no file contents, so it never sets off a decoy.
func realPath(p string) string {
	if full, err := filepath.EvalSymlinks(p); err == nil {
		return full
	}
	return p
}

func watchDecoy(*DecoySet, *Decoy, func(*Decoy, []int)) {}

func sensorNote(a *App) (string, string) {
	if time.Since(time.UnixMilli(a.helperSeen.Load())) < 8*time.Second {
		return "ok", "Windows file auditing is on. Reads are reported just after they happen."
	}
	if e, _ := a.helperErr.Load().(string); e != "" {
		return "off", e
	}
	return "off", "Decoys are placed, but reads can't be seen until you turn on file watching. Windows asks for administrator approval."
}

func hidden(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func powershell() string {
	return os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\powershell.exe`
}

func enableDeepWatch(a *App) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	c := hidden(exec.Command(powershell(), "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; Start-Process -FilePath $env:LWC_EXE -ArgumentList @('helper',$env:LWC_PORT,$env:LWC_PID) -Verb RunAs -WindowStyle Hidden"))
	c.Env = append(os.Environ(), "LWC_EXE="+exe, fmt.Sprintf("LWC_PORT=%d", a.port), fmt.Sprintf("LWC_PID=%d", os.Getpid()))
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("file watching was not turned on (%s)", firstLine(string(out)))
	}
	return nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i > 0 {
		s = s[:i]
	}
	if s == "" {
		s = "approval was declined"
	}
	return s
}

// auditScript runs elevated. It audits reads of the listed decoys only, and
// restores the previous audit policy when its list file disappears.
const auditScript = `
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false
$fs='{0CCE921D-69AE-11D9-BED3-505054503030}'
$pc='{0CCE922B-69AE-11D9-BED3-505054503030}'
$auditpol=Join-Path $env:SystemRoot 'System32\auditpol.exe'
function Had($g){
  $t=[IO.Path]::GetTempFileName(); Remove-Item -LiteralPath $t
  & $auditpol /backup /file:$t | Out-Null
  $l=Get-Content -LiteralPath $t | Where-Object { $_ -like ('*'+$g+'*') } | Select-Object -First 1
  Remove-Item -LiteralPath $t -Force
  if(-not $l){ return $false }
  $v=0; [void][int]::TryParse(($l -split ',')[-1],[ref]$v)
  return (($v -band 1) -eq 1)
}
function Say($o){ [Console]::Out.WriteLine((ConvertTo-Json -Compress -InputObject $o)); [Console]::Out.Flush() }
$hadFs=Had $fs; $hadPc=Had $pc
$sent=@{}
try {
  & $auditpol /set /subcategory:$fs /success:enable | Out-Null
  if($LASTEXITCODE -ne 0){ throw 'Windows refused to turn on file auditing. A company policy may control it.' }
  & $auditpol /set /subcategory:$pc /success:enable | Out-Null
  $last=[int64]0
  $e=Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction SilentlyContinue
  if($e){ $last=$e.RecordId }
  $everyone=New-Object System.Security.Principal.SecurityIdentifier 'S-1-1-0'
  while(Test-Path -LiteralPath $env:LWC_LIST){
    if(-not (Get-Process -Id $env:LWC_HELPER -ErrorAction SilentlyContinue)){ break }
    foreach($line in @(Get-Content -LiteralPath $env:LWC_LIST -Encoding UTF8 -ErrorAction SilentlyContinue)){
      if(-not $line -or $sent[$line]){ continue }
      $sent[$line]=$true
      try {
        $f=New-Object IO.FileInfo $line
        $acl=$f.GetAccessControl([Security.AccessControl.AccessControlSections]::Audit)
        $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule $everyone,'ReadData','Success'))
        $f.SetAccessControl($acl)
        Say @{t='armed';path=$line}
      } catch { Say @{t='error';path=$line;msg=$_.Exception.Message} }
    }
    $q='*[System[(EventID=4663 or EventID=4688) and EventRecordID>'+$last+']]'
    $evs=@(Get-WinEvent -LogName Security -FilterXPath $q -Oldest -ErrorAction SilentlyContinue)
    foreach($e in $evs){
      $last=$e.RecordId
      $d=@{}
      foreach($n in ([xml]$e.ToXml()).Event.EventData.Data){ $d[$n.Name]=$n.'#text' }
      if($e.Id -eq 4688){ Say @{t='proc';pid=$d['NewProcessId'];ppid=$d['ProcessId'];exe=$d['NewProcessName']} }
      else { Say @{t='read';pid=$d['ProcessId'];exe=$d['ProcessName'];path=$d['ObjectName']} }
    }
    Say @{t='alive'}
    Start-Sleep -Milliseconds 300
  }
} catch { Say @{t='error';msg=$_.Exception.Message} }
finally {
  if(-not $hadFs){ & $auditpol /set /subcategory:$fs /success:disable | Out-Null }
  if(-not $hadPc){ & $auditpol /set /subcategory:$pc /success:disable | Out-Null }
}
`

// runHelper is the elevated half. It holds no decisions: it only reports reads.
func runHelper(port, parent string) error {
	st, err := readState(dataDir())
	if err != nil || fmt.Sprint(st.Port) != port {
		return fmt.Errorf("client is not running")
	}
	c := hidden(exec.Command(powershell(), "-NoProfile", "-NonInteractive", "-Command", auditScript))
	tmp, err := os.MkdirTemp("", "lwc-helper-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	list := filepath.Join(tmp, "decoys.txt")
	if err := os.WriteFile(list, nil, 0o600); err != nil {
		return err
	}
	c.Env = append(os.Environ(), "LWC_LIST="+list, fmt.Sprintf("LWC_HELPER=%d", os.Getpid()))
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	var errb bytes.Buffer
	c.Stderr = &errb
	if err := c.Start(); err != nil {
		return err
	}
	base := "http://127.0.0.1:" + port
	call := func(method, p string, body io.Reader) (*http.Response, error) {
		r, _ := http.NewRequest(method, base+p, body)
		r.Header.Set("X-LWC-Token", st.Token)
		return (&http.Client{Timeout: 20 * time.Second}).Do(r)
	}
	go func() { // hand over new decoys; close the script when the client goes away
		prev, misses := "", 0
		for misses < 4 {
			res, err := call("GET", "/api/helper", nil)
			if err != nil || res.StatusCode != 200 {
				misses++
				if res != nil {
					res.Body.Close()
				}
			} else {
				misses = 0
				var paths []string
				_ = json.NewDecoder(res.Body).Decode(&paths)
				res.Body.Close()
				if now := strings.Join(paths, "\r\n"); now != prev && writeAtomic(list, []byte(now+"\r\n"), 0o600) == nil {
					prev = now
				}
			}
			time.Sleep(time.Second)
		}
		os.Remove(list)
	}()
	sc := bufio.NewScanner(out)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if res, err := call("POST", "/api/helper", bytes.NewReader(sc.Bytes())); err == nil {
			res.Body.Close()
		}
	}
	err = c.Wait()
	if errb.Len() > 0 {
		b, _ := json.Marshal(map[string]string{"t": "error", "msg": firstLine(errb.String())})
		if res, e := call("POST", "/api/helper", bytes.NewReader(b)); e == nil {
			res.Body.Close()
		}
	}
	return err
}

func helperMain(port, parent string) error { return runHelper(port, parent) }

const sensorLimits = "On Windows this works after the fact. Windows records the read and this app sees the record a moment later, so the program already has the decoy's fake contents by then. Nothing is held back. If pausing is ever turned on, it can only stop what the program does next, and a fast program may finish first."
