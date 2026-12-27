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
	"slices"
	"strconv"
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

func watchDecoy(*DecoySet, *Decoy, func(*Decoy, []int), func(*Decoy, string)) {}

func wakeWatcher(*Decoy) func() { return func() {} }

func hold(string) func() { return func() {} }

// Every decoy is an ordinary file here, and Windows itself records who reads it,
// so there are none that are watched by their read time.
type plainState struct{}

func writePlain(string, []byte) error                    { return errNotOurs }
func identifyPlain(string) (ident, error)                { return ident{}, errNotOurs }
func (s *DecoySet) lookPlain(*Decoy) (plainSeen, string) { return plainSeen{}, "" }

func (d *Decoy) renew() (bool, error) { return false, nil }

// ident is one exact file, with the contents we gave it.
type ident struct{ fi os.FileInfo }

func (a ident) same(b ident) bool {
	return a.fi != nil && b.fi != nil && os.SameFile(a.fi, b.fi) && a.fi.Size() == b.fi.Size() && a.fi.ModTime().Equal(b.fi.ModTime())
}

func identify(p string) (ident, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return ident{}, err
	}
	if !fi.Mode().IsRegular() {
		return ident{}, errNotOurs
	}
	os.SameFile(fi, fi) // makes Go look up the file's number now, not later
	return ident{fi}, nil
}

func sensorNote(a *App) (string, string) {
	if time.Since(time.UnixMilli(a.helperSeen.Load())) < 8*time.Second {
		return "ok", "Windows file auditing is on. Reads are reported just after they happen."
	}
	if e, _ := a.helperErr.Load().(string); e != "" {
		return "off", e
	}
	if a.service.Load() {
		return "starting", "The decoys are placed. File watching starts in a few seconds."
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

// powershellEnv pins Windows PowerShell to its own modules. Started from
// PowerShell 7 it would inherit that version's module path and fail to load them.
func powershellEnv(extra ...string) []string {
	return append(append(os.Environ(), "PSModulePath="+os.Getenv("SystemRoot")+`\System32\WindowsPowerShell\v1.0\Modules`), extra...)
}

func enableDeepWatch(a *App) error {
	if a.service.Load() {
		return a.startService()
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	c := hidden(exec.Command(powershell(), "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; Start-Process -FilePath $env:LWC_EXE -ArgumentList @('helper',$env:LWC_PORT,$env:LWC_PID,$env:LWC_CODE) -Verb RunAs -WindowStyle Hidden"))
	c.Env = powershellEnv("LWC_EXE="+exe, fmt.Sprintf("LWC_PORT=%d", a.port), fmt.Sprintf("LWC_PID=%d", os.Getpid()),
		"LWC_CODE="+a.codes.issue(5*time.Minute)) // approval can take a while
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
// restores the previous audit policy when its list file disappears. The mutex
// makes a new helper wait for an old one to finish restoring: otherwise the old
// one would switch auditing off underneath it.
const auditScript = `
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false
$fs='{0CCE921D-69AE-11D9-BED3-505054503030}'
$pc='{0CCE922B-69AE-11D9-BED3-505054503030}'
$auditpol=Join-Path $env:SystemRoot 'System32\auditpol.exe'
$keep='HKLM:\SOFTWARE\Lurewall Client'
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
$sent=@{}; $round=0
$mine=$false; $ready=$false
try {
  # Any administrator may use it: the next helper can belong to another account.
  $admins=New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
  $sec=New-Object Security.AccessControl.MutexSecurity
  $sec.AddAccessRule((New-Object Security.AccessControl.MutexAccessRule $admins,'FullControl','Allow'))
  $made=$false
  $mutex=New-Object Threading.Mutex -ArgumentList $false,'Global\LurewallClientAudit',([ref]$made),$sec
  try { $mine=$mutex.WaitOne(20000) }
  catch { if($_.Exception.GetBaseException() -is [Threading.AbandonedMutexException]){ $mine=$true } else { throw } }
  if(-not $mine){ throw 'Another copy of Lurewall Client is already using file watching.' }
  $hadFs=Had $fs; $hadPc=Had $pc
  # Kept on disk until it is put back. If an earlier helper was killed, its record is the true one.
  $old=Get-ItemProperty -LiteralPath $keep -ErrorAction SilentlyContinue
  if($old){ $hadFs=[bool]$old.HadFileAudit; $hadPc=[bool]$old.HadProcessAudit }
  else {
    New-Item -Path $keep -Force | Out-Null
    New-ItemProperty -LiteralPath $keep -Name HadFileAudit -PropertyType DWord -Value ([int]$hadFs) | Out-Null
    New-ItemProperty -LiteralPath $keep -Name HadProcessAudit -PropertyType DWord -Value ([int]$hadPc) | Out-Null
  }
  $ready=$true
  & $auditpol /set /subcategory:$fs /success:enable | Out-Null
  if($LASTEXITCODE -ne 0){ throw 'Windows refused to turn on file auditing. A company policy may control it.' }
  & $auditpol /set /subcategory:$pc /success:enable | Out-Null
  $last=[int64]0
  $e=Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction SilentlyContinue
  if($e){ $last=$e.RecordId }
  $everyone=New-Object System.Security.Principal.SecurityIdentifier 'S-1-1-0'
  while(Test-Path -LiteralPath $env:LWC_LIST){
    if(-not (Get-Process -Id $env:LWC_HELPER -ErrorAction SilentlyContinue)){ break }
    # ReadAllLines, not Get-Content: that one decorates each line, and Windows
    # PowerShell then turns it into an object instead of text.
    $lines=@(); try { $lines=[IO.File]::ReadAllLines($env:LWC_LIST) } catch {}
    $round++
    foreach($line in $lines){
      # Look again every few rounds: a decoy that was put back has lost its mark.
      if(-not $line -or ($sent[$line] -and ($round % 5) -ne 0)){ continue }
      if(-not [IO.File]::Exists($line)){ $sent.Remove($line); continue }
      try {
        $f=New-Object IO.FileInfo $line
        $acl=$f.GetAccessControl([Security.AccessControl.AccessControlSections]::Audit)
        $has=@($acl.GetAuditRules($true,$false,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' }).Count -gt 0
        if($has -and $sent[$line]){ continue }
        $sent[$line]=$true
        if($has){ Say @{t='armed';path=$line}; continue }
        $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule $everyone,'ReadData','Success'))
        $f.SetAccessControl($acl)
        Say @{t='armed';path=$line}
      } catch { $sent[$line]=$true; Say @{t='error';path=$line;msg=$_.Exception.Message} }
    }
    $q='*[System[(EventID=4663 or EventID=4688) and EventRecordID>'+$last+']]'
    $bad=$null
    $evs=@(Get-WinEvent -LogName Security -FilterXPath $q -Oldest -ErrorAction SilentlyContinue -ErrorVariable bad)
    # "Nothing new" is also an error. Any other one means reads are being missed.
    $bad=@($bad | Where-Object { $_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*' })
    if($bad.Count){ $failed++ } else { $failed=0 }
    if($failed -eq 5){ Say @{t='error';msg='the Security log can not be read: '+$bad[0].ToString()} }
    foreach($e in $evs){
      $last=$e.RecordId
      $d=@{}
      foreach($n in ([xml]$e.ToXml()).Event.EventData.Data){ $d[$n.Name]=$n.'#text' }
      $ts=[string][int64]($e.TimeCreated.ToUniversalTime()-[datetime]'1970-01-01').TotalMilliseconds
      if($e.Id -eq 4688){ Say @{t='proc';pid=$d['NewProcessId'];ppid=$d['ProcessId'];exe=$d['NewProcessName'];ts=$ts} }
      else { Say @{t='read';pid=$d['ProcessId'];exe=$d['ProcessName'];path=$d['ObjectName'];ts=$ts} }
    }
    Say @{t='alive'}
    Start-Sleep -Milliseconds 300
  }
} catch { Say @{t='error';msg=$_.Exception.Message} }
finally {
  if($ready -and -not $hadFs){ & $auditpol /set /subcategory:$fs /success:disable | Out-Null }
  if($ready -and -not $hadPc){ & $auditpol /set /subcategory:$pc /success:disable | Out-Null }
  if($ready){ Remove-Item -LiteralPath $keep -Recurse -ErrorAction SilentlyContinue }
  if($mine){ $mutex.ReleaseMutex() }
}
`

// auditRestore is for the uninstaller: if a helper was killed, its record is still there.
const auditRestore = `
$ErrorActionPreference='Stop'
$keep='HKLM:\SOFTWARE\Lurewall Client'
$auditpol=Join-Path $env:SystemRoot 'System32\auditpol.exe'
$old=Get-ItemProperty -LiteralPath $keep -ErrorAction SilentlyContinue
if($old){
  if($old.HadFileAudit -eq 0){ & $auditpol /set /subcategory:'{0CCE921D-69AE-11D9-BED3-505054503030}' /success:disable | Out-Null }
  if($old.HadProcessAudit -eq 0){ & $auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:disable | Out-Null }
  Remove-Item -LiteralPath $keep -Recurse
}
exit 0
`

// runHelper is the elevated half. It holds no decisions: it only reports reads.
// It may run under a different administrator's account, so it can't look in the
// client's data folder. A single-use code gets it the key to the client instead.
func runHelper(port, parent, code string) error {
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("bad port")
	}
	pid, err := strconv.Atoi(parent)
	if err != nil {
		return fmt.Errorf("bad process ID")
	}
	base := "http://127.0.0.1:" + port
	var st State
	res, err := (&http.Client{Timeout: 20 * time.Second}).Post(base+"/session", "text/plain", strings.NewReader(code))
	if err != nil {
		return fmt.Errorf("client is not running")
	}
	err = json.NewDecoder(res.Body).Decode(&st)
	res.Body.Close()
	if res.StatusCode != 200 || err != nil || st.Token == "" {
		return fmt.Errorf("the client did not accept this helper")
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
	c.Env = powershellEnv("LWC_LIST="+list, fmt.Sprintf("LWC_HELPER=%d", os.Getpid()))
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	var errb bytes.Buffer
	c.Stderr = &errb
	if err := c.Start(); err != nil {
		return err
	}
	call := func(method, p string, body io.Reader) (*http.Response, error) {
		r, _ := http.NewRequest(method, base+p, body)
		r.Header.Set("X-LWC-Token", st.Token)
		return (&http.Client{Timeout: 20 * time.Second}).Do(r)
	}
	// When the client goes, let the script restore the audit policy at once. An
	// account that may not look at the client relies on the check below instead.
	if client, err := os.FindProcess(pid); err == nil {
		go func() {
			if _, err := client.Wait(); err == nil {
				os.Remove(list)
			}
		}()
	}
	go func() { // hand over new decoys; close the script when the client goes away
		prev, misses := "", 0
		for misses < 4 {
			res, err := call("GET", "/api/helper", nil)
			if err != nil || res.StatusCode != 200 {
				misses++
				if res != nil {
					res.Body.Close()
				} else {
					misses++ // nobody is listening: it is most likely gone
				}
			} else {
				misses = 0
				var paths []string
				_ = json.NewDecoder(res.Body).Decode(&paths)
				res.Body.Close()
				if decoysOnly {
					paths = slices.DeleteFunc(paths, func(p string) bool { return !mayWatch(p) })
				}
				if now := strings.Join(paths, "\r\n"); now != prev && writeAtomic(list, []byte(now+"\r\n"), 0o600) == nil {
					prev = now
				}
			}
			time.Sleep(time.Second)
		}
		os.Remove(list)
	}()
	go func() { <-helperStop; os.Remove(list) }()
	lines := bufio.NewScanner(out)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		if res, err := call("POST", "/api/helper", bytes.NewReader(lines.Bytes())); err == nil {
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

func helperMain(port, parent, code string) error { return runHelper(port, parent, code) }

const sensorLimits = "On Windows this works after the fact. Windows records the read and this app sees the record a moment later, so the program already has the decoy's fake contents by then. Nothing is held back."
