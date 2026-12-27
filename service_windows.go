// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// The installer registers a Windows service, so that approval is asked for once,
// when installing, and never again. The service does not run by itself: the client
// starts it, tells it where to report, and it ends when the client does.
const watchService = "LurewallClientWatch"

// Like the usual rights of a service, plus: whoever is signed in may start it.
const serviceRights = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"

func sc(arg ...string) error {
	return hidden(exec.Command(os.Getenv("SystemRoot")+`\System32\sc.exe`, arg...)).Run()
}

func scCode(err error) int {
	var e *exec.ExitError
	if errors.As(err, &e) {
		return e.ExitCode()
	}
	return 0
}

// keepWatching starts the service whenever file watching is not on.
func (a *App) keepWatching() {
	if sc("query", watchService) != nil {
		return // not installed: the window offers to turn it on by hand
	}
	a.service.Store(true)
	for failed := 0; ; {
		if st, _ := sensorNote(a); st != "ok" {
			const running = 1056 // still starting, or still finishing for an earlier client
			if err := a.startService(); err == nil || scCode(err) == running {
				failed = 0
			} else if failed++; failed >= 5 {
				a.helperErr.Store(fmt.Sprintf("File watching could not be started (%v). Installing Lurewall Client again may help.", err))
			}
		}
		select {
		case <-a.quit:
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (a *App) startService() error {
	return sc("start", watchService, fmt.Sprint(a.port), fmt.Sprint(os.Getpid()), a.codes.issue(time.Minute))
}

// stopHelper makes the helper put Windows' audit settings back and end.
var (
	helperStop = make(chan struct{})
	stopOnce   sync.Once
)

func stopHelper() { stopOnce.Do(func() { close(helperStop) }) }

// decoysOnly: the service has more rights than the person who starts it. So it only
// marks files on a local drive that are named like our decoys.
var decoysOnly bool

func mayWatch(p string) bool {
	if !localPath(p) {
		return false
	}
	l := strings.ToLower(p)
	for _, r := range homeRecipes {
		if strings.HasSuffix(l, `\`+strings.ToLower(filepath.FromSlash(r.rel))) {
			return true
		}
	}
	return strings.HasSuffix(l, `\`+projectDecoy)
}

// serviceMain is what Windows runs for the service.
func serviceMain() error {
	const own, stopped, stopPending, running, acceptStop, acceptShutdown = 0x10, 1, 3, 4, 1, 4
	advapi := syscall.NewLazyDLL("advapi32.dll")
	set := advapi.NewProc("SetServiceStatus")
	name, err := syscall.UTF16PtrFromString(watchService)
	if err != nil {
		return err
	}
	var handle uintptr
	say := func(state, code uint32) {
		s := struct{ kind, state, accepts, exit, special, checkpoint, wait uint32 }{kind: own, state: state, exit: code}
		if state == running {
			s.accepts = acceptStop | acceptShutdown
		} else if state == stopPending {
			s.wait = 20000
		}
		_, _, _ = set.Call(handle, uintptr(unsafe.Pointer(&s)))
	}
	control := syscall.NewCallback(func(code, _ uint32, _, _ uintptr) uintptr {
		if code == 1 || code == 5 { // stop, or Windows is shutting down
			say(stopPending, 0)
			stopHelper()
		}
		return 0
	})
	begin := syscall.NewCallback(func(n uint32, args **uint16) uintptr {
		handle, _, _ = advapi.NewProc("RegisterServiceCtrlHandlerExW").Call(uintptr(unsafe.Pointer(name)), control, 0)
		if handle == 0 {
			return 0
		}
		say(running, 0)
		var a []string
		for _, p := range unsafe.Slice(args, int(n)) {
			a = append(a, utf16At(p))
		}
		code := uint32(0)
		if len(a) != 4 {
			code = 87 // wrong parameter
		} else if runHelper(a[1], a[2], a[3]) != nil {
			code = 1
		}
		say(stopped, code)
		return 0
	})
	decoysOnly = true
	table := [2]struct {
		name *uint16
		run  uintptr
	}{{name, begin}}
	if r, _, err := advapi.NewProc("StartServiceCtrlDispatcherW").Call(uintptr(unsafe.Pointer(&table[0]))); r == 0 {
		return err
	}
	return nil
}

func utf16At(p *uint16) string {
	n := 0
	for n < 4096 && *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*n)) != 0 {
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

// setup runs once, elevated, from the installer.
func setup() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	bin := `"` + exe + `" service`
	if err := sc("create", watchService, "binPath=", bin, "start=", "demand", "DisplayName=", "Lurewall Client file watching"); err != nil {
		if scCode(err) != 1073 { // there from an earlier install
			return fmt.Errorf("the service could not be made: %w", err)
		}
		if err := sc("config", watchService, "binPath=", bin, "start=", "demand"); err != nil {
			return fmt.Errorf("the service could not be changed: %w", err)
		}
	}
	_ = sc("description", watchService, "Tells Lurewall Client which program read one of its decoy files. Runs only while the client does.")
	if err := sc("sdset", watchService, serviceRights); err != nil {
		return fmt.Errorf("the service's rights could not be set: %w", err)
	}
	return nil
}

// cleanup runs elevated, from the uninstaller. The person who approved it may not
// be the one who used the client, so it looks at everyone's. With keep, before an
// update, it only stops what is running. With show, it also says in a window what it
// left alone.
func cleanup(how string) error {
	err := cleanupAll(how == "keep")
	if err != nil && how == "show" {
		showProblem("Lurewall Client is being removed, but this was left alone:\n\n" + err.Error())
	}
	return err
}

func cleanupAll(keep bool) error {
	var problems []string
	people := profiles()
	for _, home := range people {
		var st State
		if b, err := readExact(filepath.Join(dataFolder(home), "running.json"), 1<<12); err == nil && json.Unmarshal(b, &st) == nil {
			_ = ask(st, "POST", "/api/act", map[string]string{"do": "quit"}, nil)
		}
	}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		left := 0
		for _, home := range people {
			if _, err := os.Lstat(filepath.Join(dataFolder(home), "running.json")); err == nil {
				left++
			}
		}
		if left == 0 {
			break
		}
	}
	const notRunning, notThere = 1062, 1060
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if c := scCode(sc("stop", watchService)); c == notRunning || c == notThere { // by now it has put the audit settings back
			break
		}
	}
	if me, err := os.Executable(); err == nil { // whatever did not answer
		for _, p := range listProcs() {
			if p.PID != os.Getpid() && strings.EqualFold(p.Path, me) {
				_ = kill(p.PID)
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	if keep {
		return nil
	}
	if err := sc("delete", watchService); err != nil && scCode(err) != notThere {
		problems = append(problems, "the service could not be removed: "+err.Error())
	}
	c := hidden(exec.Command(powershell(), "-NoProfile", "-NonInteractive", "-Command", auditRestore))
	c.Env = powershellEnv()
	if out, err := c.CombinedOutput(); err != nil {
		problems = append(problems, "the audit settings could not be put back: "+firstLine(string(out)))
	}
	for sid, home := range people {
		problems = append(problems, forgetPerson(home)...)
		hive := `HKU\` + sid
		if reg("query", hive) != nil { // not signed in now
			hive = `HKU\LurewallClientCleanup`
			f, err := openExact(filepath.Join(home, "NTUSER.DAT"), accessLook, shareAll, false)
			if err != nil {
				continue
			}
			f.Close()
			if reg("load", hive, filepath.Join(home, "NTUSER.DAT")) != nil {
				continue
			}
		}
		for _, k := range []string{`Run`, `Explorer\StartupApproved\Run`} {
			_ = reg("delete", hive+`\Software\Microsoft\Windows\CurrentVersion\`+k, "/v", "LurewallClient", "/f")
		}
		if strings.HasSuffix(hive, "Cleanup") {
			_ = reg("unload", hive)
		}
	}
	return inShort(problems)
}

// profiles lists the people with an account here: ID and home folder.
func profiles() map[string]string {
	out := map[string]string{}
	open := func(at syscall.Handle, path string) (k syscall.Handle, err error) {
		p, err := syscall.UTF16PtrFromString(path)
		if err == nil {
			err = syscall.RegOpenKeyEx(at, p, 0, syscall.KEY_READ, &k)
		}
		return
	}
	list, err := open(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`)
	if err != nil {
		return out
	}
	defer syscall.RegCloseKey(list)
	value, _ := syscall.UTF16PtrFromString("ProfileImagePath")
	for i := uint32(0); ; i++ {
		name := make([]uint16, 256)
		n := uint32(len(name))
		if syscall.RegEnumKeyEx(list, i, &name[0], &n, nil, nil, nil, nil) != nil {
			return out
		}
		sid := syscall.UTF16ToString(name[:n])
		if !strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasPrefix(sid, "S-1-12-1-") || strings.HasSuffix(sid, ".bak") {
			continue
		}
		k, err := open(list, sid)
		if err != nil {
			continue
		}
		b := make([]uint16, 1024)
		size := uint32(2 * len(b))
		if syscall.RegQueryValueEx(k, value, nil, nil, (*byte)(unsafe.Pointer(&b[0])), &size) == nil {
			if home := strings.Replace(syscall.UTF16ToString(b), "%SystemDrive%", os.Getenv("SystemDrive"), 1); filepath.IsAbs(home) {
				out[sid] = home
			}
		}
		syscall.RegCloseKey(k)
	}
}

func showProblem(text string) {
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString("Lurewall Client")
	const warning, foreground = 0x30, 0x10000
	_, _, _ = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), warning|foreground)
}

func (a *App) watchForRemoval() {}

// The app itself is taken away by its uninstaller here.
func removeApp() {}
