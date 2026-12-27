// SPDX-License-Identifier: AGPL-3.0-only

// Lurewall Client plants decoy credentials on a computer and reports programs
// that go after them. Pausing them is opt-in. Created by Paul Charydczak.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "0.1.0-beta"

const usage = `Lurewall Client ` + version + `

  lurewall-client            open the app (starts it if needed)
  lurewall-client serve      run in the foreground
  lurewall-client stop       quit and remove every decoy
  lurewall-client verify     check the signed log
  lurewall-client version
`

func dataDir() string {
	if d := os.Getenv("LWC_DATA"); d != "" {
		return d
	}
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, "Lurewall Client")
}

func main() {
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "":
		if err = open(); err != nil && os.Getenv("LWC_QUIET") == "" {
			showProblem(err.Error())
		}
	case "serve":
		err = run()
	case "stop":
		err = stopRunning()
	case "verify":
		err = verifyCmd()
	case "helper":
		if len(os.Args) == 5 {
			err = helperMain(os.Args[2], os.Args[3], os.Args[4])
		}
	case "service": // these three are run by the Windows installer, never by hand
		err = serviceMain()
	case "setup":
		err = setup()
	case "cleanup":
		err = cleanup(len(os.Args) > 2 && os.Args[2] == "keep")
	case "guard":
		guard()
	case "simulate":
		simulate(os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		fmt.Print(usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func ask(st State, method, path string, body any, out any) error {
	b, _ := json.Marshal(body)
	r, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", st.Port, path), bytes.NewReader(b))
	if err != nil {
		return err
	}
	r.Header.Set("X-LWC-Token", st.Token)
	res, err := (&http.Client{Timeout: 5 * time.Second}).Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		var e struct{ Error string }
		_ = json.NewDecoder(res.Body).Decode(&e)
		return fmt.Errorf("%s", e.Error)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

func open() error {
	var c struct{ Code string }
	try := func() bool {
		st, err := readState(dataDir())
		if err != nil || ask(st, "POST", "/api/code", nil, &c) != nil {
			return false
		}
		openWindow(fmt.Sprintf("http://127.0.0.1:%d/#%s", st.Port, c.Code))
		return true
	}
	if try() {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if strings.Contains(exe, ".app/") { // from a disk image it would stop working when that is ejected
		if exe, err = stableExe(); err != nil {
			return err
		}
	}
	if err := detach(exec.Command(exe, "serve")).Start(); err != nil {
		return err
	}
	for i := 0; i < 200; i++ {
		time.Sleep(100 * time.Millisecond)
		if try() {
			return nil
		}
	}
	return fmt.Errorf("Lurewall Client did not start. Restart the computer and try again")
}

func stopRunning() error {
	st, err := readState(dataDir())
	if err != nil {
		return fmt.Errorf("not running")
	}
	return ask(st, "POST", "/api/act", map[string]string{"do": "quit"}, nil)
}

func verifyCmd() error {
	b, err := os.ReadFile(filepath.Join(dataDir(), "public.key"))
	if err != nil {
		return err
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("the public key file is not valid")
	}
	r := verifyLog(dataDir(), pub)
	if !r.OK {
		return fmt.Errorf("NOT OK: %s", r.Problem)
	}
	fmt.Printf("OK: %d entries, unbroken and signed by %s\n", r.Entries, r.Key)
	return nil
}

func (a *App) saveConfig() error {
	b, err := json.MarshalIndent(a.cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(a.dir, "config.json"), b, 0o600)
}

func (a *App) stop() { a.quitOnce.Do(func() { close(a.quit) }) }

func run() error {
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if st, err := readState(dir); err == nil && ask(st, "GET", "/api/state", nil, nil) == nil {
		return fmt.Errorf("already running")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	a := &App{dir: dir, home: home, cfg: Config{Mode: "alert"}, procs: newProcTable(), port: ln.Addr().(*net.TCPAddr).Port,
		token: randFrom(alnum, 43), started: time.Now(), quit: make(chan struct{}), decoys: &DecoySet{dir: dir}, kick: make(chan struct{}, 1)}
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		if json.Unmarshal(b, &a.cfg) != nil || a.cfg.Mode != "protect" || !pauseAllowed() {
			a.cfg.Mode = "alert"
		}
	}
	damaged := ""
	if a.log, damaged, err = openLog(dir); err != nil {
		return err
	}
	if damaged != "" {
		a.logNote = "The previous log failed its check and was set aside: " + damaged
	}
	stateFile := filepath.Join(dir, "running.json")
	sb, _ := json.Marshal(State{a.port, a.token, os.Getpid()})
	if err := writeAtomic(stateFile, sb, 0o600); err != nil {
		return err
	}
	cleanManifest(dir) // leftovers from a crash or power cut
	stopGuard := startGuard()
	planted := []string{}
	unwatched := []string{}
	add := func(r recipe, base string, project, plain bool) {
		d, err := a.decoys.plantAs(r, base, project, plain)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return
		}
		watchDecoy(a.decoys, d, a.onPipe, a.decoyLost)
		planted = append(planted, d.Path)
		if _, lost := d.status(); lost != "" && plain {
			unwatched = append(unwatched, d.Path)
		}
	}
	for _, r := range homeRecipes {
		add(r, home, false, false)
	}
	for _, p := range a.cfg.Projects {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			add(recipe{"Project secrets", ".env.backup", envBody}, p, true, false)
		}
	}
	if usePipes { // after the pipes, so the safe test still picks two of those
		for _, r := range plainRecipes {
			add(r, home, false, true)
		}
	}
	a.noteLogErr(a.log.Append("client_started", "", map[string]any{"version": version, "mode": a.cfg.Mode, "decoys": planted, "not_watched": unwatched}))
	a.restorePaused()
	done := make(chan struct{})
	watchSession(func() { // Windows is signing out; it allows about five seconds
		a.releaseAll()
		a.stop()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
		}
	})
	go a.serve(ln)
	go a.checkDecoys()
	go a.keepWatching()
	go a.watchForRemoval()
	go a.watchNetwork()
	go a.watchForHang(10 * time.Second)
	go sampleNetwork(a.quit)
	if !usePipes {
		go func() { // Windows: keep recent parents known, so short-lived readers can be traced
			for {
				select {
				case <-a.quit:
					return
				case <-time.After(700 * time.Millisecond):
					a.procs.refresh()
				}
			}
		}()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
		a.stop()
	case <-a.quit:
	}
	held := a.releaseAll()             // first of all: nothing stays frozen behind us
	for _, d := range a.decoys.all() { // a read in the last second still counts
		if d.Plain {
			a.checkPlain(d)
		}
	}
	for _, p := range a.decoys.removeAll() {
		fmt.Fprintln(os.Stderr, p)
		a.noteLogErr(a.log.Append("decoy_left_behind", "", map[string]any{"problem": p}))
	}
	a.decoys.settle(2 * time.Second) // a read that came just now still gets logged
	sweepOld(a.decoys.dir)
	_ = a.log.Append("client_stopped", "", map[string]any{"still_paused": held})
	a.log.Close()
	_ = os.Remove(stateFile)
	stopGuard()
	close(done)
	if a.leave.Load() {
		if autostartOn() {
			_ = setAutostart(false)
		}
		for _, p := range forget(dir) {
			fmt.Fprintln(os.Stderr, p)
		}
		removeApp()
	}
	return nil
}

// startGuard launches a tiny second process that removes the decoys if this
// one is killed. Without it, a leftover pipe could hang whatever read it.
func startGuard() func() {
	exe, err := os.Executable()
	if err != nil {
		return func() {}
	}
	c := detach(exec.Command(exe, "guard", strconv.Itoa(os.Getpid())))
	in, err := c.StdinPipe()
	if err != nil || c.Start() != nil {
		return func() {}
	}
	go func() { _ = c.Wait() }()
	return func() { in.Close() }
}

func guard() {
	signal.Ignore(os.Interrupt, syscall.SIGTERM)
	// The parent says who it is. Asking the system here could be too late: if the
	// parent has already died, the answer is some other process.
	if len(os.Args) != 3 {
		return
	}
	parent, err := strconv.Atoi(os.Args[2])
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	if st, err := readState(dataDir()); err == nil && st.PID != parent {
		return // a new client has already taken over
	}
	cleanManifest(dataDir())
}

// simulate is the harmless "attacker" behind the test button: it reads two
// decoys, discards what it gets, waits, and leaves.
func simulate(paths []string) {
	for _, p := range paths {
		time.Sleep(700 * time.Millisecond)
		_, _ = os.ReadFile(p)
	}
	time.Sleep(20 * time.Second)
}
