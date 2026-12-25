// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 5: a standard user asks, and someone else's administrator account approves.
// This makes a real second administrator on the test machine and runs the
// helper as that account.
func TestFixHelperUnderAnotherAdministrator(t *testing.T) {
	const name = "lwc-other-admin"
	b := make([]byte, 5)
	rand.Read(b)
	pass := "Aa1!" + hex.EncodeToString(b)
	if out, err := exec.Command("net", "user", name, pass, "/add").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("net", "user", name, "/delete").Run() })
	if out, err := exec.Command("net", "localgroup", "Administrators", name, "/add").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	schtasks := func(a ...string) {
		if out, err := exec.Command("schtasks", a...).CombinedOutput(); err != nil {
			t.Fatalf("schtasks %s: %v %s", a[0], err, out)
		}
	}
	// The first sign-in of a new account builds its profile, which can take
	// longer than the client's own start-up limit. Get that over with first.
	const warm = "lwc-other-admin-first"
	mark := filepath.Join(os.Getenv("PUBLIC"), "lwc-first.txt")
	t.Cleanup(func() { exec.Command("schtasks", "/delete", "/f", "/tn", warm).Run(); os.Remove(mark) })
	begin := time.Now()
	schtasks("/create", "/f", "/tn", warm, "/tr", "cmd /c whoami > "+mark, "/sc", "once", "/st", "23:59", "/rl", "HIGHEST", "/ru", name, "/rp", pass)
	schtasks("/run", "/tn", warm)
	for b := []byte(nil); !strings.Contains(string(b), name); b, _ = os.ReadFile(mark) {
		if time.Since(begin) > 2*time.Minute {
			t.Fatal("the other account never signed in")
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("first sign-in took %s", time.Since(begin).Round(time.Second))

	// A scheduled task with highest privileges gives that account its full
	// administrator rights, as the approval prompt would. An ordinary sign-in
	// would hold them back.
	const task = "lwc-other-admin-helper"
	t.Cleanup(func() { exec.Command("schtasks", "/delete", "/f", "/tn", task).Run() })
	r := startWith(t, "", func(r *rig, code string) {
		run := fmt.Sprintf("%s helper %d %d %s", exe("lurewall-client"), r.info().Port, r.client.Process.Pid, code)
		schtasks("/create", "/f", "/tn", task, "/tr", run, "/sc", "once", "/st", "23:59", "/rl", "HIGHEST", "/ru", name, "/rp", pass)
		schtasks("/run", "/tn", task)
	})
	if out, err := exec.Command("tasklist", "/v", "/fo", "csv", "/fi", "imagename eq lurewall-client.exe").CombinedOutput(); err != nil || !strings.Contains(string(out), name) {
		t.Errorf("the helper is not running as %s: %v %s", name, err, out)
	}
	r.run("seen", "read="+r.a)
	r.until("seen", "watching")
}
