// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"testing"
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
	// A scheduled task with highest privileges gives that account its full
	// administrator rights, as the approval prompt would. An ordinary sign-in
	// would hold them back.
	const task = "lwc-other-admin-helper"
	t.Cleanup(func() { exec.Command("schtasks", "/delete", "/f", "/tn", task).Run() })
	r := startWith(t, "", func(r *rig, code string) {
		run := fmt.Sprintf("%s helper %d %d %s", exe("lurewall-client"), r.info().Port, r.client.Process.Pid, code)
		for _, a := range [][]string{
			{"/create", "/f", "/tn", task, "/tr", run, "/sc", "once", "/st", "23:59", "/rl", "HIGHEST", "/ru", name, "/rp", pass},
			{"/run", "/tn", task},
		} {
			if out, err := exec.Command("schtasks", a...).CombinedOutput(); err != nil {
				t.Fatalf("schtasks %s: %v %s", a[0], err, out)
			}
		}
	})
	if out, err := exec.Command("tasklist", "/v", "/fo", "csv", "/fi", "imagename eq lurewall-client.exe").CombinedOutput(); err != nil || !strings.Contains(string(out), name) {
		t.Errorf("the helper is not running as %s: %v %s", name, err, out)
	}
	r.run("seen", "read="+r.a)
	r.until("seen", "watching")
}
