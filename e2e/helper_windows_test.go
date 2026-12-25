// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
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
	root := os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\`
	r := startWith(t, "", func(r *rig, code string) {
		c := exec.Command(root+"powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			`$ErrorActionPreference='Stop'; $s=ConvertTo-SecureString $env:T_PASS -AsPlainText -Force; `+
				`$c=New-Object Management.Automation.PSCredential ("$env:COMPUTERNAME\$env:T_USER",$s); `+
				`Start-Process -FilePath $env:T_EXE -ArgumentList @('helper',$env:T_PORT,$env:T_PID,$env:T_CODE) -Credential $c -LoadUserProfile -WorkingDirectory $env:SystemRoot -WindowStyle Hidden`)
		c.Env = append(os.Environ(), "PSModulePath="+root+"Modules", "T_PASS="+pass, "T_USER="+name, "T_EXE="+exe("lurewall-client"),
			fmt.Sprintf("T_PORT=%d", r.info().Port), fmt.Sprintf("T_PID=%d", r.client.Process.Pid), "T_CODE="+code)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	})
	r.run("seen", "read="+r.a)
	r.until("seen", "watching")
}
