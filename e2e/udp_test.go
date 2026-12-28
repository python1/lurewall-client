// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

import (
	"net"
	"strings"
	"testing"
	"time"
)

func udpListener(t *testing.T) string {
	host, _, _ := net.SplitHostPort(listener(t))
	c, err := net.ListenPacket("udp4", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.LocalAddr().String()
}

func TestUDPIsTheSecondSign(t *testing.T) {
	for _, how := range []string{"udp", "udpany"} {
		t.Run(how, func(t *testing.T) {
			r, to := start(t, ""), udpListener(t)
			r.run("leaker", "read="+r.a, "sleep=800", how+"="+to+"|1500")
			i := r.until("leaker", "alert")
			want := " then opened UDP port "
			if how == "udp" {
				want = " then connected out to " + to + " over UDP"
			}
			if want = "leaker" + want; win {
				want = strings.Replace(want, "leaker", "leaker.exe", 1)
			}
			if strings.Join(i.Signals, ",") != "new_connection" || !strings.Contains(steps(i), want) {
				t.Errorf("signals %v, steps %s", i.Signals, steps(i))
			}
		})
	}
}

func TestHarmlessUDPDoesNotCount(t *testing.T) {
	r, to := start(t, ""), udpListener(t)
	r.run("before", "udpany="+to+"|700", "read="+r.a)                                            // open before the read
	r.run("inside", "read="+r.a, "sleep=300", "udp=127.0.0.1:9|1500", "udpany=127.0.0.1:9|1500") // stays on this computer
	r.run("codex", "read="+r.a, "sleep=300", "udpany="+to+"|1500")                               // an agent's own
	r.wait("the agent's UDP to be listed", func() bool {
		i := r.find("Codex")
		return i != nil && strings.Contains(steps(i), "info: Codex itself opened UDP port ")
	})
	time.Sleep(4 * time.Second)
	for _, n := range []string{"before", "inside", "Codex"} {
		if i := r.find(n); i == nil || i.Status != "watching" || len(i.Signals) != 0 {
			t.Errorf("%s: %+v", n, i)
		}
	}
}
