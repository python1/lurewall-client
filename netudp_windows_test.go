// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"net"
	"os"
	"slices"
	"testing"
)

func TestOwnUDPPortIsSeen(t *testing.T) {
	for _, c := range []struct {
		network string
		ip      net.IP
		want    bool
	}{{"udp4", net.IPv4zero, true}, {"udp6", net.IPv6zero, true}, {"udp4", net.IPv4(127, 0, 0, 1), false}} {
		u, err := net.ListenUDP(c.network, &net.UDPAddr{IP: c.ip})
		if err != nil {
			t.Logf("%s %s: %v", c.network, c.ip, err)
			continue
		}
		e := udpFrom + fmt.Sprint(u.LocalAddr().(*net.UDPAddr).Port)
		if got := slices.Contains(remotes([]int{os.Getpid()})[os.Getpid()], e); got != c.want {
			t.Errorf("%s %s: seen %v, want %v", c.network, c.ip, got, c.want)
		}
		u.Close()
	}
}
