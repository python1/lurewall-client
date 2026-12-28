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

func TestOwnUDPOtherEndIsSeen(t *testing.T) {
	for _, c := range []struct {
		to   string
		want bool
	}{{"192.0.2.1:9", true}, {"127.0.0.1:9", false}} { // connecting sends nothing
		u, err := net.Dial("udp4", c.to)
		if err != nil {
			t.Fatal(err)
		}
		port := udpFrom + fmt.Sprint(u.LocalAddr().(*net.UDPAddr).Port)
		got := remotes([]int{os.Getpid()})[os.Getpid()]
		if slices.Contains(got, udpTo+c.to) != c.want || slices.Contains(got, port) {
			t.Errorf("%s: %v", c.to, got)
		}
		// On a Windows without the newer table, the port at least is seen.
		old := map[int][]string{}
		parseUDPTable(netTable(pUdpTable, 2, 1), net.IPv4len, old)
		if !slices.Contains(old[os.Getpid()], port) {
			t.Errorf("%s: the older table does not have %s: %v", c.to, port, old[os.Getpid()])
		}
		u.Close()
	}
}
