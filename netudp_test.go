// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
)

func TestParseLsof(t *testing.T) {
	out := strings.Join([]string{
		"p10", "f3", "PTCP", "n10.0.0.2:5000->8.8.8.8:443", "f4", "PTCP", "n*:8080", "f5", "PTCP", "n127.0.0.1:1->127.0.0.1:2",
		"p11", "f3", "PUDP", "n10.0.0.2:5001->8.8.8.8:443", "f4", "PUDP", "n*:6000", "f5", "PUDP", "n[::1]:6001", "f6", "PUDP", "n*:*",
		"f7", "PUDP", "n*:5353", "f8", "PUDP", "n10.0.0.2:7->224.0.0.251:5353", "f9", "PUDP", "n127.0.0.1:5->127.0.0.1:53",
		"f10", "PUDP", "n[2001:db8::1]:9->[2001:db8::2]:443", ""}, "\n")
	got := fmt.Sprint(parseLsof(out))
	if want := "map[10:[8.8.8.8:443] 11:[udp>8.8.8.8:443 udp:6000 udp>[2001:db8::2]:443]]"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestParseWindowsUDPTable(t *testing.T) {
	row := func(alen int, ip []byte, port uint16, pid uint32) []byte {
		b := make([]byte, map[int]int{4: 12, 16: 28}[alen])
		copy(b, ip)
		at := map[int]int{4: 4, 16: 20}[alen]
		binary.BigEndian.PutUint16(b[at:], port)
		binary.LittleEndian.PutUint32(b[at+4:], pid)
		return b
	}
	table := func(rows ...[]byte) []byte {
		b := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
		for _, r := range rows {
			b = append(b, r...)
		}
		return b
	}
	m := map[int][]string{}
	four := table(row(4, []byte{0, 0, 0, 0}, 50000, 7), row(4, []byte{127, 0, 0, 1}, 50001, 7), row(4, []byte{10, 0, 0, 2}, 50002, 8), row(4, nil, 5353, 8))
	parseUDPTable(four, 4, m)
	loop := make([]byte, 16)
	loop[15] = 1
	parseUDPTable(table(row(16, nil, 50003, 9), row(16, loop, 50004, 9)), 16, m)
	if got := fmt.Sprint(m); got != "map[7:[udp:50000] 8:[udp:50002] 9:[udp:50003]]" {
		t.Error(got)
	}
	parseUDPTable(four[:20], 4, m) // cut short: no crash
	parseUDPTable(nil, 16, m)
}

func TestParseWindowsUDPTableWithOtherEnds(t *testing.T) {
	type end struct {
		ip   string
		port uint16
	}
	table := func(alen int, rows ...[2]end) []byte {
		b := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
		b = append(b, 0, 0, 0, 0)
		for i, r := range rows {
			row := make([]byte, map[int]int{4: 168, 16: 200}[alen])
			ip := func(s string) []byte {
				if p := net.ParseIP(s); alen == 4 {
					return p.To4()
				} else {
					return p
				}
			}
			port := map[int]int{4: 4, 16: 20}[alen]
			copy(row, ip(r[0].ip))
			binary.BigEndian.PutUint16(row[port:], r[0].port)
			binary.LittleEndian.PutUint32(row[port+4:], uint32(i+1))
			copy(row[map[int]int{4: 160, 16: 176}[alen]:], ip(r[1].ip))
			binary.BigEndian.PutUint16(row[len(row)-4:], r[1].port)
			b = append(b, row...)
		}
		return b
	}
	m := map[int][]string{}
	four := table(4, [2]end{{"0.0.0.0", 50000}, {"0.0.0.0", 0}}, [2]end{{"0.0.0.0", 50001}, {"127.0.0.1", 9}}, [2]end{{"0.0.0.0", 50002}, {"8.8.8.8", 443}},
		[2]end{{"127.0.0.1", 50003}, {"0.0.0.0", 0}}, [2]end{{"0.0.0.0", 50004}, {"239.255.255.250", 1900}})
	parseUDPTable2(four, 4, m)
	if got := fmt.Sprint(m); got != "map[1:[udp:50000] 3:[udp>8.8.8.8:443]]" {
		t.Error(got)
	}
	m = map[int][]string{}
	parseUDPTable2(table(16, [2]end{{"::", 50000}, {"::", 0}}, [2]end{{"::", 50001}, {"::1", 9}}, [2]end{{"::", 50002}, {"2001:db8::2", 443}},
		[2]end{{"::", 50003}, {"::ffff:127.0.0.1", 9}}, [2]end{{"::", 50004}, {"::ffff:8.8.8.8", 53}}), 16, m)
	if got := fmt.Sprint(m); got != "map[1:[udp:50000] 3:[udp>[2001:db8::2]:443] 5:[udp>8.8.8.8:53]]" {
		t.Error(got)
	}
	parseUDPTable2(four[:100], 4, m) // cut short: no crash
	parseUDPTable2(nil, 16, m)
}

func TestWentOutSaysOnlyWhatIsKnown(t *testing.T) {
	for in, want := range map[string]string{"1.2.3.4:5": "connected out to 1.2.3.4:5", "udp>1.2.3.4:5": "connected out to 1.2.3.4:5 over UDP",
		"udp:9": "opened UDP port 9, which can send data out. The system does not say where to"} {
		if got := wentOut(in); got != want {
			t.Errorf("%q", got)
		}
	}
}
