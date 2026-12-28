// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// UDP has no connections as such. If a program fixes the other end, the system
// can name it. If not, only the local port is known: the program can send, but
// nobody can say where to. The two are worded differently.
const (
	udpTo   = "udp>" // followed by the other end
	udpFrom = "udp:" // followed by the local port
)

// Local ports used to find printers, speakers and other computers nearby, or to
// get an address on the network. They say nothing about data leaving.
var nearbyPorts = map[int]bool{67: true, 68: true, 137: true, 138: true, 546: true, 1900: true, 3702: true, 5353: true, 5355: true}

// udpOpen is the entry for a UDP port with no known other end, or "".
func udpOpen(local string) string {
	h, p, err := net.SplitHostPort(local)
	port, bad := strconv.Atoi(p)
	if err != nil || bad != nil || port == 0 || nearbyPorts[port] {
		return ""
	}
	ip := net.ParseIP(strings.Split(h, "%")[0])
	if h != "*" && (ip == nil || ip.IsLoopback() || ip.IsMulticast()) {
		return ""
	}
	return udpFrom + p
}

// wentOut says in words what an entry of remotes means.
func wentOut(r string) string {
	if to, ok := strings.CutPrefix(r, udpTo); ok {
		return "connected out to " + to + " over UDP"
	}
	if port, ok := strings.CutPrefix(r, udpFrom); ok {
		return "opened UDP port " + port + ", which can send data out. The system does not say where to"
	}
	return "connected out to " + r
}

// parseLsof reads the output of lsof -FpPn.
func parseLsof(out string) map[int][]string {
	m, pid, udp := map[int][]string{}, 0, false
	for _, l := range strings.Split(out, "\n") {
		if l == "" {
			continue
		}
		switch v := l[1:]; l[0] {
		case 'p':
			pid, _ = strconv.Atoi(v)
		case 'f':
			udp = false
		case 'P':
			udp = v == "UDP"
		case 'n':
			from, to, linked := strings.Cut(v, "->")
			end := strings.Fields(to)
			switch {
			case linked && len(end) > 0 && outside(end[0]):
				if udp {
					end[0] = udpTo + end[0]
				}
				m[pid] = append(m[pid], end[0])
			case udp && !linked:
				if e := udpOpen(from); e != "" {
					m[pid] = append(m[pid], e)
				}
			}
		}
	}
	return m
}

// parseUDPTable2 adds the rows of a Windows MIB_UDPTABLE2 (alen 4) or
// MIB_UDP6TABLE2 (alen 16) to m. These say what the other end is, if it is fixed.
func parseUDPTable2(b []byte, alen int, m map[int][]string) {
	row, port, to := 168, 4, 160
	if alen == net.IPv6len {
		row, port, to = 200, 20, 176
	}
	if len(b) < 8 {
		return
	}
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n && 8+(i+1)*row <= len(b); i++ {
		r := b[8+i*row:][:row]
		at := func(ip, port int) string {
			return net.JoinHostPort(net.IP(r[ip:ip+alen]).String(), fmt.Sprint(binary.BigEndian.Uint16(r[port:])))
		}
		e := ""
		if far := row - 4; binary.BigEndian.Uint16(r[far:]) == 0 {
			e = udpOpen(at(0, port))
		} else if end := at(to, far); outside(end) {
			e = udpTo + end
		}
		if e != "" {
			pid := int(binary.LittleEndian.Uint32(r[port+4:]))
			m[pid] = append(m[pid], e)
		}
	}
}

// parseUDPTable adds the rows of a Windows MIB_UDPTABLE_OWNER_PID (alen 4) or
// MIB_UDP6TABLE_OWNER_PID (alen 16) to m. These never say what the other end is.
func parseUDPTable(b []byte, alen int, m map[int][]string) {
	row, port := 12, 4
	if alen == net.IPv6len {
		row, port = 28, 20 // a scope number sits between address and port
	}
	if len(b) < 4 {
		return
	}
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
		r := b[4+i*row:]
		at := net.JoinHostPort(net.IP(r[:alen]).String(), fmt.Sprint(binary.BigEndian.Uint16(r[port:])))
		if e := udpOpen(at); e != "" {
			pid := int(binary.LittleEndian.Uint32(r[port+4:]))
			m[pid] = append(m[pid], e)
		}
	}
}
