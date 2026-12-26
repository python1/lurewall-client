// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type beatAt struct {
	at  time.Time
	n   int
	err error
}

// beats is one look at a heartbeat, with everything that was seen in it.
type beats []beatAt

func (b beats) String() string {
	var s []string
	for _, x := range b {
		if x.err != nil {
			s = append(s, fmt.Sprintf("%s read failed: %v", x.at.Format("15:04:05.000"), x.err))
		} else {
			s = append(s, fmt.Sprintf("%s=%d", x.at.Format("15:04:05.000"), x.n))
		}
	}
	return strings.Join(s, ", ")
}

func readBeat(file string) (int, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(string(b))
	if err != nil {
		return 0, fmt.Errorf("the file holds %q: %w", b, err)
	}
	return n, nil
}

// lookAt watches a heartbeat for 0.9 seconds. Only the first and the last value
// decide: more than two beats means it runs. If either can't be read there is no
// answer, and that is an error, not a freeze. The looks in between are only noted.
func lookAt(file string, read func(string) (int, error)) (running bool, seen beats, err error) {
	look := func() beatAt {
		n, err := read(file)
		x := beatAt{time.Now(), n, err}
		seen = append(seen, x)
		return x
	}
	end := time.Now().Add(900 * time.Millisecond)
	first := look()
	for time.Until(end) > 60*time.Millisecond {
		time.Sleep(50 * time.Millisecond)
		look()
	}
	time.Sleep(time.Until(end))
	last := look()
	if first.err != nil {
		return false, seen, first.err
	}
	if last.err != nil {
		return false, seen, last.err
	}
	return last.n > first.n+2, seen, nil
}

// beating says whether a program is running, going by its heartbeat.
func (r *rig) beating(file string) bool {
	r.t.Helper()
	running, seen, err := lookAt(file, readBeat)
	if r.seen == nil {
		r.seen = map[string]beats{}
	}
	r.seen[file] = seen
	if err != nil {
		r.t.Fatalf("COULD NOT READ THE HEARTBEAT %s, so this says nothing about a freeze: %v [%s]", filepath.Base(file), err, seen)
	}
	return running
}

// stoodStill adds up how long a program says it stood still during this look.
func stoodStill(late string, seen beats) (total time.Duration) {
	if len(seen) == 0 {
		return 0
	}
	from, to := seen[0].at, seen[len(seen)-1].at
	for _, l := range strings.Split(late, "\n") {
		f := strings.Fields(l) // when it ended, and for how long
		if len(f) != 2 {
			continue
		}
		end, e1 := time.Parse(time.RFC3339Nano, f[0])
		gap, e2 := time.ParseDuration(f[1])
		if e1 != nil || e2 != nil {
			continue
		}
		begin := end.Add(-gap)
		if begin.Before(from) {
			begin = from
		}
		if end.After(to) {
			end = to
		}
		if end.After(begin) {
			total += end.Sub(begin)
		}
	}
	return total
}

func TestUnreadableHeartbeatIsNotAFreeze(t *testing.T) {
	for _, bad := range []string{"first", "last", "middle", "none"} {
		n := 0
		begin := time.Now()
		running, seen, err := lookAt("x", func(string) (int, error) {
			n++
			age := time.Since(begin)
			if bad == "first" && n == 1 || bad == "last" && age >= 895*time.Millisecond || bad == "middle" && n == 5 {
				return 0, os.ErrPermission
			}
			return 100 + int(age/(80*time.Millisecond)), nil
		})
		if want := bad == "first" || bad == "last"; (err != nil) != want {
			t.Errorf("%s read failed: error %v [%s]", bad, err, seen)
		}
		if err == nil && !running {
			t.Errorf("%s read failed: a running program counts as frozen [%s]", bad, seen)
		}
	}
	if running, seen, err := lookAt("x", func(string) (int, error) { return 7, nil }); running || err != nil {
		t.Errorf("a frozen program counts as running: %v [%s]", err, seen)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBeat(empty); err == nil {
		t.Error("an empty file counts as a beat")
	}
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	look := beats{{at: t0}, {at: t0.Add(900 * time.Millisecond)}}
	late := func(end, gap time.Duration) string {
		return t0.Add(end).Format(time.RFC3339Nano) + " " + gap.String() + "\n"
	}
	if d := stoodStill(late(-time.Second, 347*time.Millisecond), look); d != 0 {
		t.Errorf("a standstill before the look counts for %s", d)
	}
	if d := stoodStill(late(200*time.Millisecond, 347*time.Millisecond), look); d != 200*time.Millisecond {
		t.Errorf("a standstill that was half over counts for %s", d)
	}
}
