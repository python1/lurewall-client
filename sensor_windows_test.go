// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func shortPath(t *testing.T, p string) string {
	in, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]uint16, 1024)
	n, err := syscall.GetShortPathName(in, &b[0], uint32(len(b)))
	if err != nil || n == 0 || int(n) > len(b) {
		t.Fatalf("short path of %s: %v", p, err)
	}
	return syscall.UTF16ToString(b[:n])
}

// Windows can report C:\Users\runneradmin\... for a decoy planted under
// C:\Users\RUNNER~1\..., and the other way round. Both are the same file.
func TestDecoyIsFoundByShortAndLongPath(t *testing.T) {
	base := filepath.Join(t.TempDir(), "a folder with a long name")
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	long, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	short := shortPath(t, long)
	if strings.EqualFold(short, long) {
		t.Skip("this drive does not make short names")
	}
	t.Logf("long %s, short %s", long, short)
	for name, c := range map[string]struct{ planted, reported string }{"planted short": {short, long}, "planted long": {long, short}} {
		s := &DecoySet{dir: t.TempDir()}
		d, err := s.plant(homeRecipes[0], c.planted, false)
		if err != nil {
			t.Fatal(err)
		}
		rel := filepath.FromSlash(homeRecipes[0].rel)
		if s.byPath(filepath.Join(c.reported, rel)) != d {
			t.Errorf("%s: the decoy was not recognised as %s", name, c.reported)
		}
		other := filepath.Join(c.reported, ".aws", "credentials")
		if err := os.WriteFile(other, []byte("real"), 0o600); err != nil {
			t.Fatal(err)
		}
		if s.byPath(other) != nil {
			t.Errorf("%s: a different file was taken for the decoy", name)
		}
		os.Remove(other)
		// The report arrives after the read, so the file may already be gone.
		os.Remove(d.Path)
		if c.reported == long && s.byPath(filepath.Join(long, rel)) != d {
			t.Errorf("%s: not recognised once deleted", name)
		}
		s.removeAll()
	}
}
