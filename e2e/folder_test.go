// SPDX-License-Identifier: AGPL-3.0-only

//go:build live

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Programs read a decoy and right away every file in its folder, again and
// again, all at the same time. One of them must not come across an old pipe that
// was swapped out for another. Nothing may hang, and every one is reported.
func TestFixWholeFolderIsReported(t *testing.T) {
	r := start(t, "")
	dir := filepath.Dir(r.a)
	must(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("an ordinary file"), 0o600))
	const programs = 8
	var all []*prog
	name := func(i int) string { return fmt.Sprintf("folder-reader-%d", i) }
	for i := 0; i < programs; i++ {
		r.named(name(i))
	}
	for i := 0; i < programs; i++ {
		all = append(all, r.run(name(i), "read="+r.a, "folder="+dir+"|3"))
	}
	for i, p := range all {
		r.wait(name(i)+" to finish", func() bool { return strings.Contains(got(p.beat), "FOLDER DONE") })
		if strings.Contains(got(p.beat), "OLD PIPE") {
			t.Errorf("%s: %s", name(i), got(p.beat))
		}
	}
	for i := range all {
		r.wait(name(i)+" to be reported", func() bool { return r.find(name(i)) != nil })
	}
	if n := r.logged("decoy_read"); n != programs {
		t.Errorf("%d programs in the signed log, not %d", n, programs)
	}
	if n := r.logged("decoy_read_unattributed"); n != 0 {
		t.Errorf("%d reads by an unknown program", n)
	}
	if d := r.decoy(r.a); !d.Armed || d.Problem != "" {
		t.Errorf("the decoy is not watched any more: %+v", d)
	}
}
