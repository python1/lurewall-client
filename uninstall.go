// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
)

// forget removes the client's data folder: the settings, the log, the keys and any
// decoy a crash left. Something in there that is not ours is left alone and named.
func forget(dir string) (problems []string) {
	problems = cleanManifest(dir)
	list, err := os.ReadDir(dir)
	if err != nil {
		return problems // no folder, nothing to do
	}
	for _, e := range list {
		if !e.IsDir() {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				problems = append(problems, err.Error())
			}
		}
	}
	_ = os.Remove(filepath.Join(dir, oldFolder)) // both only succeed when empty
	if err := os.Remove(dir); err != nil {
		problems = append(problems, err.Error())
	}
	return problems
}
