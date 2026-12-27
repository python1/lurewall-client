// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// The uninstaller runs as administrator, but any program of the person can change
// the data folder and the decoy list in it. So nothing here is believed: a file is
// opened without following links, Windows is asked where the opened file really is,
// its contents are checked, and that same open file is deleted. Nothing can be
// swapped in between, because the path is not used again.

var errLink = errors.New("a link or junction is on the way to it")

const (
	accessDelete = 0x10000
	accessRead   = 0x120089 // FILE_GENERIC_READ
	accessLook   = 0x100080 // attributes only
	shareAll     = 7
)

var (
	kernel       = syscall.NewLazyDLL("kernel32.dll")
	getFinalPath = kernel.NewProc("GetFinalPathNameByHandleW")
	setFileInfo  = kernel.NewProc("SetFileInformationByHandle")
)

// localPath: a plain full path on a drive, with no tricks in its spelling.
func localPath(p string) bool {
	return len(p) >= 4 && p[1] == ':' && p[2] == '\\' && !strings.ContainsAny(p[2:], ":/\r\n\x00") && filepath.Clean(p) == p
}

// longPath spells out short names (RUNNER~1). It keeps the names of links as they are.
func longPath(p string) (string, error) {
	u, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	b := make([]uint16, 32768)
	n, err := syscall.GetLongPathName(u, &b[0], uint32(len(b)))
	if err != nil {
		return "", err
	}
	return syscall.UTF16ToString(b[:min(int(n), len(b))]), nil
}

// openExact opens what is at p itself, and only if no part of p is a link.
func openExact(p string, access, share uint32, folder bool) (*os.File, error) {
	if !localPath(p) {
		return nil, errNotOurs
	}
	long, err := longPath(p)
	if err != nil {
		return nil, err
	}
	u, err := syscall.UTF16PtrFromString(long)
	if err != nil {
		return nil, err
	}
	const openReparsePoint, sharingViolation = 0x200000, syscall.Errno(32)
	var h syscall.Handle
	for try := 0; ; try++ { // a virus scanner may be looking at it for a moment
		h, err = syscall.CreateFile(u, access, share, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|openReparsePoint, 0)
		if err != sharingViolation || try == 20 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), long)
	bad := func(err error) (*os.File, error) { f.Close(); return nil, err }
	var fi syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &fi); err != nil {
		return bad(err)
	}
	if fi.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return bad(errLink)
	}
	if fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 != folder {
		return bad(errNotOurs)
	}
	b := make([]uint16, 32768)
	n, _, err := getFinalPath.Call(uintptr(h), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
	if n == 0 || int(n) >= len(b) {
		return bad(fmt.Errorf("Windows does not say where it is: %w", err))
	}
	if !strings.EqualFold(strings.TrimPrefix(syscall.UTF16ToString(b[:n]), `\\?\`), long) {
		return bad(errLink)
	}
	return f, nil
}

func readSome(f *os.File, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errNotOurs
	}
	return b, err
}

func readExact(p string, limit int64) ([]byte, error) {
	f, err := openExact(p, accessRead, shareAll, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readSome(f, limit)
}

func deleteOpen(f *os.File) error {
	yes := byte(1)
	const dispositionInfo = 4
	if r, _, err := setFileInfo.Call(f.Fd(), dispositionInfo, uintptr(unsafe.Pointer(&yes)), 1); r == 0 {
		return err
	}
	return nil
}

// deleteExact deletes the file at p if ours says yes to its contents. While it is
// open here, nobody can write to it or put another one in its place.
func deleteExact(p string, ours func([]byte) bool) error {
	f, err := openExact(p, accessDelete|accessRead, syscall.FILE_SHARE_READ, false)
	if err != nil {
		return err
	}
	defer f.Close()
	if ours != nil {
		if b, err := readSome(f, 1<<16); err != nil {
			return err
		} else if !ours(b) {
			return errNotOurs
		}
	}
	return deleteOpen(f)
}

// deleteEmpty deletes a folder. Windows refuses if there is anything in it.
func deleteEmpty(p string) error {
	f, err := openExact(p, accessDelete|accessLook, shareAll, true)
	if err != nil {
		return err
	}
	defer f.Close()
	return deleteOpen(f)
}

var randomPart = regexp.MustCompile(`[A-Za-z0-9+/]{16,}`)

// isFake says whether b is what the recipe writes, with exactly these fake values.
func (r recipe) isFake(b []byte, marks []string) bool {
	body, own := r.make()
	if len(b) != len(body) || len(marks) != len(own) {
		return false
	}
	for i, m := range marks {
		if len(m) != len(own[i]) || !bytes.Contains(b, []byte(m)) {
			return false
		}
	}
	return randomPart.ReplaceAllString(string(b), "*") == randomPart.ReplaceAllString(body, "*")
}

const projectDecoy = ".env.backup"

// dataFiles are all the files the client makes in its data folder.
var dataFiles = regexp.MustCompile(`^(?:(?:decoys|running|config|checkpoint|paused)\.json(?:\.tmp)?|signing\.key|public\.key|events\.jsonl|hang\.txt|events\.damaged-\d+\.jsonl(?:\.checkpoint\.json)?|checkpoint\.orphan-\d+\.json)$`)

func dataFolder(home string) string {
	return filepath.Join(home, "AppData", "Roaming", "Lurewall Client")
}

// forgetPerson removes one person's leftover decoys and data folder, as
// administrator. It returns what it left alone, and why.
func forgetPerson(home string) (left []string) {
	say := func(p string, err error) {
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		if err == errNotOurs {
			err = errors.New("it is not something this client made")
		}
		left = append(left, fmt.Sprintf("%s was left alone: %v", p, err))
	}
	home, err := longPath(home)
	if err != nil {
		return nil // an account whose folder is gone
	}
	dir := dataFolder(home)
	hold, err := openExact(dir, accessRead, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, true)
	if err != nil {
		say(dir, err)
		return left
	}
	list := filepath.Join(dir, "decoys.json")
	if b, err := readExact(list, 1<<20); err != nil {
		say(list, err)
	} else {
		var decoys []struct {
			Path        string
			Marks, Dirs []string
		}
		if json.Unmarshal(b, &decoys) != nil {
			left = append(left, "The list of decoys can't be read, so a decoy may be left: "+list)
		}
		for _, d := range slices.Backward(decoys) {
			say(d.Path, removeListed(home, d.Path, d.Marks, d.Dirs))
		}
	}
	names, err := os.ReadDir(dir)
	if err != nil {
		say(dir, err)
	}
	for _, e := range names {
		p := filepath.Join(dir, e.Name())
		if !dataFiles.MatchString(e.Name()) {
			say(p, errNotOurs)
		} else {
			say(p, deleteExact(p, nil))
		}
	}
	hold.Close()
	if err := deleteEmpty(dir); err != nil && len(left) == 0 {
		say(dir, err)
	}
	return left
}

// removeListed deletes one decoy from the list, if it is at a place where the
// client puts one, and then the folders that were made for it.
func removeListed(home, p string, marks, made []string) error {
	if !localPath(p) {
		return errNotOurs
	}
	long, err := longPath(p)
	if err != nil {
		long = p // it may be gone, but not its folders
	}
	for _, r := range homeRecipes {
		want := filepath.Join(home, filepath.FromSlash(r.rel))
		if !strings.EqualFold(long, want) {
			continue
		}
		err := deleteExact(want, func(b []byte) bool { return r.isFake(b, marks) })
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for real, listed := filepath.Dir(want), filepath.Dir(p); len(real) > len(home); real, listed = filepath.Dir(real), filepath.Dir(listed) {
			if !slices.ContainsFunc(made, func(m string) bool { return strings.EqualFold(m, listed) }) {
				continue
			}
			if err := deleteEmpty(real); errors.Is(err, errLink) {
				return err
			}
		}
		return nil
	}
	if strings.EqualFold(filepath.Base(long), projectDecoy) {
		return deleteExact(long, func(b []byte) bool { return recipe{make: envBody}.isFake(b, marks) })
	}
	if err != nil {
		return err // nothing is there
	}
	return errNotOurs
}

// inShort is for a message box: a made-up list must not fill the screen.
func inShort(problems []string) error {
	const most = 12
	if len(problems) == 0 {
		return nil
	}
	out := []string{}
	for _, p := range problems[:min(most, len(problems))] {
		r := []rune(strings.Map(func(c rune) rune {
			if c < ' ' {
				return ' '
			}
			return c
		}, p))
		if len(r) > 300 {
			r = append(r[:300], '…')
		}
		out = append(out, string(r))
	}
	if n := len(problems) - most; n > 0 {
		out = append(out, fmt.Sprintf("And %d more.", n))
	}
	return errors.New(strings.Join(out, "\n\n"))
}
