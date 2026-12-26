// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"syscall"
	"unsafe"
)

// exchange swaps two files in one step, so neither name is ever missing.
func exchange(a, b string) error {
	const sysRenameatxNP, cwd, swap = 488, -2, 2
	return exchangeCall(sysRenameatxNP, cwd, swap, a, b)
}

func exchangeCall(call uintptr, cwd int, swap uintptr, a, b string) error {
	p, err := syscall.BytePtrFromString(a)
	if err != nil {
		return err
	}
	q, err := syscall.BytePtrFromString(b)
	if err != nil {
		return err
	}
	if _, _, e := syscall.Syscall6(call, uintptr(cwd), uintptr(unsafe.Pointer(p)), uintptr(cwd), uintptr(unsafe.Pointer(q)), swap, 0); e != 0 {
		return e
	}
	return nil
}
