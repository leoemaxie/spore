//go:build windows

/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package platform

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

func TestWriteFilePrivateAtomicTightensNTFSDACL(t *testing.T) {
	t.Parallel()

	target := filepath.Join(t.TempDir(), ".env")
	if err := WriteFilePrivateAtomic(target, []byte("SECRET=1\n")); err != nil {
		t.Fatalf("WriteFilePrivateAtomic: %v", err)
	}

	sidStr, err := currentUserSIDString()
	if err != nil {
		t.Fatalf("currentUserSIDString: %v", err)
	}
	sddl := readFileDACLSDDL(t, target)
	if !strings.Contains(sddl, "D:P") {
		t.Fatalf("expected protected DACL (D:P), got %q", sddl)
	}
	hasUserACE := strings.Contains(sddl, sidStr) ||
		(strings.HasSuffix(sidStr, "-500") && strings.Contains(sddl, ";LA)"))
	if !hasUserACE {
		t.Fatalf("expected current user SID %s in DACL, got %q", sidStr, sddl)
	}
	if strings.Contains(sddl, ";WD)") || strings.Contains(sddl, ";AU)") {
		t.Fatalf("DACL unexpectedly grants broad access: %q", sddl)
	}
}

func readFileDACLSDDL(t *testing.T, path string) string {
	t.Helper()

	advapi := syscall.NewLazyDLL("advapi32.dll")
	getInfo := advapi.NewProc("GetNamedSecurityInfoW")
	toStr := advapi.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	var sd uintptr
	r1, _, _ := getInfo.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInfo,
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if r1 != 0 {
		t.Fatalf("GetNamedSecurityInfoW failed: %v", syscall.Errno(r1))
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(sd)) }()

	var strPtr *uint16
	r2, _, callErr := toStr.Call(
		sd,
		sddlRevision1,
		daclSecurityInfo,
		uintptr(unsafe.Pointer(&strPtr)),
		0,
	)
	if r2 == 0 {
		t.Fatalf("ConvertSecurityDescriptorToStringSecurityDescriptorW failed: %v", callErr)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(strPtr)))) }()

	return syscall.UTF16ToString((*[1 << 16]uint16)(unsafe.Pointer(strPtr))[:])
}
