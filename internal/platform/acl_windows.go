//go:build windows

/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package platform

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	sddlRevision1             = 1
	seFileObject              = 1
	daclSecurityInfo          = 0x00000004
	protectedDaclSecurityInfo = 0x80000000
	errInvalidFunction        = 1
	errNotSupported           = 50
)

func enforcePrivatePermissions(path string) error {
	if err := os.Chmod(path, privateFileMode); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}

	return applyOwnerOnlyDACL(path)
}

func applyOwnerOnlyDACL(path string) error {
	sidStr, err := currentUserSIDString()
	if err != nil {
		return err
	}
	sddl := fmt.Sprintf("D:P(A;;FA;;;%s)", sidStr)
	sd, err := parseSDDL(sddl)
	if err != nil {
		return err
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(sd)) }()

	dacl, err := extractDACL(sd)
	if err != nil {
		return err
	}

	return setFileDACL(path, dacl)
}

func currentUserSIDString() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", fmt.Errorf("open process token: %w", err)
	}
	defer func() { _ = tok.Close() }() //nolint:gosec // read-only token close

	user, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("query token user: %w", err)
	}
	sidStr, err := user.User.Sid.String()
	if err != nil {
		return "", fmt.Errorf("format user sid: %w", err)
	}

	return sidStr, nil
}

func parseSDDL(sddl string) (uintptr, error) {
	advapi := syscall.NewLazyDLL("advapi32.dll")
	proc := advapi.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, fmt.Errorf("encode sddl: %w", err)
	}
	var sd uintptr
	r1, _, callErr := proc.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		return 0, fmt.Errorf("convert sddl: %w", callErr)
	}

	return sd, nil
}

func extractDACL(sd uintptr) (uintptr, error) {
	advapi := syscall.NewLazyDLL("advapi32.dll")
	proc := advapi.NewProc("GetSecurityDescriptorDacl")
	var present, defaulted int32
	var dacl uintptr
	r1, _, callErr := proc.Call(
		sd,
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if r1 == 0 || present == 0 {
		if callErr != nil && !errors.Is(callErr, syscall.Errno(0)) {
			return 0, fmt.Errorf("get dacl: %w", callErr)
		}

		return 0, errors.New("security descriptor missing dacl")
	}

	return dacl, nil
}

func setFileDACL(path string, dacl uintptr) error {
	advapi := syscall.NewLazyDLL("advapi32.dll")
	proc := advapi.NewProc("SetNamedSecurityInfoW")
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode path: %w", err)
	}
	r1, _, _ := proc.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInfo|protectedDaclSecurityInfo,
		0,
		0,
		dacl,
		0,
	)
	if r1 == 0 || r1 == errInvalidFunction || r1 == errNotSupported {
		return nil
	}

	return fmt.Errorf("set file dacl: %w", syscall.Errno(r1))
}
