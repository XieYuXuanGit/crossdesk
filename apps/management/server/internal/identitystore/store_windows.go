//go:build windows

// Package identitystore protects device identity references independently of the
// executable directory. It rejects pre-planted/reparse paths instead of adopting
// them or changing their ACL. Private TPM keys remain in the Windows provider.
package identitystore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"
)

func descriptor(directory bool) (*windows.SECURITY_DESCRIPTOR, error) {
	flags := ""
	if directory {
		flags = "OICI"
	}
	return windows.SecurityDescriptorFromString("O:SYG:SYD:P(A;" + flags + ";FA;;;SY)")
}
func validate(path string) error {
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return e
	}
	attrs, e := windows.GetFileAttributes(p)
	if e != nil {
		return e
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("IDENTITY_REPARSE_PATH_REJECTED")
	}
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	owner, _, e := sd.Owner()
	if e != nil || owner == nil || !owner.IsWellKnown(windows.WinLocalSystemSid) {
		return errors.New("IDENTITY_OWNER_REJECTED")
	}
	control, _, e := sd.Control()
	if e != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("IDENTITY_ACL_NOT_PROTECTED")
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount != 1 {
		return errors.New("IDENTITY_ACL_REJECTED")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if e = windows.GetAce(acl, 0, &ace); e != nil {
		return e
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask != windows.ACCESS_MASK(0x001f01ff) || !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).IsWellKnown(windows.WinLocalSystemSid) {
		return errors.New("IDENTITY_ACL_REJECTED")
	}
	runtime.KeepAlive(sd)
	return nil
}

// Lock serializes helper processes before they read or replace machine state.
// The lock file lives in the validated SYSTEM-only directory. An exclusive
// handle is released by Windows even if the helper crashes.
func Lock() (func(), error) {
	dir, e := Directory()
	if e != nil {
		return nil, e
	}
	path := filepath.Join(dir, ".identity.lock")
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	sd, e := descriptor(false)
	if e != nil {
		return nil, e
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, e := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &sa, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	runtime.KeepAlive(sd)
	if e == windows.ERROR_SHARING_VIOLATION {
		return nil, errors.New("IDENTITY_BUSY_RETRY")
	}
	if e != nil {
		return nil, e
	}
	if e = validate(path); e != nil {
		windows.CloseHandle(h)
		return nil, e
	}
	return func() { windows.CloseHandle(h) }, nil
}
func Directory() (string, error) {
	root, e := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if e != nil {
		return "", e
	}
	dir := filepath.Join(root, "cross-managed")
	p, e := windows.UTF16PtrFromString(dir)
	if e != nil {
		return "", e
	}
	sd, e := descriptor(true)
	if e != nil {
		return "", e
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	e = windows.CreateDirectory(p, &sa)
	runtime.KeepAlive(sd)
	if e != nil && e != windows.ERROR_ALREADY_EXISTS {
		return "", e
	}
	if e = validate(dir); e != nil {
		return "", e
	}
	return dir, nil
}
func Read() ([]byte, error) {
	dir, e := Directory()
	if e != nil {
		return nil, e
	}
	path := filepath.Join(dir, "identity.json")
	if e = validate(path); e != nil {
		return nil, e
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	data, e := io.ReadAll(io.LimitReader(f, 256*1024+1))
	if e != nil {
		return nil, e
	}
	if len(data) > 256*1024 {
		return nil, errors.New("IDENTITY_STATE_TOO_LARGE")
	}
	return data, nil
}
func Exists() (bool, error) {
	dir, e := Directory()
	if e != nil {
		return false, e
	}
	_, e = os.Lstat(filepath.Join(dir, "identity.json"))
	if os.IsNotExist(e) {
		return false, nil
	}
	return e == nil, e
}

// Remove is called under Lock after deleting this installation's owned TPM
// keys. The SYSTEM-only directory/lock stay in place to prevent pre-planting.
func Remove() error {
	dir, e := Directory()
	if e != nil {
		return e
	}
	path := filepath.Join(dir, "identity.json")
	if e = validate(path); e != nil {
		if os.IsNotExist(e) {
			return nil
		}
		return e
	}
	return os.Remove(path)
}
func Save(data []byte) error {
	if len(data) > 256*1024 {
		return errors.New("IDENTITY_STATE_TOO_LARGE")
	}
	dir, e := Directory()
	if e != nil {
		return e
	}
	random := make([]byte, 16)
	if _, e = rand.Read(random); e != nil {
		return e
	}
	temp := filepath.Join(dir, ".identity-"+hex.EncodeToString(random)+".tmp")
	p, _ := windows.UTF16PtrFromString(temp)
	sd, e := descriptor(false)
	if e != nil {
		return e
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	handle, e := windows.CreateFile(p, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	runtime.KeepAlive(sd)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(handle), temp)
	defer os.Remove(temp)
	if _, e = f.Write(data); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	destination := filepath.Join(dir, "identity.json")
	if _, e = os.Lstat(destination); e == nil {
		if e = validate(destination); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	target, _ := windows.UTF16PtrFromString(destination)
	if e = windows.MoveFileEx(p, target, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); e != nil {
		return e
	}
	return validate(destination)
}
