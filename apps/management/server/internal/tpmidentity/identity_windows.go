//go:build windows

// Package tpmidentity is the SYSTEM-only native TPM adapter. It never exports a
// private key or falls back to the software key storage provider. Its Windows
// runtime behavior requires hardware validation before integration/distribution.
package tpmidentity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/google/go-attestation/attest"
	"golang.org/x/sys/windows"
	"runtime"
	"strings"
	"unsafe"
)

var dll = windows.NewLazySystemDLL("ncrypt.dll")
var openProvider = dll.NewProc("NCryptOpenStorageProvider")
var createKey = dll.NewProc("NCryptCreatePersistedKey")
var openKey = dll.NewProc("NCryptOpenKey")
var setProperty = dll.NewProc("NCryptSetProperty")
var finalizeKey = dll.NewProc("NCryptFinalizeKey")
var freeObject = dll.NewProc("NCryptFreeObject")
var deleteKey = dll.NewProc("NCryptDeleteKey")
var signHash = dll.NewProc("NCryptSignHash")

const machineKey = 0x20

type Evidence struct {
	KeyName       string                         `json:"key_name"`
	AKBlob        []byte                         `json:"ak_blob"`
	EKCertificate []byte                         `json:"ek_certificate"`
	AK            attest.AttestationParameters   `json:"ak"`
	Key           attest.CertificationParameters `json:"key"`
}

func RequireSystem() error {
	var token windows.Token
	if e := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); e != nil {
		return e
	}
	defer token.Close()
	u, e := token.GetTokenUser()
	if e != nil {
		return e
	}
	if !u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return errors.New("TPM_IDENTITY_REQUIRES_LOCAL_SYSTEM_SERVICE")
	}
	return nil
}
func status(code uintptr, operation string) error {
	if code != 0 {
		return fmt.Errorf("%s failed: 0x%08x", operation, uint32(code))
	}
	return nil
}
func text(s string) *uint16 {
	p, e := windows.UTF16PtrFromString(s)
	if e != nil {
		panic(e)
	}
	return p
}
func provider() (uintptr, error) {
	var h uintptr
	code, _, _ := openProvider.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(text("Microsoft Platform Crypto Provider"))), 0)
	return h, status(code, "open TPM provider")
}
func uintProperty(h uintptr, name string, value uint32) error {
	code, _, _ := setProperty.Call(h, uintptr(unsafe.Pointer(text(name))), uintptr(unsafe.Pointer(&value)), 4, 0)
	return status(code, "set "+name)
}
func validName(name string) bool {
	if !strings.HasPrefix(name, "cross-device-") {
		return false
	}
	b, e := hex.DecodeString(strings.TrimPrefix(name, "cross-device-"))
	return e == nil && len(b) == 32
}
func Create() (*Evidence, error) {
	if e := RequireSystem(); e != nil {
		return nil, e
	}
	t, e := attest.OpenTPM(nil)
	if e != nil {
		return nil, errors.New("TPM_UNAVAILABLE")
	}
	defer t.Close()
	eks, e := t.EKs()
	if e != nil {
		return nil, e
	}
	var ekDER []byte
	for _, ek := range eks {
		if ek.Certificate != nil {
			ekDER = ek.Certificate.Raw
			break
		}
	}
	if len(ekDER) == 0 {
		return nil, errors.New("EK_CERTIFICATE_MISSING")
	}
	suffix := make([]byte, 32)
	if _, e = rand.Read(suffix); e != nil {
		return nil, e
	}
	name := "cross-device-" + hex.EncodeToString(suffix)
	keepPair := false
	defer func() {
		if !keepPair {
			_ = DeleteOwned(name)
		}
	}()
	ak, e := t.NewAK(&attest.AKConfig{Name: "cross-ak-" + hex.EncodeToString(suffix), Algorithm: attest.RSA})
	if e != nil {
		return nil, e
	}
	defer ak.Close(t)
	p, e := provider()
	if e != nil {
		return nil, e
	}
	defer freeObject.Call(p)
	var h uintptr
	code, _, _ := createKey.Call(p, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(text("RSA"))), uintptr(unsafe.Pointer(text(name))), 0, machineKey)
	if e = status(code, "create TPM key"); e != nil {
		return nil, e
	}
	success := false
	defer func() {
		if success {
			freeObject.Call(h)
		} else {
			deleteKey.Call(h, 0)
		}
	}()
	if e = uintProperty(h, "Length", 2048); e != nil {
		return nil, e
	}
	if e = uintProperty(h, "Export Policy", 0); e != nil {
		return nil, e
	}
	if e = uintProperty(h, "Key Usage", 2); e != nil {
		return nil, e
	} // signing only
	code, _, _ = finalizeKey.Call(h, 0)
	if e = status(code, "finalize TPM key"); e != nil {
		return nil, e
	}
	// Persist a protected SYSTEM-only DACL before exposing the key reference.
	sd, e := windows.SecurityDescriptorFromString("O:SYG:SYD:P(A;;GA;;;SY)")
	if e != nil {
		return nil, e
	}
	code, _, _ = setProperty.Call(h, uintptr(unsafe.Pointer(text("Security Descr"))), uintptr(unsafe.Pointer(sd)), uintptr(sd.Length()), 0x80000004)
	runtime.KeepAlive(sd)
	if e = status(code, "protect TPM key ACL"); e != nil {
		return nil, e
	}
	certification, e := ak.Certify(t, h)
	if e != nil {
		return nil, e
	}
	blob, e := ak.Marshal()
	if e != nil {
		return nil, e
	}
	success = true
	keepPair = true
	return &Evidence{KeyName: name, AKBlob: blob, EKCertificate: ekDER, AK: ak.AttestationParameters(), Key: *certification}, nil
}
func Activate(blob []byte, credential attest.EncryptedCredential) ([]byte, error) {
	if e := RequireSystem(); e != nil {
		return nil, e
	}
	t, e := attest.OpenTPM(nil)
	if e != nil {
		return nil, e
	}
	defer t.Close()
	ak, e := t.LoadAK(blob)
	if e != nil {
		return nil, e
	}
	defer ak.Close(t)
	return ak.ActivateCredential(t, credential)
}
func Sign(name string, message []byte) ([]byte, error) {
	if e := RequireSystem(); e != nil {
		return nil, e
	}
	if !validName(name) {
		return nil, errors.New("INVALID_KEY_NAME")
	}
	if len(message) > 16384 {
		return nil, errors.New("MESSAGE_TOO_LARGE")
	}
	p, e := provider()
	if e != nil {
		return nil, e
	}
	defer freeObject.Call(p)
	var h uintptr
	code, _, _ := openKey.Call(p, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(text(name))), 0, machineKey)
	if e = status(code, "open TPM key"); e != nil {
		return nil, e
	}
	defer freeObject.Call(h)
	hash := sha256.Sum256(message)
	padding := struct{ Algorithm *uint16 }{text("SHA256")}
	var size uint32
	code, _, _ = signHash.Call(h, uintptr(unsafe.Pointer(&padding)), uintptr(unsafe.Pointer(&hash[0])), uintptr(len(hash)), 0, 0, uintptr(unsafe.Pointer(&size)), 2)
	if e = status(code, "size signature"); e != nil {
		return nil, e
	}
	if size == 0 || size > 8192 {
		return nil, errors.New("INVALID_SIGNATURE_SIZE")
	}
	signature := make([]byte, size)
	code, _, _ = signHash.Call(h, uintptr(unsafe.Pointer(&padding)), uintptr(unsafe.Pointer(&hash[0])), uintptr(len(hash)), uintptr(unsafe.Pointer(&signature[0])), uintptr(size), uintptr(unsafe.Pointer(&size)), 2)
	runtime.KeepAlive(padding)
	if e = status(code, "sign TPM challenge"); e != nil {
		return nil, e
	}
	return signature[:size], nil
}

// DeleteOwned removes only the cross key pair named by a validated generated
// reference. It never clears the TPM or touches other applications' keys.
func DeleteOwned(name string) error {
	if e := RequireSystem(); e != nil {
		return e
	}
	if !validName(name) {
		return errors.New("INVALID_KEY_NAME")
	}
	p, e := provider()
	if e != nil {
		return e
	}
	defer freeObject.Call(p)
	var first error
	for _, key := range []struct {
		name  string
		flags uintptr
	}{{name, machineKey}, {"cross-ak-" + strings.TrimPrefix(name, "cross-device-"), 0}} {
		var h uintptr
		code, _, _ := openKey.Call(p, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(text(key.name))), 0, key.flags)
		// NTE_BAD_KEYSET / NTE_NOT_FOUND: idempotent cleanup of an absent owned key.
		if uint32(code) == 0x80090016 || uint32(code) == 0x80090011 {
			continue
		}
		if code != 0 {
			if first == nil {
				first = status(code, "open owned TPM key")
			}
			continue
		}
		code, _, _ = deleteKey.Call(h, 0)
		if code != 0 {
			freeObject.Call(h)
			if first == nil {
				first = status(code, "delete owned TPM key")
			}
		}
	}
	return first
}
