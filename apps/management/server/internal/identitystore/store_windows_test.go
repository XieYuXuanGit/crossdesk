//go:build windows

package identitystore

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/XieYuXuanGit/crossdesk/apps/management/server/internal/tpmidentity"
	"golang.org/x/sys/windows"
)

// This deliberately opt-in integration test runs as SYSTEM on a disposable
// Windows host. It refuses to overwrite an existing enrolled identity.
func TestSystemIdentityStorage(t *testing.T) {
	if os.Getenv("CROSS_SYSTEM_STORE_TEST") != "1" {
		t.Skip("explicit disposable SYSTEM test required")
	}
	if err := tpmidentity.RequireSystem(); err != nil {
		t.Fatal(err)
	}
	unlock, err := Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	exists, err := Exists()
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("refusing to replace an existing device identity")
	}
	dir, err := Directory()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "identity.json")
	defer os.Remove(path)
	if release, err := Lock(); err == nil {
		release()
		t.Fatal("concurrent identity process accepted")
	} else if err.Error() != "IDENTITY_BUSY_RETRY" {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{[]byte(`{"test":"first"}`), []byte(`{"test":"replacement"}`)} {
		if err := Save(payload); err != nil {
			t.Fatal(err)
		}
		data, err := Read()
		if err != nil || !bytes.Equal(data, payload) {
			t.Fatalf("round trip failed: %v", err)
		}
	}
	if err := Save(make([]byte, 256*1024+1)); err == nil {
		t.Fatal("oversized state accepted")
	}
	if err := Remove(); err != nil {
		t.Fatal(err)
	}
	if exists, err := Exists(); err != nil || exists {
		t.Fatal("identity removal failed", err)
	}
	if err := Remove(); err != nil {
		t.Fatal("idempotent removal failed", err)
	}
	if err := Save([]byte(`{"test":"replacement"}`)); err != nil {
		t.Fatal(err)
	}
	// Simulate an accidentally relaxed ACL on our test file; it must fail closed.
	sd, err := windows.SecurityDescriptorFromString("O:SYG:SYD:P(A;;FA;;;SY)(A;;FR;;;BA)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err = Read(); err == nil || !strings.Contains(err.Error(), "IDENTITY_ACL") {
		t.Fatalf("unsafe file accepted: %v", err)
	}
	if err = Save([]byte("replacement")); err == nil {
		t.Fatal("unsafe destination silently adopted")
	}
	if err = Remove(); err == nil {
		t.Fatal("unsafe identity removed without validation")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "test-link-target")
	if err = os.WriteFile(target, []byte("not an identity"), 0600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(target)
	if err = os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err = Read(); err == nil || err.Error() != "IDENTITY_REPARSE_PATH_REJECTED" {
		t.Fatalf("reparse path accepted: %v", err)
	}
	if err = Remove(); err == nil {
		t.Fatal("reparse identity removed without validation")
	}
}
