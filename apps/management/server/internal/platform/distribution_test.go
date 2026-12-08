package platform

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Small inert fixtures exercise packaging only; they cannot run or activate an agent.
func nativeFixture(t *testing.T, directory, role, revision string, mutate func(map[string][]byte)) {
	t.Helper()
	names := []string{"cross.exe", "slint_cpp.dll", "LICENSE.txt", "PREVIEW-ONLY.txt"}
	if role == "agent" {
		names = append(names, "cross_service.exe", "cross-agent-identity.exe", "cross_session_helper.exe", "install-agent.cmd", "start-agent-install.ps1", "install-agent.ps1", "uninstall-agent.ps1", "agent-install-common.ps1")
	}
	files := map[string][]byte{}
	entries := []map[string]any{}
	for _, name := range names {
		data := []byte("INERT TEST FILE: " + role + "/" + name)
		files[name] = data
		hash := sha256.Sum256(data)
		entries = append(entries, map[string]any{"path": name, "bytes": len(data), "sha256": hex.EncodeToString(hash[:])})
	}
	files["manifest.json"], _ = json.Marshal(map[string]any{"kind": "native-role-preview", "role": role, "remote_clients_ready": false, "source_revision": revision, "files": entries})
	if mutate != nil {
		mutate(files)
	}
	var raw bytes.Buffer
	z := zip.NewWriter(&raw)
	for name, data := range files {
		w, e := z.Create(name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = w.Write(data); e != nil {
			t.Fatal(e)
		}
	}
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(directory, role+".zip"), raw.Bytes(), 0600); e != nil {
		t.Fatal(e)
	}
}
func testNativePackages(t *testing.T) *NativePackages {
	t.Helper()
	dir := t.TempDir()
	for _, role := range []string{"controller", "agent"} {
		nativeFixture(t, dir, role, strings.Repeat("a", 40), nil)
	}
	p, e := LoadNativePackages(dir)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestNativePackageValidation(t *testing.T) {
	testNativePackages(t)
	cases := map[string]func(map[string][]byte){
		"tamper":              func(f map[string][]byte) { f["cross.exe"] = []byte("replaced") },
		"traversal":           func(f map[string][]byte) { f["../escape.exe"] = []byte("x") },
		"case collision":      func(f map[string][]byte) { f["CROSS.EXE"] = f["cross.exe"] },
		"credential":          func(f map[string][]byte) { f["enrollment.json"] = []byte("secret") },
		"configuration":       func(f map[string][]byte) { f["cross-platform.json"] = []byte("untrusted") },
		"reserved name":       func(f map[string][]byte) { f["docs/CON.txt"] = []byte("x") },
		"missing manifest":    func(f map[string][]byte) { delete(f, "manifest.json") },
		"malformed manifest":  func(f map[string][]byte) { f["manifest.json"] = []byte("{") },
		"directory collision": func(f map[string][]byte) { f["cross.exe/child"] = []byte("x") },
		"missing runtime":     func(f map[string][]byte) { delete(f, "cross.exe") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			nativeFixture(t, dir, "agent", strings.Repeat("a", 40), mutate)
			if _, e := readNativeBundle(filepath.Join(dir, "agent.zip"), "agent"); e == nil {
				t.Fatal("accepted invalid native archive")
			}
		})
	}
	dir := t.TempDir()
	nativeFixture(t, dir, "controller", strings.Repeat("a", 40), nil)
	nativeFixture(t, dir, "agent", strings.Repeat("b", 40), nil)
	if _, e := LoadNativePackages(dir); e == nil {
		t.Fatal("accepted mixed revisions")
	}
	for _, name := range []string{"a/../b", "a//b", "a/./b", "a\\b", "/a", "a.", "NUL", "aux.json", "Lpt9", "a:stream", "a/COM1.txt"} {
		if safeNativePath(name) {
			t.Errorf("accepted Windows-unsafe path %q", name)
		}
	}
}
func zipConfiguration(t *testing.T, raw []byte, name string) map[string]any {
	t.Helper()
	z, e := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if e != nil {
		t.Fatal(e)
	}
	found := false
	var config map[string]any
	for _, f := range z.File {
		r, e := f.Open()
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(r)
		r.Close()
		if e != nil {
			t.Fatal(e)
		}
		if f.Name == name {
			if found {
				t.Fatal("duplicate personalized config")
			}
			found = true
			if e = json.Unmarshal(data, &config); e != nil {
				t.Fatal(e)
			}
		}
	}
	if !found {
		t.Fatal("missing personalized config")
	}
	return config
}

func TestNativeDownloadHasSeparateWriteBudget(t *testing.T) {
	packages := testNativePackages(t)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e := serveNativeBundle(w, packages.controller, "cross-platform.json", map[string]any{"version": 1}); e != nil {
			t.Error(e)
		}
	}))
	// An already-expired normal API budget must not truncate a package stream.
	s.Config.WriteTimeout = time.Nanosecond
	s.Start()
	defer s.Close()
	client := s.Client()
	client.Timeout = 5 * time.Second
	response, e := client.Get(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	raw, e := io.ReadAll(response.Body)
	if e != nil {
		t.Fatal(e)
	}
	if response.StatusCode != 200 || zipConfiguration(t, raw, "cross-platform.json")["version"] != float64(1) {
		t.Fatal("download interrupted by normal API deadline")
	}
}
func TestNativeDownloadsBindOnlyOnActivation(t *testing.T) {
	s := fixture(t)
	s.Close()
	cfg := s.cfg
	cfg.Origin = "https://cross.example.test"
	cfg.NativePackages = testNativePackages(t)
	var e error
	s, e = New(s.DB, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	id, token := newUser(t, s, "distribution")
	code, _, raw := call(s, "GET", "/api/downloads/controller", "", nil)
	if code != 200 {
		t.Fatalf("controller download %d", code)
	}
	c := zipConfiguration(t, raw, "cross-platform.json")
	if c["platform_origin"] != cfg.Origin || c["version"] != float64(1) || len(c) != 4 {
		t.Fatal("invalid public deployment configuration")
	}
	health := mustCall(t, s, "GET", "/api/health", "", nil, 200)
	if health["native_packages_available"] != true || health["native_clients_ready"] != false {
		t.Fatal("development download incorrectly changes readiness")
	}
	device, link := newDevice(t, s, token)
	for attempt := 0; attempt < 2; attempt++ {
		r := httptest.NewRequest("GET", "/api/downloads/agent/"+link, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("unsafe download response %d %v", w.Code, w.Header())
		}
		config := zipConfiguration(t, w.Body.Bytes(), "enrollment.json")
		request := config["request"].(map[string]any)
		if config["device_id"] != device || config["generation"] != float64(1) || request["token"] != link || request["operation"] != "enroll" {
			t.Fatal("wrong device binding")
		}
	}
	var status, hash string
	if e = s.DB.QueryRow(context.Background(), `SELECT status,enrollment_hash FROM platform_devices WHERE id=$1`, device).Scan(&status, &hash); e != nil {
		t.Fatal(e)
	}
	if status != "pending" || hash != digest(link) {
		t.Fatal("download consumed or activated binding")
	}
	_, otherLink := newDevice(t, s, token)
	_, _, otherRaw := call(s, "GET", "/api/downloads/agent/"+otherLink, "", nil)
	other := zipConfiguration(t, otherRaw, "enrollment.json")
	if other["device_id"] == device || other["request"].(map[string]any)["token"] == link {
		t.Fatal("per-device credential leaked")
	}
	mustCall(t, s, "GET", "/api/downloads/agent/invalid", "", nil, 404)
	mustCall(t, s, "POST", "/api/devices/"+device+"/disable", token, map[string]any{}, 200)
	mustCall(t, s, "GET", "/api/downloads/agent/"+link, "", nil, 404)
	if _, e = s.DB.Exec(context.Background(), `UPDATE platform_users SET role='admin' WHERE id=$1`, id); e != nil {
		t.Fatal(e)
	}
	reissue := mustCall(t, s, "POST", "/api/devices/"+device+"/reissue", token, map[string]any{}, 200)
	mustCall(t, s, "GET", "/api/downloads/agent/"+link, "", nil, 404)
	parts := strings.Split(reissue["download_url"].(string), "/")
	newLink := parts[len(parts)-1]
	_, _, raw = call(s, "GET", "/api/downloads/agent/"+newLink, "", nil)
	if zipConfiguration(t, raw, "enrollment.json")["generation"] != float64(3) {
		t.Fatal("reissue retained stale generation")
	}
	// Activation transaction removes the token. Downloads cannot resurrect it.
	if _, e = s.DB.Exec(context.Background(), `UPDATE platform_devices SET enrollment_hash=NULL WHERE id=$1`, device); e != nil {
		t.Fatal(e)
	}
	mustCall(t, s, "GET", "/api/downloads/agent/"+newLink, "", nil, 404)
	cfg.Origin = "http://127.0.0.1:8080"
	if bad, e := New(s.DB, cfg); e == nil {
		bad.Close()
		t.Fatal("distributed insecure platform origin")
	}
}
