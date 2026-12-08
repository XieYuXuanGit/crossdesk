package platform

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type nativeManifest struct {
	Kind     string `json:"kind"`
	Role     string `json:"role"`
	Ready    bool   `json:"remote_clients_ready"`
	Revision string `json:"source_revision"`
	Files    []struct {
		Path   string `json:"path"`
		Bytes  int64  `json:"bytes"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}
type nativeBundle struct {
	archive  *zip.Reader
	manifest nativeManifest
}

// NativePackages contains immutable, bounded, hash-verified development ZIPs.
// Supplying them makes development downloads available, never marks real TPM
// or remote-control acceptance complete.
type NativePackages struct{ controller, agent nativeBundle }

var nativePath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,240}$`)
var nativeRevision = regexp.MustCompile(`^[a-f0-9]{40}$`)
var reservedWindowsName = regexp.MustCompile(`(?i)^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)`)

func safeNativePath(name string) bool {
	if !nativePath.MatchString(name) || path.Clean(name) != name {
		return false
	}
	for _, component := range strings.Split(name, "/") {
		if component == "" || strings.HasSuffix(component, ".") || reservedWindowsName.MatchString(component) {
			return false
		}
	}
	return true
}
func readNativeBundle(filename, role string) (nativeBundle, error) {
	var result nativeBundle
	f, e := os.Open(filename)
	if e != nil {
		return result, e
	}
	defer f.Close()
	data, e := io.ReadAll(io.LimitReader(f, 128*1024*1024+1))
	if e != nil || len(data) > 128*1024*1024 {
		return result, errors.New("native package exceeds size limit")
	}
	result.archive, e = zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return result, e
	}
	if len(result.archive.File) > 513 {
		return result, errors.New("too many native package files")
	}
	files := map[string]*zip.File{}
	lower := map[string]bool{}
	for _, f := range result.archive.File {
		name := strings.ToLower(f.Name)
		if !safeNativePath(f.Name) || lower[name] || !f.Mode().IsRegular() || f.UncompressedSize64 > 128*1024*1024 ||
			name == "cross-platform.json" || name == "enrollment.json" {
			return result, errors.New("unsafe native package entry")
		}
		lower[name] = true
		files[f.Name] = f
	}
	for name := range lower {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if lower[parent] {
				return result, errors.New("native file/directory collision")
			}
		}
	}
	manifest := files["manifest.json"]
	if manifest == nil || manifest.UncompressedSize64 > 1024*1024 {
		return result, errors.New("native manifest missing or too large")
	}
	r, e := manifest.Open()
	if e != nil {
		return result, e
	}
	raw, e := io.ReadAll(io.LimitReader(r, 1024*1024+1))
	r.Close()
	if e != nil || len(raw) > 1024*1024 || json.Unmarshal(raw, &result.manifest) != nil {
		return result, errors.New("invalid native manifest")
	}
	m := result.manifest
	if m.Kind != "native-role-preview" || m.Role != role || m.Ready || !nativeRevision.MatchString(m.Revision) || len(m.Files) != len(files)-1 {
		return result, errors.New("native package role/revision mismatch")
	}
	seen := map[string]bool{}
	var total int64
	for _, entry := range m.Files {
		file := files[entry.Path]
		if entry.Path == "manifest.json" || file == nil || seen[entry.Path] || entry.Bytes < 0 || entry.Bytes > 128*1024*1024 || uint64(entry.Bytes) != file.UncompressedSize64 {
			return result, errors.New("native manifest inventory mismatch")
		}
		total += entry.Bytes
		if total > 512*1024*1024 {
			return result, errors.New("native payload exceeds size limit")
		}
		r, e := file.Open()
		if e != nil {
			return result, e
		}
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(r, entry.Bytes+1))
		r.Close()
		if e != nil || n != entry.Bytes || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
			return result, errors.New("native payload hash mismatch")
		}
		seen[entry.Path] = true
	}
	required := []string{"cross.exe", "slint_cpp.dll", "LICENSE.txt", "PREVIEW-ONLY.txt"}
	if role == "agent" {
		required = append(required, "cross_service.exe", "cross-agent-identity.exe", "cross_session_helper.exe", "install-agent.cmd", "start-agent-install.ps1", "install-agent.ps1", "uninstall-agent.ps1", "agent-install-common.ps1")
	}
	for _, name := range required {
		if !seen[name] {
			return result, errors.New("native runtime file missing")
		}
	}
	return result, nil
}
func LoadNativePackages(directory string) (*NativePackages, error) {
	controller, e := readNativeBundle(filepath.Join(directory, "controller.zip"), "controller")
	if e != nil {
		return nil, e
	}
	agent, e := readNativeBundle(filepath.Join(directory, "agent.zip"), "agent")
	if e != nil {
		return nil, e
	}
	if controller.manifest.Revision != agent.manifest.Revision {
		return nil, errors.New("native package revisions differ")
	}
	return &NativePackages{controller, agent}, nil
}
func (s *Server) nativeConfiguration() map[string]any {
	return map[string]any{"version": 1, "platform_origin": s.cfg.Origin,
		"platform_key": base64.RawURLEncoding.EncodeToString(s.cfg.SigningKey.Public().(ed25519.PublicKey)),
		"tls_ca_pem":   s.cfg.ClientTLSCAPEM}
}
func serveNativeBundle(w http.ResponseWriter, bundle nativeBundle, configName string, config any) error {
	data, e := json.Marshal(config)
	if e != nil {
		return e
	}
	// Native bundles are tens of MB. The normal API's 30-second write budget
	// is too short on slower links; bound the entire download to ten minutes.
	if e := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute)); e != nil && !errors.Is(e, http.ErrNotSupported) {
		return e
	}
	// All archive validation happens at startup. Copy compressed immutable
	// members without per-request decompression or staging credentials on disk.
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="cross-`+bundle.manifest.Role+`-windows-x64-development.zip"`)
	z := zip.NewWriter(w)
	for _, f := range bundle.archive.File {
		if e = z.Copy(f); e != nil {
			panic(http.ErrAbortHandler)
		}
	}
	member, e := z.Create(configName)
	if e != nil {
		panic(http.ErrAbortHandler)
	}
	if _, e = member.Write(data); e != nil {
		panic(http.ErrAbortHandler)
	}
	if e = z.Close(); e != nil {
		panic(http.ErrAbortHandler)
	}
	return nil
}
