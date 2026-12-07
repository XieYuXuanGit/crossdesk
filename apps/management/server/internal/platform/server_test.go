package platform

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixture(t *testing.T) *Server {
	t.Helper()
	dsn := os.Getenv("CROSS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set CROSS_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	base, e := pgxpool.New(ctx, dsn)
	if e != nil {
		t.Fatal("test database config invalid")
	}
	t.Cleanup(base.Close)
	schema := "test_" + strings.ReplaceAll(randomToken(), "-", "_")
	if _, e = base.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { base.Exec(ctx, "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE") })
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid test config")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = pgx.Identifier{schema}.Sanitize()
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(db.Close)
	if e = Migrate(ctx, db); e != nil {
		t.Fatal(e)
	}
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	s, e := New(db, Config{Origin: "http://127.0.0.1:8080", SigningKey: key})
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func call(s *Server, method, path, token string, body any) (int, map[string]any, []byte) {
	var b bytes.Buffer
	if body != nil {
		json.NewEncoder(&b).Encode(body)
	}
	r := httptest.NewRequest(method, path, &b)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	out := map[string]any{}
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Body.Bytes()
}
func mustCall(t *testing.T, s *Server, method, path, token string, body any, want int) map[string]any {
	t.Helper()
	code, out, _ := call(s, method, path, token, body)
	if code != want {
		t.Fatalf("%s %s: status %d want %d, error %v", method, path, code, want, out["error"])
	}
	return out
}
func newUser(t *testing.T, s *Server, name string) (string, string) {
	t.Helper()
	cred := map[string]string{"username": name, "password": "test-only-long-password"}
	u := mustCall(t, s, "POST", "/api/auth/register", "", cred, 201)
	login := mustCall(t, s, "POST", "/api/auth/login", "", cred, 200)
	return u["id"].(string), login["token"].(string)
}
func newDevice(t *testing.T, s *Server, token string) (string, string) {
	t.Helper()
	out := mustCall(t, s, "POST", "/api/devices", token, map[string]string{"name": "test device"}, 201)
	id := out["device"].(map[string]any)["id"].(string)
	link := out["download_url"].(string)
	parts := strings.Split(link, "/")
	return id, parts[len(parts)-1]
}
func TestOwnershipAndAdminRebind(t *testing.T) {
	s := fixture(t)
	_, a := newUser(t, s, "alice")
	_, b := newUser(t, s, "bravo")
	adminID, admin := newUser(t, s, "admin")
	if me := mustCall(t, s, "GET", "/api/me", a, nil, 200); me["role"] != "user" {
		t.Fatal("first registrant must not be admin")
	}
	id, link := newDevice(t, s, a)
	code, _, raw := call(s, "GET", "/api/devices", b, nil)
	if code != 200 || strings.TrimSpace(string(raw)) != "[]" {
		t.Fatal("cross-account device disclosure")
	}
	mustCall(t, s, "POST", "/api/devices/"+id+"/disable", b, map[string]any{}, 404)
	mustCall(t, s, "POST", "/api/devices/"+id+"/reissue", a, map[string]any{}, 403)
	mustCall(t, s, "POST", "/api/devices/"+id+"/rebind-request", b, map[string]string{"reason": "not my device"}, 404)
	mustCall(t, s, "POST", "/api/devices/"+id+"/rebind-request", a, map[string]string{"reason": "reinstall"}, 201)
	mustCall(t, s, "POST", "/api/devices/"+id+"/rebind-request", a, map[string]string{"reason": "duplicate"}, 409)
	if _, e := s.DB.Exec(context.Background(), `UPDATE platform_users SET role='admin' WHERE id=$1`, adminID); e != nil {
		t.Fatal(e)
	}
	out := mustCall(t, s, "POST", "/api/devices/"+id+"/reissue", admin, map[string]any{}, 200)
	if strings.HasSuffix(out["download_url"].(string), link) {
		t.Fatal("link must rotate")
	}
	mustCall(t, s, "GET", "/api/downloads/agent/"+link, "", nil, 404)
	var status string
	var generation int
	s.DB.QueryRow(context.Background(), `SELECT status,generation FROM platform_devices WHERE id=$1`, id).Scan(&status, &generation)
	if status != "pending" || generation != 2 {
		t.Fatal("reissue did not invalidate generation")
	}
	var requestStatus string
	s.DB.QueryRow(context.Background(), `SELECT status FROM platform_rebind_requests WHERE device_id=$1`, id).Scan(&requestStatus)
	if requestStatus != "approved" {
		t.Fatal("request not resolved")
	}
	_, _, raw = call(s, "GET", "/api/audit", b, nil)
	if strings.TrimSpace(string(raw)) != "[]" {
		t.Fatal("audit disclosure")
	}
	mustCall(t, s, "POST", "/api/auth/logout", a, map[string]any{}, 200)
	mustCall(t, s, "GET", "/api/me", a, nil, 401)
}
func TestTPMTrustIsMandatory(t *testing.T) {
	s := fixture(t)
	_, a := newUser(t, s, "alice")
	_, token := newDevice(t, s, a)
	out := mustCall(t, s, "POST", "/api/agent/enroll/start", "", enrollmentEvidence{Token: token}, 503)
	if out["error"] != "TPM_TRUST_NOT_CONFIGURED" {
		t.Fatal(out)
	}
	s.cfg.EKRoots = x509.NewCertPool()
	mustCall(t, s, "POST", "/api/agent/enroll/start", "", enrollmentEvidence{Token: token, EKCertificate: []byte("fake")}, 400)
}

// Direct challenge insertion below isolates database concurrency from hardware
// attestation. It is TEST ONLY and does not prove real TPM enrollment works.
func insertChallenge(t *testing.T, s *Server, id, token, secret string, key []byte) string {
	t.Helper()
	c := randomToken()
	_, e := s.DB.Exec(context.Background(), `INSERT INTO platform_challenges(id,device_id,kind,generation,enrollment_hash,secret_hash,public_key,ek_fingerprint,expires_at) VALUES($1,$2,'enroll',1,$3,$4,$5,'test-only-ek',now()+interval '1 minute')`, c, id, digest(token), digest(secret), key)
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func TestActivationSingleWinnerAndReplay(t *testing.T) {
	s := fixture(t)
	_, a := newUser(t, s, "alice")
	id, token := newDevice(t, s, a)
	c1 := insertChallenge(t, s, id, token, "first", []byte("key1"))
	c2 := insertChallenge(t, s, id, token, "second", []byte("key2"))
	codes := make(chan int, 2)
	var wg sync.WaitGroup
	for _, c := range []struct{ id, secret string }{{c1, "first"}, {c2, "second"}} {
		wg.Add(1)
		go func(id, secret string) {
			defer wg.Done()
			code, _, _ := call(s, "POST", "/api/agent/enroll/finish", "", map[string]any{"challenge_id": id, "secret": []byte(secret)})
			codes <- code
		}(c.id, c.secret)
	}
	wg.Wait()
	close(codes)
	winners, conflicts := 0, 0
	for code := range codes {
		if code == 200 {
			winners++
		} else if code == 409 {
			conflicts++
		} else {
			t.Errorf("unexpected status %d", code)
		}
	}
	if winners != 1 || conflicts != 1 {
		t.Fatal("activation was not exclusive")
	}
	mustCall(t, s, "POST", "/api/agent/enroll/finish", "", map[string]any{"challenge_id": c1, "secret": []byte("first")}, 401)
	mustCall(t, s, "GET", "/api/downloads/agent/"+token, "", nil, 404)
}
func TestInvalidProofConsumedAndGenerationRevoked(t *testing.T) {
	s := fixture(t)
	uid, a := newUser(t, s, "alice")
	id, token := newDevice(t, s, a)
	c := insertChallenge(t, s, id, token, "correct", []byte("key"))
	mustCall(t, s, "POST", "/api/agent/enroll/finish", "", map[string]any{"challenge_id": c, "secret": []byte("wrong")}, 401)
	mustCall(t, s, "POST", "/api/agent/enroll/finish", "", map[string]any{"challenge_id": c, "secret": []byte("correct")}, 401)
	c = insertChallenge(t, s, id, token, "correct", []byte("key"))
	s.DB.Exec(context.Background(), `UPDATE platform_users SET role='admin' WHERE id=$1`, uid)
	mustCall(t, s, "POST", "/api/devices/"+id+"/reissue", a, map[string]any{}, 200)
	mustCall(t, s, "POST", "/api/agent/enroll/finish", "", map[string]any{"challenge_id": c, "secret": []byte("correct")}, 401)
}
func TestAgentLoginBoundProofAndGrant(t *testing.T) {
	s := fixture(t)
	_, a := newUser(t, s, "alice")
	id, token := newDevice(t, s, a)
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	c := insertChallenge(t, s, id, token, "secret", spki)
	mustCall(t, s, "POST", "/api/agent/enroll/finish", "", map[string]any{"challenge_id": c, "secret": []byte("secret")}, 200)
	start := mustCall(t, s, "POST", "/api/agent/login/start", "", map[string]string{"device_id": id, "peer_key": strings.Repeat("ab", 32)}, 200)
	message, e := base64.StdEncoding.DecodeString(start["message"].(string))
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(message)
	signature, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if e != nil {
		t.Fatal(e)
	}
	finish := map[string]any{"challenge_id": start["challenge_id"], "signature": signature}
	grant := mustCall(t, s, "POST", "/api/agent/login/finish", "", finish, 200)
	payload, _ := base64.RawURLEncoding.DecodeString(grant["payload"].(string))
	sig, _ := base64.RawURLEncoding.DecodeString(grant["signature"].(string))
	if !ed25519.Verify(s.cfg.SigningKey.Public().(ed25519.PublicKey), payload, sig) {
		t.Fatal("invalid grant signature")
	}
	var claims map[string]any
	json.Unmarshal(payload, &claims)
	if claims["role"] != "agent" || claims["device_id"] != id || claims["peer_key"] != strings.Repeat("ab", 32) {
		t.Fatal("grant missing binding")
	}
	mustCall(t, s, "POST", "/api/agent/login/finish", "", finish, 401)
	start = mustCall(t, s, "POST", "/api/agent/login/start", "", map[string]string{"device_id": id, "peer_key": strings.Repeat("ab", 32)}, 200)
	mustCall(t, s, "POST", "/api/agent/login/finish", "", map[string]any{"challenge_id": start["challenge_id"], "signature": signature}, 401)
	mustCall(t, s, "POST", "/api/devices/"+id+"/disable", a, map[string]any{}, 200)
	mustCall(t, s, "POST", "/api/agent/login/start", "", map[string]string{"device_id": id, "peer_key": strings.Repeat("ab", 32)}, 401)
}
func TestCookieCSRFAndExpiredSession(t *testing.T) {
	s := fixture(t)
	_, a := newUser(t, s, "alice")
	for _, origin := range []string{"", "https://attacker.invalid"} {
		r := httptest.NewRequest("POST", "/api/devices", strings.NewReader(`{"name":"injected"}`))
		r.AddCookie(&http.Cookie{Name: "cross_session", Value: a})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("origin %q accepted", origin)
		}
	}
	s.DB.Exec(context.Background(), `UPDATE platform_sessions SET expires_at=$1`, time.Now().Add(-time.Minute))
	mustCall(t, s, "GET", "/api/me", a, nil, 401)
}
func TestInvalidOriginAndSigningKey(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	for _, origin := range []string{"http://192.168.1.1", "http://example.com", "https://example.com/path", "https://user:pass@example.com"} {
		if _, e := New(nil, Config{Origin: origin, SigningKey: key}); e == nil {
			t.Fatal("unsafe origin accepted", origin)
		}
	}
	if _, e := New(nil, Config{Origin: "https://example.com"}); e == nil {
		t.Fatal("missing signing key accepted")
	}
}
func TestSignatureCannotBeReusedForDifferentTranscript(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	h := sha256.Sum256([]byte("original"))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if !verifySignature(spki, []byte("original"), sig) || verifySignature(spki, []byte("other"), sig) {
		t.Fatal("signature binding failed")
	}
}
func TestLimiterBounds(t *testing.T) {
	l := limiter{}
	for i := 0; i < 20; i++ {
		if !l.allow("one", "/api/auth/login") {
			t.Fatal(i)
		}
	}
	if l.allow("one", "/api/auth/register") {
		t.Fatal("authentication rate limit bypassed")
	}
	if !l.allow("two", "/api/auth/login") {
		t.Fatal("unrelated IP blocked")
	}

}
