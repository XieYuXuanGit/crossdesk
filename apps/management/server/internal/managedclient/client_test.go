package managedclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/google/go-attestation/attest"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testIdentity struct {
	created, signed, activated, destroyed int
	unavailable                           bool
}

func (i *testIdentity) Create() (*Evidence, error) {
	i.created++
	if i.unavailable {
		return nil, errors.New("TPM_UNAVAILABLE")
	}
	return &Evidence{KeyName: "test-only-key", AKBlob: []byte("test-only-reference")}, nil
}
func (i *testIdentity) Destroy(*Evidence) error { i.destroyed++; return nil }
func (i *testIdentity) Activate([]byte, attest.EncryptedCredential) ([]byte, error) {
	i.activated++
	return []byte("test-proof"), nil
}
func (i *testIdentity) Sign(string, []byte) ([]byte, error) {
	i.signed++
	return []byte("test-signature"), nil
}
func fixture(t *testing.T, handler http.HandlerFunc) (*Client, Config, ed25519.PrivateKey) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	cfg := Config{Version: 1, Origin: server.URL, PlatformKey: base64.RawURLEncoding.EncodeToString(pub), TLSCAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))}
	client, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(client.Close)
	return client, cfg, key
}
func encode(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func TestEnrollmentPersistsBeforeActivationAndRetainsStateOnLostResponse(t *testing.T) {
	saved := false
	client, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/enroll/start":
			encode(w, map[string]any{"challenge_id": "challenge", "device_id": "device", "generation": 3, "encrypted_credential": attest.EncryptedCredential{}})
		case "/api/agent/enroll/finish":
			if !saved {
				t.Error("final activation preceded durable state")
			}
			w.WriteHeader(503)
			encode(w, map[string]string{"error": "NETWORK_INTERRUPTED"})
		default:
			t.Error("unexpected route")
		}
	})
	identity := &testIdentity{}
	state, e := client.Enroll(context.Background(), identity, base64.RawURLEncoding.EncodeToString(make([]byte, 32)), nil, func(state State) error {
		saved = true
		if state.DeviceID != "device" || state.Generation != 3 {
			t.Error("bad pending state")
		}
		return nil
	})
	if e == nil || state == nil || state.KeyName != "test-only-key" || identity.destroyed != 0 || identity.activated != 1 {
		t.Fatal("lost response must retain recovery identity", e)
	}
}
func TestNoTPMAndStorageFailureNeverActivate(t *testing.T) {
	requests := 0
	finish := 0
	client, _, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path == "/api/agent/enroll/finish" {
			finish++
		}
		encode(w, map[string]any{"challenge_id": "challenge", "device_id": "device", "generation": 1})
	})
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	absent := &testIdentity{unavailable: true}
	if _, e := client.Enroll(context.Background(), absent, token, nil, func(State) error { return nil }); e == nil || e.Error() != "TPM_UNAVAILABLE" {
		t.Fatal(e)
	}
	if requests != 0 {
		t.Fatal("missing TPM contacted enrollment API")
	}
	identity := &testIdentity{}
	if _, e := client.Enroll(context.Background(), identity, token, nil, func(State) error { return errors.New("disk failure") }); e == nil {
		t.Fatal("storage failure accepted")
	}
	if finish != 0 || identity.activated != 0 || identity.destroyed != 1 {
		t.Fatal("storage failure activated or leaked identity")
	}
}
func TestLoginChecksChallengeAndSignedPermitBindings(t *testing.T) {
	var cfg Config
	var signing ed25519.PrivateKey
	badChallenge := false
	badPermit := false
	peer := strings.Repeat("ab", 32)
	client, config, key := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/login/start" {
			id := "device"
			if badChallenge {
				id = "other-device"
			}
			transcript, _ := json.Marshal([]any{"cross.managed.agent-login.v1", id, 2, peer, strings.Repeat("x", 43)})
			encode(w, map[string]any{"challenge_id": "challenge", "message": transcript})
			return
		}
		claims := Claims{Version: 1, Audience: "cross-private-signal", Role: "agent", DeviceID: "device", Generation: 2, PeerKey: peer, SignalID: "123456789", OwnerID: "owner", JTI: "single-use", Expires: time.Now().Add(time.Minute).Unix()}
		if badPermit {
			claims.PeerKey = strings.Repeat("cd", 32)
		}
		b, _ := json.Marshal(claims)
		encode(w, Permit{base64.RawURLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(ed25519.Sign(signing, b))})
	})
	cfg = config
	signing = key
	state := State{Version: 1, DeviceID: "device", Generation: 2, KeyName: "test-only-key", Origin: cfg.Origin, PlatformKey: cfg.PlatformKey}
	identity := &testIdentity{}
	if _, e := client.Login(context.Background(), identity, state, peer); e != nil {
		t.Fatal(e)
	}
	badChallenge = true
	if _, e := client.Login(context.Background(), identity, state, peer); e == nil {
		t.Fatal("wrong-device challenge accepted")
	}
	if identity.signed != 1 {
		t.Fatal("TPM signed an unbound challenge")
	}
	badChallenge = false
	badPermit = true
	if _, e := client.Login(context.Background(), identity, state, peer); e == nil {
		t.Fatal("wrong-peer permit accepted")
	}
	state.Origin = "https://another.example"
	if _, e := client.Login(context.Background(), identity, state, peer); e == nil {
		t.Fatal("identity silently moved to another platform")
	}
}
func TestTLSRedirectAndUntrustedResponseRejected(t *testing.T) {
	hit := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit++ }))
	defer target.Close()
	client, cfg, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	})
	var out any
	if e := client.post(context.Background(), "/api/agent/enroll/start", map[string]string{"token": "private"}, &out); e == nil {
		t.Fatal("redirect accepted")
	}
	if hit != 0 {
		t.Fatal("enrollment token followed redirect")
	}
	cfg.TLSCAPEM = ""
	untrusted, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer untrusted.Close()
	if e = untrusted.post(context.Background(), "/api/agent/enroll/start", map[string]string{}, &out); e == nil {
		t.Fatal("untrusted TLS accepted")
	}
	cfg.Origin = "http://127.0.0.1:8080"
	if _, e = New(cfg); e == nil {
		t.Fatal("plaintext deployment accepted")
	}
}
func TestPlatformPermitSignatureExpiryAndAudience(t *testing.T) {
	client, _, key := fixture(t, func(http.ResponseWriter, *http.Request) {})
	claims := Claims{Version: 1, Audience: "cross-private-signal", JTI: "id", Expires: time.Now().Add(time.Minute).Unix()}
	b, _ := json.Marshal(claims)
	permit := Permit{base64.RawURLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, b))}
	if _, e := client.VerifyPermit(permit); e != nil {
		t.Fatal(e)
	}
	permit.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if _, e := client.VerifyPermit(permit); e == nil {
		t.Fatal("forged signature")
	}
	claims.Expires = time.Now().Add(-time.Second).Unix()
	b, _ = json.Marshal(claims)
	permit = Permit{base64.RawURLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, b))}
	if _, e := client.VerifyPermit(permit); e == nil {
		t.Fatal("expired permit")
	}
}

func TestResumePendingEnrollmentReusesKeyAndClearsPendingState(t *testing.T) {
	client, cfg, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/login/start":
			w.WriteHeader(401)
			encode(w, map[string]string{"error": "UNAUTHORIZED"})
		case "/api/agent/enroll/start":
			encode(w, map[string]any{"challenge_id": "retry", "device_id": "device", "generation": 4, "encrypted_credential": attest.EncryptedCredential{}})
		case "/api/agent/enroll/finish":
			encode(w, map[string]any{"device_id": "device", "generation": 4, "status": "active"})
		default:
			t.Error("unexpected endpoint")
		}
	})
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	evidence := &Evidence{KeyName: "test-existing-key", AKBlob: []byte("reference")}
	previous := State{Version: 1, DeviceID: "device", Generation: 4, KeyName: evidence.KeyName, AKBlob: evidence.AKBlob, Origin: cfg.Origin, PlatformKey: cfg.PlatformKey, PendingEvidence: evidence, EnrollmentHash: tokenHash(token)}
	identity := &testIdentity{}
	saves := 0
	result, e := client.ResumeEnrollment(context.Background(), identity, previous, token, nil, func(state State) error { saves++; return nil })
	if e != nil {
		t.Fatal(e)
	}
	if result.PendingEvidence != nil || result.EnrollmentHash != "" || identity.created != 0 || identity.destroyed != 0 || identity.activated != 1 || saves != 2 {
		t.Fatal("pending enrollment did not reuse and commit its original identity")
	}
	if _, e = client.ResumeEnrollment(context.Background(), identity, previous, token+"different", nil, func(State) error { return nil }); e == nil {
		t.Fatal("resumed under a different link")
	}
}
func TestResumeRejectsChangedGenerationWithoutDestroyingIdentity(t *testing.T) {
	client, cfg, _ := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/login/start" {
			w.WriteHeader(401)
			encode(w, map[string]string{"error": "UNAUTHORIZED"})
			return
		}
		encode(w, map[string]any{"challenge_id": "new", "device_id": "device", "generation": 2})
	})
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	evidence := &Evidence{KeyName: "test-existing"}
	previous := State{Version: 1, DeviceID: "device", Generation: 1, KeyName: evidence.KeyName, Origin: cfg.Origin, PlatformKey: cfg.PlatformKey, PendingEvidence: evidence, EnrollmentHash: tokenHash(token)}
	identity := &testIdentity{}
	if _, e := client.ResumeEnrollment(context.Background(), identity, previous, token, nil, func(State) error { t.Error("changed generation saved"); return nil }); e == nil {
		t.Fatal("generation mismatch accepted")
	}
	if identity.destroyed != 0 || identity.activated != 0 {
		t.Fatal("resume destroyed or activated mismatched identity")
	}
}
