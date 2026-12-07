// Package managedclient implements the HTTPS identity protocol used by the
// Windows service. It has no software-key fallback and never follows redirects.
package managedclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/go-attestation/attest"
)

type Config struct {
	Version     int    `json:"version"`
	Origin      string `json:"platform_origin"`
	PlatformKey string `json:"platform_key"`
	TLSCAPEM    string `json:"tls_ca_pem,omitempty"`
}
type Evidence struct {
	KeyName       string                         `json:"key_name"`
	AKBlob        []byte                         `json:"ak_blob"`
	EKCertificate []byte                         `json:"ek_certificate"`
	AK            attest.AttestationParameters   `json:"ak"`
	Key           attest.CertificationParameters `json:"key"`
}
type State struct {
	Version         int       `json:"version"`
	DeviceID        string    `json:"device_id"`
	Generation      int64     `json:"generation"`
	KeyName         string    `json:"key_name"`
	AKBlob          []byte    `json:"ak_blob"`
	PendingEvidence *Evidence `json:"pending_evidence,omitempty"`
	EnrollmentHash  string    `json:"enrollment_hash,omitempty"`
	// Bind identity references to this exact deployment, even if config changes.
	Origin      string `json:"platform_origin"`
	PlatformKey string `json:"platform_key"`
}
type Identity interface {
	Create() (*Evidence, error)
	Destroy(*Evidence) error
	Activate([]byte, attest.EncryptedCredential) ([]byte, error)
	Sign(string, []byte) ([]byte, error)
}
type Permit struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}
type Claims struct {
	Version    int    `json:"version"`
	Audience   string `json:"aud"`
	Role       string `json:"role"`
	DeviceID   string `json:"device_id"`
	Generation int64  `json:"generation"`
	PeerKey    string `json:"peer_key"`
	SignalID   string `json:"signal_id"`
	OwnerID    string `json:"owner_id"`
	JTI        string `json:"jti"`
	Expires    int64  `json:"exp"`
}
type Client struct {
	cfg       Config
	publicKey ed25519.PublicKey
	http      *http.Client
}

func New(cfg Config) (*Client, error) {
	u, e := url.Parse(cfg.Origin)
	if e != nil || cfg.Version != 1 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("TRUSTED_HTTPS_ORIGIN_REQUIRED")
	}
	key, e := base64.RawURLEncoding.DecodeString(cfg.PlatformKey)
	if e != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("PLATFORM_KEY_REQUIRED")
	}
	roots, e := x509.SystemCertPool()
	if e != nil {
		roots = x509.NewCertPool()
	}
	if cfg.TLSCAPEM != "" && !roots.AppendCertsFromPEM([]byte(cfg.TLSCAPEM)) {
		return nil, errors.New("INVALID_TLS_CA")
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, MaxIdleConnsPerHost: 2, ResponseHeaderTimeout: 10 * time.Second}
	return &Client{cfg, key, &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("REDIRECT_REFUSED") }}}, nil
}
func (c *Client) Close() { c.http.CloseIdleConnections() }
func (c *Client) post(ctx context.Context, path string, in, out any) error {
	body, e := json.Marshal(in)
	if e != nil {
		return errors.New("INVALID_REQUEST")
	}
	r, e := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Origin+path, bytes.NewReader(body))
	if e != nil {
		return errors.New("INVALID_REQUEST")
	}
	r.Header.Set("Content-Type", "application/json")
	response, e := c.http.Do(r)
	if e != nil {
		return errors.New("PLATFORM_UNREACHABLE_OR_TLS_REJECTED")
	}
	defer response.Body.Close()
	data, e := io.ReadAll(io.LimitReader(response.Body, 256*1024+1))
	if e != nil || len(data) > 256*1024 {
		return errors.New("INVALID_PLATFORM_RESPONSE")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var reply struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &reply) != nil || len(reply.Error) > 80 || strings.IndexFunc(reply.Error, func(r rune) bool { return r != '_' && (r < 'A' || r > 'Z') && (r < '0' || r > '9') }) >= 0 || reply.Error == "" {
			return errors.New("PLATFORM_REQUEST_REJECTED")
		}
		return errors.New(reply.Error)
	}
	if json.Unmarshal(data, out) != nil {
		return errors.New("INVALID_PLATFORM_RESPONSE")
	}
	return nil
}

// Enroll saves the identity reference BEFORE final activation. If the last
// response is lost, Login using the saved state can prove and recover the binding.
func (c *Client) Enroll(ctx context.Context, identity Identity, token string, intermediates [][]byte, save func(State) error) (*State, error) {
	raw, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil || len(raw) != 32 {
		return nil, errors.New("INVALID_ENROLLMENT_TOKEN")
	}
	evidence, e := identity.Create()
	if e != nil {
		return nil, e
	}
	if evidence == nil {
		return nil, errors.New("INVALID_TPM_EVIDENCE")
	}
	return c.enrollEvidence(ctx, identity, evidence, token, intermediates, save, nil)
}
func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ResumeEnrollment retries a failed first activation with the same TPM key pair.
// It cannot switch devices, deployments, enrollment links, or activation generations.
func (c *Client) ResumeEnrollment(ctx context.Context, identity Identity, previous State, token string, intermediates [][]byte, save func(State) error) (*State, error) {
	if previous.Version != 1 || previous.PendingEvidence == nil || previous.EnrollmentHash != tokenHash(token) || previous.Origin != c.cfg.Origin || previous.PlatformKey != c.cfg.PlatformKey || previous.PendingEvidence.KeyName != previous.KeyName {
		return nil, errors.New("PENDING_ENROLLMENT_MISMATCH")
	}
	// A final response may have been lost after server commit. Prove the already
	// bound identity first; the generated throwaway signaling grant is never used.
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	if _, loginErr := c.Login(ctx, identity, previous, hex.EncodeToString(pub)); loginErr == nil {
		previous.PendingEvidence = nil
		previous.EnrollmentHash = ""
		if save == nil {
			return nil, errors.New("IDENTITY_STORAGE_REQUIRED")
		}
		if e = save(previous); e != nil {
			return &previous, e
		}
		return &previous, nil
	} else if loginErr.Error() != "UNAUTHORIZED" {
		return &previous, loginErr
	}
	return c.enrollEvidence(ctx, identity, previous.PendingEvidence, token, intermediates, save, &previous)
}
func (c *Client) enrollEvidence(ctx context.Context, identity Identity, evidence *Evidence, token string, intermediates [][]byte, save func(State) error, previous *State) (*State, error) {
	saved := previous != nil
	var e error
	defer func() {
		if !saved {
			_ = identity.Destroy(evidence)
		}
	}()
	var start struct {
		ChallengeID string                     `json:"challenge_id"`
		DeviceID    string                     `json:"device_id"`
		Generation  int64                      `json:"generation"`
		Credential  attest.EncryptedCredential `json:"encrypted_credential"`
	}
	in := map[string]any{"token": token, "ek_certificate": evidence.EKCertificate, "intermediates": intermediates, "ak": evidence.AK, "key": evidence.Key}
	if e = c.post(ctx, "/api/agent/enroll/start", in, &start); e != nil {
		return nil, e
	}
	if start.ChallengeID == "" || start.DeviceID == "" || start.Generation < 1 {
		return nil, errors.New("INVALID_ENROLLMENT_RESPONSE")
	}
	if previous != nil && (start.DeviceID != previous.DeviceID || start.Generation != previous.Generation) {
		return previous, errors.New("ENROLLMENT_GENERATION_MISMATCH")
	}
	state := &State{Version: 1, DeviceID: start.DeviceID, Generation: start.Generation, KeyName: evidence.KeyName, AKBlob: evidence.AKBlob, PendingEvidence: evidence, EnrollmentHash: tokenHash(token), Origin: c.cfg.Origin, PlatformKey: c.cfg.PlatformKey}
	if save == nil {
		return nil, errors.New("IDENTITY_STORAGE_REQUIRED")
	}
	if e = save(*state); e != nil {
		return nil, e
	}
	saved = true
	secret, e := identity.Activate(evidence.AKBlob, start.Credential)
	if e != nil {
		return state, e
	}
	var finish struct {
		DeviceID   string `json:"device_id"`
		Generation int64  `json:"generation"`
		Status     string `json:"status"`
	}
	if e = c.post(ctx, "/api/agent/enroll/finish", map[string]any{"challenge_id": start.ChallengeID, "secret": secret}, &finish); e != nil {
		return state, e
	}
	if finish.Status != "active" || finish.DeviceID != state.DeviceID || finish.Generation != state.Generation {
		return state, errors.New("INVALID_ACTIVATION_RESPONSE")
	}
	state.PendingEvidence = nil
	state.EnrollmentHash = ""
	if e = save(*state); e != nil {
		return state, e
	}
	return state, nil
}
func (c *Client) VerifyPermit(p Permit) (Claims, error) {
	var claims Claims
	b, e := base64.RawURLEncoding.DecodeString(p.Payload)
	sig, e2 := base64.RawURLEncoding.DecodeString(p.Signature)
	if e != nil || e2 != nil || len(b) > 4096 || !ed25519.Verify(c.publicKey, b, sig) || json.Unmarshal(b, &claims) != nil {
		return claims, errors.New("INVALID_PLATFORM_SIGNATURE")
	}
	if claims.Version != 1 || claims.Expires <= time.Now().Unix() || claims.Expires > time.Now().Add(2*time.Minute).Unix() || claims.JTI == "" {
		return claims, errors.New("INVALID_PLATFORM_PERMIT")
	}
	return claims, nil
}
func (c *Client) Login(ctx context.Context, identity Identity, state State, peerKey string) (*Permit, error) {
	raw, e := hex.DecodeString(peerKey)
	if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != peerKey {
		return nil, errors.New("INVALID_PEER_KEY")
	}
	if state.Version != 1 || state.DeviceID == "" || state.Generation < 1 || state.KeyName == "" || state.Origin != c.cfg.Origin || state.PlatformKey != c.cfg.PlatformKey {
		return nil, errors.New("IDENTITY_DEPLOYMENT_MISMATCH")
	}
	var challenge struct {
		ID      string `json:"challenge_id"`
		Message []byte `json:"message"`
	}
	if e = c.post(ctx, "/api/agent/login/start", map[string]string{"device_id": state.DeviceID, "peer_key": peerKey}, &challenge); e != nil {
		return nil, e
	}
	var transcript []json.RawMessage
	if challenge.ID == "" || json.Unmarshal(challenge.Message, &transcript) != nil || len(transcript) != 5 {
		return nil, errors.New("INVALID_LOGIN_CHALLENGE")
	}
	var domain, id, peer, nonce string
	var generation int64
	if json.Unmarshal(transcript[0], &domain) != nil || json.Unmarshal(transcript[1], &id) != nil || json.Unmarshal(transcript[2], &generation) != nil || json.Unmarshal(transcript[3], &peer) != nil || json.Unmarshal(transcript[4], &nonce) != nil || domain != "cross.managed.agent-login.v1" || id != state.DeviceID || generation != state.Generation || peer != peerKey || len(nonce) != 43 {
		return nil, errors.New("LOGIN_CHALLENGE_BINDING_MISMATCH")
	}
	// Sign the returned exact bytes only after checking every identity binding.
	signature, e := identity.Sign(state.KeyName, challenge.Message)
	if e != nil {
		return nil, e
	}
	var permit Permit
	if e = c.post(ctx, "/api/agent/login/finish", map[string]any{"challenge_id": challenge.ID, "signature": signature}, &permit); e != nil {
		return nil, e
	}
	claims, e := c.VerifyPermit(permit)
	if e != nil {
		return nil, e
	}
	if claims.Audience != "cross-private-signal" || claims.Role != "agent" || claims.DeviceID != state.DeviceID || claims.Generation != state.Generation || claims.PeerKey != peerKey || len(claims.SignalID) != 9 || claims.OwnerID == "" {
		return nil, errors.New("LOGIN_PERMIT_BINDING_MISMATCH")
	}
	for _, digit := range claims.SignalID {
		if digit < '0' || digit > '9' {
			return nil, errors.New("INVALID_SIGNAL_ID")
		}
	}
	return &permit, nil
}
