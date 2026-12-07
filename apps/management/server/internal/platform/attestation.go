package platform

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/google/go-attestation/attest"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/jackc/pgx/v5"
	"net/http"
	"time"
)

type enrollmentEvidence struct {
	Token         string                         `json:"token"`
	EKCertificate []byte                         `json:"ek_certificate"`
	Intermediates [][]byte                       `json:"intermediates"`
	AK            attest.AttestationParameters   `json:"ak"`
	Key           attest.CertificationParameters `json:"key"`
}

// No production mock verifier or software-key fallback is available.
func (s *Server) verifyEvidence(in enrollmentEvidence) ([]byte, *attest.EncryptedCredential, []byte, string, error) {
	if s.cfg.EKRoots == nil {
		return nil, nil, nil, "", unavailable("TPM_TRUST_NOT_CONFIGURED")
	}
	cert, e := attest.ParseEKCertificate(in.EKCertificate)
	if e != nil {
		return nil, nil, nil, "", bad("INVALID_EK_CERTIFICATE")
	}
	ekUsage := false
	for _, oid := range cert.UnknownExtKeyUsage {
		if oid.Equal(asn1.ObjectIdentifier{2, 23, 133, 8, 1}) {
			ekUsage = true
		}
	}
	if cert.IsCA || !ekUsage {
		return nil, nil, nil, "", bad("EK_CERTIFICATE_USAGE_REQUIRED")
	}
	if len(in.Intermediates) > 8 {
		return nil, nil, nil, "", bad("TOO_MANY_INTERMEDIATES")
	}
	pool := x509.NewCertPool()
	for _, der := range in.Intermediates {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return nil, nil, nil, "", bad("INVALID_EK_CHAIN")
		}
		pool.AddCert(c)
	}
	if _, e = cert.Verify(x509.VerifyOptions{Roots: s.cfg.EKRoots, Intermediates: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); e != nil {
		return nil, nil, nil, "", bad("UNTRUSTED_EK")
	}
	if in.AK.UseTCSDActivationFormat {
		return nil, nil, nil, "", bad("TPM_2_REQUIRED")
	}
	activation := attest.ActivationParameters{EK: cert.PublicKey, AK: in.AK}
	if e = activation.CheckAKParameters(); e != nil {
		return nil, nil, nil, "", bad("INVALID_AK_PROOF")
	}
	ak, e := attest.ParseAKPublic(in.AK.Public)
	if e != nil {
		return nil, nil, nil, "", bad("INVALID_AK")
	}
	if e = in.Key.Verify(attest.VerifyOpts{Public: ak.Public, Hash: ak.Hash}); e != nil {
		return nil, nil, nil, "", bad("INVALID_DEVICE_KEY_PROOF")
	}
	pub, e := tpm2.DecodePublic(in.Key.Public)
	if e != nil {
		return nil, nil, nil, "", bad("INVALID_DEVICE_KEY")
	}
	key, e := pub.Key()
	if e != nil {
		return nil, nil, nil, "", bad("INVALID_DEVICE_KEY")
	}
	spki, e := x509.MarshalPKIXPublicKey(key)
	if e != nil {
		return nil, nil, nil, "", e
	}
	secret, encrypted, e := activation.Generate()
	if e != nil {
		return nil, nil, nil, "", bad("INVALID_ACTIVATION_PARAMETERS")
	}
	ekSPKI, e := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if e != nil {
		return nil, nil, nil, "", e
	}
	h := sha256.Sum256(ekSPKI)
	return secret, encrypted, spki, hex.EncodeToString(h[:]), nil
}
func (s *Server) enrollStart(w http.ResponseWriter, r *http.Request) error {
	var in enrollmentEvidence
	if e := decode(r, &in); e != nil {
		return e
	}
	if len(in.Token) != 43 {
		return notFound
	}
	var id string
	var generation int64
	e := s.DB.QueryRow(r.Context(), `SELECT id,generation FROM platform_devices WHERE enrollment_hash=$1 AND status='pending'`, digest(in.Token)).Scan(&id, &generation)
	if errors.Is(e, pgx.ErrNoRows) {
		return notFound
	}
	if e != nil {
		return e
	}
	secret, encrypted, key, ek, e := s.verifyEvidence(in)
	if e != nil {
		return e
	}
	challenge := randomToken()
	_, e = s.DB.Exec(r.Context(), `INSERT INTO platform_challenges(id,device_id,kind,generation,enrollment_hash,secret_hash,public_key,ek_fingerprint,expires_at) VALUES($1,$2,'enroll',$3,$4,$5,$6,$7,now()+interval '5 minutes')`, challenge, id, generation, digest(in.Token), digest(string(secret)), key, ek)
	if e != nil {
		return e
	}
	return respond(w, 200, map[string]any{"challenge_id": challenge, "device_id": id, "generation": generation, "encrypted_credential": encrypted, "expires_in": 300})
}
func (s *Server) enrollFinish(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ChallengeID string `json:"challenge_id"`
		Secret      []byte `json:"secret"`
	}
	if e := decode(r, &in); e != nil {
		return e
	}
	var id, expected, token, ek string
	var generation int64
	var key []byte
	// Autocommit consumes each challenge even when the proof is invalid.
	e := s.DB.QueryRow(r.Context(), `DELETE FROM platform_challenges WHERE id=$1 AND kind='enroll' AND expires_at>now() RETURNING device_id,generation,enrollment_hash,secret_hash,public_key,ek_fingerprint`, in.ChallengeID).Scan(&id, &generation, &token, &expected, &key, &ek)
	if errors.Is(e, pgx.ErrNoRows) {
		return unauthorized
	}
	if e != nil {
		return e
	}
	if !hmac.Equal([]byte(expected), []byte(digest(string(in.Secret)))) {
		return unauthorized
	}
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	var owner string
	e = tx.QueryRow(r.Context(), `UPDATE platform_devices SET status='active',public_key=$4,ek_fingerprint=$5,enrollment_hash=NULL,last_seen=now() WHERE id=$1 AND generation=$2 AND enrollment_hash=$3 AND status='pending' RETURNING owner_id`, id, generation, token, key, ek).Scan(&owner)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{409, "ENROLLMENT_NO_LONGER_AVAILABLE"}
	}
	if e != nil {
		return e
	}
	if e = audit(r.Context(), tx, principal{ID: id}, owner, id, "device.activated"); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	return respond(w, 200, map[string]any{"device_id": id, "generation": generation, "status": "active"})
}
func (s *Server) agentLoginStart(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		DeviceID string `json:"device_id"`
		PeerKey  string `json:"peer_key"`
	}
	if e := decode(r, &in); e != nil {
		return e
	}
	raw, e := hex.DecodeString(in.PeerKey)
	if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != in.PeerKey {
		return bad("INVALID_PEER_KEY")
	}
	var generation int64
	e = s.DB.QueryRow(r.Context(), `SELECT generation FROM platform_devices WHERE id=$1 AND status='active'`, in.DeviceID).Scan(&generation)
	if errors.Is(e, pgx.ErrNoRows) {
		return unauthorized
	}
	if e != nil {
		return e
	}
	challenge, nonce := randomToken(), randomToken()
	_, e = s.DB.Exec(r.Context(), `INSERT INTO platform_challenges(id,device_id,kind,generation,nonce,peer_key,expires_at) VALUES($1,$2,'login',$3,$4,$5,now()+interval '60 seconds')`, challenge, in.DeviceID, generation, nonce, in.PeerKey)
	if e != nil {
		return e
	}
	message, _ := json.Marshal([]any{"cross.managed.agent-login.v1", in.DeviceID, generation, in.PeerKey, nonce})
	return respond(w, 200, map[string]any{"challenge_id": challenge, "message": message, "expires_in": 60, "signature_format": "SHA256_RSA_PKCS1v15_or_ECDSA_ASN1"})
}
func verifySignature(spki, message, signature []byte) bool {
	key, e := x509.ParsePKIXPublicKey(spki)
	if e != nil {
		return false
	}
	hash := sha256.Sum256(message)
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() >= 2048 && rsa.VerifyPKCS1v15(k, crypto.SHA256, hash[:], signature) == nil
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize >= 256 && ecdsa.VerifyASN1(k, hash[:], signature)
	}
	return false
}
func (s *Server) agentLoginFinish(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ChallengeID string `json:"challenge_id"`
		Signature   []byte `json:"signature"`
	}
	if e := decode(r, &in); e != nil {
		return e
	}
	var id, nonce, peer string
	var generation int64
	e := s.DB.QueryRow(r.Context(), `DELETE FROM platform_challenges WHERE id=$1 AND kind='login' AND expires_at>now() RETURNING device_id,generation,nonce,peer_key`, in.ChallengeID).Scan(&id, &generation, &nonce, &peer)
	if errors.Is(e, pgx.ErrNoRows) {
		return unauthorized
	}
	if e != nil {
		return e
	}
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	var key []byte
	var owner, signalID string
	e = tx.QueryRow(r.Context(), `SELECT public_key,owner_id,signal_id::text FROM platform_devices WHERE id=$1 AND generation=$2 AND status='active' FOR UPDATE`, id, generation).Scan(&key, &owner, &signalID)
	if errors.Is(e, pgx.ErrNoRows) {
		return unauthorized
	}
	if e != nil {
		return e
	}
	message, _ := json.Marshal([]any{"cross.managed.agent-login.v1", id, generation, peer, nonce})
	if !verifySignature(key, message, in.Signature) {
		return unauthorized
	}
	grant, e := s.grant(map[string]any{"version": 1, "aud": "cross-private-signal", "role": "agent", "signal_id": signalID, "device_id": id, "owner_id": owner, "generation": generation, "peer_key": peer, "jti": randomToken(), "exp": time.Now().Add(time.Minute).Unix()})
	if e != nil {
		return e
	}
	if _, e = tx.Exec(r.Context(), `UPDATE platform_devices SET last_seen=now() WHERE id=$1`, id); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	return respond(w, 200, grant)
}
