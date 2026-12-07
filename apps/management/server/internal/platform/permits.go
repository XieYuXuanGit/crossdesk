package platform

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

type signedPermit struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}
type permitClaims struct {
	Version     int    `json:"version"`
	Audience    string `json:"aud"`
	Role        string `json:"role"`
	DeviceID    string `json:"device_id,omitempty"`
	OwnerID     string `json:"owner_id"`
	Generation  int64  `json:"generation,omitempty"`
	SignalID    string `json:"signal_id,omitempty"`
	PeerKey     string `json:"peer_key"`
	SessionHash string `json:"session_hash,omitempty"`
	JTI         string `json:"jti"`
	Expires     int64  `json:"exp"`
}

func validPeerKey(key string) bool {
	b, e := hex.DecodeString(key)
	return e == nil && len(b) == ed25519.PublicKeySize && hex.EncodeToString(b) == key
}
func (s *Server) verifyPermit(p signedPermit, audience string) (permitClaims, error) {
	var c permitClaims
	b, e := base64.RawURLEncoding.DecodeString(p.Payload)
	sig, e2 := base64.RawURLEncoding.DecodeString(p.Signature)
	if e != nil || e2 != nil || len(b) > 4096 || !ed25519.Verify(s.cfg.SigningKey.Public().(ed25519.PublicKey), b, sig) {
		return c, unauthorized
	}
	if json.Unmarshal(b, &c) != nil || c.Version != 1 || c.Audience != audience || c.JTI == "" || c.OwnerID == "" || !validPeerKey(c.PeerKey) || c.Expires <= time.Now().Unix() || c.Expires > time.Now().Add(2*time.Minute).Unix() {
		return c, unauthorized
	}
	return c, nil
}
func (s *Server) consumePermit(ctx context.Context, tx pgx.Tx, c permitClaims) error {
	tag, e := tx.Exec(ctx, `INSERT INTO platform_consumed_permits(jti,expires_at) VALUES($1,$2) ON CONFLICT DO NOTHING`, c.JTI, time.Unix(c.Expires, 0))
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return unauthorized
	}
	return nil
}
func (s *Server) controllerGrant(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	var in struct {
		PeerKey string `json:"peer_key"`
	}
	if e = decode(r, &in); e != nil {
		return e
	}
	if !validPeerKey(in.PeerKey) {
		return bad("INVALID_PEER_KEY")
	}
	var id string
	if e = s.DB.QueryRow(r.Context(), `SELECT nextval('platform_signal_ids')::text`).Scan(&id); e != nil {
		return e
	}
	c := permitClaims{Version: 1, Audience: "cross-private-signal", Role: "controller", OwnerID: p.ID, SignalID: "C-" + id, PeerKey: in.PeerKey, SessionHash: digest(sessionToken(r)), JTI: randomToken(), Expires: time.Now().Add(time.Minute).Unix()}
	grant, e := s.grant(c)
	if e != nil {
		return e
	}
	return respond(w, 200, grant)
}
func (s *Server) connectionPermit(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	var in struct {
		PeerKey string `json:"peer_key"`
	}
	if e = decode(r, &in); e != nil {
		return e
	}
	if !validPeerKey(in.PeerKey) {
		return bad("INVALID_PEER_KEY")
	}
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	var c permitClaims
	var status, deviceOwner string
	e = tx.QueryRow(r.Context(), `SELECT owner_id,generation,signal_id::text,status FROM platform_devices WHERE id=$1 AND (owner_id=$2 OR $3='admin') FOR SHARE`, r.PathValue("id"), p.ID, p.Role).Scan(&deviceOwner, &c.Generation, &c.SignalID, &status)
	if errors.Is(e, pgx.ErrNoRows) {
		return notFound
	}
	if e != nil {
		return e
	}
	if status != "active" {
		return apiError{409, "DEVICE_NOT_ACTIVE"}
	}
	// OwnerID in a session permit is the authenticated controller, not device owner.
	c.OwnerID = p.ID
	c.DeviceID = r.PathValue("id")
	c.Version = 1
	c.Audience = "cross-private-session"
	c.Role = "controller"
	c.PeerKey = in.PeerKey
	c.SessionHash = digest(sessionToken(r))
	c.JTI = randomToken()
	c.Expires = time.Now().Add(time.Minute).Unix()
	out, e := s.grant(c)
	if e != nil {
		return e
	}
	if e = audit(r.Context(), tx, p, deviceOwner, c.DeviceID, "session.permit-issued"); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	return respond(w, 200, out)
}

// validateSignalIdentity uses live database state; an API/DB outage never authorizes
// a new login or join. Established media is not routed through this service.
func (s *Server) validateSignalIdentity(ctx context.Context, tx pgx.Tx, c permitClaims) error {
	var ok bool
	switch c.Role {
	case "agent":
		e := tx.QueryRow(ctx, `SELECT true FROM platform_devices WHERE id=$1 AND owner_id=$2 AND generation=$3 AND signal_id::text=$4 AND status='active' FOR SHARE`, c.DeviceID, c.OwnerID, c.Generation, c.SignalID).Scan(&ok)
		if errors.Is(e, pgx.ErrNoRows) {
			return unauthorized
		}
		return e
	case "controller":
		if len(c.SignalID) != 11 || c.SignalID[:2] != "C-" {
			return unauthorized
		}
		e := tx.QueryRow(ctx, `SELECT true FROM platform_sessions WHERE token_hash=$1 AND user_id=$2 AND expires_at>now() FOR SHARE`, c.SessionHash, c.OwnerID).Scan(&ok)
		if errors.Is(e, pgx.ErrNoRows) {
			return unauthorized
		}
		return e
	default:
		return unauthorized
	}
}
