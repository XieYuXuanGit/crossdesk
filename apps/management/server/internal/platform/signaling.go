package platform

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/jackc/pgx/v5"
)

type signalMessage struct {
	Type           string       `json:"type"`
	UserID         string       `json:"user_id"`
	RemoteID       string       `json:"remote_user_id"`
	TransmissionID string       `json:"transmission_id"`
	RequestID      string       `json:"request_id"`
	SDP            string       `json:"sdp"`
	Candidate      string       `json:"candidate"`
	MID            string       `json:"mid"`
	IceUfrag       string       `json:"ice_ufrag"`
	Grant          signedPermit `json:"managed_grant"`
	Ticket         signedPermit `json:"managed_ticket"`
	DeviceKey      struct {
		Version   int    `json:"version"`
		PublicKey string `json:"public_key"`
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
	} `json:"device_key"`
}
type signalPeer struct {
	claims permitClaims
	conn   *websocket.Conn
	queue  chan any
	cancel context.CancelFunc
}
type signalRoute struct {
	agent, controller *signalPeer
	device            string
	generation        string
}
type signalHub struct {
	sync.Mutex
	server *Server
	peers  map[string]*signalPeer
	// One outgoing remote session per controller socket; agents may receive several.
	routes     map[string]*signalRoute
	handshakes chan struct{}
}

func newSignalHub(s *Server) *signalHub {
	return &signalHub{server: s, peers: map[string]*signalPeer{}, routes: map[string]*signalRoute{}, handshakes: make(chan struct{}, 64)}
}
func (p *signalPeer) send(v any) bool {
	select {
	case p.queue <- v:
		return true
	default:
		p.cancel()
		return false
	}
}
func (h *signalHub) serve(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" && origin != h.server.cfg.Origin {
		http.Error(w, "origin rejected", 403)
		return
	}
	select {
	case h.handshakes <- struct{}{}:
	default:
		http.Error(w, "busy", 503)
		return
	}
	releaseHandshake := true
	defer func() {
		if releaseHandshake {
			<-h.handshakes
		}
	}()
	c, e := websocket.Accept(w, r, nil)
	if e != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(128 * 1024)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	authCtx, authCancel := context.WithTimeout(ctx, 10*time.Second)
	defer authCancel()
	claims, e := h.authenticate(authCtx, c)
	if e != nil {
		_ = wsjson.Write(authCtx, c, map[string]any{"type": "login", "status": "failed", "error_code": "MANAGED_AUTH_REQUIRED"})
		return
	}
	p := &signalPeer{claims: claims, conn: c, queue: make(chan any, 64), cancel: cancel}
	// Serialize live-state validation/registration with local revoke and join.
	h.Lock()
	if len(h.peers) >= 1024 || h.peers[claims.SignalID] != nil {
		h.Unlock()
		return
	}
	tx, e := h.server.DB.Begin(authCtx)
	if e == nil {
		defer tx.Rollback(context.Background())
		e = h.server.validateSignalIdentity(authCtx, tx, claims)
		if e == nil {
			e = h.server.consumePermit(authCtx, tx, claims)
		}
		if e == nil {
			e = tx.Commit(authCtx)
		}
	}
	if e != nil {
		h.Unlock()
		return
	}
	h.peers[claims.SignalID] = p
	h.Unlock()
	<-h.handshakes
	releaseHandshake = false
	defer h.detach(p)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				c.CloseNow()
				return
			case msg := <-p.queue:
				writeCtx, stop := context.WithTimeout(ctx, 5*time.Second)
				err := wsjson.Write(writeCtx, c, msg)
				stop()
				if err != nil {
					cancel()
					return
				}
			case <-ticker.C:
				pingCtx, stop := context.WithTimeout(ctx, 10*time.Second)
				err := c.Ping(pingCtx)
				stop()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()
	p.send(map[string]any{"type": "login", "user_id": claims.SignalID, "status": "success", "device_key_version": 1, "heartbeat_seconds": 30, "managed_protocol_version": 1, "ice_config_version": 1})
	// Bound application frames independently of TCP/WebSocket pings.
	window := time.Now()
	count := 0
	for {
		var m signalMessage
		if e = wsjson.Read(ctx, c, &m); e != nil {
			return
		}
		if time.Since(window) > time.Second {
			window = time.Now()
			count = 0
		}
		count++
		if count > 128 {
			return
		}
		if m.UserID != "" && m.UserID != claims.SignalID {
			return
		}
		switch m.Type {
		case "join_transmission":
			if e = h.join(ctx, p, m); e != nil {
				p.send(map[string]any{"type": "user_join_transmission", "status": "failed", "error_code": "MANAGED_SESSION_REJECTED", "request_id": m.RequestID, "transmission_id": m.TransmissionID})
			}
		case "offer", "answer", "new_candidate", "new_candidate_mid":
			if !h.relay(p, m) {
				return
			}
		case "leave_transmission", "user_leave_transmission":
			h.leave(p, m)
		case "disconnect_peer":
			if m.RemoteID == "" {
				return
			}
			h.leave(p, m)
		case "client_info", "session_route", "session_report", "join_first_frame", "join_receipt":
		// Native clients announce a bounded version/platform message after login.
		// Metadata never establishes identity, authorization or a routing target.
		default:
			return // No public login, password, LAN discovery or arbitrary routing.
		}
	}
}
func (h *signalHub) authenticate(ctx context.Context, c *websocket.Conn) (permitClaims, error) {
	var m signalMessage
	if e := wsjson.Read(ctx, c, &m); e != nil {
		return permitClaims{}, e
	}
	claims, e := h.server.verifyPermit(m.Grant, "cross-private-signal")
	if e != nil {
		return claims, e
	}
	if m.Type != "login" || m.UserID != claims.SignalID || m.DeviceKey.Version != 1 || m.DeviceKey.PublicKey != claims.PeerKey {
		return claims, unauthorized
	}
	original := m.Grant
	nonce := digest(randomToken())
	if e = wsjson.Write(ctx, c, map[string]any{"type": "login_challenge", "user_id": m.UserID, "device_key_version": 1, "nonce": nonce, "password_required": false}); e != nil {
		return claims, e
	}
	if e = wsjson.Read(ctx, c, &m); e != nil {
		return claims, e
	}
	if m.Type != "login" || m.UserID != claims.SignalID || m.Grant != original || m.DeviceKey.Version != 1 || m.DeviceKey.PublicKey != claims.PeerKey || m.DeviceKey.Nonce != nonce || claims.Expires <= time.Now().Unix() {
		return claims, unauthorized
	}
	transcript, _ := json.Marshal([]string{"crossdesk.device-login.v1", claims.SignalID, claims.PeerKey, nonce})
	pub, _ := hex.DecodeString(claims.PeerKey)
	sig, _ := hex.DecodeString(m.DeviceKey.Signature)
	if !ed25519.Verify(pub, transcript, sig) {
		return claims, unauthorized
	}
	return claims, nil
}
func (h *signalHub) join(ctx context.Context, p *signalPeer, m signalMessage) error {
	if p.claims.Role != "controller" {
		return unauthorized
	}
	ticket, e := h.server.verifyPermit(m.Ticket, "cross-private-session")
	if e != nil {
		return e
	}
	if ticket.Role != "controller" || ticket.OwnerID != p.claims.OwnerID || ticket.PeerKey != p.claims.PeerKey || ticket.SessionHash != p.claims.SessionHash || ticket.SignalID != m.TransmissionID {
		return unauthorized
	}
	dbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	h.Lock()
	defer h.Unlock()
	host := h.peers[ticket.SignalID]
	if host == nil || host.claims.Role != "agent" || host.claims.DeviceID != ticket.DeviceID || host.claims.Generation != ticket.Generation || h.routes[p.claims.SignalID] != nil {
		return unauthorized
	}
	tx, e := h.server.DB.Begin(dbCtx)
	if e != nil {
		return e
	}
	defer tx.Rollback(dbCtx)
	if e = h.server.validateSignalIdentity(dbCtx, tx, p.claims); e != nil {
		return e
	}
	if e = h.server.validateSignalIdentity(dbCtx, tx, host.claims); e != nil {
		return e
	}
	var owner, role string
	e = tx.QueryRow(dbCtx, `SELECT d.owner_id,u.role FROM platform_devices d,platform_users u WHERE d.id=$1 AND d.generation=$2 AND d.status='active' AND u.id=$3`, ticket.DeviceID, ticket.Generation, p.claims.OwnerID).Scan(&owner, &role)
	if errors.Is(e, pgx.ErrNoRows) {
		return unauthorized
	}
	if e != nil {
		return e
	}
	if owner != p.claims.OwnerID && role != "admin" {
		return unauthorized
	}
	if e = h.server.consumePermit(dbCtx, tx, ticket); e != nil {
		return e
	}
	if e = audit(dbCtx, tx, principal{ID: p.claims.OwnerID}, owner, ticket.DeviceID, "session.authorized"); e != nil {
		return e
	}
	if e = tx.Commit(dbCtx); e != nil {
		return e
	}
	generation := digest(randomToken())[:32]
	h.routes[p.claims.SignalID] = &signalRoute{host, p, ticket.DeviceID, generation}
	host.send(map[string]any{"type": "user_join_transmission", "transmission_id": ticket.SignalID, "user_id": p.claims.SignalID, "status": "success", "managed_ticket": m.Ticket, "managed_peer_key": p.claims.PeerKey, "route_generation": generation, "ice": h.server.cfg.ICE.issue(generation, host.claims.SignalID, time.Now())})
	return nil
}
func (h *signalHub) relay(p *signalPeer, m signalMessage) bool {
	h.Lock()
	defer h.Unlock()
	var route *signalRoute
	if p.claims.Role == "controller" {
		route = h.routes[p.claims.SignalID]
	} else {
		route = h.routes[m.RemoteID]
	}
	if route == nil || m.TransmissionID != route.agent.claims.SignalID {
		return false
	}
	destination := route.agent
	if p == route.agent {
		destination = route.controller
	} else if p != route.controller {
		return false
	}
	if m.RemoteID != destination.claims.SignalID {
		return false
	}
	if (m.Type == "offer" && p != route.agent) || (m.Type == "answer" && p != route.controller) {
		return false
	}
	out := map[string]any{"type": m.Type, "remote_user_id": p.claims.SignalID, "transmission_id": m.TransmissionID}
	switch m.Type {
	case "offer", "answer", "new_candidate":
		if m.SDP == "" {
			return false
		}
		out["sdp"] = m.SDP
	case "new_candidate_mid":
		out["candidate"] = m.Candidate
		out["mid"] = m.MID
	}
	if m.Type == "offer" {
		out["ice"] = h.server.cfg.ICE.issue(route.generation, destination.claims.SignalID, time.Now())
		out["route_generation"] = route.generation
	}
	if m.IceUfrag != "" {
		out["ice_ufrag"] = m.IceUfrag
	}
	return destination.send(out)
}
func (h *signalHub) removeRoute(id, reason string) {
	route := h.routes[id]
	if route == nil {
		return
	}
	delete(h.routes, id)
	// Losing signaling must not terminate already authenticated media. Drop the
	// route so no new negotiation can use it; explicit logout/revoke/leave still
	// sends a termination notification. Pending native handshakes expire locally.
	if reason == "disconnected" {
		return
	}
	for _, p := range []*signalPeer{route.agent, route.controller} {
		other := route.agent
		if p == route.agent {
			other = route.controller
		}
		p.send(map[string]any{"type": "user_leave_transmission", "transmission_id": route.agent.claims.SignalID, "user_id": other.claims.SignalID, "reason": reason})
	}
}
func (h *signalHub) leave(p *signalPeer, m signalMessage) {
	h.Lock()
	defer h.Unlock()
	for id, route := range h.routes {
		other := route.agent
		if p == route.agent {
			other = route.controller
		}
		if (route.controller == p || route.agent == p) && route.agent.claims.SignalID == m.TransmissionID &&
			(m.Type != "disconnect_peer" || other.claims.SignalID == m.RemoteID) {
			h.removeRoute(id, "left")
		}
	}
}
func (h *signalHub) detach(p *signalPeer) {
	h.Lock()
	defer h.Unlock()
	h.detachLocked(p, "disconnected")
}
func (h *signalHub) detachLocked(p *signalPeer, reason string) {
	if h.peers[p.claims.SignalID] != p {
		return
	}
	delete(h.peers, p.claims.SignalID)
	for id, route := range h.routes {
		if route.agent == p || route.controller == p {
			h.removeRoute(id, reason)
		}
	}
	p.cancel()
}
func (h *signalHub) revokeDevice(id string) {
	h.Lock()
	defer h.Unlock()
	for _, p := range h.peers {
		if p.claims.Role == "agent" && p.claims.DeviceID == id {
			h.detachLocked(p, "revoked")
		}
	}
}
func (h *signalHub) revokeSession(hash string) {
	h.Lock()
	defer h.Unlock()
	for _, p := range h.peers {
		if p.claims.Role == "controller" && p.claims.SessionHash == hash {
			h.detachLocked(p, "logged_out")
		}
	}
}

// Close terminates signaling sockets during process shutdown. It does not carry media.
func (s *Server) Close() {
	s.signal.Lock()
	defer s.signal.Unlock()
	for _, p := range s.signal.peers {
		p.cancel()
	}
}

func (h *signalHub) deviceOnline(id string, generation int64) bool {
	h.Lock()
	defer h.Unlock()
	for _, p := range h.peers {
		if p.claims.Role == "agent" && p.claims.DeviceID == id && p.claims.Generation == generation {
			return true
		}
	}
	return false
}
