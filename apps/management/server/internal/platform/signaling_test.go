package platform

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func permitValue(m map[string]any) signedPermit {
	return signedPermit{m["payload"].(string), m["signature"].(string)}
}
func permitData(t *testing.T, p signedPermit) permitClaims {
	t.Helper()
	b, e := base64.RawURLEncoding.DecodeString(p.Payload)
	if e != nil {
		t.Fatal(e)
	}
	var c permitClaims
	if e = json.Unmarshal(b, &c); e != nil {
		t.Fatal(e)
	}
	return c
}
func testGrant(t *testing.T, s *Server, c permitClaims) signedPermit {
	t.Helper()
	m, e := s.grant(c)
	if e != nil {
		t.Fatal(e)
	}
	return signedPermit{m["payload"], m["signature"]}
}
func readSignal(t *testing.T, c *websocket.Conn) map[string]any {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	var v map[string]any
	if e := wsjson.Read(ctx, c, &v); e != nil {
		t.Fatal(e)
	}
	return v
}
func writeSignal(t *testing.T, c *websocket.Conn, v any) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	if e := wsjson.Write(ctx, c, v); e != nil {
		t.Fatal(e)
	}
}
func socket(t *testing.T, url string) *websocket.Conn {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	c, _, e := websocket.Dial(ctx, "ws"+strings.TrimPrefix(url, "http")+"/api/signal", nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}
func signalLogin(t *testing.T, url string, grant signedPermit, key ed25519.PrivateKey) (*websocket.Conn, map[string]any) {
	t.Helper()
	c := socket(t, url)
	claims := permitData(t, grant)
	m := map[string]any{"type": "login", "user_id": claims.SignalID, "managed_grant": grant, "device_key": map[string]any{"version": 1, "public_key": claims.PeerKey}}
	writeSignal(t, c, m)
	challenge := readSignal(t, c)
	if challenge["type"] != "login_challenge" {
		return c, challenge
	}
	nonce := challenge["nonce"].(string)
	transcript, _ := json.Marshal([]string{"crossdesk.device-login.v1", claims.SignalID, claims.PeerKey, nonce})
	m["device_key"] = map[string]any{"version": 1, "public_key": claims.PeerKey, "nonce": nonce, "signature": hex.EncodeToString(ed25519.Sign(key, transcript))}
	writeSignal(t, c, m)
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	var reply map[string]any
	if e := wsjson.Read(ctx, c, &reply); e != nil {
		return c, map[string]any{"status": "closed"}
	}
	return c, reply
}
func activeSignalDevice(t *testing.T, s *Server, owner, token string) (string, permitClaims, ed25519.PrivateKey) {
	t.Helper()
	id, _ := newDevice(t, s, token)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	// This fixture seeds live DB identity; it is not hardware attestation. Separate
	// simulator tests exercise the real enrollment protocol without such shortcuts.
	var signalID string
	e := s.DB.QueryRow(context.Background(), `UPDATE platform_devices SET status='active',public_key=$2,ek_fingerprint='test-fixture' WHERE id=$1 RETURNING signal_id::text`, id, []byte("fixture")).Scan(&signalID)
	if e != nil {
		t.Fatal(e)
	}
	return id, permitClaims{Version: 1, Audience: "cross-private-signal", Role: "agent", DeviceID: id, OwnerID: owner, Generation: 1, SignalID: signalID, PeerKey: hex.EncodeToString(pub), JTI: randomToken(), Expires: time.Now().Add(time.Minute).Unix()}, key
}
func TestPrivateSignalingAuthorizationAndRelay(t *testing.T) {
	s := fixture(t)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	t.Cleanup(s.Close)
	owner, token := newUser(t, s, "alice")
	_, other := newUser(t, s, "other")
	id, agentClaims, agentKey := activeSignalDevice(t, s, owner, token)
	agent, reply := signalLogin(t, ts.URL, testGrant(t, s, agentClaims), agentKey)
	if reply["status"] != "success" {
		t.Fatal(reply)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	peer := hex.EncodeToString(pub)
	cg := permitValue(mustCall(t, s, "POST", "/api/controller/grant", token, map[string]string{"peer_key": peer}, 200))
	controller, reply := signalLogin(t, ts.URL, cg, key)
	if reply["status"] != "success" {
		t.Fatal(reply)
	}
	cc := permitData(t, cg)
	writeSignal(t, controller, map[string]any{"type": "client_info", "version": "test", "platform": "Windows"})
	mustCall(t, s, "POST", "/api/devices/"+id+"/connect", other, map[string]string{"peer_key": peer}, 404)
	ticket := permitValue(mustCall(t, s, "POST", "/api/devices/"+id+"/connect", token, map[string]string{"peer_key": peer}, 200))
	join := map[string]any{"type": "join_transmission", "user_id": cc.SignalID, "transmission_id": agentClaims.SignalID, "managed_ticket": ticket}
	writeSignal(t, controller, join)
	joined := readSignal(t, agent)
	if joined["type"] != "user_join_transmission" || joined["managed_peer_key"] != peer {
		t.Fatal(joined)
	}
	writeSignal(t, agent, map[string]any{"type": "offer", "user_id": agentClaims.SignalID, "remote_user_id": cc.SignalID, "transmission_id": agentClaims.SignalID, "sdp": "test-offer"})
	if got := readSignal(t, controller); got["sdp"] != "test-offer" || got["remote_user_id"] != agentClaims.SignalID {
		t.Fatal(got)
	}
	writeSignal(t, controller, map[string]any{"type": "answer", "user_id": cc.SignalID, "remote_user_id": agentClaims.SignalID, "transmission_id": agentClaims.SignalID, "sdp": "test-answer"})
	if got := readSignal(t, agent); got["sdp"] != "test-answer" {
		t.Fatal(got)
	}
	writeSignal(t, controller, map[string]any{"type": "leave_transmission", "transmission_id": agentClaims.SignalID})
	readSignal(t, agent)
	readSignal(t, controller)
	writeSignal(t, controller, join)
	if got := readSignal(t, controller); got["status"] != "failed" || got["transmission_id"] != agentClaims.SignalID {
		t.Fatal("ticket replay accepted or incompatible failure response", got)
	}
	// A fresh ticket creates a route; explicit device disable tears it down and
	// invalidates every outstanding permit, even before its original expiry.
	ticket = permitValue(mustCall(t, s, "POST", "/api/devices/"+id+"/connect", token, map[string]string{"peer_key": peer}, 200))
	join["managed_ticket"] = ticket
	writeSignal(t, controller, join)
	readSignal(t, agent)
	mustCall(t, s, "POST", "/api/devices/"+id+"/disable", token, map[string]any{}, 200)
	if got := readSignal(t, controller); got["reason"] != "revoked" {
		t.Fatal(got)
	}
	mustCall(t, s, "POST", "/api/devices/"+id+"/connect", token, map[string]string{"peer_key": peer}, 409)
	writeSignal(t, controller, join)
	if got := readSignal(t, controller); got["status"] != "failed" {
		t.Fatal(got)
	}
}
func TestPrivateSignalingRejectsLegacyForgedAndReplayedLogin(t *testing.T) {
	s := fixture(t)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	t.Cleanup(s.Close)
	_, token := newUser(t, s, "alice")
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	peer := hex.EncodeToString(pub)
	grant := permitValue(mustCall(t, s, "POST", "/api/controller/grant", token, map[string]string{"peer_key": peer}, 200))
	legacy := socket(t, ts.URL)
	writeSignal(t, legacy, map[string]any{"type": "login", "user_id": "123456789@123456"})
	if got := readSignal(t, legacy); got["status"] != "failed" {
		t.Fatal(got)
	}
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	if _, got := signalLogin(t, ts.URL, grant, wrong); got["status"] == "success" {
		t.Fatal("unbound peer key accepted")
	}
	first, got := signalLogin(t, ts.URL, grant, key)
	if got["status"] != "success" {
		t.Fatal(got)
	}
	first.CloseNow()
	if _, got := signalLogin(t, ts.URL, grant, key); got["status"] == "success" {
		t.Fatal("grant replay accepted")
	}
	expired := permitData(t, grant)
	expired.JTI = randomToken()
	expired.Expires = time.Now().Add(-time.Second).Unix()
	if _, got := signalLogin(t, ts.URL, testGrant(t, s, expired), key); got["status"] == "success" {
		t.Fatal("expired grant accepted")
	}
	fresh := permitValue(mustCall(t, s, "POST", "/api/controller/grant", token, map[string]string{"peer_key": peer}, 200))
	mustCall(t, s, "POST", "/api/auth/logout", token, map[string]any{}, 200)
	if _, got := signalLogin(t, ts.URL, fresh, key); got["status"] == "success" {
		t.Fatal("logged-out account grant accepted")
	}
}
func TestPrivateSignalingRejectsRoleAndRouteSpoofing(t *testing.T) {
	s := fixture(t)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	t.Cleanup(s.Close)
	owner, token := newUser(t, s, "alice")
	id, ac, ak := activeSignalDevice(t, s, owner, token)
	agent, got := signalLogin(t, ts.URL, testGrant(t, s, ac), ak)
	if got["status"] != "success" {
		t.Fatal(got)
	}
	ticket := permitValue(mustCall(t, s, "POST", "/api/devices/"+id+"/connect", token, map[string]string{"peer_key": ac.PeerKey}, 200))
	writeSignal(t, agent, map[string]any{"type": "join_transmission", "user_id": ac.SignalID, "transmission_id": ac.SignalID, "managed_ticket": ticket})
	if got := readSignal(t, agent); got["status"] != "failed" {
		t.Fatal("agent may not initiate", got)
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	peer := hex.EncodeToString(pub)
	cg := permitValue(mustCall(t, s, "POST", "/api/controller/grant", token, map[string]string{"peer_key": peer}, 200))
	cc := permitData(t, cg)
	controller, got := signalLogin(t, ts.URL, cg, key)
	if got["status"] != "success" {
		t.Fatal(got)
	}
	// A real signed ticket bound to another key must not transfer to this socket.
	writeSignal(t, controller, map[string]any{"type": "join_transmission", "user_id": cc.SignalID, "transmission_id": ac.SignalID, "managed_ticket": ticket})
	if got := readSignal(t, controller); got["status"] != "failed" {
		t.Fatal("key transplant accepted", got)
	}
	// SDP cannot be forwarded before an authorized route exists.
	writeSignal(t, controller, map[string]any{"type": "offer", "user_id": cc.SignalID, "remote_user_id": ac.SignalID, "transmission_id": ac.SignalID, "sdp": "spoof"})
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	var reply any
	if e := wsjson.Read(ctx, controller, &reply); e == nil {
		t.Fatal("unsolicited SDP accepted")
	}
}

func TestPrivateSignalDetachPreservesMediaButExplicitRevocationDoesNot(t *testing.T) {
	for _, reason := range []string{"disconnected", "revoked", "logged_out"} {
		t.Run(reason, func(t *testing.T) {
			h := newSignalHub(nil)
			host := &signalPeer{claims: permitClaims{SignalID: "123456789"}, queue: make(chan any, 4), cancel: func() {}}
			control := &signalPeer{claims: permitClaims{SignalID: "C-234567890"}, queue: make(chan any, 4), cancel: func() {}}
			h.peers[host.claims.SignalID] = host
			h.peers[control.claims.SignalID] = control
			h.routes[control.claims.SignalID] = &signalRoute{agent: host, controller: control}
			h.detachLocked(control, reason)
			if len(h.routes) != 0 || h.peers[control.claims.SignalID] != nil {
				t.Fatal("stale authorized signaling route retained")
			}
			want := 1
			if reason == "disconnected" {
				want = 0
			}
			if len(host.queue) != want {
				t.Fatal("incorrect media termination notification", reason)
			}
		})
	}
}

func TestPrivateNativeDisconnectIsSelective(t *testing.T) {
	h := newSignalHub(nil)
	peer := func(id string) *signalPeer {
		return &signalPeer{claims: permitClaims{SignalID: id}, queue: make(chan any, 4), cancel: func() {}}
	}
	host, one, two := peer("123456789"), peer("C-234567890"), peer("C-345678901")
	for _, c := range []*signalPeer{one, two} {
		h.routes[c.claims.SignalID] = &signalRoute{agent: host, controller: c}
	}
	h.leave(two, signalMessage{Type: "disconnect_peer", TransmissionID: host.claims.SignalID, RemoteID: one.claims.SignalID})
	if len(h.routes) != 2 {
		t.Fatal("controller disconnected another controller")
	}
	h.leave(host, signalMessage{Type: "disconnect_peer", TransmissionID: host.claims.SignalID, RemoteID: one.claims.SignalID})
	if len(h.routes) != 1 || h.routes[two.claims.SignalID] == nil || len(two.queue) != 0 || len(one.queue) != 1 {
		t.Fatal("selective disconnect affected unrelated session")
	}
	h.leave(two, signalMessage{Type: "user_leave_transmission", TransmissionID: host.claims.SignalID})
	if len(h.routes) != 0 || len(two.queue) != 1 {
		t.Fatal("native leave did not close route")
	}
}

func TestPrivateSessionConcurrentConsumptionAndDatabaseOutage(t *testing.T) {
	s := fixture(t)
	defer s.Close()
	owner, token := newUser(t, s, "alice")
	id, ac, _ := activeSignalDevice(t, s, owner, token)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	peer := hex.EncodeToString(pub)
	mkPeer := func(c permitClaims) *signalPeer {
		return &signalPeer{claims: c, queue: make(chan any, 16), cancel: func() {}}
	}
	agent := mkPeer(ac)
	s.signal.peers[ac.SignalID] = agent
	cg1 := permitValue(mustCall(t, s, "POST", "/api/controller/grant", token, map[string]string{"peer_key": peer}, 200))
	cg2 := permitValue(mustCall(t, s, "POST", "/api/controller/grant", token, map[string]string{"peer_key": peer}, 200))
	p1, p2 := mkPeer(permitData(t, cg1)), mkPeer(permitData(t, cg2))
	ticket := permitValue(mustCall(t, s, "POST", "/api/devices/"+id+"/connect", token, map[string]string{"peer_key": peer}, 200))
	message := signalMessage{Type: "join_transmission", TransmissionID: ac.SignalID, Ticket: ticket}
	result := make(chan error, 2)
	go func() { result <- s.signal.join(context.Background(), p1, message) }()
	go func() { result <- s.signal.join(context.Background(), p2, message) }()
	wins := 0
	for i := 0; i < 2; i++ {
		if <-result == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("single-use permit had %d winners", wins)
	}
	s.signal.Lock()
	var route *signalRoute
	for _, r := range s.signal.routes {
		route = r
	}
	s.signal.Unlock()
	if route == nil {
		t.Fatal("missing authorized route")
	}
	// DB/API availability is needed for new sessions, not forwarding on an already
	// authorized route. This tests signaling; native media continuity is separate.
	s.DB.Close()
	relay := signalMessage{Type: "offer", UserID: ac.SignalID, RemoteID: route.controller.claims.SignalID, TransmissionID: ac.SignalID, SDP: "existing-session"}
	if !s.signal.relay(agent, relay) {
		t.Fatal("database outage tore down established signaling route")
	}
	other := p1
	if other == route.controller {
		other = p2
	}
	fresh := permitData(t, ticket)
	fresh.JTI = randomToken()
	message.Ticket = testGrant(t, s, fresh)
	if e := s.signal.join(context.Background(), other, message); e == nil {
		t.Fatal("database outage allowed a new session")
	}
}
