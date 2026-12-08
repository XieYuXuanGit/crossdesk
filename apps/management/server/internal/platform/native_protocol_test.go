package platform

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"github.com/coder/websocket"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

type nativeDriver struct {
	command *exec.Cmd
	in      io.WriteCloser
	out     *bufio.Scanner
	t       *testing.T
}

func nativePeer(t *testing.T, s *Server, role, owner, device string, generation int64) (*nativeDriver, string) {
	t.Helper()
	binary := os.Getenv("CROSS_NATIVE_PROTOCOL_TEST")
	if binary == "" {
		t.Skip("set CROSS_NATIVE_PROTOCOL_TEST to built C++ protocol driver")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	command := exec.CommandContext(ctx, binary)
	in, e := command.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	out, e := command.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	command.Stderr = os.Stderr
	if e = command.Start(); e != nil {
		cancel()
		t.Fatal(e)
	}
	t.Cleanup(func() { in.Close(); cancel(); command.Wait() })
	d := &nativeDriver{command, in, bufio.NewScanner(out), t}
	d.out.Buffer(make([]byte, 4096), 128*1024)
	r := d.ok(map[string]any{"op": "init", "role": role, "owner_id": owner, "device_id": device, "generation": generation, "platform_key": base64.RawURLEncoding.EncodeToString(s.cfg.SigningKey.Public().(ed25519.PublicKey))})
	return d, r["public_key"].(string)
}
func (d *nativeDriver) call(in map[string]any, want bool) map[string]any {
	d.t.Helper()
	if _, ok := in["now"]; !ok {
		in["now"] = time.Now().Unix()
	}
	if e := json.NewEncoder(d.in).Encode(in); e != nil {
		d.t.Fatal(e)
	}
	if !d.out.Scan() {
		d.t.Fatal("native driver terminated", d.out.Err(), d.command.Wait())
	}
	var r struct {
		OK     bool           `json:"ok"`
		Result map[string]any `json:"result"`
	}
	if e := json.Unmarshal(d.out.Bytes(), &r); e != nil {
		d.t.Fatal("invalid native output")
	}
	if r.OK != want {
		d.t.Fatalf("native operation %s: accepted=%v want=%v", in["op"], r.OK, want)
	}
	return r.Result
}
func (d *nativeDriver) ok(in map[string]any) map[string]any { return d.call(in, true) }
func (d *nativeDriver) reject(in map[string]any)            { d.call(in, false) }
func nativeLogin(t *testing.T, d *nativeDriver, url string, grant signedPermit) *websocket.Conn {
	t.Helper()
	d.ok(map[string]any{"op": "grant", "grant": grant})
	c := socket(t, url)
	writeSignal(t, c, d.ok(map[string]any{"op": "login"}))
	challenge := readSignal(t, c)
	writeSignal(t, c, d.ok(map[string]any{"op": "answer_login", "message": challenge}))
	d.ok(map[string]any{"op": "accept_login", "message": readSignal(t, c)})
	return c
}

func TestNativeProtocolAgainstPrivateSignaling(t *testing.T) {
	if os.Getenv("CROSS_NATIVE_PROTOCOL_TEST") == "" {
		t.Skip("C++ driver required")
	}
	s := fixture(t)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	t.Cleanup(s.Close)
	owner, token := newUser(t, s, "nativeuser")
	id, agentClaims, _ := activeSignalDevice(t, s, owner, token)
	// The SYSTEM descriptor pins device/generation; account ownership is learned
	// from the first verified platform grant, then cannot change on refresh.
	host, hostKey := nativePeer(t, s, "agent", "", id, 1)
	hostClaim := agentClaims
	hostClaim.PeerKey = hostKey
	hostGrant := testGrant(t, s, hostClaim)
	agent := nativeLogin(t, host, ts.URL, hostGrant)
	wrongOwner := hostClaim
	wrongOwner.OwnerID = "different-owner"
	wrongOwner.JTI = randomToken()
	host.reject(map[string]any{"op": "refresh", "grant": testGrant(t, s, wrongOwner)})
	controller, peer := nativePeer(t, s, "controller", owner, "", 0)
	cg := permitValue(mustCall(t, s, "POST", "/api/controller/grant", token, map[string]string{"peer_key": peer}, 200))
	control := nativeLogin(t, controller, ts.URL, cg)
	ticketFor := func() signedPermit {
		return permitValue(mustCall(t, s, "POST", "/api/devices/"+id+"/connect", token, map[string]string{"peer_key": peer}, 200))
	}
	ticket := ticketFor()
	join := controller.ok(map[string]any{"op": "join", "ticket": ticket})
	writeSignal(t, control, join)
	joined := readSignal(t, agent)
	if host.ok(map[string]any{"op": "ice", "ice": joined["ice"]})["servers"] != float64(0) {
		t.Fatal("unexpected public ICE fallback")
	}
	writeSignal(t, agent, map[string]any{"type": "offer", "user_id": hostClaim.SignalID, "remote_user_id": permitData(t, cg).SignalID, "transmission_id": hostClaim.SignalID, "sdp": "native-protocol-test"})
	offer := readSignal(t, control)
	controller.ok(map[string]any{"op": "ice", "ice": offer["ice"]})
	if offer["route_generation"] != joined["route_generation"] {
		t.Fatal("ICE route generation mismatch")
	}
	challenge := host.ok(map[string]any{"op": "challenge", "connection": "channel-one", "message": joined})
	if host.ok(map[string]any{"op": "admitted", "connection": "channel-one"})["admitted"] != false {
		t.Fatal("admitted before proof")
	}
	proof := controller.ok(map[string]any{"op": "prove", "ticket": ticket, "message": challenge})
	host.ok(map[string]any{"op": "accept_proof", "connection": "channel-one", "message": proof})
	if host.ok(map[string]any{"op": "admitted", "connection": "channel-one"})["admitted"] != true {
		t.Fatal("valid peer rejected")
	}
	host.reject(map[string]any{"op": "accept_proof", "connection": "channel-one", "message": proof})
	host.reject(map[string]any{"op": "challenge", "connection": "ticket-replay", "message": joined})
	host.reject(map[string]any{"op": "join", "ticket": ticket})
	controller.reject(map[string]any{"op": "challenge", "connection": "reverse", "message": joined})
	// Each channel has its own fresh nonce. An established channel cannot grant
	// another channel access, even when the account, device and public key match.
	ticket2 := ticketFor()
	joined["managed_ticket"] = ticket2
	challenge2 := host.ok(map[string]any{"op": "challenge", "connection": "channel-two", "message": joined})
	host.reject(map[string]any{"op": "accept_proof", "connection": "channel-two", "message": proof})
	if host.ok(map[string]any{"op": "admitted", "connection": "channel-two"})["admitted"] != false {
		t.Fatal("cross-channel replay admitted")
	}
	if host.ok(map[string]any{"op": "admitted", "connection": "channel-one"})["admitted"] != true {
		t.Fatal("unrelated admission lost")
	}
	// Signed challenge is bound to the target device and host ephemeral key.
	challenge2["device_id"] = "different-device"
	controller.reject(map[string]any{"op": "prove", "ticket": ticket2, "message": challenge2})
	ticket3 := ticketFor()
	joined["managed_ticket"] = ticket3
	challenge3 := host.ok(map[string]any{"op": "challenge", "connection": "expired", "message": joined})
	proof3 := controller.ok(map[string]any{"op": "prove", "ticket": ticket3, "message": challenge3})
	host.reject(map[string]any{"op": "accept_proof", "connection": "expired", "message": proof3, "now": time.Now().Add(11 * time.Second).Unix()})
	// A fresh agent grant can be installed without dropping existing admissions.
	hostClaim.JTI = randomToken()
	hostClaim.Expires = time.Now().Add(time.Minute).Unix()
	host.ok(map[string]any{"op": "refresh", "grant": testGrant(t, s, hostClaim)})
	host.ok(map[string]any{"op": "forget", "connection": "channel-one"})
	if host.ok(map[string]any{"op": "admitted", "connection": "channel-one"})["admitted"] != false {
		t.Fatal("disconnected channel retained admission")
	}
	// The server still independently prevents an old ticket from authorizing a route.
	writeSignal(t, control, map[string]any{"type": "leave_transmission", "transmission_id": hostClaim.SignalID})
	readSignal(t, agent)
	readSignal(t, control)
	writeSignal(t, control, join)
	if readSignal(t, control)["status"] != "failed" {
		t.Fatal("server replay accepted")
	}
}

func TestNativeProtocolRejectsWrongGrantAndPasswordFallback(t *testing.T) {
	if os.Getenv("CROSS_NATIVE_PROTOCOL_TEST") == "" {
		t.Skip("C++ driver required")
	}
	s := fixture(t)
	owner, token := newUser(t, s, "nativebad")
	d, key := nativePeer(t, s, "controller", owner, "", 0)
	valid := permitValue(mustCall(t, s, "POST", "/api/controller/grant", token, map[string]string{"peer_key": key}, 200))
	c := permitData(t, valid)
	bad := c
	bad.Role = "agent"
	d.reject(map[string]any{"op": "grant", "grant": testGrant(t, s, bad)})
	bad = c
	bad.OwnerID = "another-account"
	d.reject(map[string]any{"op": "grant", "grant": testGrant(t, s, bad)})
	bad = c
	bad.Expires = time.Now().Add(-time.Second).Unix()
	d.reject(map[string]any{"op": "grant", "grant": testGrant(t, s, bad)})
	bad = c
	bad.Audience = "cross-private-session"
	d.reject(map[string]any{"op": "grant", "grant": testGrant(t, s, bad)})
	bad = c
	bad.PeerKey = string(make([]byte, 64))
	d.reject(map[string]any{"op": "grant", "grant": testGrant(t, s, bad)})
	malformed := valid
	malformed.Signature = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	d.reject(map[string]any{"op": "grant", "grant": malformed})
	d.ok(map[string]any{"op": "grant", "grant": valid})
	d.ok(map[string]any{"op": "login"})
	d.reject(map[string]any{"op": "answer_login", "message": map[string]any{"type": "login_challenge", "user_id": c.SignalID, "device_key_version": 1, "nonce": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "password_required": true}})
	// A rejected challenge must not leave the state machine able to accept login.
	d.reject(map[string]any{"op": "accept_login", "message": map[string]any{"type": "login", "status": "success", "user_id": c.SignalID, "device_key_version": 1, "managed_protocol_version": 1}})
}

func TestNativeControllerHTTPSAccountAndDeviceFlow(t *testing.T) {
	if os.Getenv("CROSS_NATIVE_PROTOCOL_TEST") == "" {
		t.Skip("C++ driver required")
	}
	s := fixture(t)
	ts := httptest.NewTLSServer(s)
	t.Cleanup(ts.Close)
	t.Cleanup(s.Close)
	owner, token := newUser(t, s, "nativeapi")
	id, _, _ := activeSignalDevice(t, s, owner, token)
	_, otherToken := newUser(t, s, "nativeother")
	otherID, _ := newDevice(t, s, otherToken)
	d, _ := nativePeer(t, s, "controller", owner, "", 0)
	pub := base64.RawURLEncoding.EncodeToString(s.cfg.SigningKey.Public().(ed25519.PublicKey))
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}))
	d.reject(map[string]any{"op": "api_init", "origin": "http://127.0.0.1:8080", "platform_key": pub})
	d.ok(map[string]any{"op": "api_init", "origin": ts.URL, "platform_key": pub})
	d.reject(map[string]any{"op": "api_login", "username": "nativeapi", "password": "test-only-long-password"})
	d.ok(map[string]any{"op": "api_init", "origin": ts.URL, "platform_key": pub, "tls_ca_pem": ca})
	d.reject(map[string]any{"op": "api_devices"})
	d.reject(map[string]any{"op": "api_login", "username": "nativeapi", "password": "wrong-password"})
	user := d.ok(map[string]any{"op": "api_login", "username": "nativeapi", "password": "test-only-long-password"})
	if user["id"] != owner || user["role"] != "user" {
		t.Fatal("wrong native account identity")
	}
	list := d.ok(map[string]any{"op": "api_devices"})["devices"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != id {
		t.Fatal("native device account isolation failed")
	}
	d.reject(map[string]any{"op": "api_prepare", "device_id": otherID})
	prepared := d.ok(map[string]any{"op": "api_prepare", "device_id": id})
	claims := prepared["target"].(map[string]any)
	if claims["device_id"] != id || claims["peer_key"] != prepared["public_key"] {
		t.Fatal("native connection not bound to target and ephemeral key")
	}
	d.ok(map[string]any{"op": "api_logout"})
	d.reject(map[string]any{"op": "api_devices"})
	// Redirects must not forward credentials to another server, even if both
	// servers use the same test CA and an HTTP library normally follows them.
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1); w.WriteHeader(200) }))
	defer target.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	redirectCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: redirect.Certificate().Raw}))
	d.ok(map[string]any{"op": "api_init", "origin": redirect.URL, "platform_key": pub, "tls_ca_pem": redirectCA})
	d.reject(map[string]any{"op": "api_login", "username": "nativeapi", "password": "test-only-long-password"})
	if redirected.Load() != 0 {
		t.Fatal("native credentials followed HTTP redirect")
	}
}

func TestNativeTransportRequiresMutualAdmission(t *testing.T) {
	if os.Getenv("CROSS_NATIVE_PROTOCOL_TEST") == "" {
		t.Skip("C++ driver required")
	}
	s := fixture(t)
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	t.Cleanup(s.Close)
	owner, token := newUser(t, s, "transportuser")
	id, hc, _ := activeSignalDevice(t, s, owner, token)
	host, hk := nativePeer(t, s, "agent", owner, id, 1)
	hc.PeerKey = hk
	agent := nativeLogin(t, host, ts.URL, testGrant(t, s, hc))
	controller, ck := nativePeer(t, s, "controller", owner, "", 0)
	cg := permitValue(mustCall(t, s, "POST", "/api/controller/grant", token, map[string]string{"peer_key": ck}, 200))
	control := nativeLogin(t, controller, ts.URL, cg)
	cid := permitData(t, cg).SignalID
	aid := hc.SignalID
	host.ok(map[string]any{"op": "transport_wrap"})
	controller.ok(map[string]any{"op": "transport_wrap"})
	ticket := permitValue(mustCall(t, s, "POST", "/api/devices/"+id+"/connect", token, map[string]string{"peer_key": ck}, 200))
	join := controller.ok(map[string]any{"op": "transport_outgoing", "ticket": ticket})
	writeSignal(t, control, join)
	joined := readSignal(t, agent)
	host.ok(map[string]any{"op": "transport_incoming", "message": joined})
	writeSignal(t, agent, map[string]any{"type": "offer", "user_id": aid, "remote_user_id": cid, "transmission_id": aid, "sdp": "transport-test"})
	offer := readSignal(t, control)
	controller.ok(map[string]any{"op": "transport_offer", "message": offer})
	allowed := func(d *nativeDriver, remote string, want bool) {
		t.Helper()
		if d.ok(map[string]any{"op": "transport_allowed", "remote": remote})["allowed"] != want {
			t.Fatal("incorrect media admission")
		}
	}
	allowed(host, cid, false)
	allowed(controller, aid, false)
	challenge := host.ok(map[string]any{"op": "transport_connected", "remote": cid})
	if challenge["admitted"] != false {
		t.Fatal("agent admitted before proof")
	}
	// Data can arrive before the controller's local Connected callback.
	proof := controller.ok(map[string]any{"op": "transport_receive", "remote": aid, "message": challenge["message"]})
	allowed(controller, aid, false)
	ack := host.ok(map[string]any{"op": "transport_receive", "remote": cid, "message": proof["message"]})
	if ack["admitted"] != true {
		t.Fatal("agent did not complete proof")
	}
	ready := controller.ok(map[string]any{"op": "transport_receive", "remote": aid, "message": ack["message"]})
	if ready["admitted"] != false {
		t.Fatal("controller released before transport Connected")
	}
	allowed(controller, aid, false)
	ready = controller.ok(map[string]any{"op": "transport_connected", "remote": aid})
	if ready["admitted"] != true {
		t.Fatal("controller did not release authenticated transport")
	}
	allowed(host, cid, true)
	allowed(controller, aid, true)
	// MiniRTC reports route telemetry once ICE connects. It cannot grant a new
	// route, but must not accidentally disconnect the authenticated socket.
	writeSignal(t, agent, map[string]any{"type": "session_route", "transmission_id": aid, "remote_user_id": cid, "route_generation": joined["route_generation"], "route": "direct"})
	writeSignal(t, agent, map[string]any{"type": "session_report", "transmission_id": aid, "remote_user_id": cid, "alive": true})
	writeSignal(t, agent, map[string]any{"type": "offer", "user_id": aid, "remote_user_id": cid, "transmission_id": aid, "sdp": "same-route-renegotiation"})
	controller.ok(map[string]any{"op": "transport_offer", "message": readSignal(t, control)})
	allowed(controller, aid, true)
	duplicate := controller.ok(map[string]any{"op": "transport_connected", "remote": aid})
	if duplicate["admitted"] != false {
		t.Fatal("Connected released more than once")
	}
	host.ok(map[string]any{"op": "transport_expire", "now": time.Now().Add(time.Hour).Unix()})
	allowed(host, cid, true)
	// Re-authenticating signaling does not revoke already authenticated media.
	hc.JTI = randomToken()
	hc.Expires = time.Now().Add(time.Minute).Unix()
	host.ok(map[string]any{"op": "transport_restart", "grant": testGrant(t, s, hc)})
	allowed(host, cid, true)
	host.ok(map[string]any{"op": "transport_drop", "remote": cid})
	allowed(host, cid, false)
	controller.reject(map[string]any{"op": "transport_receive", "remote": aid, "message": ack["message"]})
	allowed(controller, aid, false)
}
