package platform

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPrivateICECredentialsAndNativeCompatibility(t *testing.T) {
	c := ICEConfig{STUNURLs: []string{"stun:relay.internal:3478"}, TURNURLs: []string{"turn:relay.internal:3478?transport=udp", "turn:relay.internal:3478?transport=tcp"}, TURNSecret: strings.Repeat("test-only-private-secret-", 2), CredentialTTL: time.Hour}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	route := strings.Repeat("a", 32)
	now := time.Now()
	agent := c.issue(route, "100000001", now)
	viewer := c.issue(route, "C-100000002", now)
	server := agent["servers"].([]any)[1].(map[string]any)
	other := viewer["servers"].([]any)[1].(map[string]any)
	if server["username"] == other["username"] || server["credential"] == other["credential"] {
		t.Fatal("shared TURN endpoint credentials")
	}
	mac := hmac.New(sha1.New, []byte(c.TURNSecret))
	mac.Write([]byte(server["username"].(string)))
	if server["credential"] != base64.StdEncoding.EncodeToString(mac.Sum(nil)) || server["expires_at"] != now.Add(time.Hour).Unix() {
		t.Fatal("invalid Coturn credential")
	}
	payload, _ := json.Marshal(agent)
	if strings.Contains(string(payload), c.TURNSecret) {
		t.Fatal("TURN shared secret leaked")
	}
	if os.Getenv("CROSS_NATIVE_PROTOCOL_TEST") != "" {
		s := fixture(t)
		d, _ := nativePeer(t, s, "controller", "ice-test", "", 0)
		if d.ok(map[string]any{"op": "ice", "ice": agent})["servers"] != float64(3) {
			t.Fatal("MiniRTC rejected private TURN configuration")
		}
		d.ok(map[string]any{"op": "ice", "ice": viewer})
		d.reject(map[string]any{"op": "ice", "ice": c.issue(route, "100000001", now.Add(-2*time.Hour))})
	}
}
func TestPrivateICERejectsIncompleteOrUnsupportedConfiguration(t *testing.T) {
	for _, cfg := range []ICEConfig{
		{TURNURLs: []string{"turn:private.invalid:3478"}},
		{TURNSecret: strings.Repeat("x", 32)},
		{STUNURLs: []string{"stun:private.invalid:0"}},
		{STUNURLs: []string{"stun:private.invalid?transport=tcp"}},
		{TURNURLs: []string{"turns:private.invalid:5349"}, TURNSecret: strings.Repeat("x", 32)},
		{TURNURLs: []string{"turn:private.invalid:3478"}, TURNSecret: strings.Repeat("x", 32), CredentialTTL: time.Second},
		{STUNURLs: []string{"stun:private.invalid:3478", "stun:private.invalid:3478"}},
	} {
		if cfg.validate() == nil {
			t.Fatal("invalid ICE configuration accepted")
		}
	}
	empty := ICEConfig{}
	if empty.validate() != nil {
		t.Fatal("LAN-only configuration rejected")
	}
	if len(empty.issue(strings.Repeat("b", 32), "100000001", time.Now())["servers"].([]any)) != 0 {
		t.Fatal("unexpected fallback server")
	}
}
