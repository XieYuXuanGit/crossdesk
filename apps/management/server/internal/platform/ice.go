package platform

import (
	"crypto/hmac"
	"crypto/sha1" // Coturn REST credential protocol requires HMAC-SHA1.
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ICEConfig has no public-server defaults. With no endpoints, MiniRTC gathers
// host candidates only, suitable for authorized LAN connections.
type ICEConfig struct {
	STUNURLs      []string
	TURNURLs      []string
	TURNSecret    string
	CredentialTTL time.Duration
}

var iceURL = regexp.MustCompile(`^(stun|turn):(\[[0-9A-Za-z:.%_-]+\]|[A-Za-z0-9._-]+)(:([0-9]{1,5}))?(\?transport=(udp|tcp))?$`)

func (c ICEConfig) validate() error {
	if len(c.STUNURLs) > 8 || len(c.TURNURLs) > 8 {
		return errors.New("too many private ICE endpoints")
	}
	if len(c.TURNURLs) > 0 && (len(c.TURNSecret) < 32 || len(c.TURNSecret) > 4096 || strings.ContainsAny(c.TURNSecret, "\x00\r\n")) {
		return errors.New("private TURN requires a 32-byte-or-longer shared secret")
	}
	if len(c.TURNURLs) == 0 && c.TURNSecret != "" {
		return errors.New("TURN secret configured without endpoints")
	}
	if c.CredentialTTL != 0 && (c.CredentialTTL < time.Minute || c.CredentialTTL > 24*time.Hour || c.CredentialTTL%time.Second != 0) {
		return errors.New("TURN TTL must be whole seconds between 60 and 86400")
	}
	seen := map[string]bool{}
	for _, group := range []struct {
		scheme string
		urls   []string
	}{{"stun", c.STUNURLs}, {"turn", c.TURNURLs}} {
		for _, value := range group.urls {
			m := iceURL.FindStringSubmatch(value)
			if len(value) > 512 || m == nil || m[1] != group.scheme || seen[value] {
				return errors.New("invalid or duplicate private ICE URL")
			}
			seen[value] = true
			port := 3478
			if m[4] != "" {
				port, _ = strconv.Atoi(m[4])
			}
			if port < 1 || port > 65535 || len(m[2])+1+len(strconv.Itoa(port)) > 255 || (group.scheme == "stun" && m[5] != "") || (strings.HasPrefix(m[2], "[") && !strings.Contains(m[2], ":")) {
				return errors.New("unsupported private ICE URL")
			}
		}
	}
	return nil
}
func (c ICEConfig) issue(route, peer string, now time.Time) map[string]any {
	ttl := c.CredentialTTL
	if ttl == 0 {
		ttl = time.Hour
	}
	expiry := now.Add(ttl).Unix()
	servers := []any{}
	if len(c.STUNURLs) > 0 {
		servers = append(servers, map[string]any{"urls": c.STUNURLs})
	}
	if len(c.TURNURLs) > 0 {
		username := fmt.Sprintf("%d:%s:%s", expiry, route, peer)
		mac := hmac.New(sha1.New, []byte(c.TURNSecret))
		mac.Write([]byte(username))
		servers = append(servers, map[string]any{"urls": c.TURNURLs, "username": username, "credential": base64.StdEncoding.EncodeToString(mac.Sum(nil)), "expires_at": expiry})
	}
	return map[string]any{"version": 1, "id": route, "expires_at": expiry, "servers": servers}
}
