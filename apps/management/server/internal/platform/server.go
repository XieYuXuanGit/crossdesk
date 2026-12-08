package platform

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

//go:embed schema.sql
var schema string

type Config struct {
	Origin         string
	SigningKey     ed25519.PrivateKey
	EKRoots        *x509.CertPool
	ICE            ICEConfig
	NativePackages *NativePackages
	ClientTLSCAPEM string
}
type Server struct {
	DB      *pgxpool.Pool
	cfg     Config
	mux     *http.ServeMux
	limiter limiter
	signal  *signalHub
}
type principal struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}
type device struct {
	ID         string     `json:"id"`
	Owner      string     `json:"owner_id"`
	Name       string     `json:"name"`
	Status     string     `json:"status"`
	Generation int64      `json:"generation"`
	LastSeen   *time.Time `json:"last_seen"`
	Online     bool       `json:"online"`
}
type apiError struct {
	status int
	code   string
}

func (e apiError) Error() string    { return e.code }
func bad(code string) error         { return apiError{400, code} }
func unavailable(code string) error { return apiError{503, code} }

var notFound = apiError{404, "NOT_FOUND"}
var unauthorized = apiError{401, "UNAUTHORIZED"}

type endpoint func(http.ResponseWriter, *http.Request) error

func (s *Server) route(pattern string, fn endpoint) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if err := fn(w, r); err != nil {
			var e apiError
			if !errors.As(err, &e) {
				slog.Error("API operation failed", "route", r.Pattern)
				e = apiError{500, "INTERNAL_ERROR"}
			}
			respond(w, e.status, map[string]string{"error": e.code})
		}
	})
}
func New(db *pgxpool.Pool, cfg Config) (*Server, error) {
	if err := cfg.ICE.validate(); err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("origin must be scheme://host[:port]")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")) {
		return nil, errors.New("HTTPS required outside loopback")
	}
	if len(cfg.SigningKey) != ed25519.PrivateKeySize {
		return nil, errors.New("persistent Ed25519 signing key required")
	}
	if cfg.NativePackages != nil && u.Scheme != "https" {
		return nil, errors.New("native distributions require an HTTPS platform origin")
	}
	if len(cfg.ClientTLSCAPEM) > 128*1024 || (cfg.ClientTLSCAPEM != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(cfg.ClientTLSCAPEM))) {
		return nil, errors.New("invalid native client CA bundle")
	}
	s := &Server{DB: db, cfg: cfg, mux: http.NewServeMux()}
	s.signal = newSignalHub(s)
	s.route("GET /api/health", func(w http.ResponseWriter, r *http.Request) error {
		if err := db.Ping(r.Context()); err != nil {
			return unavailable("DATABASE_UNAVAILABLE")
		}
		return respond(w, 200, map[string]any{"status": "ok", "tpm_trust_configured": cfg.EKRoots != nil, "native_clients_ready": false, "native_packages_available": cfg.NativePackages != nil})
	})
	s.route("POST /api/auth/register", s.register)
	s.route("POST /api/auth/login", s.login)
	s.route("POST /api/auth/logout", s.logout)
	s.route("GET /api/me", s.me)
	s.route("GET /api/devices", s.devices)
	s.route("POST /api/devices", s.addDevice)
	s.route("POST /api/devices/{id}/disable", s.disableDevice)
	s.route("POST /api/devices/{id}/reissue", s.reissueDevice)
	s.route("GET /api/audit", s.auditList)
	s.route("GET /api/rebind-requests", s.rebindRequests)
	s.route("POST /api/devices/{id}/rebind-request", s.requestRebind)
	s.route("POST /api/rebind-requests/{id}/reject", s.rejectRebind)
	s.route("POST /api/agent/enroll/start", s.enrollStart)
	s.route("POST /api/agent/enroll/finish", s.enrollFinish)
	s.route("POST /api/agent/login/start", s.agentLoginStart)
	s.route("POST /api/agent/login/finish", s.agentLoginFinish)
	s.route("GET /api/platform-key", func(w http.ResponseWriter, r *http.Request) error {
		return respond(w, 200, map[string]string{"algorithm": "Ed25519", "public_key": base64.RawURLEncoding.EncodeToString(cfg.SigningKey.Public().(ed25519.PublicKey))})
	})
	s.route("POST /api/controller/grant", s.controllerGrant)
	s.route("POST /api/devices/{id}/connect", s.connectionPermit)
	s.mux.HandleFunc("GET /api/signal", s.signal.serve)
	s.route("GET /api/downloads/controller", s.controllerDownload)
	s.route("GET /api/downloads/agent/{token}", s.agentDownload)
	return s, nil
}
func Migrate(ctx context.Context, db *pgxpool.Pool) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(704920261207)"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, schema); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if r.Method != "GET" && r.Method != "HEAD" {
		if origin := r.Header.Get("Origin"); origin != "" && origin != s.cfg.Origin {
			respond(w, 403, map[string]string{"error": "ORIGIN_REJECTED"})
			return
		}
		if _, err := r.Cookie("cross_session"); err == nil && r.Header.Get("Origin") != s.cfg.Origin && r.Header.Get("Authorization") == "" {
			respond(w, 403, map[string]string{"error": "ORIGIN_REQUIRED"})
			return
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.limiter.allow(host, r.URL.Path) {
		respond(w, 429, map[string]string{"error": "RATE_LIMITED"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	s.mux.ServeHTTP(w, r)
}
func decode(r *http.Request, v any) error {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return apiError{415, "JSON_REQUIRED"}
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return bad("INVALID_JSON")
	}
	if d.Decode(new(any)) != io.EOF {
		return bad("INVALID_JSON")
	}
	return nil
}
func respond(w http.ResponseWriter, status int, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(v)
}
func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func digest(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func sessionToken(r *http.Request) string {
	if v := r.Header.Get("Authorization"); strings.HasPrefix(v, "Bearer ") {
		return strings.TrimPrefix(v, "Bearer ")
	}
	if c, e := r.Cookie("cross_session"); e == nil {
		return c.Value
	}
	return ""
}
func (s *Server) user(r *http.Request) (principal, error) {
	var p principal
	token := sessionToken(r)
	if len(token) != 43 {
		return p, unauthorized
	}
	err := s.DB.QueryRow(r.Context(), `SELECT u.id,u.username,u.role FROM platform_users u JOIN platform_sessions s ON s.user_id=u.id WHERE s.token_hash=$1 AND s.expires_at>now()`, digest(token)).Scan(&p.ID, &p.Username, &p.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, unauthorized
	}
	return p, err
}

var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,39}$`)

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) error {
	var c credentials
	if err := decode(r, &c); err != nil {
		return err
	}
	c.Username = strings.ToLower(strings.TrimSpace(c.Username))
	if !usernameRE.MatchString(c.Username) || len(c.Password) < 12 || len(c.Password) > 72 {
		return bad("INVALID_USERNAME_OR_PASSWORD_LENGTH")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(c.Password), 12)
	if err != nil {
		return err
	}
	id := randomToken()
	_, err = s.DB.Exec(r.Context(), `INSERT INTO platform_users(id,username,password_hash) VALUES($1,$2,$3)`, id, c.Username, h)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return apiError{409, "USERNAME_UNAVAILABLE"}
	}
	if err != nil {
		return err
	}
	return respond(w, 201, principal{id, c.Username, "user"})
}

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("not-a-real-account-password"), 12)

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var c credentials
	if err := decode(r, &c); err != nil {
		return err
	}
	if len(c.Password) > 72 {
		return unauthorized
	}
	var p principal
	var h []byte
	err := s.DB.QueryRow(r.Context(), `SELECT id,username,role,password_hash FROM platform_users WHERE username=$1`, strings.ToLower(strings.TrimSpace(c.Username))).Scan(&p.ID, &p.Username, &p.Role, &h)
	if errors.Is(err, pgx.ErrNoRows) {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(c.Password))
		return unauthorized
	}
	if err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword(h, []byte(c.Password)) != nil {
		return unauthorized
	}
	token := randomToken()
	_, err = s.DB.Exec(r.Context(), `INSERT INTO platform_sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '24 hours')`, digest(token), p.ID)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: "cross_session", Value: token, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(s.cfg.Origin, "https://"), SameSite: http.SameSiteStrictMode, MaxAge: 86400})
	return respond(w, 200, map[string]any{"user": p, "token": token, "expires_in": 86400})
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	_, err := s.DB.Exec(r.Context(), `DELETE FROM platform_sessions WHERE token_hash=$1`, digest(sessionToken(r)))
	if err != nil {
		return err
	}
	s.signal.revokeSession(digest(sessionToken(r)))
	http.SetCookie(w, &http.Cookie{Name: "cross_session", Value: "", Path: "/", HttpOnly: true, Secure: strings.HasPrefix(s.cfg.Origin, "https://"), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	return respond(w, 200, map[string]bool{"ok": true})
}
func (s *Server) me(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	return respond(w, 200, p)
}
func (s *Server) devices(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	rows, e := s.DB.Query(r.Context(), `SELECT id,owner_id,name,status,generation,last_seen FROM platform_devices WHERE owner_id=$1 OR $2='admin' ORDER BY created_at DESC LIMIT 500`, p.ID, p.Role)
	if e != nil {
		return e
	}
	defer rows.Close()
	out := []device{}
	for rows.Next() {
		var d device
		if e = rows.Scan(&d.ID, &d.Owner, &d.Name, &d.Status, &d.Generation, &d.LastSeen); e != nil {
			return e
		}
		d.Online = d.Status == "active" && s.signal.deviceOnline(d.ID, d.Generation)
		out = append(out, d)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	return respond(w, 200, out)
}
func audit(ctx context.Context, tx pgx.Tx, p principal, owner, id, action string) error {
	_, e := tx.Exec(ctx, `INSERT INTO platform_audit(owner_id,actor_id,device_id,action) VALUES($1,$2,$3,$4)`, owner, p.ID, id, action)
	return e
}
func (s *Server) addDevice(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	var in struct {
		Name string `json:"name"`
	}
	if e = decode(r, &in); e != nil {
		return e
	}
	in.Name = strings.TrimSpace(in.Name)
	if len(in.Name) < 1 || len(in.Name) > 120 {
		return bad("INVALID_DEVICE_NAME")
	}
	d := device{ID: randomToken(), Owner: p.ID, Name: in.Name, Status: "pending", Generation: 1}
	token := randomToken()
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	_, e = tx.Exec(r.Context(), `INSERT INTO platform_devices(id,owner_id,name,enrollment_hash) VALUES($1,$2,$3,$4)`, d.ID, p.ID, d.Name, digest(token))
	if e != nil {
		return e
	}
	if e = audit(r.Context(), tx, p, p.ID, d.ID, "device.created"); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	return respond(w, 201, map[string]any{"device": d, "download_url": s.cfg.Origin + "/api/downloads/agent/" + token})
}
func (s *Server) mutateDevice(w http.ResponseWriter, r *http.Request, reissue bool) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	tx, e := s.DB.Begin(r.Context())
	if e != nil {
		return e
	}
	defer tx.Rollback(r.Context())
	var owner string
	e = tx.QueryRow(r.Context(), `SELECT owner_id FROM platform_devices WHERE id=$1 AND (owner_id=$2 OR $3='admin') FOR UPDATE`, r.PathValue("id"), p.ID, p.Role).Scan(&owner)
	if errors.Is(e, pgx.ErrNoRows) {
		return notFound
	}
	if e != nil {
		return e
	}
	status, action := "disabled", "device.disabled"
	var hash *string
	token := ""
	if reissue {
		status = "pending"
		action = "device.reissued"
		token = randomToken()
		h := digest(token)
		hash = &h
	}
	_, e = tx.Exec(r.Context(), `UPDATE platform_devices SET status=$2,generation=generation+1,enrollment_hash=$3,public_key=NULL,ek_fingerprint=NULL,last_seen=NULL WHERE id=$1`, r.PathValue("id"), status, hash)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(r.Context(), `DELETE FROM platform_challenges WHERE device_id=$1`, r.PathValue("id")); e != nil {
		return e
	}
	if reissue {
		if _, e = tx.Exec(r.Context(), `UPDATE platform_rebind_requests SET status='approved',resolved_at=now() WHERE device_id=$1 AND status='pending'`, r.PathValue("id")); e != nil {
			return e
		}
	}
	if e = audit(r.Context(), tx, p, owner, r.PathValue("id"), action); e != nil {
		return e
	}
	if e = tx.Commit(r.Context()); e != nil {
		return e
	}
	s.signal.revokeDevice(r.PathValue("id"))
	out := map[string]any{"status": status}
	if reissue {
		out["download_url"] = s.cfg.Origin + "/api/downloads/agent/" + token
	}
	return respond(w, 200, out)
}
func (s *Server) disableDevice(w http.ResponseWriter, r *http.Request) error {
	return s.mutateDevice(w, r, false)
}
func (s *Server) reissueDevice(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	if p.Role != "admin" {
		return apiError{403, "ADMIN_REQUIRED"}
	}
	return s.mutateDevice(w, r, true)
}
func (s *Server) auditList(w http.ResponseWriter, r *http.Request) error {
	p, e := s.user(r)
	if e != nil {
		return e
	}
	rows, e := s.DB.Query(r.Context(), `SELECT id,actor_id,device_id,action,created_at FROM platform_audit WHERE owner_id=$1 OR $2='admin' ORDER BY id DESC LIMIT 100`, p.ID, p.Role)
	if e != nil {
		return e
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var actor, device, action string
		var at time.Time
		if e = rows.Scan(&id, &actor, &device, &action, &at); e != nil {
			return e
		}
		out = append(out, map[string]any{"id": id, "actor_id": actor, "device_id": device, "action": action, "created_at": at})
	}
	if e = rows.Err(); e != nil {
		return e
	}
	return respond(w, 200, out)
}
func (s *Server) controllerDownload(w http.ResponseWriter, r *http.Request) error {
	if s.cfg.NativePackages == nil {
		return unavailable("CONTROLLER_BUILD_PENDING")
	}
	return serveNativeBundle(w, s.cfg.NativePackages.controller, "cross-platform.json", s.nativeConfiguration())
}
func (s *Server) agentDownload(w http.ResponseWriter, r *http.Request) error {
	var id string
	var generation int64
	e := s.DB.QueryRow(r.Context(), `SELECT id,generation FROM platform_devices WHERE enrollment_hash=$1 AND status='pending'`, digest(r.PathValue("token"))).Scan(&id, &generation)
	if errors.Is(e, pgx.ErrNoRows) {
		return notFound
	}
	if e != nil {
		return e
	}
	if s.cfg.NativePackages == nil {
		return unavailable("AGENT_BUILD_PENDING")
	}
	request := map[string]any{"operation": "enroll", "config": s.nativeConfiguration(), "token": r.PathValue("token")}
	binding := map[string]any{"version": 1, "device_id": id, "generation": generation, "request": request}
	return serveNativeBundle(w, s.cfg.NativePackages.agent, "enrollment.json", binding)
}

// Grants are canonical JSON payloads with a detached Ed25519 signature; clients
// must pin the deployment key through their trusted installer configuration.
func (s *Server) grant(claims any) (map[string]string, error) {
	b, e := json.Marshal(claims)
	if e != nil {
		return nil, e
	}
	return map[string]string{"payload": base64.RawURLEncoding.EncodeToString(b), "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.cfg.SigningKey, b))}, nil
}

type bucket struct {
	count int
	until time.Time
}
type limiter struct {
	sync.Mutex
	entries map[string]bucket
}

func (l *limiter) allow(ip, path string) bool {
	l.Lock()
	defer l.Unlock()
	if l.entries == nil {
		l.entries = map[string]bucket{}
	}
	now := time.Now()
	if len(l.entries) > 10000 {
		for k, v := range l.entries {
			if now.After(v.until) {
				delete(l.entries, k)
			}
		}
		if len(l.entries) > 10000 {
			return false
		}
	}
	group, limit := "general", 180
	if strings.HasPrefix(path, "/api/auth/") {
		group, limit = "auth", 20
	}
	if strings.HasPrefix(path, "/api/agent/") {
		group, limit = "agent", 30
	}
	key := ip + ":" + group
	b := l.entries[key]
	if now.After(b.until) {
		b = bucket{until: now.Add(time.Minute)}
	}
	b.count++
	l.entries[key] = b
	return b.count <= limit
}
func BootstrapAdmin(ctx context.Context, db *pgxpool.Pool, name, password string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if !usernameRE.MatchString(name) || len(password) < 12 || len(password) > 72 {
		return fmt.Errorf("invalid username or password length")
	}
	h, e := bcrypt.GenerateFromPassword([]byte(password), 12)
	if e != nil {
		return e
	}
	_, e = db.Exec(ctx, `INSERT INTO platform_users(id,username,password_hash,role) VALUES($1,$2,$3,'admin')`, randomToken(), name, h)
	return e
}
