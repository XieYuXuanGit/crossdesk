package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/XieYuXuanGit/crossdesk/apps/management/server/internal/platform"
	"github.com/jackc/pgx/v5/pgxpool"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
func run() error {
	if len(os.Args) > 1 && os.Args[1] == "keygen" {
		_, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return e
		}
		fmt.Println(base64.RawStdEncoding.EncodeToString(key.Seed()))
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dsn := os.Getenv("CROSS_DATABASE_URL")
	if dsn == "" {
		return errors.New("CROSS_DATABASE_URL is required")
	}
	db, e := pgxpool.New(ctx, dsn)
	if e != nil {
		return errors.New("database configuration invalid")
	}
	defer db.Close()
	if e = db.Ping(ctx); e != nil {
		return errors.New("database unavailable")
	}
	if e = platform.Migrate(ctx, db); e != nil {
		return e
	}
	if len(os.Args) > 1 && os.Args[1] == "create-admin" {
		password, e := os.ReadFile(os.Getenv("CROSS_ADMIN_PASSWORD_FILE"))
		if e != nil {
			return errors.New("CROSS_ADMIN_PASSWORD_FILE required")
		}
		return platform.BootstrapAdmin(ctx, db, os.Getenv("CROSS_ADMIN_USERNAME"), strings.TrimSuffix(strings.TrimSuffix(string(password), "\n"), "\r"))
	}
	data, e := os.ReadFile(os.Getenv("CROSS_SIGNING_KEY_FILE"))
	if e != nil {
		return errors.New("CROSS_SIGNING_KEY_FILE required")
	}
	seed, e := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if e != nil || len(seed) != ed25519.SeedSize {
		return errors.New("invalid signing seed")
	}
	var roots *x509.CertPool
	if file := os.Getenv("CROSS_TPM_ROOTS_FILE"); file != "" {
		pem, e := os.ReadFile(file)
		if e != nil {
			return e
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return errors.New("TPM roots file contains no certificates")
		}
	}
	origin := os.Getenv("CROSS_ORIGIN")
	if origin == "" {
		origin = "http://127.0.0.1:8080"
	}
	ice := platform.ICEConfig{STUNURLs: strings.Fields(os.Getenv("CROSS_STUN_URLS")), TURNURLs: strings.Fields(os.Getenv("CROSS_TURN_URLS"))}
	if f := os.Getenv("CROSS_TURN_SECRET_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return errors.New("cannot read private TURN secret")
		}
		ice.TURNSecret = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	}
	if value := os.Getenv("CROSS_TURN_TTL_SECONDS"); value != "" {
		n, err := strconv.ParseInt(value, 10, 32)
		if err != nil || n < 60 || n > 86400 {
			return errors.New("TURN TTL must be 60 to 86400 seconds")
		}
		ice.CredentialTTL = time.Duration(n) * time.Second
	}
	var packages *platform.NativePackages
	if directory := os.Getenv("CROSS_NATIVE_PACKAGES_DIR"); directory != "" {
		packages, e = platform.LoadNativePackages(directory)
		if e != nil {
			return errors.New("native distribution package validation failed")
		}
	}
	var clientCA []byte
	if file := os.Getenv("CROSS_CLIENT_CA_FILE"); file != "" {
		clientCA, e = os.ReadFile(file)
		if e != nil {
			return errors.New("client CA file unavailable")
		}
	}
	app, e := platform.New(db, platform.Config{Origin: origin, SigningKey: ed25519.NewKeyFromSeed(seed), EKRoots: roots, ICE: ice, NativePackages: packages, ClientTLSCAPEM: string(clientCA)})
	if e != nil {
		return e
	}
	defer app.Close()
	addr := os.Getenv("CROSS_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	if strings.HasPrefix(origin, "http://") && addr != "127.0.0.1:8080" {
		return errors.New("plain HTTP development mode must bind 127.0.0.1:8080")
	}
	tlsCert, tlsKey := os.Getenv("CROSS_TLS_CERT_FILE"), os.Getenv("CROSS_TLS_KEY_FILE")
	if (tlsCert == "") != (tlsKey == "") {
		return errors.New("both TLS certificate and key files are required")
	}
	listenHost, _, listenErr := net.SplitHostPort(addr)
	if listenErr != nil {
		return errors.New("CROSS_LISTEN must be host:port")
	}
	loopback := net.ParseIP(listenHost) != nil && net.ParseIP(listenHost).IsLoopback()
	if !loopback && tlsCert == "" {
		return errors.New("non-loopback listener requires TLS; use loopback behind a TLS reverse proxy")
	}
	var handler http.Handler = app
	if root := os.Getenv("CROSS_WEB_ROOT"); root != "" {
		if _, err := os.Stat(filepath.Join(root, "index.html")); err != nil {
			return errors.New("CROSS_WEB_ROOT must contain built index.html")
		}
		files := http.FileServer(http.Dir(root))
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				app.ServeHTTP(w, r)
				return
			}
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
			files.ServeHTTP(w, r)
		})
	}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				db.Exec(ctx, `DELETE FROM platform_consumed_permits WHERE expires_at < now()`)
				db.Exec(ctx, `DELETE FROM platform_challenges WHERE expires_at < now()`)
				db.Exec(ctx, `DELETE FROM platform_sessions WHERE expires_at < now()`)
			}
		}
	}()
	server := &http.Server{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 * 1024}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
	}()
	log.Printf("management API listening on %s; Windows integration pending", addr)
	if tlsCert != "" {
		e = server.ListenAndServeTLS(tlsCert, tlsKey)
	} else {
		e = server.ListenAndServe()
	}
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
