// Command devportal is a DEV ONLY stand-in for the Portal side of HsuLab Connect. It implements the
// endpoints Connect uses (P1 to P7) so that connect-api and the relay can run against it locally.
//
// DEV ONLY: it has no real login, its bearer tokens are guessable ("dev:<username>"), and its
// signing keys are generated on first start and stored in DEVPORTAL_STATE_DIR. It is built only by
// deploy/local/ and is never part of a release image or the release build.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// devUser is one seeded Portal user. Admin users may sign join tokens and reduce access anywhere.
type devUser struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Admin    bool   `json:"admin"`
	// HasPasskey is emitted per user in P1 as hasPasskey. owner-a has a passkey, owner-b does not, so
	// both the passkey path (refused first-use root) and the first-use root path run in the harness.
	HasPasskey bool `json:"hasPasskey"`
}

// The dev users. The IDs are fixed so that scripts can refer to them.
var devUsers = []devUser{
	{ID: "0a000000-0000-4000-8000-00000000000a", Username: "owner-a", Admin: true, HasPasskey: true},
	// owner-b is an administrator too: the LAB check enrolls machine-c as an administrator (PROTOCOL.md 12.1a).
	{ID: "0b000000-0000-4000-8000-00000000000b", Username: "owner-b", Admin: true, HasPasskey: false},
	// owner-c has no passkey: the third person of the harness (sharing, requests, shared-server accounts).
	{ID: "0c000000-0000-4000-8000-00000000000c", Username: "owner-c", Admin: false, HasPasskey: false},
}

// devRoute is one P1 machineRoutes entry (DEV ONLY, set through /dev/route).
type devRoute struct {
	RouteID   string `json:"routeId"`
	Host      string `json:"host"`
	MachineID string `json:"machineId"`
	Service   string `json:"service"`
	Mode      string `json:"mode"`
	Lease     any    `json:"lease"`
	Revision  int64  `json:"revision"`
}

const (
	issuer   = "https://portal.hsulab.net"
	audience = "https://connect.hsulab.net"
)

type server struct {
	mu         sync.Mutex
	stateDir   string
	bridgeTok  string
	signPriv   ed25519.PrivateKey
	signPub    ed25519.PublicKey
	jwtPriv    *ecdsa.PrivateKey
	generation int64
	disabled   map[string]bool
	routes     map[string]devRoute // routeId -> entry (P1 machineRoutes)
	sinks      map[string][]json.RawMessage
	snapshot   []byte // cached envelope for the current generation
	digest     string
	devices    map[string]string // device_code -> username ("" until approved)
	userCodes  map[string]string // user_code -> device_code
}

func main() {
	stateDir := envOr("DEVPORTAL_STATE_DIR", "/state")
	listen := envOr("DEVPORTAL_LISTEN", ":443")
	s := &server{
		stateDir:   stateDir,
		bridgeTok:  envOr("HSULAB_PORTAL_BRIDGE_TOKEN", "dev-bridge-token"),
		disabled:   map[string]bool{},
		routes:     map[string]devRoute{},
		devices:    map[string]string{},
		userCodes:  map[string]string{},
		sinks:      map[string][]json.RawMessage{},
		generation: 1,
	}
	if err := s.loadKeys(); err != nil {
		log.Fatalf("devportal: keys: %v", err)
	}
	if err := s.rebuild(); err != nil {
		log.Fatalf("devportal: snapshot: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/connect-token-keys.json", s.jwks)
	mux.HandleFunc("GET /api/v1/connect-bridge/stream-keys", s.streamKeys)
	mux.HandleFunc("GET /api/v1/connect-bridge/stream", s.stream)
	mux.HandleFunc("POST /api/v1/connect-bridge/notify", s.sink("notify"))
	mux.HandleFunc("POST /api/v1/connect-bridge/leases/renew", s.sink("leases"))
	mux.HandleFunc("POST /api/v1/connect-bridge/machine-events", s.sink("machine-events"))
	mux.HandleFunc("POST /api/v1/me/connect-token", s.connectToken)
	mux.HandleFunc("GET /api/v1/me", s.me)
	mux.HandleFunc("GET /api/v1/me/passkeys", s.passkeys)
	mux.HandleFunc("GET /api/v1/cli/config", s.cliConfig)
	mux.HandleFunc("GET /.well-known/openid-configuration", s.openIDConfig)
	mux.HandleFunc("POST /oauth/device/code", s.deviceCode)
	mux.HandleFunc("POST /oauth/token", s.oauthToken)
	mux.HandleFunc("POST /oauth/revoke", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("POST /dev/device/approve", s.approveDevice)
	mux.HandleFunc("GET /dev/users", s.devUsers)
	mux.HandleFunc("GET /dev/token", s.devToken)
	mux.HandleFunc("POST /dev/bump", s.bump)
	mux.HandleFunc("POST /dev/disable", s.disable)
	mux.HandleFunc("GET /dev/sinks", s.listSinks)
	mux.HandleFunc("POST /dev/route", s.putRoute)
	mux.HandleFunc("POST /dev/route/delete", s.deleteRoute)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })

	log.Printf("devportal: DEV ONLY stand-in for Portal listening on %s (issuer %s)", listen, issuer)
	certFile, keyFile := os.Getenv("DEVPORTAL_TLS_CERT"), os.Getenv("DEVPORTAL_TLS_KEY")
	srv := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	var err error
	if certFile != "" {
		err = srv.ListenAndServeTLS(certFile, keyFile)
	} else {
		err = srv.ListenAndServe()
	}
	log.Fatal(err)
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// loadKeys creates the Ed25519 stream key (P1 signer) and the ES256 token key (P6/P7) on first use.
func (s *server) loadKeys() error {
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return err
	}
	edPath := filepath.Join(s.stateDir, "stream-ed25519.seed")
	seed, err := os.ReadFile(edPath) //nolint:gosec // DEV ONLY state file under DEVPORTAL_STATE_DIR
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return err
		}
		if err := os.WriteFile(edPath, seed, 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if len(seed) != ed25519.SeedSize {
		return errors.New("stream seed has the wrong size")
	}
	s.signPriv = ed25519.NewKeyFromSeed(seed)
	s.signPub = s.signPriv.Public().(ed25519.PublicKey)

	ecPath := filepath.Join(s.stateDir, "token-es256.pem")
	pemData, err := os.ReadFile(ecPath) //nolint:gosec // DEV ONLY state file under DEVPORTAL_STATE_DIR
	if errors.Is(err, os.ErrNotExist) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return err
		}
		pemData = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := os.WriteFile(ecPath, pemData, 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		return errors.New("token key is not PEM")
	}
	k, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	s.jwtPriv = k
	return nil
}

// jwkThumb is the key ID of a P1/P2 Ed25519 key.
func jwkThumb(pub ed25519.PublicKey) string { return policy.KeyIDFor(pub) }

// devPasskeyPublicKey is owner-a's dev passkey public key (base64url). Nothing signs with it: it only lets the harness
// check the P1 passkeyKeyIds rule (PROTOCOL.md 12.1a) against the key that /api/v1/me/passkeys lists.
const devPasskeyPublicKey = "ZGV2LXBhc3NrZXktcHVibGljLWtleS1vd25lci1h" //nolint:gosec // G101: fixed dev fixture, not a secret

// passkeyKeyIDsOf lists the signing passkeys of a dev user as Portal does in P1 passkeyKeyIds: sha256:<hex SHA-256 of
// the stored key bytes>. A user without a passkey has an empty list.
func passkeyKeyIDsOf(u devUser) []string {
	if !u.HasPasskey {
		return []string{}
	}
	raw, err := policy.DecodeBase64URL(devPasskeyPublicKey)
	if err != nil {
		return []string{}
	}
	return []string{policy.KeyIDFor(raw)}
}

// rebuild signs the current P1 snapshot. It runs on start and after every dev mutation.
func (s *server) rebuild() error {
	users := make([]map[string]any, 0, len(devUsers))
	for _, u := range devUsers {
		status := "ACTIVE"
		if s.disabled[u.Username] {
			status = "DISABLED"
		}
		users = append(users, map[string]any{
			"id": u.ID, "username": u.Username, "email": nil, "name": nil, "picture": nil,
			"status": status, "roles": []string{}, "admin": u.Admin, "hasPasskey": u.HasPasskey,
			"passkeyKeyIds": passkeyKeyIDsOf(u),
		})
	}
	routes := make([]devRoute, 0, len(s.routes))
	for _, rt := range s.routes {
		routes = append(routes, rt)
	}
	kid := jwkThumb(s.signPub)
	members := map[string]any{
		"format": 1, "generation": s.generation, "keyId": kid, "issuedAt": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"users": users, "roles": []any{}, "revokedSessions": []any{}, "machineRoutes": routes,
		"streamKeys": []map[string]any{{
			"kid": kid, "x": policy.EncodeBase64URL(s.signPub), "notBefore": "2026-01-01T00:00:00.000Z",
			"notAfter": nil, "prevKid": nil, "endorsement": nil,
		}},
	}
	raw, err := json.Marshal(members)
	if err != nil {
		return err
	}
	body, err := jcs.Canonicalize(raw)
	if err != nil {
		return err
	}
	// The digest covers the canonical body without issuedAt (CONNECT-BRIDGE P1).
	delete(members, "issuedAt")
	noIssued, err := json.Marshal(members)
	if err != nil {
		return err
	}
	canonNoIssued, err := jcs.Canonicalize(noIssued)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(canonNoIssued)
	env, err := json.Marshal(map[string]any{
		"kind": "snapshot", "generation": s.generation, "digest": hex.EncodeToString(sum[:]),
		"keyId": kid, "body": string(body), "signature": policy.EncodeBase64URL(ed25519.Sign(s.signPriv, body)),
	})
	if err != nil {
		return err
	}
	s.snapshot = env
	s.digest = hex.EncodeToString(sum[:])
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// bearerUser maps "Bearer dev:<username>" to a dev user. DEV ONLY: the token is guessable by design.
func bearerUser(r *http.Request) (devUser, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer dev:") {
		return devUser{}, false
	}
	name := strings.TrimPrefix(h, "Bearer dev:")
	for _, u := range devUsers {
		if u.Username == name {
			return u, true
		}
	}
	return devUser{}, false
}

func (s *server) requireBridge(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization") != "Bearer "+s.bridgeTok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "bridge_credential_rejected"})
		return false
	}
	return true
}

func (s *server) jwks(w http.ResponseWriter, _ *http.Request) {
	x := make([]byte, 32)
	y := make([]byte, 32)
	s.jwtPriv.X.FillBytes(x)
	s.jwtPriv.Y.FillBytes(y)
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": ecKeyID(s.jwtPriv),
		"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y),
	}}})
}

func ecKeyID(k *ecdsa.PrivateKey) string {
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:8])
}

func (s *server) streamKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "OKP", "crv": "Ed25519", "x": policy.EncodeBase64URL(s.signPub),
		"kid": jwkThumb(s.signPub), "alg": "EdDSA", "use": "sig",
	}}})
}

func (s *server) stream(w http.ResponseWriter, r *http.Request) {
	if !s.requireBridge(w, r) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	gen := r.URL.Query().Get("generation")
	if gen == strconv.FormatInt(s.generation, 10) && r.URL.Query().Get("digest") == s.digest {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(s.snapshot)
}

func (s *server) sink(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.requireBridge(w, r) {
			return
		}
		var raw json.RawMessage
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&raw); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"code": "bad_json"})
			return
		}
		s.mu.Lock()
		s.sinks[name] = append(s.sinks[name], raw)
		s.mu.Unlock()
		log.Printf("devportal: sink %s: %s", name, string(raw))
		if name == "notify" {
			writeJSON(w, http.StatusOK, map[string]any{"dropped": []any{}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}
}

// connectToken is P6: it mints an ES256 access token for the caller with aud = connect.hsulab.net.
func (s *server) connectToken(w http.ResponseWriter, r *http.Request) {
	u, ok := bearerUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "unauthenticated"})
		return
	}
	var body struct {
		Resource string `json:"resource"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Resource != audience {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"code": "bad_resource"})
		return
	}
	now := time.Now()
	s.mu.Lock()
	disabled := s.disabled[u.Username]
	s.mu.Unlock()
	if disabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"code": "user_disabled"})
		return
	}
	tok, err := s.signJWT(u, now)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"code": "sign_failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 300})
}

func (s *server) signJWT(u devUser, now time.Time) (string, error) {
	header := map[string]string{"alg": "ES256", "kid": ecKeyID(s.jwtPriv), "typ": "JWT"}
	claims := map[string]any{
		"sub": u.ID, "username": u.Username, "roles": []string{}, "admin": u.Admin,
		"sid": "dev-session-" + u.Username, "iss": issuer, "aud": audience,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "auth_time": now.Unix(),
	}
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(input))
	r, sBig, err := ecdsa.Sign(rand.Reader, s.jwtPriv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sBig.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// cliConfig is GET /api/v1/cli/config: what the CLI needs to start a sign-in (CliConfig in the Portal).
func (s *server) cliConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": issuer, "clientId": "hsulab-cli", "portalResource": issuer,
	})
}

// openIDConfig is the minimal OpenID discovery document the CLI reads (its issuer must match).
func (s *server) openIDConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                        issuer,
		"authorization_endpoint":        issuer + "/oauth/authorize",
		"token_endpoint":                issuer + "/oauth/token",
		"device_authorization_endpoint": issuer + "/oauth/device/code",
		"revocation_endpoint":           issuer + "/oauth/revoke",
	})
}

// deviceCode starts an RFC 8628 device sign-in. The user code is approved with /dev/device/approve.
func (s *server) deviceCode(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dc := randomHex(16)
	uc := fmt.Sprintf("%04d-%04d", time.Now().UnixNano()%10000, (time.Now().UnixNano()/7)%10000)
	s.devices[dc] = ""
	s.userCodes[uc] = dc
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code": dc, "user_code": uc, "verification_uri": issuer + "/device",
		"verification_uri_complete": issuer + "/device?user_code=" + uc,
		"expires_in":                600, "interval": 1,
	})
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// approveDevice is DEV ONLY: it signs the device sign-in for user as if the person approved it.
func (s *server) approveDevice(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	uc := r.URL.Query().Get("user_code")
	dc, ok := s.userCodes[uc]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invalid_user_code"})
		return
	}
	s.devices[dc] = r.URL.Query().Get("user")
	writeJSON(w, http.StatusOK, map[string]string{"approved": s.devices[dc]})
}

// oauthToken implements the device_code and refresh_token grants. Tokens are guessable by design.
func (s *server) oauthToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var name string
	switch r.PostForm.Get("grant_type") {
	case "urn:ietf:params:oauth:grant-type:device_code":
		user, known := s.devices[r.PostForm.Get("device_code")]
		if !known {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		if user == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "authorization_pending"})
			return
		}
		name = user
	case "refresh_token":
		rt := r.PostForm.Get("refresh_token")
		if !strings.HasPrefix(rt, "devrt:") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		name = strings.TrimPrefix(rt, "devrt:")
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": "dev:" + name, "token_type": "Bearer", "expires_in": 3600,
		"refresh_token": "devrt:" + name, "scope": "openid",
	})
}

func (s *server) me(w http.ResponseWriter, r *http.Request) {
	u, ok := bearerUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"code": "unauthenticated"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": u.ID, "username": u.Username, "admin": u.Admin, "roles": []string{}})
}

// passkeys answers GET /api/v1/me/passkeys in the shape of the Portal's Passkey list (apps/api, passkey-routes.ts):
// an array of passkeys of the signed-in user. Only owner-a has one (HasPasskey); the others get an empty list.
// The values are fixed dev material, not a real WebAuthn credential.
func (s *server) passkeys(w http.ResponseWriter, r *http.Request) {
	u, ok := bearerUser(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	out := []map[string]any{}
	if u.HasPasskey {
		// Dev fixtures, not credentials: nothing signs with these values.
		out = append(out, map[string]any{ //nolint:gosec // G101: fixed dev fixture, not a secret
			"id": "0a500000-0000-4000-8000-00000000000a", "nickname": "dev passkey", "provider": nil,
			"deviceType": "multiDevice", "backedUp": true, "createdAt": "2026-01-01T00:00:00Z", "lastUsedAt": nil,
			"credentialId": "ZGV2LXBhc3NrZXktb3duZXItYQ", "publicKey": devPasskeyPublicKey,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// --- DEV ONLY control endpoints used by scripts/e2e ---

func (s *server) devUsers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, devUsers)
}

func (s *server) devToken(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("user")
	for _, u := range devUsers {
		if u.Username == name {
			writeJSON(w, http.StatusOK, map[string]string{"token": "dev:" + u.Username})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"code": "unknown_user"})
}

// bump increments the directory generation so that the next P1 poll returns a new snapshot.
func (s *server) bump(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation++
	if err := s.rebuild(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"code": "rebuild"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"generation": s.generation})
}

// disable marks a user DISABLED in the next snapshot (?user=owner-b&on=true|false).
func (s *server) disable(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := r.URL.Query().Get("user")
	s.disabled[name] = r.URL.Query().Get("on") != "false"
	s.generation++
	if err := s.rebuild(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"code": "rebuild"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": name, "disabled": s.disabled[name], "generation": s.generation})
}

func (s *server) listSinks(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, http.StatusOK, s.sinks)
}

// putRoute adds or replaces one P1 machineRoutes entry (?routeId=&machineId=&service=&host=) and
// publishes a new generation, so Connect and the relay learn the route (DEV ONLY).
func (s *server) putRoute(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := r.URL.Query()
	s.routes[q.Get("routeId")] = devRoute{
		RouteID: q.Get("routeId"), Host: q.Get("host"), MachineID: q.Get("machineId"),
		Service: q.Get("service"), Mode: "AUTO", Lease: nil, Revision: 1,
	}
	s.generation++
	if err := s.rebuild(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"code": "rebuild"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routeId": q.Get("routeId"), "generation": s.generation})
}

// deleteRoute removes a P1 machineRoutes entry (?routeId=) and publishes a new generation (DEV ONLY).
func (s *server) deleteRoute(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.routes, r.URL.Query().Get("routeId"))
	s.generation++
	if err := s.rebuild(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"code": "rebuild"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"generation": s.generation})
}
