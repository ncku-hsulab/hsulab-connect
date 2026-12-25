package internalfeed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"github.com/ncku-hsulab/hsulab-connect/internal/accesschange"
	"github.com/ncku-hsulab/hsulab-connect/internal/meshsigner"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func TestEdgeStateAuthentication(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(issueTestEdge))
	defer srv.Close()
	h := handler{signer: meshsigner.New(notifybridge.NewBridge(srv.URL, "test"))}
	key := sha256.Sum256([]byte("gateway"))
	leaf := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: ed25519.PublicKey(key[:])}}}
	for _, tc := range []struct {
		query string
		cert  *tls.ConnectionState
		want  int
	}{
		{"kind=gateway", nil, http.StatusForbidden},
		{"kind=gateway", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: key[:]}}}, http.StatusForbidden},
		{"kind=gateway&key=fake", leaf, http.StatusBadRequest},
		{"kind=gateway&kind=web-terminal", leaf, http.StatusBadRequest},
		{"kind=web-terminal", leaf, http.StatusForbidden},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/internal/edge-state?"+tc.query, nil)
		r.TLS = tc.cert
		w := httptest.NewRecorder()
		h.edgeState(w, r)
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d", tc.query, w.Code)
		}
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/internal/edge-state?kind=gateway", nil)
	r.TLS = leaf
	if !h.authenticateEdge(httptest.NewRecorder(), r, "gateway") {
		t.Fatal("matching gateway cert refused")
	}
}

func TestEdgeStateProjection(t *testing.T) {
	now := time.Now().UTC()
	ts := func(when time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: when, Valid: true} }
	id := func(v uuid.UUID) uuid.NullUUID { return uuid.NullUUID{UUID: v, Valid: true} }
	m, u, other := uuid.New(), uuid.New(), uuid.New()
	pub := sha256.Sum256([]byte("machine"))
	keyID := policy.KeyIDFor(pub[:])
	row := db.MeshNeighborNodesRow{ID: m, Kind: "PERSONAL", OwnerUserID: u, PublicKey: pub[:], Envelope: []byte("private")}
	targets := []edgeStateTarget{{row: &row, routes: []*controlv1.MeshRoute{{RouteId: "http-route", Service: "app", Port: 8080}}}}
	live := db.TerminalKey{MachineID: m, UserID: u, KeyID: "terminal", ExpiresAt: ts(now.Add(time.Hour)), OpenUntil: ts(now), Document: []byte("private"), Sid: "private"}
	stale, revoked, unrelated := live, live, live
	stale.KeyID, stale.ExpiresAt = "stale", ts(now)
	revoked.KeyID, revoked.RevokedAt = "revoked", ts(now)
	unrelated.KeyID, unrelated.MachineID = "unrelated", other
	keys := []db.TerminalKey{unrelated, revoked, stale, live}
	changes := []db.AccessChange{
		{Kind: accesschange.KindGrantRevoked, MachineID: id(m), GrantID: id(uuid.New()), Reason: "private", Envelope: []byte("private")},
		{Kind: accesschange.KindRemoveGranteeAccount, MachineID: id(m), Target: u.String() + ":student"},
		{Kind: accesschange.KindDeviceKey, UserID: id(u), KeyID: pgtype.Text{String: "terminal", Valid: true}},
		{Kind: accesschange.KindSessionKey, UserID: id(u), KeyID: pgtype.Text{String: "terminal", Valid: true}},
		{Kind: accesschange.KindAdminRemoved, UserID: id(u)},
		{Kind: accesschange.KindUserDisabled, UserID: id(u)},
		{Kind: accesschange.KindRemoveGranteeAccount, MachineID: id(m), Target: other.String() + ":private"},
		{Kind: accesschange.KindDisableSSH, MachineID: id(other)},
		{Kind: accesschange.KindDisableAdmins, MachineID: id(m), ClearedAt: ts(now)},
		{Kind: accesschange.KindUserDisabled, UserID: id(other)},
		{Kind: accesschange.KindUnpublishRoute, MachineID: id(m), Target: "private"},
		{Kind: accesschange.KindDeviceKey, UserID: id(u), KeyID: pgtype.Text{String: "private", Valid: true}},
		{Kind: accesschange.KindDeviceKey, UserID: id(other), KeyID: pgtype.Text{String: "terminal", Valid: true}},
	}
	for i := range changes {
		changes[i].ID = uuid.New()
		changes[i].FeedSeq = int64(i + 1)
		changes[i].ServerTime = ts(now)
	}
	gw, err := projectEdgeState("gateway", targets, keys, changes, now)
	if err != nil || len(gw.Routes) != 1 || gw.Routes[0] != (EdgeRoute{ID: "http-route", MachineID: m.String(), Service: "app", Port: 8080}) || len(gw.Machines)+len(gw.TerminalKeys)+len(gw.Changes) != 0 {
		t.Fatal("gateway scope")
	}
	term, err := projectEdgeState("web-terminal", targets, keys, changes, now)
	if err != nil || len(term.Routes) != 0 || len(term.Machines) != 1 || term.Machines[0] != (EdgeMachine{ID: m.String(), Owner: u.String(), PublicKey: policy.EncodeBase64URL(pub[:]), KeyID: keyID}) || len(term.TerminalKeys) != 1 || len(term.Changes) != 6 {
		t.Fatal("terminal scope")
	}
	raw, _ := json.Marshal(term)
	for _, secret := range []string{"private", "unrelated", "stale", other.String(), "http-route"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("unrelated field: %s", secret)
		}
	}
	if !bytes.Contains(term.TerminalKeys[0], []byte(`"kind":"terminal_key"`)) || !bytes.Contains(term.Changes[0], []byte(`"kind":"access_change"`)) {
		t.Fatal("missing snapshot envelope")
	}
	row.Kind = "LAB"
	lab, err := projectEdgeState("web-terminal", targets, nil, nil, now)
	if err != nil || len(lab.Machines) != 1 || lab.Machines[0].Owner != "" {
		t.Fatal("LAB machine exposed its enrolling administrator")
	}
	row.PublicKey = nil
	if _, err := projectEdgeState("web-terminal", targets, nil, nil, now); err == nil {
		t.Fatal("missing machine key accepted")
	}
	empty, err := projectEdgeState("web-terminal", nil, keys, changes, now)
	raw, _ = json.Marshal(empty)
	if err != nil || string(raw) != `{"machines":[],"routes":[],"terminalKeys":[],"changes":[]}` {
		t.Fatalf("withdrawal: %s", raw)
	}
}
