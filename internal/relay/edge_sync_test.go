//go:build connect2

package relay

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
)

func TestTerminalEdgeSync(t *testing.T) {
	pub := testKey(93).Public().(ed25519.PublicKey)
	id := uuidOf(93)
	empty := `{"machines":[],"routes":[],"terminalKeys":[],"changes":[]}`
	full := fmt.Sprintf(`{"machines":[{"id":%q,"keyId":%q,"publicKey":%q}],"routes":[],"terminalKeys":[],"changes":[]}`, id, policy.KeyIDFor(pub), policy.EncodeBase64URL(pub))
	for _, tc := range []struct {
		name, body             string
		legacy, ready, present bool
	}{
		{"legacy", full, true, true, true},
		{"withdraw", full + "\n\n" + empty + "\n", false, true, false},
		{"keepalive only", "\n", false, false, false},
		{"incomplete", full, false, false, false},
		{"invalid", `{"terminalKeys":[]}` + "\n", false, false, false},
		{"bad role", `{"machines":[],"routes":[{}],"terminalKeys":[],"changes":[]}` + "\n", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Accept") != internalfeed.EdgeStreamType || r.URL.RequestURI() != "/internal/edge-state?kind=web-terminal" {
					t.Error("missing terminal negotiation")
				}
				if !tc.legacy {
					w.Header().Set("Content-Type", internalfeed.EdgeStreamType)
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			cfg := DefaultConfig()
			cfg.FeedURL = server.URL
			s := &edgeService{Relay: newServiceCore(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.Client()), kind: "web-terminal"}
			ready := false
			err := s.receiveEdge(t.Context(), func() {
				if ready {
					t.Error("duplicate readiness")
				}
				ready = true
				if _, _, ok := s.dir.machineKey(id); !ok {
					t.Error("ready before complete snapshot")
				}
			})
			if _, _, ok := s.dir.machineKey(id); ok != tc.present || ready != tc.ready || (err == nil) != tc.legacy {
				t.Fatalf("present=%t ready=%t err=%v", ok, ready, err)
			}
		})
	}
}

func TestTerminalEdgeInitialTimeout(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", internalfeed.EdgeStreamType)
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	cfg := DefaultConfig()
	cfg.FeedURL = server.URL
	cfg.ProofTimeout = 150 * time.Millisecond
	s := &edgeService{Relay: newServiceCore(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.Client()), kind: "web-terminal"}
	if err := s.receiveEdge(t.Context(), func() { t.Fatal("empty stream admitted") }); err == nil {
		t.Fatal("missing deadline")
	}
}
