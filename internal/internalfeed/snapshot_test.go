package internalfeed_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestSnapshotIncludesQueuedAccountRemovals: the snapshot carries each queued, unexpired removal with its
// signed envelope, and leaves out a removal the daemon has already answered.
func TestSnapshotIncludesQueuedAccountRemovals(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	machine := storetest.SeedMachine(t, st, "gpu1")
	queued := uuid.New()
	answered := uuid.New()
	envelope := json.RawMessage(`{"payload":"e30","signatures":[]}`)
	expires := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	for _, id := range []uuid.UUID{queued, answered} {
		sum := sha256.Sum256([]byte(id.String()))
		if _, err := st.Queries().InsertAccountRemovalDocument(ctx, db.InsertAccountRemovalDocumentParams{
			DocumentHash: hex.EncodeToString(sum[:]), MachineID: machine, UploadedByUserID: uuid.New(), RemovalID: id,
			ExpiresAt: pgtype.Timestamptz{Time: time.Now().Add(24 * time.Hour), Valid: true},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AppendFeed(ctx, st.Queries(), "account_removal", &machine, map[string]any{
			"removalId": id.String(), "envelope": envelope, "expiresAt": expires,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Queries().SetAccountRemovalResult(ctx, db.SetAccountRemovalResultParams{
		Status: "succeeded", ResultCode: pgtype.Text{}, MachineID: machine, RemovalID: answered,
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/internal/snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("snapshot status %d", resp.StatusCode)
	}
	var doc struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, it := range doc.Items {
		if it["kind"] != "account_removal" {
			continue
		}
		if it["machineId"] != machine.String() || it["expiresAt"] != expires {
			t.Fatalf("removal item %v", it)
		}
		if _, ok := it["envelope"].(map[string]any); !ok {
			t.Fatalf("envelope is not an object: %v", it["envelope"])
		}
		found = append(found, fmt.Sprint(it["removalId"]))
	}
	if len(found) != 1 || found[0] != queued.String() {
		t.Fatalf("queued removals in snapshot %v, want only %s", found, queued)
	}
}
