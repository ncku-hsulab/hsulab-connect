package api_test

import (
	"net/http"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// TestGrantAddedNotifications: a newly accepted grant queues connect.grant_added for the owner and
// each signer with exactly the strict payload. A repeat of the same grant in a later version does not.
func TestGrantAddedNotifications(t *testing.T) {
	f := newFixture(t)
	gpu := f.enrollMachine("owner", "gpu1", "PERSONAL")
	grantee := f.users["grantee"]
	g := grantDoc(grantee.id.String(), "user", policy.KeyIDFor(grantee.pub))
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(p *policyDoc) {
		p.Grants = append(p.Grants, g)
	}), http.StatusCreated, "share with user")

	ctx := t.Context()
	var count int
	if err := f.st.Pool().QueryRow(ctx,
		"SELECT count(*) FROM bridge_outbox WHERE payload->>'topic' = 'connect.grant_added' AND payload->>'recipient' = $1 AND payload->'data'->>'machineName' = 'gpu1' AND payload->'data'->>'granteeName' = 'grantee'",
		f.users["owner"].id.String()).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("grant_added rows for the owner: %d, want 1", count)
	}

	f.expect(f.uploadPolicy("owner", gpu, "owner", nil), http.StatusCreated, "unchanged version")
	if err := f.st.Pool().QueryRow(ctx, "SELECT count(*) FROM bridge_outbox WHERE payload->>'topic' = 'connect.grant_added'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("grant_added rows after a repeat version: %d, want 1", count)
	}
}
