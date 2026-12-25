package directory_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/directory"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// TestRetiredRootFollowsTheDirectory (PROTOCOL.md 12.35, rule 5): the retired root is stored, cleared when Portal no
// longer sends it, and a snapshot with a malformed one is refused.
func TestRetiredRootFollowsTheDirectory(t *testing.T) {
	st, p := storetest.Open(t), newPortal(t)
	client := directory.NewClient(st, p.srv.URL, "token", slog.Default(), nil)
	member, root := uuid.New(), policy.KeyIDFor([]byte(strings.Repeat("k", 32)))
	gen := int64(0)
	sync := func(retired string) error {
		t.Helper()
		gen++
		row := userRow(member, "member", "ACTIVE")
		row["passkeyKeyIds"] = []string{root}
		if retired != "" {
			row["retiredRootKeyId"] = retired
		}
		p.serve(p.sign(t, gen, snapshotInput{
			Users: []map[string]any{row}, Roles: []map[string]any{}, RevokedSessions: []map[string]any{}, MachineRoutes: []map[string]any{},
		}))
		return client.PollOnce(t.Context())
	}
	for _, retired := range []string{root, ""} {
		if err := sync(retired); err != nil {
			t.Fatal(err)
		}
		user, err := st.Queries().GetDirectoryUser(t.Context(), member)
		if err != nil || user.RetiredRootKeyID.String != retired || len(user.PasskeyKeyIds) != 1 {
			t.Fatalf("stored %+v (%v), want the retired root %q", user, err, retired)
		}
	}
	if sync("not a key") == nil {
		t.Fatal("a malformed retired root was accepted")
	}
}
