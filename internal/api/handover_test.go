package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/api"
)

// handoverFixture is a fixture with the change-of-authority notices on, so tests can read the outbox.
func handoverFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureOpts(t, nil, func(c *api.Config) { c.AuthorityNotify = true })
}

// changeBase is the collection path of a machine's changes.
func changeBase(machineID uuid.UUID) string {
	return "/api/v1/machines/" + machineID.String() + "/authority-changes"
}

// asMap decodes a JSON object body.
func asMap(t *testing.T, r response) map[string]any {
	t.Helper()
	var m map[string]any
	mustJSON(t, r.body, &m)
	return m
}

// signPayload signs the exact payload bytes (base64url) as the named user, with the user's root link as chain proof.
// Signing the bytes Connect gave, not a re-encoding, is the point of the submit check.
func (f *fixture) signPayload(name, payloadB64 string) policy.Envelope {
	f.t.Helper()
	raw, err := policy.DecodeBase64URL(payloadB64)
	if err != nil {
		f.t.Fatal(err)
	}
	u := f.users[name]
	key := policy.PinnedKey{ID: policy.KeyIDFor(u.pub), Type: policy.KeyTypeEd25519, Public: u.pub}
	sig, err := policy.SignEd25519(key, u.priv, raw)
	if err != nil {
		f.t.Fatal(err)
	}
	env := policy.NewEnvelope(raw, sig)
	env.Chains = []policy.ChainProof{{Links: []policy.Envelope{u.rootLink}}}
	return env
}

// acceptanceFor is the acceptance the named target signs over a change's offer.
func (f *fixture) acceptanceFor(name string, change map[string]any, machineID uuid.UUID) policy.Envelope {
	f.t.Helper()
	return f.signEd(f.users[name], policy.AuthorityAccept{
		Type:        policy.TypeAuthorityAccept,
		MachineID:   machineID.String(),
		Version:     uint64(change["version"].(float64)),
		PrevHash:    change["prevHash"].(string),
		OfferHash:   change["offerHash"].(string),
		OwnerUserID: f.users[name].id.String(),
		AcceptedAt:  policy.NewTimestamp(time.Now()),
	})
}

// grantOf returns the grant of a machine detail naming the user, or nil.
func grantOf(detail map[string]any, userID string) map[string]any {
	grants, _ := detail["grants"].([]any)
	for _, g := range grants {
		gm, _ := g.(map[string]any)
		grantee, _ := gm["grantee"].(map[string]any)
		if grantee["id"] == userID {
			return gm
		}
	}
	return nil
}

// capabilitiesOfDetail returns the capabilities of a machine detail body as strings.
func capabilitiesOfDetail(detail map[string]any) []string {
	raw, _ := detail["capabilities"].([]any)
	out := make([]string, 0, len(raw))
	for _, c := range raw {
		out = append(out, c.(string))
	}
	return out
}

// bridgeCount counts the outbox events whose ID starts with prefix.
func (f *fixture) bridgeCount(prefix string) int {
	f.t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(f.t.Context(), "SELECT count(*) FROM bridge_outbox WHERE id LIKE $1", prefix+"%").Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// auditCount counts the audit rows of an action on a machine.
func (f *fixture) auditCount(machineID uuid.UUID, action string) int {
	f.t.Helper()
	var n int
	if err := f.st.Pool().QueryRow(f.t.Context(), "SELECT count(*) FROM audit_events WHERE machine_id = $1 AND action = $2", machineID, action).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// TestHandoverPersonalToUserAppliesAfterAcceptance: owner -> grantee. The offer carries the old owner's keep grant, the
// target accepts with its chain, a signer submits the final version, and the machine moves to the grantee.
func TestHandoverPersonalToUserAppliesAfterAcceptance(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("owner", "gpu1", "PERSONAL")
	grantee := f.users["grantee"].id.String()
	owner := f.users["owner"].id.String()

	res := f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "keep",
	})
	f.expect(res, http.StatusCreated, "propose")
	ch := asMap(t, res)
	cid := ch["id"].(string)
	if ch["status"] != "PENDING_ACCEPTANCE" || ch["payload"] == nil || ch["stale"] != false {
		t.Fatalf("proposal: %s", res.body)
	}
	if ch["version"] != float64(2) {
		t.Fatalf("offer version %v, want 2", ch["version"])
	}
	if f.bridgeCount("connect.authority_offered:"+cid) != 1 {
		t.Fatal("the target is not notified of the offer")
	}

	// The offer is listed for the target, and the machine detail shows it to the owner with no document.
	offers := f.call("GET", "/api/v1/me/authority-changes", "grantee", nil)
	f.expect(offers, http.StatusOK, "offers")
	if items := asMap(t, offers)["items"].([]any); len(items) != 1 {
		t.Fatalf("offers for the target: %s", offers.body)
	}
	detail := asMap(t, f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil))
	pending, _ := detail["pendingAuthorityChange"].(map[string]any)
	if pending["id"] != cid || pending["payload"] != nil {
		t.Fatalf("pendingAuthorityChange: %v", detail["pendingAuthorityChange"])
	}

	// The target accepts with its own chain. The machine has not changed yet.
	acc := f.call("POST", changeBase(gpu)+"/"+cid+"/accept", "grantee", f.acceptanceFor("grantee", ch, gpu))
	f.expect(acc, http.StatusOK, "accept")
	accepted := asMap(t, acc)
	if accepted["status"] != "PENDING_SIGNATURE" || accepted["payload"] == nil {
		t.Fatalf("accepted: %s", acc.body)
	}
	if f.bridgeCount("connect.authority_decided:"+cid+":ACCEPTED") != 1 {
		t.Fatal("the proposer is not told of the acceptance")
	}
	var kind string
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT owner_user_id::text || ':' || kind FROM machines WHERE id = $1", gpu).Scan(&kind); err != nil {
		t.Fatal(err)
	}
	if kind != owner+":PERSONAL" {
		t.Fatalf("machine moved before the signer submitted: %s", kind)
	}

	// A current signer signs the final version and submits it.
	sub := f.call("POST", changeBase(gpu)+"/"+cid+"/submit", "owner", f.signPayload("owner", accepted["payload"].(string)))
	f.expect(sub, http.StatusCreated, "submit")

	after := asMap(t, f.call("GET", "/api/v1/machines/"+gpu.String(), "grantee", nil))
	if after["ownerUserId"] != grantee || after["kind"] != "PERSONAL" {
		t.Fatalf("after handover: owner %v kind %v", after["ownerUserId"], after["kind"])
	}
	if auth, _ := after["authority"].(map[string]any); auth["type"] != "user" || auth["userId"] != grantee {
		t.Fatalf("authority: %v", after["authority"])
	}
	if pa := after["pendingAuthorityChange"]; pa != nil {
		t.Fatalf("pendingAuthorityChange after apply: %v", pa)
	}
	if got := capabilitiesOfDetail(after); len(got) != 5 {
		t.Fatalf("new owner capabilities: %v", got)
	}

	// The old owner keeps VIEW, FORWARD and the SSH account they held as owner, and nothing else as owner.
	old := asMap(t, f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil))
	g := grantOf(old, owner)
	if g == nil {
		t.Fatalf("keep: the old owner has no grant: %s", f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil).body)
	}
	if perms, _ := g["permissions"].([]any); len(perms) != 3 {
		t.Fatalf("keep permissions: %v", g["permissions"])
	}
	if got := capabilitiesOfDetail(old); len(got) != 1 || got[0] != "view_all" {
		t.Fatalf("old owner capabilities: %v", got)
	}

	if f.auditCount(gpu, "machine.authority_changed") != 1 || f.auditCount(gpu, "machine.authority_proposed") != 1 || f.auditCount(gpu, "machine.authority_accepted") != 1 {
		t.Fatal("audit rows of the handover are missing")
	}
	var status string
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT status FROM machine_authority_changes WHERE id = $1", cid).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "APPLIED" {
		t.Fatalf("change status %s, want APPLIED", status)
	}
}

// TestHandoverDeclineAndCancel: the target declines (the proposer is told), a second change is canceled by the owner,
// and nothing changes on the machine either way.
func TestHandoverDeclineAndCancel(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("owner", "gpu2", "PERSONAL")
	grantee := f.users["grantee"].id.String()
	body := map[string]any{"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "remove"}

	first := asMap(t, f.call("POST", changeBase(gpu), "owner", body))
	cid := first["id"].(string)
	f.expect(f.call("POST", changeBase(gpu)+"/"+cid+"/decline", "member", nil), http.StatusNotFound, "a stranger declines")
	f.expect(f.call("POST", changeBase(gpu)+"/"+cid+"/decline", "grantee", nil), http.StatusOK, "decline")
	if f.bridgeCount("connect.authority_decided:"+cid+":DECLINED") != 1 {
		t.Fatal("the proposer is not told of the decline")
	}
	var status string
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT status FROM machine_authority_changes WHERE id = $1", cid).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "DECLINED" {
		t.Fatalf("status %s, want DECLINED", status)
	}

	// A declined change is finished, so the owner may offer the machine again, and cancel that offer.
	second := asMap(t, f.call("POST", changeBase(gpu), "owner", body))
	sid := second["id"].(string)
	f.expect(f.call("POST", changeBase(gpu), "owner", body), http.StatusConflict, "second open change")
	// Canceling is for the proposer or a current signer. A plain member may not.
	f.expect(f.call("POST", changeBase(gpu)+"/"+sid+"/cancel", "member", nil), http.StatusForbidden, "stranger cancels")
	f.expect(f.call("POST", changeBase(gpu)+"/"+sid+"/cancel", "owner", nil), http.StatusOK, "cancel")
	f.expect(f.call("POST", changeBase(gpu)+"/"+sid+"/cancel", "owner", nil), http.StatusConflict, "cancel twice")

	detail := asMap(t, f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil))
	if detail["ownerUserId"] != f.users["owner"].id.String() || detail["pendingAuthorityChange"] != nil {
		t.Fatalf("machine changed or still pending after cancel: %v", detail)
	}
}

// TestHandoverProposalAuthorization covers who may propose, and the lab and target rules.
func TestHandoverProposalAuthorization(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("owner", "gpu3", "PERSONAL")
	lab, _ := f.enrollMachineKey("admin", "labgpu3", "LAB")
	grantee := f.users["grantee"].id.String()

	// No access to a personal machine reads as not found; a member of a lab may see it but may not propose.
	f.expect(f.call("POST", changeBase(gpu), "member", map[string]any{
		"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "keep",
	}), http.StatusNotFound, "stranger proposes")
	f.expect(f.call("POST", changeBase(lab), "member", map[string]any{
		"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "keep",
	}), http.StatusForbidden, "lab member proposes")
	// A personal owner who is not an administrator may not offer a lab machine.
	f.expect(f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "lab"}, "previousOwner": "remove",
	}), http.StatusForbidden, "non-admin owner offers a lab")
	// Unknown, inactive and same-owner targets are refused.
	f.expect(f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "username": "nobody"}, "previousOwner": "keep",
	}), http.StatusUnprocessableEntity, "unknown target")
	f.expect(f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "username": "disabled"}, "previousOwner": "keep",
	}), http.StatusUnprocessableEntity, "inactive target")
	f.expect(f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "userId": f.users["owner"].id.String()}, "previousOwner": "keep",
	}), http.StatusUnprocessableEntity, "same owner")
	f.expect(f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "username": "grantee"}, "previousOwner": "sideways",
	}), http.StatusUnprocessableEntity, "bad previousOwner")
	// A lab cannot be offered again to a lab.
	f.expect(f.call("POST", changeBase(lab), "admin", map[string]any{
		"target": map[string]any{"type": "lab"}, "previousOwner": "remove",
	}), http.StatusUnprocessableEntity, "lab to lab")
	// A username resolves when it names exactly one directory user.
	f.expect(f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "username": "grantee"}, "previousOwner": "keep",
	}), http.StatusCreated, "username target")
}

// TestHandoverPersonalToLabByOneAdmin: a personal machine of an administrator becomes a lab machine. No acceptance is needed:
// the offer is ready to sign at once, and one administrator signs it.
func TestHandoverPersonalToLabByOneAdmin(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("admin", "adminpc", "PERSONAL")
	admin := f.users["admin"].id.String()

	res := f.call("POST", changeBase(gpu), "admin", map[string]any{"target": map[string]any{"type": "lab"}, "previousOwner": "remove"})
	f.expect(res, http.StatusCreated, "propose lab")
	ch := asMap(t, res)
	cid := ch["id"].(string)
	if ch["status"] != "PENDING_SIGNATURE" || ch["payload"] == nil {
		t.Fatalf("lab offer: %s", res.body)
	}
	sub := f.call("POST", changeBase(gpu)+"/"+cid+"/submit", "admin", f.signPayload("admin", ch["payload"].(string)))
	f.expect(sub, http.StatusCreated, "submit lab")

	after := asMap(t, f.call("GET", "/api/v1/machines/"+gpu.String(), "admin", nil))
	if after["kind"] != "LAB" || after["ownerUserId"] != admin {
		t.Fatalf("after lab handover: kind %v owner %v", after["kind"], after["ownerUserId"])
	}
	if auth, _ := after["authority"].(map[string]any); auth["type"] != "lab" {
		t.Fatalf("authority: %v", after["authority"])
	}
	if f.bridgeCount("connect.machine_became_lab:"+gpu.String()) < 1 {
		t.Fatal("administrators are not told that the machine is a lab machine")
	}
}

// TestHandoverLabToUserByOneAdmin: a lab machine goes to a user. One administrator proposes and submits; the target accepts.
func TestHandoverLabToUserByOneAdmin(t *testing.T) {
	f := handoverFixture(t)
	lab, _ := f.enrollMachineKey("admin", "labgpu4", "LAB")
	grantee := f.users["grantee"].id.String()

	res := f.call("POST", changeBase(lab), "admin", map[string]any{
		"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "remove",
	})
	f.expect(res, http.StatusCreated, "propose from lab")
	ch := asMap(t, res)
	cid := ch["id"].(string)
	f.expect(f.call("POST", changeBase(lab)+"/"+cid+"/accept", "grantee", f.acceptanceFor("grantee", ch, lab)), http.StatusOK, "accept")
	accepted := asMap(t, f.call("GET", changeBase(lab)+"/"+cid, "admin", nil))
	f.expect(f.call("POST", changeBase(lab)+"/"+cid+"/submit", "admin", f.signPayload("admin", accepted["payload"].(string))), http.StatusCreated, "submit")

	after := asMap(t, f.call("GET", "/api/v1/machines/"+lab.String(), "grantee", nil))
	if after["kind"] != "PERSONAL" || after["ownerUserId"] != grantee {
		t.Fatalf("after lab to user: kind %v owner %v", after["kind"], after["ownerUserId"])
	}
}

// TestHandoverAcceptanceChecks: only the target accepts, and only an acceptance that names this offer and the target's chain.
func TestHandoverAcceptanceChecks(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("owner", "gpu5", "PERSONAL")
	grantee := f.users["grantee"].id.String()
	ch := asMap(t, f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "keep",
	}))
	cid := ch["id"].(string)
	base := changeBase(gpu) + "/" + cid

	f.expect(f.call("POST", base+"/accept", "member", f.acceptanceFor("member", ch, gpu)), http.StatusNotFound, "not the target")
	// The owner signs an acceptance as if it were the target: the target's pinned chain does not sign it.
	f.expect(f.call("POST", base+"/accept", "grantee", f.acceptanceFor("owner", ch, gpu)), http.StatusUnprocessableEntity, "wrong chain")
	// An acceptance of another offer hash is refused.
	tampered := asMap(t, f.call("GET", base, "grantee", nil))
	tampered["offerHash"] = "sha256:nope"
	f.expect(f.call("POST", base+"/accept", "grantee", f.acceptanceFor("grantee", tampered, gpu)), http.StatusUnprocessableEntity, "other offer")

	// The change is still open and the real acceptance works.
	f.expect(f.call("POST", base+"/accept", "grantee", f.acceptanceFor("grantee", ch, gpu)), http.StatusOK, "accept")
	// A second acceptance of a change that is no longer waiting for one is refused.
	f.expect(f.call("POST", base+"/accept", "grantee", f.acceptanceFor("grantee", ch, gpu)), http.StatusConflict, "accept twice")
}

// TestHandoverStaleHeadAndMismatch: a version made after the offer makes it stale (refused, and a new proposal replaces
// it); a submitted document that differs from the change's final document is refused.
func TestHandoverStaleHeadAndMismatch(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("owner", "gpu6", "PERSONAL")
	grantee := f.users["grantee"].id.String()
	ch := asMap(t, f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "keep",
	}))
	cid := ch["id"].(string)
	base := changeBase(gpu) + "/" + cid

	// The owner publishes an ordinary version: the head moves, so the offer is stale.
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(d *policy.MachinePolicy) {
		d.Services = append(d.Services, policy.Service{Name: "notebook", Protocol: "HTTP", Port: 9999})
	}), http.StatusCreated, "ordinary version")
	f.expect(f.call("POST", base+"/accept", "grantee", f.acceptanceFor("grantee", ch, gpu)), http.StatusConflict, "accept after head moved")
	stale := asMap(t, f.call("GET", base, "owner", nil))
	if stale["stale"] != true {
		t.Fatalf("stale flag: %s", f.call("GET", base, "owner", nil).body)
	}
	// Proposing again replaces the stale offer.
	fresh := asMap(t, f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "keep",
	}))
	if fresh["status"] != "PENDING_ACCEPTANCE" || fresh["stale"] != false {
		t.Fatalf("new proposal: %v", fresh)
	}
	var oldStatus string
	if err := f.st.Pool().QueryRow(t.Context(), "SELECT status FROM machine_authority_changes WHERE id = $1", cid).Scan(&oldStatus); err != nil {
		t.Fatal(err)
	}
	if oldStatus != "CANCELED" {
		t.Fatalf("stale change status %s, want CANCELED", oldStatus)
	}

	// Submitting a document other than the final one is refused, even when correctly signed.
	nid := fresh["id"].(string)
	nbase := changeBase(gpu) + "/" + nid
	f.expect(f.call("POST", nbase+"/accept", "grantee", f.acceptanceFor("grantee", fresh, gpu)), http.StatusOK, "accept fresh")
	ready := asMap(t, f.call("GET", nbase, "owner", nil))
	raw, err := policy.DecodeBase64URL(ready["payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := policy.MachinePolicyOf(raw)
	if err != nil {
		t.Fatal(err)
	}
	doc.Services = append(doc.Services, policy.Service{Name: "extra", Protocol: "HTTP", Port: 7777})
	f.expect(f.call("POST", nbase+"/submit", "owner", f.signEd(f.users["owner"], doc)), http.StatusUnprocessableEntity, "altered document")
}

// TestHandoverRejectsUnacceptedChangeOnPolicyPath: an ordinary version that carries a change of authority without the target's
// acceptance is refused by the policy path itself (the server cannot make a version valid).
func TestHandoverRejectsUnacceptedChangeOnPolicyPath(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("owner", "gpu7", "PERSONAL")
	grantee := f.users["grantee"].id.String()
	f.expect(f.uploadPolicy("owner", gpu, "owner", func(d *policy.MachinePolicy) {
		d.Kind = "PERSONAL"
		d.OwnerUserID = grantee
		d.Signers = []policy.SignerChain{chainOf(f.users["grantee"])}
		d.AuthorityChange = &policy.AuthorityChange{To: policy.Authority{Type: "user", UserID: grantee}}
	}), http.StatusUnprocessableEntity, "change without acceptance")
}

// TestHandoverCapabilitiesDetail: the caller's capabilities on a machine follow the access rules (and stay empty without access).
func TestHandoverCapabilitiesDetail(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("owner", "gpu8", "PERSONAL")
	lab, _ := f.enrollMachineKey("admin", "labgpu8", "LAB")

	owner := capabilitiesOfDetail(asMap(t, f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil)))
	if len(owner) != 5 {
		t.Fatalf("owner capabilities: %v", owner)
	}
	admin := capabilitiesOfDetail(asMap(t, f.call("GET", "/api/v1/machines/"+lab.String(), "admin", nil)))
	if len(admin) != 5 {
		t.Fatalf("lab administrator capabilities: %v", admin)
	}
	member := capabilitiesOfDetail(asMap(t, f.call("GET", "/api/v1/machines/"+lab.String(), "member", nil)))
	if len(member) != 0 {
		t.Fatalf("lab member capabilities: %v", member)
	}
	// The limited view of a lab member carries no authority or pending change, and the owner's detail carries no history.
	limited := asMap(t, f.call("GET", "/api/v1/machines/"+lab.String(), "member", nil))
	if limited["authority"] != nil || limited["pendingAuthorityChange"] != nil {
		t.Fatalf("limited view shows authority: %v", limited)
	}
}

// TestHandoverListForSignersOnly: the list of a machine's changes is for the current signers.
func TestHandoverListForSignersOnly(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("owner", "gpu9", "PERSONAL")
	grantee := f.users["grantee"].id.String()
	f.expect(f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "keep",
	}), http.StatusCreated, "propose")
	list := f.call("GET", changeBase(gpu), "owner", nil)
	f.expect(list, http.StatusOK, "list")
	if items := asMap(t, list)["items"].([]any); len(items) != 1 {
		t.Fatalf("list: %s", list.body)
	}
	f.expect(f.call("GET", changeBase(gpu), "member", nil), http.StatusNotFound, "stranger lists")
	f.expect(f.call("GET", changeBase(gpu), "grantee", nil), http.StatusNotFound, "grantee lists")
}

// TestHandoverPreviousOwnerRemoveDropsAccess: with previousOwner "remove" the old owner keeps nothing: no grant, and a
// personal machine they no longer own is not visible to them.
func TestHandoverPreviousOwnerRemoveDropsAccess(t *testing.T) {
	f := handoverFixture(t)
	gpu, _ := f.enrollMachineKey("owner", "gpu10", "PERSONAL")
	grantee := f.users["grantee"].id.String()
	owner := f.users["owner"].id.String()
	ch := asMap(t, f.call("POST", changeBase(gpu), "owner", map[string]any{
		"target": map[string]any{"type": "user", "userId": grantee}, "previousOwner": "remove",
	}))
	cid := ch["id"].(string)
	f.expect(f.call("POST", changeBase(gpu)+"/"+cid+"/accept", "grantee", f.acceptanceFor("grantee", ch, gpu)), http.StatusOK, "accept")
	accepted := asMap(t, f.call("GET", changeBase(gpu)+"/"+cid, "owner", nil))
	f.expect(f.call("POST", changeBase(gpu)+"/"+cid+"/submit", "owner", f.signPayload("owner", accepted["payload"].(string))), http.StatusCreated, "submit")

	f.expect(f.call("GET", "/api/v1/machines/"+gpu.String(), "owner", nil), http.StatusNotFound, "old owner sees the machine")
	after := asMap(t, f.call("GET", "/api/v1/machines/"+gpu.String(), "grantee", nil))
	if grantOf(after, owner) != nil || after["ownerUserId"] != grantee {
		t.Fatalf("remove kept a grant for the old owner: %v", after["grants"])
	}
}
