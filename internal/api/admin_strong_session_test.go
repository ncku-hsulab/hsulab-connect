package api_test

import (
	"net/http"
	"testing"
)

// TestAdminNeedsStrongSession checks that the administrator set counts only when the token's amr names a strong
// factor (passkey, totp, oauth_2fa, device; Portal's STRONG_FACTORS). An administrator signed in by email code,
// plain OAuth, a recovery code, an automation key or a token without amr acts as a plain member.
func TestAdminNeedsStrongSession(t *testing.T) {
	f := newFixture(t)
	f.enrollMachine("owner", "gpu1", "PERSONAL")
	f.enrollMachine("admin", "lab1", "LAB")

	as := func(amr any) map[string]string {
		return map[string]string{"Authorization": "Bearer " + f.token("admin", func(c map[string]any) {
			if amr == nil {
				delete(c, "amr")
			} else {
				c["amr"] = amr
			}
		})}
	}
	for _, strong := range []string{"passkey", "totp", "oauth_2fa", "device"} {
		r := f.callWith("GET", "/api/v1/machines?scope=all", "", nil, as([]string{strong}))
		f.expect(r, http.StatusOK, strong+" scope=all")
		if findMachine(t, r.body, "gpu1") == nil {
			t.Fatalf("%s: an administrator in a strong session lists every machine: %s", strong, r.body)
		}
	}
	for name, amr := range map[string]any{
		"email": []string{"email"}, "oauth": []string{"oauth"}, "recovery": []string{"recovery"},
		"automation_key": []string{"automation_key"}, "no amr": nil, "empty amr": []string{},
	} {
		r := f.callWith("GET", "/api/v1/machines?scope=all", "", nil, as(amr))
		expectProblem(t, r, http.StatusForbidden, "admin_required")
		// The same session still works as a member: its own machines are listed.
		r = f.callWith("GET", "/api/v1/machines", "", nil, as(amr))
		f.expect(r, http.StatusOK, name+" own list")
		if findMachine(t, r.body, "lab1") == nil {
			t.Fatalf("%s: a weak session keeps member access: %s", name, r.body)
		}
		if findMachine(t, r.body, "gpu1") != nil {
			t.Fatalf("%s: a weak session must not see another member's machine: %s", name, r.body)
		}
	}
}
