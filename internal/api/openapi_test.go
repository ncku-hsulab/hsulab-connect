package api

import (
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// paramPattern matches a path parameter such as {id} or {grantId}. Names may differ between the
// route table and the spec, so every parameter normalizes to {}.
var paramPattern = regexp.MustCompile(`\{[^}]*\}`)

// normalizeRoute turns "METHOD /api/v1/path/{x}" or "METHOD /path/{x}" into "METHOD /path/{}".
func normalizeRoute(method, path string) string {
	path = strings.TrimPrefix(path, APIPrefix)
	return method + " " + paramPattern.ReplaceAllString(path, "{}")
}

// registeredRoutes returns the routes the server serves, from the same table that Handler uses.
func registeredRoutes(t *testing.T) map[string]bool {
	t.Helper()
	routes := map[string]bool{}
	(&Server{}).registerRoutes(func(pattern string, _ http.HandlerFunc) {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			t.Fatalf("route pattern %q has no method", pattern)
		}
		routes[normalizeRoute(method, path)] = true
	})
	return routes
}

// specOperations returns the "METHOD /path" operations documented in api/openapi.yaml.
func specOperations(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}
	methods := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true}
	ops := map[string]bool{}
	for path, item := range doc.Paths {
		for method := range item {
			if methods[method] {
				ops[normalizeRoute(strings.ToUpper(method), path)] = true
			}
		}
	}
	return ops
}

func TestOpenAPIMatchesRoutes(t *testing.T) {
	routes := registeredRoutes(t)
	ops := specOperations(t)

	var missing, extra []string
	for r := range routes {
		if !ops[r] {
			missing = append(missing, r)
		}
	}
	for op := range ops {
		if !routes[op] {
			extra = append(extra, op)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	for _, r := range missing {
		t.Errorf("route %s is registered but missing from api/openapi.yaml", r)
	}
	for _, op := range extra {
		t.Errorf("api/openapi.yaml documents %s, but the server does not register it", op)
	}
}

// TestSpecDescribesRevocationContract: the revoke request, the preview and the error codes of the signed revocation
// contract (protocol v0.9), and the outbound bridge payloads, stay in api/openapi.yaml. A handler change that adds or
// renames one of them fails here until the spec says so.
func TestSpecDescribesRevocationContract(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths      map[string]map[string]yaml.Node `yaml:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]yaml.Node `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
		Bridge map[string]yaml.Node `yaml:"x-connect-bridge-outbound"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}
	type operation struct {
		Summary   string               `yaml:"summary"`
		Responses map[string]yaml.Node `yaml:"responses"`
	}
	op := func(path, method string) operation {
		var o operation
		node, ok := doc.Paths[path][method]
		if !ok {
			t.Fatalf("%s %s is not in the spec", method, path)
		}
		if err := node.Decode(&o); err != nil {
			t.Fatalf("decode %s %s: %v", method, path, err)
		}
		return o
	}
	revoke := op("/device-keys/{id}/revoke", "post")
	if _, ok := revoke.Responses["422"]; !ok {
		t.Fatal("revokeDeviceKey does not document 422")
	}
	for _, code := range []string{
		"revocation_documents_required", "revocation_document_invalid", "revocation_document_unexpected",
		"revocation_document_duplicate", "revocation_documents_incomplete", "revocation_position_mismatch",
		"issued_at_not_recent", "device_key_revoked",
	} {
		if !strings.Contains(revoke.Summary, code) {
			t.Errorf("revokeDeviceKey does not name refusal %s", code)
		}
	}
	req := doc.Components.Schemas["RevokeDeviceKeyRequest"]
	if _, ok := req.Properties["documents"]; !ok {
		t.Fatal("RevokeDeviceKeyRequest has no documents property")
	}
	if _, ok := doc.Components.Schemas["KeyRevocationEnvelope"]; !ok {
		t.Fatal("KeyRevocationEnvelope schema is missing")
	}
	preview := op("/device-keys/{id}/revoke-preview", "get")
	for _, field := range []string{"revokedAtChainSeq", "revokedAtHeadHash", "rosterVersion", "documents", "chains"} {
		if !strings.Contains(string(mustMarshalNode(t, preview.Responses["200"])), field) {
			t.Errorf("revoke-preview 200 does not describe %s", field)
		}
	}
	for _, key := range []string{"adminRoster", "revocations"} {
		if _, ok := doc.Bridge[key]; !ok {
			t.Errorf("x-connect-bridge-outbound does not describe %s", key)
		}
	}
}

// mustMarshalNode renders a YAML node as text for containment checks.
func mustMarshalNode(t *testing.T, n yaml.Node) []byte {
	t.Helper()
	out, err := yaml.Marshal(&n)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
