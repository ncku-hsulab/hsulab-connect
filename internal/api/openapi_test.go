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
