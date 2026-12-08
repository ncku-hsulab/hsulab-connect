// Package promtext provides helpers for Prometheus text exposition.
package promtext

import "strings"

var labelEscapes = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// QuoteLabel escapes a label value for Prometheus text format.
func QuoteLabel(value string) string {
	return `"` + labelEscapes.Replace(value) + `"`
}
