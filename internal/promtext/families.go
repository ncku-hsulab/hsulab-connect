package promtext

import (
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// maxLabels is the most labels a family may have. Every family of the relay and connect-api fits.
const maxLabels = 4

// Family is one metric family: its name and its Prometheus text.
type Family interface {
	Name() string
	Write(w io.Writer)
}

// Registry writes its families in registration order.
type Registry struct {
	mu   sync.Mutex
	fams []Family
}

// Register adds families. A name registered twice panics: it would break the exposition.
func (r *Registry) Register(fams ...Family) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range fams {
		for _, have := range r.fams {
			if have.Name() == f.Name() {
				panic("promtext: duplicate family " + f.Name())
			}
		}
		r.fams = append(r.fams, f)
	}
}

// Write writes every family.
func (r *Registry) Write(w io.Writer) {
	r.mu.Lock()
	fams := slices.Clone(r.fams)
	r.mu.Unlock()
	for _, f := range fams {
		f.Write(w)
	}
}

// Names returns the family names in registration order.
func (r *Registry) Names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.fams))
	for _, f := range r.fams {
		out = append(out, f.Name())
	}
	return out
}

func header(w io.Writer, name, help, kind string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}

// FormatLabels renders name="value" pairs without braces.
func FormatLabels(names, values []string) string {
	pairs := make([]string, 0, len(names))
	for i, name := range names {
		pairs = append(pairs, name+"="+QuoteLabel(values[i]))
	}
	return strings.Join(pairs, ",")
}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func key(labels []string, values []string) [maxLabels]string {
	if len(values) != len(labels) {
		panic(fmt.Sprintf("promtext: %d label values for %d labels", len(values), len(labels)))
	}
	var k [maxLabels]string
	copy(k[:], values)
	return k
}

func checkLabels(name string, labels []string) {
	if len(labels) > maxLabels {
		panic("promtext: too many labels on " + name)
	}
}

// Counter is an unlabeled monotonic counter.
type Counter struct {
	name, help string
	v          atomic.Uint64
}

// NewCounter returns a counter.
func NewCounter(name, help string) *Counter { return &Counter{name: name, help: help} }

// Name is the family name.
func (c *Counter) Name() string { return c.name }

// Add increases the counter.
func (c *Counter) Add(n uint64) { c.v.Add(n) }

// Inc increases the counter by one.
func (c *Counter) Inc() { c.v.Add(1) }

// Value is the current count.
func (c *Counter) Value() uint64 { return c.v.Load() }

// Write writes the family.
func (c *Counter) Write(w io.Writer) {
	header(w, c.name, c.help, "counter")
	fmt.Fprintf(w, "%s %d\n", c.name, c.v.Load())
}

// CounterVec is a counter family with up to four labels. Series appear on first use.
type CounterVec struct {
	name, help string
	labels     []string
	// limit caps the series; a new series past it is counted as all-"other" (0: no cap).
	limit int
	mu    sync.Mutex
	vals  map[[maxLabels]string]*atomic.Uint64
}

// Limit caps the family at n series for labels that come from outside (a daemon's error code): later new label
// combinations are counted under "other" in every label.
func (c *CounterVec) Limit(n int) *CounterVec {
	c.limit = n
	return c
}

// NewCounterVec returns a labeled counter family.
func NewCounterVec(name, help string, labels ...string) *CounterVec {
	checkLabels(name, labels)
	return &CounterVec{name: name, help: help, labels: labels, vals: make(map[[maxLabels]string]*atomic.Uint64)}
}

// Name is the family name.
func (c *CounterVec) Name() string { return c.name }

// Inc increases one series by one. values are in label order.
func (c *CounterVec) Inc(values ...string) { c.Series(values...).Add(1) }

// Add increases one series by n.
func (c *CounterVec) Add(n uint64, values ...string) { c.Series(values...).Add(n) }

// Series returns the counter of one series, creating it at zero. Hot paths keep it to avoid the lookup.
func (c *CounterVec) Series(values ...string) *atomic.Uint64 {
	k := key(c.labels, values)
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.vals[k]
	if v == nil && c.limit > 0 && len(c.vals) >= c.limit {
		for i := range c.labels {
			k[i] = "other"
		}
		v = c.vals[k]
	}
	if v == nil {
		v = new(atomic.Uint64)
		c.vals[k] = v
	}
	return v
}

// Value is the count of one series (0 when it does not exist).
func (c *CounterVec) Value(values ...string) uint64 {
	k := key(c.labels, values)
	c.mu.Lock()
	defer c.mu.Unlock()
	if v := c.vals[k]; v != nil {
		return v.Load()
	}
	return 0
}

// Delete removes every series whose label values match, for example the series of a removed machine. A writer that still
// holds a removed series keeps counting into it unseen.
func (c *CounterVec) Delete(match func(values []string) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.vals {
		if match(k[:len(c.labels)]) {
			delete(c.vals, k)
		}
	}
}

// Write writes the family, series sorted by label values.
func (c *CounterVec) Write(w io.Writer) {
	header(w, c.name, c.help, "counter")
	type series struct {
		key   [maxLabels]string
		value uint64
	}
	c.mu.Lock()
	samples := make([]series, 0, len(c.vals))
	for k, v := range c.vals {
		samples = append(samples, series{key: k, value: v.Load()})
	}
	c.mu.Unlock()
	slices.SortFunc(samples, func(a, b series) int { return slices.Compare(a.key[:], b.key[:]) })
	for _, s := range samples {
		fmt.Fprintf(w, "%s{%s} %d\n", c.name, FormatLabels(c.labels, s.key[:len(c.labels)]), s.value)
	}
}

// HistogramVec is a histogram family with up to four labels and fixed buckets.
type HistogramVec struct {
	name, help string
	labels     []string
	buckets    []float64
	mu         sync.Mutex
	series     map[[maxLabels]string]*histogram
}

type histogram struct {
	counts []uint64
	sum    float64
	count  uint64
}

// NewHistogramVec returns a histogram family. buckets are upper bounds, ascending, without +Inf.
func NewHistogramVec(name, help string, buckets []float64, labels ...string) *HistogramVec {
	checkLabels(name, labels)
	if !slices.IsSorted(buckets) {
		panic("promtext: buckets of " + name + " are not ascending")
	}
	return &HistogramVec{name: name, help: help, labels: labels, buckets: buckets, series: map[[maxLabels]string]*histogram{}}
}

// Name is the family name.
func (h *HistogramVec) Name() string { return h.name }

// Observe records one value.
func (h *HistogramVec) Observe(v float64, values ...string) {
	k := key(h.labels, values)
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.series[k]
	if s == nil {
		s = &histogram{counts: make([]uint64, len(h.buckets))}
		h.series[k] = s
	}
	for i, bound := range h.buckets {
		if v <= bound {
			s.counts[i]++
		}
	}
	s.sum += v
	s.count++
}

// Count is the number of observations of one series.
func (h *HistogramVec) Count(values ...string) uint64 {
	k := key(h.labels, values)
	h.mu.Lock()
	defer h.mu.Unlock()
	if s := h.series[k]; s != nil {
		return s.count
	}
	return 0
}

// Write writes the family.
func (h *HistogramVec) Write(w io.Writer) {
	header(w, h.name, h.help, "histogram")
	h.mu.Lock()
	keys := make([][maxLabels]string, 0, len(h.series))
	for k := range h.series {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [maxLabels]string) int { return slices.Compare(a[:], b[:]) })
	n := len(h.labels)
	for _, k := range keys {
		s := h.series[k]
		labels := FormatLabels(h.labels, k[:n])
		sep := ""
		if labels != "" {
			sep = ","
		}
		for i, bound := range h.buckets {
			fmt.Fprintf(w, "%s_bucket{%s%sle=%q} %d\n", h.name, labels, sep, formatFloat(bound), s.counts[i])
		}
		fmt.Fprintf(w, "%s_bucket{%s%sle=\"+Inf\"} %d\n", h.name, labels, sep, s.count)
		fmt.Fprintf(w, "%s_sum%s %s\n", h.name, braces(labels), formatFloat(s.sum))
		fmt.Fprintf(w, "%s_count%s %d\n", h.name, braces(labels), s.count)
	}
	h.mu.Unlock()
}

func braces(labels string) string {
	if labels == "" {
		return ""
	}
	return "{" + labels + "}"
}

// Sample is one series of a computed family: label values in label order, and the value.
type Sample struct {
	Values []string
	V      float64
}

// Computed is a gauge or counter family whose series are read at scrape time.
type Computed struct {
	name, help, kind string
	labels           []string
	read             func() []Sample
}

// NewGauge returns an unlabeled gauge read at scrape time.
func NewGauge(name, help string, read func() float64) *Computed {
	return &Computed{name: name, help: help, kind: "gauge", read: func() []Sample { return []Sample{{V: read()}} }}
}

// NewGaugeVec returns a labeled gauge family read at scrape time.
func NewGaugeVec(name, help string, read func() []Sample, labels ...string) *Computed {
	checkLabels(name, labels)
	return &Computed{name: name, help: help, kind: "gauge", labels: labels, read: read}
}

// NewCounterFunc returns a counter family read at scrape time from a source that already counts.
func NewCounterFunc(name, help string, read func() []Sample, labels ...string) *Computed {
	checkLabels(name, labels)
	return &Computed{name: name, help: help, kind: "counter", labels: labels, read: read}
}

// Name is the family name.
func (g *Computed) Name() string { return g.name }

// Write writes the family, series sorted by label values.
func (g *Computed) Write(w io.Writer) {
	header(w, g.name, g.help, g.kind)
	samples := g.read()
	slices.SortFunc(samples, func(a, b Sample) int { return slices.Compare(a.Values, b.Values) })
	for _, s := range samples {
		if len(g.labels) == 0 {
			fmt.Fprintf(w, "%s %s\n", g.name, formatFloat(s.V))
			continue
		}
		fmt.Fprintf(w, "%s{%s} %s\n", g.name, FormatLabels(g.labels, s.Values), formatFloat(s.V))
	}
}

// Label keeps a value that comes from outside (a daemon, Portal, a code string) to a short, safe label value: "unknown"
// when empty, "other" when it is long or has characters outside [A-Za-z0-9._+-].
func Label(s string) string {
	if s == "" {
		return "unknown"
	}
	if len(s) > 48 {
		return "other"
	}
	for _, ch := range s {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune(".-_+", ch) {
			continue
		}
		return "other"
	}
	return s
}

// OneOf returns s when it is in allowed, else "other". It keeps a label to a known set.
func OneOf(s string, allowed ...string) string {
	if slices.Contains(allowed, s) {
		return s
	}
	return "other"
}

// FamilyNames returns the family names of a Prometheus text body, from its TYPE lines, in order.
func FamilyNames(text string) []string {
	var out []string
	for line := range strings.Lines(text) {
		rest, ok := strings.CutPrefix(line, "# TYPE ")
		if !ok {
			continue
		}
		if name, _, ok := strings.Cut(rest, " "); ok {
			out = append(out, name)
		}
	}
	return out
}
