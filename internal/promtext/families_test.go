package promtext

import (
	"bytes"
	"strings"
	"testing"
)

func TestFamiliesRender(t *testing.T) {
	var reg Registry
	c := NewCounterVec("t_total", "help", "a", "b").Limit(2)
	c.Inc("x", `q"`)
	c.Inc("y", "z")
	c.Inc("new", "series")
	c.Inc("more", "series")
	h := NewHistogramVec("t_seconds", "help", []float64{0.1, 1}, "k")
	h.Observe(0.05, "v")
	h.Observe(5, "v")
	reg.Register(c, h, NewGauge("t_gauge", "help", func() float64 { return 1.5 }), NewCounter("t_plain_total", "help"))
	var b bytes.Buffer
	reg.Write(&b)
	text := b.String()
	for _, want := range []string{
		"t_total{a=\"x\",b=\"q\\\"\"} 1\n",
		"t_total{a=\"other\",b=\"other\"} 2\n",
		"t_seconds_bucket{k=\"v\",le=\"0.1\"} 1\n",
		"t_seconds_bucket{k=\"v\",le=\"+Inf\"} 2\n",
		"t_seconds_count{k=\"v\"} 2\n",
		"t_gauge 1.5\n",
		"t_plain_total 0\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if got := strings.Join(FamilyNames(text), ","); got != "t_total,t_seconds,t_gauge,t_plain_total" {
		t.Errorf("families %s", got)
	}
	c.Delete(func(v []string) bool { return v[0] == "x" })
	if c.Value("x", `q"`) != 0 {
		t.Error("Delete kept the series")
	}
}

func TestDuplicateFamilyPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a duplicate family was registered")
		}
	}()
	var reg Registry
	reg.Register(NewCounter("dup_total", "h"), NewCounter("dup_total", "h"))
}
