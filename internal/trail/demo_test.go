package trail_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/betulaydurmuss/relaytrace/internal/demo"
	"github.com/betulaydurmuss/relaytrace/internal/mail"
	"github.com/betulaydurmuss/relaytrace/internal/policy"
	"github.com/betulaydurmuss/relaytrace/internal/trail"
)

func demoTrail(t *testing.T, pol string) *trail.Trail {
	t.Helper()
	var p *policy.Policy
	if pol != "" {
		var err error
		if p, err = policy.Load(strings.NewReader(pol), "demo.policy"); err != nil {
			t.Fatal(err)
		}
	}
	tr := trail.New(trail.Options{Policy: p})
	for _, it := range demo.Items() {
		r, err := mail.NewReader(bytes.NewReader(it.Data))
		if err != nil {
			t.Fatal(err)
		}
		m, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		tr.Add(m, "demo")
	}
	return tr
}

func TestDemoFindsEveryCheck(t *testing.T) {
	tr := demoTrail(t, demo.Policy)
	count := map[string]int{}
	for _, f := range tr.Findings() {
		count[f.Code]++
		if f.Detail == "" || f.Subject == "" || f.Count == 0 || len(f.Messages) == 0 || f.Kind == "" {
			t.Errorf("%+v", f)
		}
		t.Logf("%s %s | %s | %d | %s", f.Level, f.Code, f.Subject, f.Count, f.Detail)
	}
	for _, c := range trail.Checks {
		if count[c.Code] == 0 {
			t.Errorf("the demo never raises %s", c.Code)
		}
	}
	if count["spoofed-domain"] != 2 || count["forged-hop"] != 1 || count["clock-off"] != 1 {
		t.Errorf("%v", count)
	}
}

func TestDemoAddsUp(t *testing.T) {
	tr := demoTrail(t, demo.Policy)
	s := tr.Summary()
	hops, timed := 0, 0
	for _, m := range tr.Messages() {
		hops += m.Hops
		d, ok := tr.Message(m.ID)
		if !ok || len(d.HopList) != m.Hops || len(m.Path) != m.Hops {
			t.Fatalf("%+v", m)
		}
		if m.Total > 0 {
			timed++
		}
	}
	if hops != s.Hops || s.Median > s.P95 || s.P95 > s.Max || timed == 0 || s.Relays != len(tr.Relays()) || s.Legs != len(tr.Legs()) {
		t.Fatalf("%+v", s)
	}
	if s.Bad+s.Warn+s.Info != len(tr.Findings()) || s.Clear > s.Public {
		t.Fatalf("%+v", s)
	}
}

func TestDemoWithoutPolicy(t *testing.T) {
	for _, f := range demoTrail(t, "").Findings() {
		if trail.CheckFor(f.Code).Policy {
			t.Errorf("%s needs a policy", f.Code)
		}
	}
}

func TestDemoLearns(t *testing.T) {
	d := demoTrail(t, "").Learn()
	if got := strings.Join(d.Policy.Relays, " "); got != "filter.example.com mx1.example.com mx2.example.com store.example.com" {
		t.Fatal(got)
	}
}
