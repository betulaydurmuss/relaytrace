package trail

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/relaytrace/internal/mail"
	"github.com/betulaydurmuss/relaytrace/internal/policy"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

const site = "relay mx.example.com store.example.com\nnetwork 192.0.2.0/28\ndomain example.com\n"

func newTrail(t *testing.T, pol string) *Trail {
	t.Helper()
	if pol == "" {
		return New(Options{})
	}
	p, err := policy.Load(strings.NewReader(pol), "p")
	if err != nil {
		t.Fatal(err)
	}
	return New(Options{Policy: p})
}

// line writes a Received line stamped sec seconds after t0.
func line(from, by, with string, sec int) string {
	s := "by " + by + " with " + with + " id 1; " + t0.Add(time.Duration(sec)*time.Second).Format(time.RFC1123Z)
	if from != "" {
		s = "from " + from + " " + s
	}
	return s
}

// msg makes a message; lines are given oldest first.
func msg(from string, lines ...string) *mail.Message {
	m := &mail.Message{Fields: []mail.Field{{Name: "From", Value: from}, {Name: "To", Value: "it@example.com"}, {Name: "Subject", Value: "s"}, {Name: "Date", Value: t0.Format(time.RFC1123Z)}}}
	for _, l := range slices.Backward(lines) {
		m.Fields = append(m.Fields, mail.Field{Name: "Received", Value: l})
	}
	return m
}

func codes(t *Trail) string {
	var out []string
	for _, f := range t.Findings() {
		out = append(out, f.Code)
	}
	return strings.Join(out, " ")
}

const (
	outside = "out.example.net (out.example.net [198.51.100.25])"
	inside  = "mx.example.com (mx.example.com [192.0.2.2])"
)

func TestOutOfOrder(t *testing.T) {
	// One message is not enough to blame a clock.
	tr := newTrail(t, "")
	tr.Add(msg("a@example.net", line("", "a.example.net", "HTTP", 300), line("a.example.net ([198.51.100.1])", "b.example.net", "ESMTPS", 0)), "box")
	if c := codes(tr); c != "out-of-order" {
		t.Fatal(c)
	}
}

func TestSlow(t *testing.T) {
	tr := newTrail(t, "")
	add := func(n, wait int) {
		for range n {
			tr.Add(msg("a@example.net", line("", "a.example.net", "HTTP", 0), line("a.example.net (a.example.net [198.51.100.1])", "b.example.net", "ESMTPS", wait)), "box")
		}
	}
	add(9, 2)
	add(1, 400)
	fs := tr.Findings()
	if len(fs) != 1 || fs[0].Code != "slow-leg" || fs[0].Detail != "1 of 10 messages took longer than 5m, the longest 6m 40s" || fs[0].Ref != "a.example.net > b.example.net" {
		t.Fatalf("%+v", fs)
	}
	// Once a fifth of the mail waits, the relay is to blame.
	add(3, 3600)
	fs = tr.Findings()
	if fs[0].Code != "slow-relay" || fs[0].Subject != "a.example.net" || fs[0].Count != 4 || strings.Contains(codes(tr), "slow-leg") || strings.Count(codes(tr), "slow-message") != 3 {
		t.Fatalf("%+v", fs)
	}
	if r := tr.Relays()[0]; r.Host != "a.example.net" || r.Held != 13 || r.Slow != 4 || r.Median != 2 || r.Max != 3600 || r.Level != Warn {
		t.Fatalf("%+v", r)
	}
	if l := tr.Legs()[0]; l.Level != Warn || l.Slow != 4 || l.Timed != 13 {
		t.Fatalf("%+v", l)
	}
}

func TestLocalFilter(t *testing.T) {
	// Time lost in a program on the relay itself shows as a leg to itself.
	tr := newTrail(t, "")
	tr.Add(msg("a@example.net", line("", "mx.example.com", "HTTP", 0), line("localhost ([127.0.0.1])", "localhost", "ESMTP", 1), line("localhost ([127.0.0.1])", "mx.example.com", "ESMTP", 900)), "box")
	fs := tr.Findings()
	if len(fs) != 1 || fs[0].Ref != "mx.example.com > mx.example.com" {
		t.Fatalf("%+v", fs)
	}
}

func TestLimits(t *testing.T) {
	tr := newTrail(t, "")
	lines := make([]string, maxHops+10)
	for i := range lines {
		lines[i] = line("", "a.example.net", "HTTP", i)
	}
	tr.Add(msg("a@example.net", lines...), "box")
	if m := tr.Messages()[0]; m.Hops != maxHops+10 || len(m.Path) != maxHops {
		t.Fatal(m.Hops, len(m.Path))
	}
	m := msg("a@example.net", lines[0])
	for range maxMessages {
		tr.Add(m, "box")
	}
	if s := tr.Summary(); s.Messages != maxMessages || s.Dropped != 1 || s.Listed != maxListed || len(tr.Messages()) != maxListed {
		t.Fatalf("%+v", s)
	}
}

func TestSpan(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0s", 59 * time.Second: "59s", time.Minute: "1m", 90 * time.Second: "1m 30s", 25 * time.Hour: "25h",
		49 * time.Hour: "2d 1h", -time.Minute: "-1m", 731 * day: "2y 1d",
	} {
		if got := Span(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
	if TLSName("1.0") != "TLS 1.0" || TLSName("ssl3") != "SSL 3" {
		t.Fatal("names")
	}
}

func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for i, c := range Checks {
		if seen[c.Code] || c.Why == "" || c.Fix == "" || Rank(c.Level) == 0 {
			t.Errorf("%+v", c)
		}
		seen[c.Code] = true
		if i > 0 && Rank(c.Level) > Rank(Checks[i-1].Level) {
			t.Errorf("%s is out of order", c.Code)
		}
	}
	if CheckFor("nope").Why != "" || Rank("") != 0 {
		t.Fatal("unknown")
	}
}
