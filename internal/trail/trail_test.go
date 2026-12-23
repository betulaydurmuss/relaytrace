package trail

import (
	"fmt"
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

func TestDelays(t *testing.T) {
	tr := newTrail(t, site)
	tr.Add(msg("a@example.net", line("pc (unknown [10.0.0.4])", "out.example.net", "ESMTPSA", 1), line(outside, "mx.example.com", "ESMTPS", 4), line(inside, "store.example.com", "LMTPS", 10)), "box")
	if c := codes(tr); c != "" {
		t.Fatal(c)
	}
	m := tr.Messages()[0]
	if m.Total != 9 || m.Hops != 3 || !m.External || m.Entry != "out.example.net [198.51.100.25]" || m.Level != "" || m.To != "it@example.com" {
		t.Fatalf("%+v", m)
	}
	var got []string
	for _, s := range m.Path {
		got = append(got, fmt.Sprintf("%s/%v/%s", s.Host, s.Delay, s.Place))
	}
	if want := "out.example.net/0/claimed mx.example.com/3/edge store.example.com/6/ours"; strings.Join(got, " ") != want {
		t.Fatal(got)
	}
	d, ok := tr.Message("m1")
	if !ok || len(d.HopList) != 3 || d.HopList[1].Delay != 3 || d.HopList[1].From != "out.example.net" || d.HopList[0].From != "10.0.0.4" {
		t.Fatalf("%+v", d)
	}
	if _, ok := tr.Message("m2"); ok {
		t.Fatal("no such message")
	}
}

func TestClockAhead(t *testing.T) {
	tr := newTrail(t, site)
	for i := range 4 {
		s := i * 600
		m := msg("a@example.net", line("pc (unknown [10.0.0.4])", "out.example.net", "ESMTPSA", s+92), line(outside, "mx.example.com", "ESMTPS", s+4), line(inside, "store.example.com", "LMTPS", s+6))
		m.Fields[3].Value = t0.Add(time.Duration(s) * time.Second).Format(time.RFC1123Z)
		tr.Add(m, "box")
	}
	fs := tr.Findings()
	if len(fs) != 1 || fs[0].Code != "clock-off" || fs[0].Subject != "out.example.net" || !strings.Contains(fs[0].Detail, "1m 28s ahead, seen in 4 messages") {
		t.Fatalf("%+v", fs)
	}
	d, _ := tr.Message("m1")
	if d.HopList[1].Delay != -88 || d.HopList[1].Fixed != 0 || d.HopList[0].Clock != 88 || len(d.Findings) != 1 {
		t.Fatalf("%+v", d.HopList)
	}
}

func TestClockBehind(t *testing.T) {
	// The relay in the middle is slow: mail reaches it before it was sent
	// and leaves it late.
	tr := newTrail(t, "")
	for i := range 3 {
		s := i * 600
		tr.Add(msg("a@example.net", line("", "a.example.net", "HTTP", s), line("a.example.net ([198.51.100.1])", "b.example.org", "ESMTPS", s-118), line("b.example.org ([198.51.100.2])", "c.example.com", "ESMTPS", s+4)), "box")
	}
	fs := tr.Findings()
	if fs[0].Code != "clock-off" || fs[0].Subject != "b.example.org" || !strings.Contains(fs[0].Detail, "1m 58s behind") {
		t.Fatalf("%+v", fs)
	}
}

func TestOutOfOrder(t *testing.T) {
	// One message is not enough to blame a clock.
	tr := newTrail(t, "")
	tr.Add(msg("a@example.net", line("", "a.example.net", "HTTP", 300), line("a.example.net ([198.51.100.1])", "b.example.net", "ESMTPS", 0)), "box")
	if c := codes(tr); c != "out-of-order" {
		t.Fatal(c)
	}
}

func TestForgedHop(t *testing.T) {
	forged := line("desk (desk.example.com [192.0.2.9])", "mx.example.com", "ESMTPSA", -60)
	tr := newTrail(t, site)
	tr.Add(msg("boss@example.com", forged, line("x (unknown [203.0.113.66])", "mx.example.com", "ESMTPS", 0), line(inside, "store.example.com", "LMTPS", 2)), "box")
	if c := codes(tr); c != "forged-hop spoofed-domain no-reverse-name" {
		t.Fatal(c)
	}
	if d, _ := tr.Message("m1"); d.HopList[0].Place != Claimed || d.HopList[1].Place != Edge || d.HopList[2].Place != Ours || d.Level != Bad {
		t.Fatalf("%+v", d)
	}
	// A list that sends our own mail back is not forging.
	tr = newTrail(t, site)
	tr.Add(msg("it@example.net", line("desk (desk.example.com [192.0.2.9])", "mx.example.com", "ESMTPSA", 0), line(inside, "lists.example.org", "ESMTPS", 3),
		line("lists.example.org (lists.example.org [203.0.113.30])", "mx.example.com", "ESMTPS", 5)), "box")
	if c := codes(tr); c != "" {
		t.Fatal(c)
	}
}

func TestSpoofedDomain(t *testing.T) {
	in := line(outside, "mx.example.com", "ESMTPS", 0)
	auth := func(v string) *mail.Message {
		m := msg("it@example.com", in)
		m.Fields = append(m.Fields, mail.Field{Name: "Authentication-Results", Value: v})
		return m
	}
	for _, c := range []struct {
		name string
		m    *mail.Message
		want bool
	}{
		{"plain", msg("it@example.com", in), true},
		{"subdomain", msg("it@news.example.com", in), true},
		{"dmarc", auth("mx.example.com 1; dkim=pass; dmarc=pass header.from=example.com"), false},
		{"dmarc said by the sender", auth("out.example.net; dmarc=pass"), true},
		{"logged in", msg("it@example.com", line("phone (unknown [198.51.100.25])", "mx.example.com", "ESMTPSA", 0)), false},
		{"inside", msg("it@example.com", line("desk (desk.example.com [192.0.2.9])", "mx.example.com", "ESMTP", 0)), false},
		{"other domain", msg("a@example.net", in), false},
	} {
		tr := newTrail(t, site)
		tr.Add(c.m, "box")
		if got := strings.Contains(codes(tr), "spoofed-domain"); got != c.want {
			t.Errorf("%s: %v", c.name, codes(tr))
		}
	}
}

func TestLoop(t *testing.T) {
	var lines []string
	for i := range 3 {
		lines = append(lines, line("b.example.net (b.example.net [198.51.100.2])", "a.example.net", "ESMTPS", i*20), line("a.example.net (a.example.net [198.51.100.1])", "b.example.net", "ESMTPS", i*20+10))
	}
	tr := newTrail(t, "relay mx.example.com\nmax-hops 5")
	tr.Add(msg("a@example.net", lines...), "box")
	fs := tr.Findings()
	if codes(tr) != "mail-loop too-many-hops" || fs[0].Detail != "passed a.example.net 3 times, b.example.net 3 times" {
		t.Fatalf("%+v", fs)
	}
	// A filter on the same machine is not a loop.
	tr = newTrail(t, "")
	tr.Add(msg("a@example.net", line("", "mx.example.com", "HTTP", 0), line("localhost ([127.0.0.1])", "localhost", "ESMTP", 1), line("localhost ([127.0.0.1])", "mx.example.com", "ESMTP", 2),
		line("", "mx.example.com", "local", 3), line("", "mx.example.com", "LMTP", 3)), "box")
	if c := codes(tr); c != "" {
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

func TestPrivacy(t *testing.T) {
	for _, c := range []struct{ name, pol, line, want string }{
		{"clear", "", line(outside, "mx.example.com", "ESMTP", 0), "cleartext-leg"},
		{"private network", "", line("a (a.example.net [10.0.0.1])", "mx.example.com", "ESMTP", 0), ""},
		{"our network", site, line("a (a.example.net [192.0.2.3])", "mx.example.com", "ESMTP", 0), ""},
		{"allowed", site + "cleartext out.example.net", line(outside, "mx.example.com", "ESMTP", 0), ""},
		{"web form", "", line(outside, "mx.example.com", "HTTP", 0), ""},
		{"old tls", "", line(outside+" (using TLSv1.1 with cipher X)", "mx.example.com", "ESMTPS", 0), "weak-tls"},
		{"old tls allowed", "min-tls 1.0", line(outside+" (using TLSv1.1 with cipher X)", "mx.example.com", "ESMTPS", 0), ""},
		{"new tls", "", line(outside+" (using TLSv1.3 with cipher X)", "mx.example.com", "ESMTPS", 0), ""},
	} {
		tr := newTrail(t, c.pol)
		tr.Add(msg("a@example.net", c.line), "box")
		if got := codes(tr); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDateAndLines(t *testing.T) {
	tr := newTrail(t, "")
	m := msg("a@example.net", line("", "a.example.net", "HTTP", 0))
	m.Fields[3].Value = t0.Add(3 * time.Hour).Format(time.RFC1123Z)
	tr.Add(m, "box")
	m = msg("a@example.net", line("", "a.example.net", "HTTP", 0))
	m.Fields[3].Value = t0.AddDate(-3, 0, 0).Format(time.RFC1123Z)
	tr.Add(m, "box")
	tr.Add(msg("a@example.net", "from x by y; whenever"), "box")
	tr.Add(msg("", ""), "box")
	tr.Add(msg("a@example.net"), "box")
	if c := codes(tr); c != "date-off date-off bad-received bad-received no-received" {
		t.Fatal(c)
	}
	fs := tr.Findings()
	if !strings.Contains(fs[0].Detail, "3h ahead") || !strings.Contains(fs[1].Detail, "3y 1d before") {
		t.Fatalf("%q %q", fs[0].Detail, fs[1].Detail)
	}
}

func TestChainGap(t *testing.T) {
	first := line("", "a.example.net", "HTTP", 0)
	for from, want := range map[string]string{
		"b.example.net (b.example.net [198.51.100.1])":    "",
		"b.example.org (b.example.org [198.51.100.1])":    "chain-gap",
		"b.example.org (host.example.net [198.51.100.1])": "",
		"[198.51.100.1] ([198.51.100.1])":                 "",
		"b.example.org (b.example.org [10.0.0.1])":        "",
	} {
		tr := newTrail(t, "")
		tr.Add(msg("a@example.net", first, line(from, "mx.example.com", "ESMTPS", 1)), "box")
		if c := codes(tr); c != want {
			t.Errorf("%s: %q", from, c)
		}
	}
	for in, want := range map[string]string{"a.b.example.co.uk": "example.co.uk", "mx.example.com": "example.com", "localhost": "localhost", "192.0.2.1": "192.0.2.1", "a.web.tr": "web.tr"} {
		if org(in) != want {
			t.Errorf("org(%s) = %s", in, org(in))
		}
	}
}

func TestLearn(t *testing.T) {
	tr := newTrail(t, "")
	if d := tr.Learn(); len(d.Policy.Relays) != 0 {
		t.Fatal("nothing to learn from nothing")
	}
	for range 5 {
		tr.Add(msg("a@example.net", line("", "out.example.net", "HTTP", 1), line(outside, "mx.example.com", "ESMTPS", 4), line(inside, "store.example.com", "LMTPS", 10)), "box")
	}
	tr.Add(msg("a@example.net", line("", "out.example.net", "HTTP", 1), line(outside, "old.example.com", "ESMTPS", 4)), "box")
	tr.Add(msg("a@example.net", line(outside, "mx.example.org", "ESMTPS", 4)), "box")
	d := tr.Learn()
	if strings.Join(d.Policy.Relays, " ") != "mx.example.com old.example.com store.example.com" || len(d.Policy.Networks) != 1 || d.Policy.Networks[0].String() != "192.0.2.2/32" || d.Policy.Domains[0] != "example.com" {
		t.Fatalf("%+v", d.Policy)
	}
	if len(d.Skipped) != 2 || d.Skipped[0].What != "example.org" || d.Skipped[1].What != "old.example.com" {
		t.Fatalf("%+v", d.Skipped)
	}
	text := d.Text("a\nbox")
	if _, err := policy.Load(strings.NewReader(text), "p"); err != nil || !strings.HasPrefix(text, "# Drafted from a box.\n") {
		t.Fatal(err, text)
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
