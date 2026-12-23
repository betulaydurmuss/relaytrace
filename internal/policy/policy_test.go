package policy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const site = `
# our mail
relay mx1.example.com *.mail.example.com MX1.example.com
network 192.0.2.0/25 2001:db8::1 192.0.2.7/25
domain Example.com
cleartext old.example.net   # the fax gateway
max-delay 2m
max-total 1h
max-skew 10s
max-hops 8
min-tls 1.3
`

func load(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Load(strings.NewReader(s), "site.policy")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	p := load(t, site)
	if len(p.Relays) != 2 || len(p.Networks) != 2 || p.Domains[0] != "example.com" || p.Source != "site.policy" {
		t.Fatalf("%+v", p)
	}
	if l := p.Limits(); l != (Limits{2 * time.Minute, time.Hour, 10 * time.Second, 8, "1.3"}) {
		t.Fatalf("%+v", l)
	}
	var none *Policy
	if l := none.Limits(); l != (Limits{DefaultMaxDelay, DefaultMaxTotal, DefaultMaxSkew, DefaultMaxHops, DefaultMinTLS}) {
		t.Fatalf("%+v", l)
	}
}

func TestLoadErrors(t *testing.T) {
	for in, want := range map[string]string{
		"\nrelay":                    "p:2: relay needs a value",
		"relay *":                    "not a host name",
		"relay a@b":                  "not a host name",
		"domain *.example.com":       "not a host name",
		"network ten":                "not an address",
		"max-delay soon":             "not a duration",
		"max-delay -5m":              "above 0",
		"max-delay 1m 2m":            "one value",
		"max-hops 0":                 "above 0",
		"max-hops 3\nmax-hops 4":     "p:2: max-hops is set twice",
		"min-tls 2":                  "want one of 1.0",
		"colour red":                 "unknown statement",
		strings.Repeat("a", maxLine): "p:1:",
		strings.Repeat("relay "+strings.Repeat("a ", 1000)+"\n", 11): "more than",
	} {
		if _, err := Load(strings.NewReader(in), "p"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.30q: %v", in, err)
		}
	}
	if _, err := Load(failReader{}, "p"); err == nil {
		t.Error("read error lost")
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("disk") }
