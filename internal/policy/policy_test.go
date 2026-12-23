package policy

import (
	"errors"
	"net/netip"
	"reflect"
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

func TestOurs(t *testing.T) {
	p := load(t, site)
	for host, want := range map[string]bool{"mx1.example.com": true, "MX1.Example.com": true, "a.mail.example.com": true, "mail.example.com": false, "xmail.example.com": false, "": false} {
		if p.OurRelay(host) != want {
			t.Errorf("relay %q", host)
		}
	}
	for ip, want := range map[string]bool{"192.0.2.1": true, "192.0.2.200": false, "2001:db8::1": true, "2001:db8::2": false} {
		if p.OurAddress(netip.MustParseAddr(ip)) != want {
			t.Errorf("address %s", ip)
		}
	}
	if !p.OurDomain("example.com") || !p.OurDomain("news.example.com") || p.OurDomain("badexample.com") {
		t.Error("domain")
	}
	if !p.CleartextAllowed("old.example.net") || p.CleartextAllowed("example.net") {
		t.Error("cleartext")
	}
	var none *Policy
	if none.OurRelay("a") || none.OurAddress(netip.MustParseAddr("192.0.2.1")) || none.OurDomain("a") || none.CleartextAllowed("a") || none.HasRelays() {
		t.Error("a nil policy owns nothing")
	}
	if p.OurAddress(netip.Addr{}) || !p.HasRelays() {
		t.Error("no address")
	}
}

func TestTLSRank(t *testing.T) {
	order := []string{"", "ssl3", "1.0", "1.1", "1.2", "1.3"}
	for i := 1; i < len(order); i++ {
		if TLSRank(order[i]) <= TLSRank(order[i-1]) {
			t.Errorf("%s is not above %s", order[i], order[i-1])
		}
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

func TestFormatRoundTrip(t *testing.T) {
	p := load(t, site)
	var b strings.Builder
	if err := Format(&b, p, "two\nlines"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "# two\n# lines\nrelay mx1.example.com") || !strings.Contains(b.String(), "max-total 1h\n") {
		t.Fatal(b.String())
	}
	if back := load(t, b.String()); !reflect.DeepEqual(p, back) {
		t.Fatalf("%+v\n%+v", p, back)
	}
	for d, want := range map[time.Duration]string{90 * time.Second: "1m30s", time.Hour: "1h", 30 * time.Second: "30s", 90 * time.Minute: "1h30m"} {
		if Duration(d) != want {
			t.Errorf("%v: %s", d, Duration(d))
		}
	}
}
