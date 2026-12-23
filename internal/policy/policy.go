// Package policy reads what a site says about its own mail: which relays
// and networks are its own, which domains it sends for, how long a
// message may take, how far a clock may drift and what encryption a hop
// needs.
package policy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Defaults for limits a policy does not set.
const (
	DefaultMaxDelay = 5 * time.Minute
	DefaultMaxTotal = 30 * time.Minute
	DefaultMaxSkew  = 30 * time.Second
	DefaultMaxHops  = 15
	DefaultMinTLS   = "1.2"
)

var tlsVersions = []string{"1.0", "1.1", "1.2", "1.3"}

// Limits are the numbers the checks compare against.
type Limits struct {
	// MaxDelay is the longest one hop may take.
	MaxDelay time.Duration
	// MaxTotal is the longest a message may take from first to last hop.
	MaxTotal time.Duration
	// MaxSkew is how far a relay's clock may be off.
	MaxSkew time.Duration
	MaxHops int
	// MinTLS is the oldest TLS version that raises nothing.
	MinTLS string
}

// Policy is a parsed policy file.
type Policy struct {
	Source   string         `json:"source"`
	Relays   []string       `json:"relays"`
	Networks []netip.Prefix `json:"networks"`
	Domains  []string       `json:"domains"`
	// Cleartext lists hosts mail may be exchanged with unencrypted.
	Cleartext []string      `json:"cleartext"`
	MaxDelay  time.Duration `json:"-"`
	MaxTotal  time.Duration `json:"-"`
	MaxSkew   time.Duration `json:"-"`
	MaxHops   int           `json:"-"`
	MinTLS    string        `json:"-"`
}

// Limits returns the limits with defaults filled in. A nil policy has
// only defaults.
func (p *Policy) Limits() Limits {
	l := Limits{DefaultMaxDelay, DefaultMaxTotal, DefaultMaxSkew, DefaultMaxHops, DefaultMinTLS}
	if p == nil {
		return l
	}
	if p.MaxDelay > 0 {
		l.MaxDelay = p.MaxDelay
	}
	if p.MaxTotal > 0 {
		l.MaxTotal = p.MaxTotal
	}
	if p.MaxSkew > 0 {
		l.MaxSkew = p.MaxSkew
	}
	if p.MaxHops > 0 {
		l.MaxHops = p.MaxHops
	}
	if p.MinTLS != "" {
		l.MinTLS = p.MinTLS
	}
	return l
}

// Match reports whether a host name matches a pattern: equal ignoring
// case, or below the domain after a leading "*.".
func Match(pattern, name string) bool {
	if pattern == "" || name == "" {
		return false
	}
	pattern, name = strings.ToLower(pattern), strings.ToLower(name)
	if d, ok := strings.CutPrefix(pattern, "*"); ok {
		return strings.HasPrefix(d, ".") && len(name) > len(d) && strings.HasSuffix(name, d)
	}
	return pattern == name
}

func matchAny(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return Match(p, name) })
}

// HasRelays reports whether the policy names the site's relays, which is
// what tells trusted lines from claimed ones.
func (p *Policy) HasRelays() bool { return p != nil && len(p.Relays) > 0 }

// OurRelay reports whether host is one of the site's relays.
func (p *Policy) OurRelay(host string) bool { return p != nil && matchAny(p.Relays, host) }

// OurAddress reports whether ip is in the site's networks.
func (p *Policy) OurAddress(ip netip.Addr) bool {
	return p != nil && ip.IsValid() && slices.ContainsFunc(p.Networks, func(n netip.Prefix) bool { return n.Contains(ip) })
}

// OurDomain reports whether the site sends mail for domain or a domain
// above it.
func (p *Policy) OurDomain(domain string) bool {
	if p == nil {
		return false
	}
	return slices.ContainsFunc(p.Domains, func(d string) bool {
		return strings.EqualFold(d, domain) || Match("*."+d, domain)
	})
}

// CleartextAllowed reports whether host may exchange mail unencrypted.
func (p *Policy) CleartextAllowed(host string) bool { return p != nil && matchAny(p.Cleartext, host) }

// TLSRank orders versions; 0 is a version that is not known.
func TLSRank(v string) int {
	if strings.HasPrefix(v, "ssl") {
		return 1
	}
	if i := slices.Index(tlsVersions, v); i >= 0 {
		return i + 2
	}
	return 0
}

// maxLine and maxEntries bound a policy file.
const (
	maxLine    = 4096
	maxEntries = 10000
)

// Load reads a policy. Errors name source and the line.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Relays: []string{}, Networks: []netip.Prefix{}, Domains: []string{}, Cleartext: []string{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, maxLine), maxLine)
	n, entries := 0, 0
	seen := map[string]bool{}
	for sc.Scan() {
		n++
		text, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		entries += len(f)
		if entries > maxEntries {
			return nil, fmt.Errorf("%s:%d: more than %d entries", source, n, maxEntries)
		}
		if err := p.statement(f[0], f[1:], seen); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s:%d: %w", source, n+1, err)
	}
	return p, nil
}

func (p *Policy) statement(key string, args []string, seen map[string]bool) error {
	if len(args) == 0 {
		return fmt.Errorf("%s needs a value", key)
	}
	switch key {
	case "relay":
		return addHosts(&p.Relays, args, true)
	case "domain":
		return addHosts(&p.Domains, args, false)
	case "cleartext":
		return addHosts(&p.Cleartext, args, true)
	case "network":
		for _, a := range args {
			n, err := prefix(a)
			if err != nil {
				return err
			}
			if !slices.Contains(p.Networks, n) {
				p.Networks = append(p.Networks, n)
			}
		}
		return nil
	}
	// The rest take one value, once.
	if len(args) != 1 {
		return fmt.Errorf("%s takes one value", key)
	}
	if seen[key] {
		return fmt.Errorf("%s is set twice", key)
	}
	seen[key] = true
	var err error
	switch key {
	case "max-delay":
		p.MaxDelay, err = duration(args[0])
	case "max-total":
		p.MaxTotal, err = duration(args[0])
	case "max-skew":
		p.MaxSkew, err = duration(args[0])
	case "max-hops":
		p.MaxHops, err = strconv.Atoi(args[0])
		if err != nil || p.MaxHops < 1 {
			err = fmt.Errorf("max-hops %q: want a number above 0", args[0])
		}
	case "min-tls":
		p.MinTLS = args[0]
		if !slices.Contains(tlsVersions, args[0]) {
			err = fmt.Errorf("min-tls %q: want one of %s", args[0], strings.Join(tlsVersions, ", "))
		}
	default:
		err = fmt.Errorf("unknown statement %q", key)
	}
	return err
}

func addHosts(list *[]string, args []string, wild bool) error {
	for _, a := range args {
		a = strings.ToLower(strings.TrimSuffix(a, "."))
		name := a
		if wild {
			name = strings.TrimPrefix(a, "*.")
		}
		if name == "" || strings.ContainsAny(name, "*@/") {
			return fmt.Errorf("%q is not a host name", a)
		}
		if !slices.Contains(*list, a) {
			*list = append(*list, a)
		}
	}
	return nil
}

func prefix(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.WithZone("").Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	n, err := netip.ParsePrefix(s)
	if err != nil {
		return n, fmt.Errorf("%q is not an address or a network such as 192.0.2.0/24", s)
	}
	return n.Masked(), nil
}

func duration(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a duration such as 30s, 5m or 2h", s)
	}
	if d <= 0 {
		return 0, errors.New("a duration must be above 0")
	}
	return d, nil
}

// Duration writes d without the zero parts time.Duration prints.
func Duration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// Format writes the policy as a file Load reads back, with note as a
// comment on top.
func Format(w io.Writer, p *Policy, note string) error {
	var b strings.Builder
	for l := range strings.Lines(note) {
		b.WriteString("# " + strings.TrimRight(l, "\n") + "\n")
	}
	list := func(key string, vals []string) {
		for part := range slices.Chunk(vals, 6) {
			b.WriteString(key + " " + strings.Join(part, " ") + "\n")
		}
	}
	list("relay", p.Relays)
	nets := make([]string, 0, len(p.Networks))
	for _, n := range p.Networks {
		nets = append(nets, n.String())
	}
	list("network", nets)
	list("domain", p.Domains)
	list("cleartext", p.Cleartext)
	for _, d := range []struct {
		key string
		v   time.Duration
	}{{"max-delay", p.MaxDelay}, {"max-total", p.MaxTotal}, {"max-skew", p.MaxSkew}} {
		if d.v > 0 {
			b.WriteString(d.key + " " + Duration(d.v) + "\n")
		}
	}
	if p.MaxHops > 0 {
		b.WriteString("max-hops " + strconv.Itoa(p.MaxHops) + "\n")
	}
	if p.MinTLS != "" {
		b.WriteString("min-tls " + p.MinTLS + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
