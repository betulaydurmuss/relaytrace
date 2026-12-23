package trail

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/betulaydurmuss/relaytrace/internal/policy"
)

// What a finding is about.
const (
	KindMessage = "message"
	KindRelay   = "relay"
	KindLeg     = "leg"
	KindAddress = "address"
)

// Finding is one thing worth looking at.
type Finding struct {
	Level string `json:"level"`
	Code  string `json:"code"`
	Title string `json:"title"`
	Kind  string `json:"kind"`
	// Subject names what it is about; Ref is its id in the view.
	Subject string `json:"subject"`
	Ref     string `json:"ref"`
	Detail  string `json:"detail"`
	// Count is how many messages show it, and Messages some of them.
	Count    int       `json:"count"`
	Messages []string  `json:"messages"`
	Last     time.Time `json:"last"`
}

// Limits of the date-off check: a sender's clock may be a little ahead,
// and mail may wait before it is first handed over.
const (
	dateAhead  = time.Hour
	dateBehind = 24 * time.Hour
)

// Limits of the slow-relay check.
const (
	holdMin   = 5   // messages
	holdShare = 0.2 // of them held too long
)

// maxSamples is how many messages a finding names.
const maxSamples = 8

// checker collects findings, one for each code and subject.
type checker struct {
	t     *Trail
	m     *model
	found map[string]*Finding
}

// add raises a finding or adds a message to one raised before. detail is
// called for the first message only; aggregates write theirs at the end.
func (c *checker) add(code, kind, ref, subject string, msg *message, i int, detail string) {
	key := code + "\x00" + ref
	f := c.found[key]
	if f == nil {
		ck := CheckFor(code)
		f = &Finding{Level: ck.Level, Code: code, Title: ck.Title, Kind: kind, Subject: subject, Ref: ref, Detail: detail, Messages: []string{}}
		c.found[key] = f
	}
	msg.flag(code, i)
	if n := len(f.Messages); n == 0 || f.Messages[n-1] != msg.id {
		f.Count++
		if n < maxSamples {
			f.Messages = append(f.Messages, msg.id)
		}
	}
	when := msg.end
	if i >= 0 && !msg.hops[i].Unreadable() {
		when = msg.hops[i].Time
	}
	if when.After(f.Last) {
		f.Last = when
	}
}

func (c *checker) message(code string, msg *message, i int, format string, args ...any) {
	c.add(code, KindMessage, msg.id, title(msg), msg, i, fmt.Sprintf(format, args...))
}

func title(m *message) string {
	switch {
	case m.subject != "":
		return clip(m.subject, 80)
	case m.mid != "":
		return clip(m.mid, 80)
	}
	return m.id
}

func (t *Trail) check(m *model) {
	c := &checker{t: t, m: m, found: map[string]*Finding{}}
	for _, msg := range t.msgs {
		if len(msg.hops) == 0 {
			c.message("no-received", msg, -1, "from %s: no Received line", orNone(msg.from))
			continue
		}
		c.lines(msg)
		c.origin(msg)
		c.loop(msg)
		c.timing(msg)
		c.privacy(msg)
		c.joins(msg)
	}
	c.held()
	c.clocks()
	c.finish()
}

func orNone(s string) string {
	if s == "" {
		return "nobody"
	}
	return s
}

// lines checks that every line can be read and that there are not too
// many.
func (c *checker) lines(msg *message) {
	for i := range msg.hops {
		if msg.hops[i].Unreadable() {
			c.message("bad-received", msg, i, "hop %d has no date that can be read: %s", i+1, clip(msg.hops[i].raw, 120))
		}
	}
	if n := len(msg.hops) + msg.lost; n > c.t.lim.MaxHops {
		c.message("too-many-hops", msg, -1, "%d hops, more than %d", n, c.t.lim.MaxHops)
	}
}

// origin checks what the message says about where it came from against
// the line the site's own relay wrote.
func (c *checker) origin(msg *message) {
	p := c.t.opt.Policy
	if msg.edge < 0 {
		return
	}
	for i := range msg.edge {
		h := &msg.hops[i]
		if h.forged {
			c.message("forged-hop", msg, i, "hop %d claims %s, but the message came in from %s at hop %d", i+1, h.By, source(&msg.hops[msg.edge]), msg.edge+1)
		}
	}
	domain := msg.from[strings.LastIndexByte(msg.from, '@')+1:]
	if msg.external && p.OurDomain(domain) && !msg.dmarc {
		c.message("spoofed-domain", msg, msg.edge, "from %s, handed to %s by %s", msg.from, msg.hops[msg.edge].By, source(&msg.hops[msg.edge]))
	}
}

// source names the host a hop came from with its address.
func source(h *hop) string {
	n := h.name()
	if !h.IP.IsValid() || n == h.IP.String() {
		return n
	}
	return n + " [" + h.IP.String() + "]"
}

// loop checks for a relay the message keeps coming back to.
func (c *checker) loop(msg *message) {
	visits := map[string]int{}
	last := ""
	for i := range msg.hops {
		by := msg.hops[i].By
		if local(by) || by == last {
			continue
		}
		last = by
		visits[by]++
		if visits[by] == 3 {
			c.add("mail-loop", KindMessage, msg.id, title(msg), msg, i, "")
		}
	}
	if f := c.found["mail-loop\x00"+msg.id]; f != nil {
		var hosts []string
		for _, h := range slices.Sorted(maps.Keys(visits)) {
			if visits[h] >= 2 {
				hosts = append(hosts, fmt.Sprintf("%s %d times", h, visits[h]))
			}
		}
		f.Detail = "passed " + strings.Join(hosts, ", ")
	}
}

// timing checks delays, the total and the date.
func (c *checker) timing(msg *message) {
	lim := c.t.lim
	for i := range msg.hops {
		h := &msg.hops[i]
		if !h.timed {
			continue
		}
		if h.fixed < -lim.MaxSkew {
			c.message("out-of-order", msg, i, "hop %d at %s is stamped %s before the hop it came from", i+1, orUnnamed(h.By), Span(-h.fixed))
		}
		if h.fixed > lim.MaxDelay {
			k := legKey{sender(msg, i), h.By}
			c.add("slow-leg", KindLeg, k.String(), k.String(), msg, i, "")
		}
	}
	if msg.total > lim.MaxTotal {
		worst := 0
		for i := range msg.hops {
			if msg.hops[i].fixed > msg.hops[worst].fixed {
				worst = i
			}
		}
		c.message("slow-message", msg, -1, "took %s, %s of it from %s to %s", Span(msg.total), Span(msg.hops[worst].fixed), orUnnamed(sender(msg, worst)), orUnnamed(msg.hops[worst].By))
	}
	if !msg.date.IsZero() && !msg.start.IsZero() {
		switch d := msg.start.Sub(msg.date); {
		case d < -dateAhead:
			c.message("date-off", msg, -1, "dated %s, %s ahead of the first hop", stamp(msg.date), Span(-d))
		case d > dateBehind:
			c.message("date-off", msg, -1, "dated %s, %s before the first hop", stamp(msg.date), Span(d))
		}
	}
}

func orUnnamed(s string) string {
	if s == "" {
		return "an unnamed host"
	}
	return s
}

func stamp(t time.Time) string { return t.Format("2006-01-02 15:04") }

// privacy checks how each hop was carried.
func (c *checker) privacy(msg *message) {
	p := c.t.opt.Policy
	for i := range msg.hops {
		h := &msg.hops[i]
		if !h.Mail() {
			continue
		}
		k := legKey{sender(msg, i), h.By}
		if r := policy.TLSRank(h.TLS); r > 0 && r < policy.TLSRank(c.t.lim.MinTLS) {
			c.add("weak-tls", KindLeg, k.String(), k.String(), msg, i, "")
		}
		if h.Encrypted || !public(h.IP) || p.OurAddress(h.IP) && p.OurRelay(h.By) {
			continue
		}
		if slices.ContainsFunc([]string{h.Helo, h.RDNS, h.By, k.from}, p.CleartextAllowed) {
			continue
		}
		c.add("cleartext-leg", KindLeg, k.String(), k.String(), msg, i, "")
		if l := c.m.legs[k]; l != nil {
			l.clear++
		}
	}
}

// joins checks that each hop's sender is the server that wrote the line
// before, and that the sender has a name.
func (c *checker) joins(msg *message) {
	p := c.t.opt.Policy
	for i := range msg.hops {
		h := &msg.hops[i]
		if h.NoRDNS && public(h.IP) && !p.OurAddress(h.IP) && !h.Auth && (msg.edge < 0 || i == msg.edge) {
			ip := h.IP.String()
			c.add("no-reverse-name", KindAddress, ip, ip, msg, i, fmt.Sprintf("calls itself %s; %s found no name for it", orUnnamed(h.Helo), orUnnamed(h.By)))
		}
		if i == 0 || !h.Mail() || !public(h.IP) || p.OurAddress(h.IP) {
			continue
		}
		by := msg.hops[i-1].By
		if _, err := netip.ParseAddr(by); err == nil || local(by) || !strings.Contains(by, ".") {
			continue
		}
		named := false
		same := false
		for _, n := range []string{h.Helo, h.RDNS} {
			if strings.Contains(n, ".") && !strings.HasPrefix(n, "[") {
				named = true
				same = same || org(n) == org(by)
			}
		}
		if named && !same {
			c.message("chain-gap", msg, i, "hop %d was written by %s, but hop %d came from %s", i, by, i+1, source(h))
		}
	}
}

// held turns slow legs out of a relay that often holds mail into one
// finding about the relay.
func (c *checker) held() {
	for _, host := range slices.Sorted(maps.Keys(c.m.relays)) {
		r := c.m.relays[host]
		n := len(r.holds)
		if n < holdMin || float64(r.slow) < holdShare*float64(n) {
			continue
		}
		var f *Finding
		for key, s := range c.found {
			if s.Code != "slow-leg" || !strings.HasPrefix(s.Ref, host+arrow) {
				continue
			}
			delete(c.found, key)
			if f == nil {
				ck := CheckFor("slow-relay")
				f = &Finding{Level: ck.Level, Code: ck.Code, Title: ck.Title, Kind: KindRelay, Subject: host, Ref: host}
			}
			f.Messages = append(f.Messages, s.Messages...)
			if s.Last.After(f.Last) {
				f.Last = s.Last
			}
		}
		if f == nil {
			continue
		}
		slices.SortFunc(f.Messages, byID)
		f.Messages = slices.Compact(f.Messages)
		f.Messages = f.Messages[:min(len(f.Messages), maxSamples)]
		f.Count = r.slow
		f.Detail = fmt.Sprintf("held %d of %d messages longer than %s: half of all within %s, the longest %s",
			r.slow, n, policy.Duration(c.t.lim.MaxDelay), Span(quantile(r.holds, 0.5)), Span(quantile(r.holds, 1)))
		c.found["slow-relay\x00"+host] = f
		for k, l := range c.m.legs {
			if k.from == host && l.slow > 0 {
				l.flags = append(l.flags, "slow-leg")
			}
		}
	}
}

// byID orders m2 before m10.
func byID(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b)) }

// clocks raises a finding for each relay whose clock is off.
func (c *checker) clocks() {
	for _, host := range slices.Sorted(maps.Keys(c.m.offsets)) {
		o := c.m.offsets[host]
		way := "ahead"
		if o.by < 0 {
			way = "behind"
		}
		ck := CheckFor("clock-off")
		f := &Finding{Level: ck.Level, Code: ck.Code, Title: ck.Title, Kind: KindRelay, Subject: host, Ref: host, Count: o.messages, Messages: []string{},
			Detail: fmt.Sprintf("about %s %s, seen in %d messages", Span(o.by.Abs()), way, o.messages)}
		for _, msg := range c.t.msgs {
			if slices.ContainsFunc(msg.hops, func(h hop) bool { return h.By == host }) {
				if len(f.Messages) < maxSamples {
					f.Messages = append(f.Messages, msg.id)
				}
				if msg.end.After(f.Last) {
					f.Last = msg.end
				}
			}
		}
		c.found["clock-off\x00"+host] = f
	}
}

// finish writes the details of aggregates, marks legs and relays, and
// sorts the findings.
func (c *checker) finish() {
	byRef := map[string]*leg{}
	for k, l := range c.m.legs {
		byRef[k.String()] = l
	}
	for _, f := range c.found {
		if f.Kind == KindRelay {
			if r := c.m.relays[f.Ref]; r != nil {
				r.flags = append(r.flags, f.Code)
			}
		}
		if f.Kind == KindLeg {
			l := byRef[f.Ref]
			if l == nil {
				f.Detail = fmt.Sprintf("%d messages", f.Count)
				continue
			}
			l.flags = append(l.flags, f.Code)
			switch f.Code {
			case "slow-leg":
				f.Detail = fmt.Sprintf("%d of %d messages took longer than %s, the longest %s", l.slow, l.messages, policy.Duration(c.t.lim.MaxDelay), Span(quantile(l.delays, 1)))
			case "cleartext-leg":
				f.Detail = fmt.Sprintf("%d of %d messages without TLS", f.Count, l.messages)
			case "weak-tls":
				f.Detail = fmt.Sprintf("%d of %d messages over %s", f.Count, l.messages, tlsList(l.tls, c.t.lim.MinTLS))
			}
		}
	}
	out := slices.Collect(maps.Values(c.found))
	order := map[string]int{}
	for i, ck := range Checks {
		order[ck.Code] = i
	}
	pick := func(f *Finding) (int, int, int) { return -Rank(f.Level), order[f.Code], -f.Count }
	slices.SortFunc(out, func(a, b *Finding) int {
		l1, o1, n1 := pick(a)
		l2, o2, n2 := pick(b)
		return cmp.Or(l1-l2, o1-o2, n1-n2, byID(a.Ref, b.Ref))
	})
	for _, f := range out[:min(len(out), maxFindings)] {
		c.m.findings = append(c.m.findings, *f)
	}
}

// tlsList names the versions below least, oldest first.
func tlsList(seen map[string]int, least string) string {
	var out []string
	for v := range seen {
		if policy.TLSRank(v) < policy.TLSRank(least) {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return policy.TLSRank(a) - policy.TLSRank(b) })
	for i, v := range out {
		out[i] = TLSName(v)
	}
	return strings.Join(out, " and ")
}

// TLSName writes a version as people do.
func TLSName(v string) string {
	if n, ok := strings.CutPrefix(v, "ssl"); ok {
		return "SSL " + n
	}
	return "TLS " + v
}

const day = 24 * time.Hour

// Span writes a duration with at most two units.
func Span(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < 0:
		return "-" + Span(-d)
	case d < time.Minute:
		return fmt.Sprintf("%ds", d/time.Second)
	case d < time.Hour:
		return two(int64(d/time.Minute), "m", int64(d%time.Minute/time.Second), "s")
	case d < 2*day:
		return two(int64(d/time.Hour), "h", int64(d%time.Hour/time.Minute), "m")
	case d < 730*day:
		return two(int64(d/day), "d", int64(d%day/time.Hour), "h")
	}
	return two(int64(d/(365*day)), "y", int64(d%(365*day)/day), "d")
}

func two(a int64, ua string, b int64, ub string) string {
	if b == 0 {
		return fmt.Sprintf("%d%s", a, ua)
	}
	return fmt.Sprintf("%d%s %d%s", a, ua, b, ub)
}
