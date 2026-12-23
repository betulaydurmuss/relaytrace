// Package trail follows messages through the servers that handled them:
// it orders the Received lines, works out how long each hop took, finds
// relays whose clock is off and corrects for them, tells the lines the
// site's own relays wrote from those a sender could have made up, and
// raises findings.
package trail

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/betulaydurmuss/relaytrace/internal/mail"
	"github.com/betulaydurmuss/relaytrace/internal/policy"
	"github.com/betulaydurmuss/relaytrace/internal/received"
)

// Limits on what is kept.
const (
	maxMessages = 50000
	maxHops     = 200
	maxText     = 300
	maxRaw      = 2000
	maxFindings = 2000
)

// Options configure New.
type Options struct {
	Policy *policy.Policy
}

// Where a hop's line stands with respect to the site's own relays.
const (
	// Ours is a line one of the site's relays wrote.
	Ours = "ours"
	// Edge is the line the site wrote when it took the message in.
	Edge = "edge"
	// Claimed is a line from before that; anyone could have written it.
	Claimed = "claimed"
)

// hop is one Received line with what was worked out about it.
type hop struct {
	received.Line
	raw   string
	place string
	// delay is the time since the last hop before it that has one, as
	// stamped; fixed is the same corrected for clocks that are off.
	delay, fixed time.Duration
	timed        bool
	forged       bool // claims one of the site's relays from below the edge
	flags        []string
}

// name is what the sending host is best known by.
func (h *hop) name() string {
	switch {
	case h.RDNS != "":
		return h.RDNS
	case h.IP.IsValid() && (h.Helo == "" || !strings.Contains(h.Helo, ".")):
		return h.IP.String()
	}
	return h.Helo
}

type message struct {
	id, source             string
	from, to, subject, mid string
	date                   time.Time
	hops                   []hop // oldest first
	dmarc                  bool
	external               bool
	edge                   int // index of the edge hop, -1 without one
	start, end             time.Time
	total                  time.Duration
	flags                  []string
	lost                   int // Received lines past maxHops
}

// flag marks the message, and the hop when i is not negative, with a
// finding's code.
func (m *message) flag(code string, i int) {
	if !slices.Contains(m.flags, code) {
		m.flags = append(m.flags, code)
	}
	if i >= 0 && !slices.Contains(m.hops[i].flags, code) {
		m.hops[i].flags = append(m.hops[i].flags, code)
	}
}

// Trail gathers messages and answers questions about them. It is not
// safe for concurrent use.
type Trail struct {
	opt     Options
	lim     policy.Limits
	msgs    []*message
	dropped int
	model   *model
}

// New returns an empty Trail.
func New(opt Options) *Trail {
	return &Trail{opt: opt, lim: opt.Policy.Limits()}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

// Add takes in the headers of one message read from source.
func (t *Trail) Add(m *mail.Message, source string) {
	if len(t.msgs) >= maxMessages {
		t.dropped++
		return
	}
	t.model = nil
	msg := &message{
		id: "m" + strconv.Itoa(len(t.msgs)+1), source: source,
		from: clip(m.Address("From"), maxText), subject: clip(m.Text("Subject"), maxText),
		mid: clip(mail.Clean(strings.Trim(m.Get("Message-ID"), "<> ")), maxText), date: m.Date().UTC(),
	}
	if msg.date.Year() <= 1 {
		msg.date = time.Time{}
	}
	lines := m.All("Received")
	if len(lines) > maxHops {
		msg.lost = len(lines) - maxHops
		lines = lines[:maxHops]
	}
	for _, l := range slices.Backward(lines) {
		msg.hops = append(msg.hops, hop{Line: received.Parse(l), raw: clip(mail.Clean(l), maxRaw)})
	}
	for _, f := range []string{"Delivered-To", "X-Original-To", "To"} {
		if msg.to = clip(m.Address(f), maxText); msg.to != "" {
			break
		}
	}
	if msg.to == "" && len(msg.hops) > 0 {
		msg.to = clip(msg.hops[len(msg.hops)-1].For, maxText)
	}
	msg.edge = -1
	t.msgs = append(t.msgs, msg)
}

// local reports whether a host name says nothing about which host it is.
func local(host string) bool {
	return host == "" || host == "localhost" || strings.HasPrefix(host, "localhost.") || strings.HasPrefix(host, "127.")
}

var shared = netip.MustParsePrefix("100.64.0.0/10")

// public reports whether an address is reached over the internet.
func public(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !shared.Contains(ip)
}

// org is a rough guess at the registered domain of a host: the last two
// labels, or three when the second to last is a short generic one, as in
// example.co.uk.
func org(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	l := strings.Split(host, ".")
	n := 2
	if len(l) >= 3 && len(l[len(l)-1]) == 2 {
		switch l[len(l)-2] {
		case "co", "com", "org", "net", "ac", "gov", "edu", "gen", "bel", "ne", "or":
			n = 3
		}
	}
	return strings.Join(l[max(0, len(l)-n):], ".")
}
