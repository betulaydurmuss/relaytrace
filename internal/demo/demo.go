// Package demo makes up the mail of a small site over one working day:
// two MX hosts, a filter whose queue gets stuck before noon, a store, and
// the partners, lists, bulk senders and forgers that write to it. Every
// run gives the same messages.
package demo

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"
)

// Start is when the first message is sent.
var Start = time.Date(2026, 12, 1, 7, 30, 0, 0, time.UTC)

// Policy is the policy of the demo site.
const Policy = `# Mail of example.com: two MX hosts, a filter and a store.
relay mx1.example.com mx2.example.com filter.example.com store.example.com
network 192.0.2.0/27
domain example.com

max-delay 5m
max-total 30m
max-skew 30s
max-hops 10
min-tls 1.2
`

// Item is one message and when it reached the store.
type Item struct {
	At   time.Time
	Data []byte
}

// hop is one server on a message's way.
type hop struct {
	from string // the clause after "from", or "" for none
	by   string
	with string
	tls  string
	wait time.Duration
	skew time.Duration // how far the server's clock is ahead
	raw  string        // written instead of a line made from the rest
	seen bool          // the time is not moved on: a line made up by hand
	date string        // written instead of the time
}

type letter struct {
	from, to, subject string
	sent              time.Time
	date              time.Time // when not sent
	extra             []string
	hops              []hop
}

type gen struct {
	r     *rand.Rand
	n     int
	items []Item
}

func (g *gen) secs(lo, hi int) time.Duration {
	return time.Duration(lo+g.r.IntN(hi-lo+1)) * time.Second
}

func (g *gen) id() string {
	const set = "0123456789ABCDEFGHJKLMNPQRSTVWXYZ"
	b := make([]byte, 10)
	for i := range b {
		b[i] = set[g.r.IntN(len(set))]
	}
	return string(b)
}

const rfc = "Mon, 2 Jan 2006 15:04:05 -0700"

// client writes a from clause as Postfix does.
func client(helo, rdns, ip string) string { return fmt.Sprintf("%s (%s [%s])", helo, rdns, ip) }

func (g *gen) send(l letter) {
	g.n++
	at := l.sent
	var lines []string
	for _, h := range l.hops {
		if !h.seen {
			at = at.Add(h.wait)
		}
		when := at.Add(h.skew).Format(rfc)
		if h.seen {
			when = at.Add(h.wait).Format(rfc)
		}
		if h.date != "" {
			when = h.date
		}
		if h.raw != "" {
			lines = append(lines, strings.ReplaceAll(h.raw, "{date}", when))
			continue
		}
		var b strings.Builder
		if h.from != "" {
			b.WriteString("from " + h.from + "\r\n\t")
		}
		if h.tls != "" {
			fmt.Fprintf(&b, "(using TLSv%s with cipher ECDHE-RSA-AES256-GCM-SHA384 (256/256 bits))\r\n\t(No client certificate requested)\r\n\t", h.tls)
		}
		fmt.Fprintf(&b, "by %s (Postfix) with %s id %s\r\n\tfor <%s>; %s", h.by, h.with, g.id(), l.to, when)
		lines = append(lines, b.String())
	}
	slices.Reverse(lines)
	date := l.sent
	if !l.date.IsZero() {
		date = l.date
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Return-Path: <%s>\r\nDelivered-To: %s\r\n", l.from, l.to)
	for _, x := range l.extra {
		b.WriteString(x + "\r\n")
	}
	for _, x := range lines {
		b.WriteString("Received: " + x + "\r\n")
	}
	domain := l.from[strings.LastIndexByte(l.from, '@')+1:]
	fmt.Fprintf(&b, "From: <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%04d.demo@%s>\r\n\r\nA message made up for the relaytrace demo.\r\n",
		l.from, l.to, l.subject, date.Format(rfc), g.n, domain)
	g.items = append(g.items, Item{At: at, Data: []byte(b.String())})
}

// inside is the way through the site: MX, filter, store. The filter's
// queue is stuck from 10:00 to 11:55.
func (g *gen) inside(from string, tls string, at time.Time) []hop {
	mx, ip := "mx1.example.com", "192.0.2.11"
	if g.r.IntN(4) == 0 {
		mx, ip = "mx2.example.com", "192.0.2.12"
	}
	with := "ESMTPS"
	if tls == "" {
		with = "ESMTP"
	}
	hold := g.secs(1, 9)
	stuck, free := Start.Add(150*time.Minute), Start.Add(265*time.Minute)
	if at.After(stuck) && at.Before(free) {
		hold = g.secs(240, 420) + free.Sub(at)/4
	}
	return []hop{
		{from: from, by: mx, with: with, tls: tls, wait: g.secs(1, 6)},
		{from: client(mx, mx, ip), by: "filter.example.com", with: "ESMTPS", tls: "1.3", wait: g.secs(0, 3)},
		{from: client("filter.example.com", "filter.example.com", "192.0.2.13"), by: "store.example.com", with: "LMTPS", tls: "1.3", wait: hold},
	}
}

var staff = []string{"sales@example.com", "support@example.com", "accounts@example.com", "it@example.com", "press@example.com"}

func (g *gen) to() string { return staff[g.r.IntN(len(staff))] }

// partner is an outside site with its own way of sending.
type partner struct {
	from     string
	subjects []string
	path     func(g *gen) []hop
	client   string
	tls      string
}

var partners = []partner{
	{
		"orders@example.net", []string{"Order %d confirmed", "Delivery note %d", "Question about order %d"},
		func(g *gen) []hop {
			return []hop{{from: "[198.51.100.20] (unknown [198.51.100.20])", by: "submit.example.net", with: "ESMTPSA", tls: "1.3", wait: g.secs(1, 3)},
				{from: client("submit.example.net", "submit.example.net", "198.51.100.21"), by: "out.example.net", with: "ESMTPS", tls: "1.3", wait: g.secs(1, 5)}}
		}, client("out.example.net", "out.example.net", "198.51.100.25"), "1.3",
	},
	{
		// Its outgoing relay runs a minute and a half fast.
		"office@example.org", []string{"Minutes of meeting %d", "Contract %d for signature", "Agenda %d"},
		func(g *gen) []hop {
			return []hop{{from: "[203.0.113.5] (unknown [203.0.113.5])", by: "out.example.org", with: "ESMTPSA", tls: "1.2", wait: g.secs(1, 4), skew: 95 * time.Second}}
		}, client("out.example.org", "out.example.org", "203.0.113.10"), "1.2",
	},
	{
		"digest@lists.example.org", []string{"[ops] Digest %d", "[ops] Re: change window %d"},
		func(g *gen) []hop {
			return []hop{{from: client("mail.member.example", "mail.member.example", "198.51.100.90"), by: "lists.example.org", with: "ESMTPS", tls: "1.3", wait: g.secs(2, 9)},
				{by: "lists.example.org", with: "local", wait: g.secs(5, 50)}}
		}, client("lists.example.org", "lists.example.org", "203.0.113.30"), "1.3",
	},
	{
		// An old gateway that does not know TLS.
		"scans@legacy.example", []string{"Scan %d", "Fax %d received"},
		func(g *gen) []hop {
			return []hop{{by: "fax.legacy.example", with: "SMTP", wait: g.secs(1, 3)}}
		}, client("fax.legacy.example", "fax.legacy.example", "198.51.100.140"), "",
	},
	{
		"billing@utility.example", []string{"Invoice %d", "Payment %d received"},
		func(g *gen) []hop {
			return []hop{{by: "app3.utility.example", with: "HTTP", wait: g.secs(0, 1)},
				{from: client("app3.utility.example", "app3.utility.example", "10.4.0.7"), by: "smtp.utility.example", with: "ESMTP", wait: g.secs(1, 6)}}
		}, client("smtp.utility.example", "smtp.utility.example", "198.51.100.201"), "1.1",
	},
	{
		"news@shop.example", []string{"Offers of week %d", "Your voucher %d"},
		func(g *gen) []hop {
			return []hop{{by: "mta7.bulk.example", with: "HTTP", wait: g.secs(1, 200)}}
		}, client("mta7.bulk.example", "mta7.bulk.example", "203.0.113.77"), "1.3",
	},
}

// Items returns the messages in the order they reached the store.
func Items() []Item {
	g := &gen{r: rand.New(rand.NewPCG(12, 771))} //nolint:gosec // the demo must be the same every time
	g.day()
	slices.SortStableFunc(g.items, func(a, b Item) int { return a.At.Compare(b.At) })
	return g.items
}

// day is the ordinary mail: more before noon than after.
func (g *gen) day() {
	weights := []int{0, 0, 0, 0, 1, 1, 1, 2, 2, 3, 4, 4, 5}
	at := Start
	for range 170 {
		at = at.Add(g.secs(30, 300))
		p := partners[weights[g.r.IntN(len(weights))]]
		hops := p.path(g)
		l := letter{from: p.from, to: g.to(), sent: at, subject: fmt.Sprintf(p.subjects[g.r.IntN(len(p.subjects))], 100+g.r.IntN(900))}
		hops = append(hops, g.inside(p.client, p.tls, at)...)
		l.hops = hops
		g.send(l)
	}
}

func after(h, m int) time.Time {
	return Start.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
}
