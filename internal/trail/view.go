package trail

import (
	"cmp"
	"slices"
	"time"
)

// maxListed is how many messages a view lists, the newest.
const maxListed = 2000

// Summary counts what a mailbox holds. Times are in seconds.
type Summary struct {
	Messages int `json:"messages"`
	Listed   int `json:"listed"`
	Dropped  int `json:"dropped"`
	Hops     int `json:"hops"`
	Relays   int `json:"relays"`
	Legs     int `json:"legs"`
	// External counts messages that came in from outside the site.
	External int `json:"external"`
	// Public counts hops over public networks, and Clear those without
	// TLS.
	Public int       `json:"public"`
	Clear  int       `json:"clear"`
	Median float64   `json:"median"`
	P95    float64   `json:"p95"`
	Max    float64   `json:"max"`
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"`
	Bad    int       `json:"bad"`
	Warn   int       `json:"warn"`
	Info   int       `json:"info"`
}

// Step is one hop in a message's path, for drawing it small.
type Step struct {
	Host  string  `json:"host"`
	Delay float64 `json:"delay"`
	Level string  `json:"level,omitempty"`
	Clear bool    `json:"clear,omitempty"`
	Place string  `json:"place,omitempty"`
}

// Message is one message in a list.
type Message struct {
	ID      string    `json:"id"`
	Subject string    `json:"subject"`
	From    string    `json:"from"`
	To      string    `json:"to"`
	Source  string    `json:"source"`
	Date    time.Time `json:"date"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Total   float64   `json:"total"`
	Hops    int       `json:"hops"`
	// Entry is the host that handed the message to the site, or the first
	// host named when there is no policy.
	Entry    string   `json:"entry"`
	External bool     `json:"external"`
	Level    string   `json:"level"`
	Flags    []string `json:"flags"`
	Path     []Step   `json:"path"`
}

// Hop is one Received line in full.
type Hop struct {
	N         int       `json:"n"`
	From      string    `json:"from"`
	Helo      string    `json:"helo"`
	RDNS      string    `json:"rdns"`
	IP        string    `json:"ip"`
	By        string    `json:"by"`
	With      string    `json:"with"`
	TLS       string    `json:"tls"`
	Encrypted bool      `json:"encrypted"`
	Auth      bool      `json:"auth"`
	ID        string    `json:"id"`
	For       string    `json:"for"`
	Time      time.Time `json:"time"`
	// Timed says Delay, as stamped, and Fixed, with clocks put right, hold.
	Timed bool     `json:"timed"`
	Delay float64  `json:"delay"`
	Fixed float64  `json:"fixed"`
	Clock float64  `json:"clock"`
	Place string   `json:"place"`
	Clear bool     `json:"clear"`
	Level string   `json:"level"`
	Flags []string `json:"flags"`
	Raw   string   `json:"raw"`
}

// MessageDetail is one message in full.
type MessageDetail struct {
	Message
	MessageID string    `json:"message_id"`
	DMARC     bool      `json:"dmarc"`
	HopList   []Hop     `json:"hop_list"`
	Findings  []Finding `json:"findings"`
}

// worst returns the highest level among codes.
func worst(codes []string) string {
	out := ""
	for _, c := range codes {
		if l := CheckFor(c).Level; Rank(l) > Rank(out) {
			out = l
		}
	}
	return out
}

func sorted(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// Summary counts the mailbox.
func (t *Trail) Summary() Summary {
	m := t.build()
	s := Summary{Messages: len(t.msgs), Listed: min(len(t.msgs), maxListed), Dropped: t.dropped, Relays: len(m.relays), Legs: len(m.legs)}
	var totals []time.Duration
	for _, msg := range t.msgs {
		s.Hops += len(msg.hops)
		if msg.external {
			s.External++
		}
		for i := range msg.hops {
			if h := &msg.hops[i]; h.Mail() && public(h.IP) {
				s.Public++
				if !h.Encrypted {
					s.Clear++
				}
			}
		}
		if msg.end.IsZero() {
			continue
		}
		totals = append(totals, msg.total)
		if s.Start.IsZero() || msg.start.Before(s.Start) {
			s.Start = msg.start
		}
		if msg.end.After(s.End) {
			s.End = msg.end
		}
	}
	s.Median, s.P95, s.Max = quantile(totals, 0.5).Seconds(), quantile(totals, 0.95).Seconds(), quantile(totals, 1).Seconds()
	for _, f := range m.findings {
		switch f.Level {
		case Bad:
			s.Bad++
		case Warn:
			s.Warn++
		default:
			s.Info++
		}
	}
	return s
}

func (msg *message) view() Message {
	v := Message{
		ID: msg.id, Subject: msg.subject, From: msg.from, To: msg.to, Source: msg.source, Date: msg.date, Start: msg.start, End: msg.end,
		Total: msg.total.Seconds(), Hops: len(msg.hops) + msg.lost, External: msg.external, Level: worst(msg.flags), Flags: sorted(msg.flags), Path: []Step{},
	}
	if len(msg.hops) > 0 {
		v.Entry = source(&msg.hops[max(msg.edge, 0)])
	}
	for i := range msg.hops {
		h := &msg.hops[i]
		v.Path = append(v.Path, Step{Host: h.By, Delay: max(0, h.fixed).Seconds(), Level: worst(h.flags), Clear: slices.Contains(h.flags, "cleartext-leg"), Place: h.place})
	}
	return v
}

// Messages lists the newest messages, newest first.
func (t *Trail) Messages() []Message {
	t.build()
	out := make([]Message, 0, len(t.msgs))
	for _, msg := range t.msgs {
		out = append(out, msg.view())
	}
	slices.SortStableFunc(out, func(a, b Message) int { return cmp.Or(b.End.Compare(a.End), byID(b.ID, a.ID)) })
	return out[:min(len(out), maxListed)]
}

// Message returns one message in full.
func (t *Trail) Message(id string) (MessageDetail, bool) {
	m := t.build()
	i := slices.IndexFunc(t.msgs, func(x *message) bool { return x.id == id })
	if i < 0 {
		return MessageDetail{}, false
	}
	msg := t.msgs[i]
	d := MessageDetail{Message: msg.view(), MessageID: msg.mid, DMARC: msg.dmarc, HopList: []Hop{}, Findings: []Finding{}}
	refs := map[string]bool{msg.id: true}
	for i := range msg.hops {
		h := &msg.hops[i]
		ip := ""
		if h.IP.IsValid() {
			ip = h.IP.String()
			refs[ip] = true
		}
		refs[h.By] = true
		refs[legKey{sender(msg, i), h.By}.String()] = true
		d.HopList = append(d.HopList, Hop{
			N: i + 1, From: h.name(), Helo: h.Helo, RDNS: h.RDNS, IP: ip, By: h.By, With: h.With, TLS: h.TLS, Encrypted: h.Encrypted, Auth: h.Auth,
			ID: h.ID, For: h.For, Time: h.Time, Timed: h.timed, Delay: h.delay.Seconds(), Fixed: h.fixed.Seconds(),
			Place: h.place, Clear: slices.Contains(h.flags, "cleartext-leg"), Level: worst(h.flags), Flags: sorted(h.flags), Raw: h.raw,
		})
	}
	for _, f := range m.findings {
		if !refs[f.Ref] {
			continue
		}
		// What is true of a relay is shown when it touched this message.
		if f.Kind == KindRelay && f.Code == "clock-off" || slices.Contains(msg.flags, f.Code) || f.Code == "slow-relay" && slices.Contains(msg.flags, "slow-leg") {
			d.Findings = append(d.Findings, f)
		}
	}
	return d, true
}

// Findings lists what the checks found, worst first.
func (t *Trail) Findings() []Finding {
	return append([]Finding{}, t.build().findings...)
}
