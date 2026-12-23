package trail

import (
	"math"
	"slices"
	"time"
)

// legKey is a pair of relays that handle a message one after the other.
type legKey struct{ from, to string }

// arrow joins the ends of a leg in its reference.
const arrow = " > "

func (k legKey) String() string { return k.from + arrow + k.to }

type leg struct {
	key      legKey
	messages int
	delays   []time.Duration
	slow     int
	clear    int
	tls      map[string]int
	secure   int
	first    time.Time
	last     time.Time
	flags    []string
}

type relay struct {
	host     string
	messages int
	in       int // arrivals over SMTP or LMTP
	secure   int
	holds    []time.Duration
	slow     int
	place    string
	last     time.Time
	flags    []string
}

// model is everything derived from the messages; it is built again after
// a message was added.
type model struct {
	legs     map[legKey]*leg
	relays   map[string]*relay
	offsets  map[string]offset
	findings []Finding
}

// build works out times, legs and relays, then runs the checks.
func (t *Trail) build() *model {
	if t.model != nil {
		return t.model
	}
	m := &model{legs: map[legKey]*leg{}, relays: map[string]*relay{}, offsets: t.clocks()}
	for _, msg := range t.msgs {
		msg.flags = nil
		t.times(msg, m)
		seen := map[string]bool{}
		for i := range msg.hops {
			h := &msg.hops[i]
			h.flags = nil
			m.count(msg, i, seen, t.lim.MaxDelay)
		}
	}
	t.check(m)
	t.model = m
	return m
}

// at is a hop's time with its relay's clock put right.
func (m *model) at(h *hop) time.Time { return h.Time.Add(-m.offsets[h.By].by) }

// times fills in the delay of every hop and how long the message took.
func (t *Trail) times(msg *message, m *model) {
	var prev *hop
	msg.start, msg.end, msg.total = time.Time{}, time.Time{}, 0
	for i := range msg.hops {
		h := &msg.hops[i]
		h.timed, h.delay, h.fixed = false, 0, 0
		if h.Unreadable() {
			continue
		}
		if prev == nil {
			msg.start = m.at(h)
		} else {
			h.timed = true
			h.delay = h.Time.Sub(prev.Time)
			h.fixed = m.at(h).Sub(m.at(prev))
			// Clocks are never exact: a little early is on time.
			if h.fixed < 0 && h.fixed >= -t.lim.MaxSkew {
				h.fixed = 0
			}
		}
		msg.end = m.at(h)
		prev = h
	}
	msg.total = max(0, msg.end.Sub(msg.start))
}

// sender names the relay hop i came from: the last one before it to sign
// with a real name, or else the host the line names. Programs a relay
// calls on its own machine sign as localhost, so mail back from them
// makes a leg from the relay to itself.
func sender(msg *message, i int) string {
	for j := i - 1; j >= 0; j-- {
		if msg.hops[j].forged {
			break
		}
		if by := msg.hops[j].By; !local(by) {
			return by
		}
	}
	return msg.hops[i].name()
}

// count adds hop i to its leg and its relay.
func (m *model) count(msg *message, i int, seen map[string]bool, slow time.Duration) {
	h := &msg.hops[i]
	when := h.Time
	late := h.timed && h.fixed > slow
	if !local(h.By) {
		r := m.relay(h.By)
		if !seen[h.By] {
			seen[h.By] = true
			r.messages++
		}
		if h.Mail() {
			r.in++
			if h.Encrypted {
				r.secure++
			}
		}
		switch {
		case h.place == Claimed && r.place == "":
			r.place = Claimed
		case h.place == Ours || h.place == Edge:
			r.place = Ours
		}
		if when.After(r.last) {
			r.last = when
		}
	}
	from := sender(msg, i)
	if local(from) || local(h.By) {
		return
	}
	timed := i > 0 && h.timed && h.fixed >= 0 && !msg.hops[i-1].Unreadable()
	if timed && m.relays[from] != nil {
		r := m.relays[from]
		r.holds = append(r.holds, h.fixed)
		if late {
			r.slow++
		}
	}
	k := legKey{from, h.By}
	l := m.legs[k]
	if l == nil {
		l = &leg{key: k, tls: map[string]int{}, first: when}
		m.legs[k] = l
	}
	l.messages++
	if h.Encrypted {
		l.secure++
		if h.TLS != "" {
			l.tls[h.TLS]++
		}
	}
	if timed {
		l.delays = append(l.delays, h.fixed)
		if late {
			l.slow++
		}
	}
	if when.After(l.last) {
		l.last = when
	}
	if !when.IsZero() && (l.first.IsZero() || when.Before(l.first)) {
		l.first = when
	}
}

func (m *model) relay(host string) *relay {
	r := m.relays[host]
	if r == nil {
		r = &relay{host: host}
		m.relays[host] = r
	}
	return r
}

// quantile returns the value q of the way through d, which it sorts.
func quantile(d []time.Duration, q float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	slices.Sort(d)
	return d[min(len(d)-1, int(math.Ceil(q*float64(len(d))))-1+boolInt(q == 0))]
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
