package trail

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// offset is how far a relay's clock is ahead of the others, less than
// zero when behind, and how many messages show it.
type offset struct {
	by       time.Duration
	messages int
}

// minClock is how many messages must agree before a clock is called off.
const minClock = 3

// clocks finds relays whose clock is off. When mail between two relays
// keeps arriving before it was sent, one of the two is wrong. The one
// whose other neighbours see the same difference the other way round is
// to blame: a clock that is ahead makes mail leave early and arrive late.
func (t *Trail) clocks() map[string]offset {
	gaps := map[legKey][]time.Duration{}
	for _, msg := range t.msgs {
		for i := range msg.hops {
			h := &msg.hops[i]
			if h.Unreadable() || local(h.By) {
				continue
			}
			if i == 0 {
				// What the sender's own clock said counts as a neighbour.
				if d := h.Time.Sub(msg.date); !msg.date.IsZero() && d.Abs() < time.Hour {
					gaps[legKey{"", h.By}] = append(gaps[legKey{"", h.By}], d)
				}
				continue
			}
			p := &msg.hops[i-1]
			if p.Unreadable() || local(p.By) || p.By == h.By {
				continue
			}
			gaps[legKey{p.By, h.By}] = append(gaps[legKey{p.By, h.By}], h.Time.Sub(p.Time))
		}
	}
	keys := slices.SortedFunc(maps.Keys(gaps), func(a, b legKey) int {
		return strings.Compare(a.String(), b.String())
	})
	mid := map[legKey]time.Duration{}
	for _, k := range keys {
		if len(gaps[k]) >= minClock {
			mid[k] = quantile(gaps[k], 0.5)
		}
	}
	// agrees counts messages on legs that show gap k the other way round.
	agrees := func(host string, incoming bool, k time.Duration) int {
		n := 0
		for key, m := range mid {
			end := key.from
			if incoming {
				end = key.to
			}
			if end == host && (m-k).Abs() <= k/2 {
				n += len(gaps[key])
			}
		}
		return n
	}
	out := map[string]offset{}
	for _, k := range keys {
		m, ok := mid[k]
		if !ok || k.from == "" || m >= -t.lim.MaxSkew {
			continue
		}
		off := -m
		ahead := agrees(k.from, true, off)
		behind := agrees(k.to, false, off)
		blameSender := ahead > behind
		if ahead == behind {
			// Nothing else to go by: trust the site's own clock.
			blameSender = !t.opt.Policy.OurRelay(k.from)
		}
		host, by := k.to, -off
		if blameSender {
			host, by = k.from, off
		}
		if n := len(gaps[k]); n > out[host].messages {
			out[host] = offset{by, n}
		}
	}
	return out
}
