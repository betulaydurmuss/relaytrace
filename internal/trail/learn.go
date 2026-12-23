package trail

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/betulaydurmuss/relaytrace/internal/mail"
	"github.com/betulaydurmuss/relaytrace/internal/policy"
)

// Skip is something Learn left for a person to decide.
type Skip struct {
	What string `json:"what"`
	Why  string `json:"why"`
}

// Draft is a policy worked out from mail.
type Draft struct {
	Policy  *policy.Policy
	Skipped []Skip
}

// Learn drafts a policy from mail the site received. The server that
// stamped most messages last is taken to be the site's, and with it every
// relay of the same organisation that stands next to it at the top.
func (t *Trail) Learn() Draft {
	d := Draft{Policy: &policy.Policy{Relays: []string{}, Networks: []netip.Prefix{}, Domains: []string{}, Cleartext: []string{}}, Skipped: []Skip{}}
	last := map[string]int{}
	for _, msg := range t.msgs {
		for _, h := range slices.Backward(msg.hops) {
			if !local(h.By) {
				last[org(h.By)]++
				break
			}
		}
	}
	home := most(last)
	if home == "" {
		return d
	}
	relays, nets, domains := map[string]int{}, map[netip.Prefix]int{}, map[string]int{}
	timed := 0
	for _, msg := range t.msgs {
		n := len(msg.hops)
		if n == 0 || !local(msg.hops[n-1].By) && org(msg.hops[n-1].By) != home {
			continue
		}
		timed++
		domains[mail.Domain(msg.to)]++
		for i := n - 1; i >= 0; i-- {
			h := &msg.hops[i]
			if !local(h.By) {
				if org(h.By) != home {
					break
				}
				relays[h.By]++
			}
			// The address of a relay of ours, as our next relay saw it. The
			// name must be the one looked up, which a sender cannot choose.
			if i > 0 && h.IP.IsValid() && !h.IP.IsLoopback() && org(h.RDNS) == home && org(msg.hops[i-1].By) == home {
				nets[netip.PrefixFrom(h.IP, h.IP.BitLen())]++
			}
		}
	}
	d.Policy.Relays = slices.Sorted(maps.Keys(relays))
	d.Policy.Networks = slices.SortedFunc(maps.Keys(nets), func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	delete(domains, "")
	for _, dom := range slices.Sorted(maps.Keys(domains)) {
		if domains[dom]*10 >= timed {
			d.Policy.Domains = append(d.Policy.Domains, dom)
			continue
		}
		d.Skipped = append(d.Skipped, Skip{dom, "few messages went to this domain"})
	}
	for h, n := range last {
		if h != home && n*10 >= timed {
			d.Skipped = append(d.Skipped, Skip{h, "also stamped messages last; add its relays if they are yours"})
		}
	}
	for _, r := range d.Policy.Relays {
		if relays[r] == 1 {
			d.Skipped = append(d.Skipped, Skip{r, "stamped one message only"})
		}
	}
	slices.SortStableFunc(d.Skipped, func(a, b Skip) int { return strings.Compare(a.What, b.What) })
	return d
}

func most(n map[string]int) string {
	best := ""
	for _, k := range slices.Sorted(maps.Keys(n)) {
		if best == "" || n[k] > n[best] {
			best = k
		}
	}
	return best
}

// Text writes the draft as a policy file.
func (d Draft) Text(source string) string {
	var b strings.Builder
	b.WriteString("Drafted from " + mail.Clean(source) + ".\nIt repeats what the mail showed: check each line before you rely on it.")
	for _, s := range d.Skipped {
		b.WriteString("\nCheck " + s.What + ": " + s.Why + ".")
	}
	var out strings.Builder
	_ = policy.Format(&out, d.Policy, b.String())
	return out.String()
}
