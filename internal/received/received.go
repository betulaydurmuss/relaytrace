// Package received reads the Received line each mail server puts on top
// of a message it takes in. RFC 5321 gives the line a grammar, but every
// server bends it; this reader takes the lines of Postfix, Exim,
// Sendmail, Exchange, Gmail and qmail, and keeps what it can of others.
package received

import (
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/betulaydurmuss/relaytrace/internal/mail"
)

// Line is what one Received line says.
type Line struct {
	// Helo is the name the sending host gave itself.
	Helo string
	// RDNS is the name the receiving server found for the address, or "".
	RDNS string
	// NoRDNS says the server looked the address up and found no name.
	NoRDNS bool
	// IP is the address the message came from, when the line tells it.
	IP netip.Addr
	// By is the server that wrote the line, in lower case.
	By string
	// With is the protocol as written, such as ESMTPS.
	With string
	// TLS is the version in use, such as "1.3", or "" if not told.
	TLS string
	// Encrypted says the message came over TLS, whatever the version.
	Encrypted bool
	// Auth says the sender logged in.
	Auth bool
	ID   string
	For  string
	// Time is when the server took the message in; zero if unreadable.
	Time time.Time
}

// token is a word or a comment, without its parentheses.
type token struct {
	text    string
	comment bool
}

// split cuts a line into its tokens and the date after the last
// semicolon outside comments and quotes.
func split(s string) (toks []token, date string) {
	depth, start := 0, -1
	quoted := false
	semi := -1
	flush := func(end int) {
		if start >= 0 && end > start {
			toks = append(toks, token{text: s[start:end]})
		}
		start = -1
	}
	at := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && (quoted || depth > 0):
			i++
		case quoted:
			quoted = c != '"'
		case depth > 0:
			switch c {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					toks = append(toks, token{text: strings.TrimSpace(s[at:i]), comment: true})
				}
			}
		case c == '"':
			quoted = true
			if start < 0 {
				start = i
			}
		case c == '(':
			flush(i)
			depth = 1
			at = i + 1
		case c == ';':
			flush(i)
			semi = i
			toks = append(toks, token{text: ";"})
		case c == ' ' || c == '\t':
			flush(i)
		case start < 0:
			start = i
		}
	}
	if depth > 0 {
		// A comment never closed: read it to the end.
		toks = append(toks, token{text: strings.TrimSpace(s[at:]), comment: true})
	} else {
		flush(len(s))
	}
	if semi >= 0 {
		date = strings.TrimSpace(s[semi+1:])
		// Drop the date's own tokens.
		for i := len(toks) - 1; i >= 0; i-- {
			if toks[i].text == ";" && !toks[i].comment {
				toks = toks[:i]
				break
			}
		}
	}
	return toks, date
}

var clauses = map[string]bool{"from": true, "by": true, "via": true, "with": true, "id": true, "for": true, "tls": true}

var tlsVersion = regexp.MustCompile(`(?i)\b(?:TLSv?1(?:[._]([0-3]))?|SSLv?([23]))(?:[^0-9]|$)`)

// Parse reads the value of a Received field. It never fails: what cannot
// be read stays empty.
func Parse(s string) Line {
	var l Line
	toks, date := split(mail.Clean(s))
	if date != "" {
		if t, err := mail.ParseDate(date); err == nil {
			l.Time = t.UTC()
		}
	}
	clause := ""
	values := map[string][]string{}
	for _, t := range toks {
		if t.comment {
			l.comment(clause, t.text)
			continue
		}
		if k := strings.ToLower(t.text); clauses[k] && (len(values[k]) == 0 || k == "with") && (clause == "" || len(values[clause]) > 0) {
			clause = k
			continue
		}
		values[clause] = append(values[clause], t.text)
	}
	first := func(k string) string {
		if v := values[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	if from := first("from"); from != "" {
		if ip, ok := address(from); ok {
			if !l.IP.IsValid() {
				l.IP = ip
			}
			if l.Helo == "" {
				l.Helo = from
			}
		} else if l.Helo != "" {
			// Exim writes the name it looked up first and the HELO in the
			// comment.
			l.RDNS = host(from)
		} else {
			l.Helo = host(from)
		}
	}
	l.By = host(first("by"))
	if ip, ok := address(first("by")); ok {
		l.By = ip.String()
	}
	l.With = strings.Join(values["with"], " ")
	l.ID = strings.Trim(first("id"), "<>")
	l.For = strings.ToLower(strings.Trim(first("for"), "<>"))
	proto := strings.ToUpper(first("with"))
	switch proto {
	case "ESMTPS", "SMTPS", "LMTPS", "UTF8SMTPS", "UTF8LMTPS", "HTTPS":
		l.Encrypted = true
	case "ESMTPA", "LMTPA", "UTF8SMTPA", "UTF8LMTPA", "ASMTP":
		l.Auth = true
	case "ESMTPSA", "LMTPSA", "UTF8SMTPSA", "UTF8LMTPSA":
		l.Encrypted, l.Auth = true, true
	}
	if len(values["tls"]) > 0 || l.TLS != "" {
		l.Encrypted = true
	}
	return l
}

// comment takes what a comment tells about the clause it follows.
func (l *Line) comment(clause, s string) {
	if l.TLS == "" {
		if m := tlsVersion.FindStringSubmatch(s); m != nil {
			switch {
			case m[2] != "":
				l.TLS = "ssl" + m[2]
			case m[1] != "":
				l.TLS = "1." + m[1]
			default:
				l.TLS = "1.0"
			}
		}
	}
	if clause != "from" {
		return
	}
	for i, w := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '(' || r == ')' || r == ',' }) {
		k, v, isPair := strings.Cut(w, "=")
		switch {
		case isPair && (strings.EqualFold(k, "helo") || strings.EqualFold(k, "ehlo")):
			l.Helo = host(v)
		case isPair:
		case strings.EqualFold(w, "unknown"):
			l.NoRDNS = i == 0
		default:
			if ip, ok := address(w); ok {
				if !l.IP.IsValid() {
					l.IP = ip
				}
			} else if i == 0 && strings.Contains(w, ".") && l.RDNS == "" && !l.IP.IsValid() && !strings.ContainsAny(w, ":@/") {
				l.RDNS = host(w)
			}
		}
	}
}

// address reads an IP address with or without brackets, a port, an IPv6
// tag or a zone.
func address(s string) (netip.Addr, bool) {
	s = strings.TrimRight(s, ",;.")
	if i := strings.IndexByte(s, '['); i >= 0 {
		j := strings.IndexByte(s[i:], ']')
		if j < 0 {
			return netip.Addr{}, false
		}
		s = s[i+1 : i+j]
	}
	if len(s) > 5 && strings.EqualFold(s[:5], "ipv6:") {
		s = s[5:]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}

// host tidies a host name: lower case, no brackets, no final dot.
func host(s string) string {
	return strings.ToLower(strings.Trim(strings.TrimSuffix(s, "."), `[]"<>,`))
}

// Unreadable says the line gives neither a server nor a time to place it.
func (l Line) Unreadable() bool { return l.Time.IsZero() }

// Protocol returns the first word of With in upper case.
func (l Line) Protocol() string {
	w, _, _ := strings.Cut(l.With, " ")
	return strings.ToUpper(w)
}

// Mail reports whether the message came over SMTP or LMTP, rather than
// from a local program, a web page or a store of the server itself.
func (l Line) Mail() bool {
	p := l.Protocol()
	return strings.Contains(p, "SMTP") || strings.HasPrefix(p, "LMTP") || strings.Contains(strings.ToUpper(l.With), "SMTP SERVER")
}
