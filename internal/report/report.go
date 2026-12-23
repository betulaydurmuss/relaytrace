// Package report writes what the analysis found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/relaytrace/internal/mailbox"
	"github.com/betulaydurmuss/relaytrace/internal/trail"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	if o.Level != "" && trail.Rank(o.Level) == 0 {
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && trail.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see relaytrace checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []trail.Finding, o Options) []trail.Finding {
	out := []trail.Finding{}
	for _, f := range fs {
		if trail.Rank(f.Level) < trail.Rank(o.Level) || o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

var mdSpecial = strings.NewReplacer(`\`, `\\`, "|", `\|`, "*", `\*`, "_", `\_`, "`", "\\`", "[", `\[`, "]", `\]`, "<", "&lt;", ">", "&gt;", "#", `\#`, "\n", " ")

// md escapes text that came from mail for a Markdown document.
func md(s string) string { return mdSpecial.Replace(s) }

// table writes rows under a header, aligned for the terminal or as a
// Markdown table with its cells escaped.
func table(b *strings.Builder, markdown bool, head []string, rows [][]string) {
	if markdown {
		b.WriteString("| " + strings.Join(head, " | ") + " |\n|" + strings.Repeat("---|", len(head)) + "\n")
		for _, r := range rows {
			for _, c := range r {
				b.WriteString("| " + md(c) + " ")
			}
			b.WriteString("|\n")
		}
		return
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(head, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	_ = tw.Flush() // a strings.Builder takes everything
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func span(sec float64) string { return trail.Span(time.Duration(sec * float64(time.Second))) }

func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

func share(n, of int) string {
	if of == 0 {
		return "-"
	}
	return fmt.Sprintf("%d%%", n*100/of)
}

// Verdict sums up a summary in a few words.
func Verdict(s trail.Summary) string {
	switch {
	case s.Bad > 0:
		return "some of this mail is not what it claims to be, or goes in circles"
	case s.Warn > 0:
		return "needs attention"
	}
	return "clean"
}

func headline(v mailbox.View, policyName string) string {
	pol := "no policy"
	if policyName != "" {
		pol = "policy " + policyName
	}
	return fmt.Sprintf("%s  %s, %s: %s", v.Info.Name, plural(v.Summary.Messages, "message"), pol, Verdict(v.Summary))
}

func counts(v mailbox.View) []string {
	s := v.Summary
	lines := []string{fmt.Sprintf("%s through %s; half took at most %s, 95%% at most %s, the longest %s",
		plural(s.Hops, "hop"), plural(s.Relays, "relay"), span(s.Median), span(s.P95), span(s.Max))}
	if s.Public > 0 {
		lines = append(lines, fmt.Sprintf("%d of %d hops over public networks without TLS", s.Clear, s.Public))
	}
	if !s.Start.IsZero() {
		lines = append(lines, fmt.Sprintf("from %s to %s UTC", stamp(s.Start), stamp(s.End)))
	}
	if s.Dropped > 0 {
		lines = append(lines, fmt.Sprintf("%s over the limit were left out", plural(s.Dropped, "message")))
	}
	return append(lines, fmt.Sprintf("findings: %d bad, %d warn, %d info", s.Bad, s.Warn, s.Info))
}

// Audit writes the summary and the findings of a mailbox.
func Audit(w io.Writer, v mailbox.View, policyName string, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	if o.Format == JSON {
		return writeJSON(w, struct {
			Info     mailbox.Info    `json:"info"`
			Summary  trail.Summary   `json:"summary"`
			Findings []trail.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	}
	var b strings.Builder
	if o.Format == Markdown {
		auditMarkdown(&b, v, policyName, fs)
	} else {
		fmt.Fprintf(&b, "%s\n%s\n\n", headline(v, policyName), strings.Join(counts(v), "\n"))
		if len(fs) == 0 {
			b.WriteString("No findings.\n")
		} else {
			rows := make([][]string, 0, len(fs))
			for _, f := range fs {
				rows = append(rows, []string{f.Level, f.Code, subject(f), strconv.Itoa(f.Count), f.Detail})
			}
			table(&b, false, []string{"level", "finding", "subject", "messages", "detail"}, rows)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// subject names what a finding is about; a message by its id too, so
// that it can be looked up.
func subject(f trail.Finding) string {
	if f.Kind == trail.KindMessage && f.Subject != f.Ref {
		return f.Ref + " " + strconv.Quote(f.Subject)
	}
	return f.Subject
}

func auditMarkdown(b *strings.Builder, v mailbox.View, policyName string, fs []trail.Finding) {
	fmt.Fprintf(b, "# Mail route audit: %s\n\n%s\n", md(v.Info.Name), md(headline(v, policyName)))
	for _, l := range counts(v) {
		b.WriteString("\n- " + md(l))
	}
	b.WriteString("\n")
	if len(v.Relays) > 0 {
		b.WriteString("\n## Relays\n\n")
		table(b, true, relayHead, relayRows(v.Relays))
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := trail.CheckFor(f.Code)
		fmt.Fprintf(b, "### %s: %s\n\n**%s** %s, %s, last at %s UTC.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, f.Title, f.Code, md(subject(f)), plural(f.Count, "message"), stamp(f.Last), md(f.Detail), c.Why, c.Fix)
	}
}

// list writes rows in the given format.
func list(w io.Writer, format string, v any, head []string, rows [][]string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, v)
	}
	var b strings.Builder
	table(&b, format == Markdown, head, rows)
	_, err := io.WriteString(w, b.String())
	return err
}

// Messages writes one line per message.
func Messages(w io.Writer, ms []trail.Message, format string) error {
	rows := make([][]string, 0, len(ms))
	for _, m := range ms {
		rows = append(rows, []string{m.ID, stamp(m.End), orDash(m.From), orDash(m.Subject), strconv.Itoa(m.Hops), span(m.Total), orDash(m.Entry), orDash(m.Level)})
	}
	return list(w, format, ms, []string{"Message", "Arrived", "From", "Subject", "Hops", "Took", "Came in from", "Worst"}, rows)
}

var relayHead = []string{"Relay", "Whose", "Messages", "Over TLS", "Held half", "Held 95%", "Longest", "Clock", "Worst"}

func clock(sec float64) string {
	switch {
	case sec > 0:
		return span(sec) + " ahead"
	case sec < 0:
		return span(-sec) + " behind"
	}
	return "-"
}

func relayRows(rs []trail.Relay) [][]string {
	out := make([][]string, 0, len(rs))
	for _, r := range rs {
		whose := "-"
		switch r.Place {
		case trail.Ours:
			whose = "ours"
		case trail.Claimed:
			whose = "claimed"
		}
		held := []string{"-", "-", "-"}
		if r.Held > 0 {
			held = []string{span(r.Median), span(r.P95), span(r.Max)}
		}
		out = append(out, []string{r.Host, whose, strconv.Itoa(r.Messages), share(r.Secure, r.In), held[0], held[1], held[2], clock(r.Clock), orDash(r.Level)})
	}
	return out
}

// Relays writes one line per relay.
func Relays(w io.Writer, rs []trail.Relay, format string) error {
	return list(w, format, rs, relayHead, relayRows(rs))
}

// Legs writes one line per pair of hosts.
func Legs(w io.Writer, ls []trail.Leg, format string) error {
	rows := make([][]string, 0, len(ls))
	for _, l := range ls {
		times := []string{"-", "-"}
		if l.Timed > 0 {
			times = []string{span(l.Median), span(l.Max)}
		}
		names := make([]string, len(l.TLS))
		for i, v := range l.TLS {
			names[i] = trail.TLSName(v)
		}
		rows = append(rows, []string{l.From, l.To, strconv.Itoa(l.Messages), share(l.Secure, l.Messages), orDash(strings.Join(names, ", ")), times[0], times[1], orDash(l.Level)})
	}
	return list(w, format, ls, []string{"From", "To", "Messages", "Over TLS", "Versions", "Half within", "Longest", "Worst"}, rows)
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	rows := make([][]string, 0, len(trail.Checks))
	for _, c := range trail.Checks {
		needs := "-"
		if c.Policy {
			needs = "policy"
		}
		row := []string{c.Level, c.Code, c.Title, needs}
		if format == Markdown {
			row = append(row, c.Why, c.Fix)
		}
		rows = append(rows, row)
	}
	head := []string{"Level", "Code", "Finding", "Needs"}
	if format == Markdown {
		head = append(head, "Why", "What to do")
	}
	return list(w, format, trail.Checks, head, rows)
}
