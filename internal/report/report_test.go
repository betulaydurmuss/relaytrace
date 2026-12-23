package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/betulaydurmuss/relaytrace/internal/demo"
	"github.com/betulaydurmuss/relaytrace/internal/mailbox"
	"github.com/betulaydurmuss/relaytrace/internal/policy"
	"github.com/betulaydurmuss/relaytrace/internal/trail"
)

func demoBox(t *testing.T) *mailbox.Mailbox {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	b := mailbox.New("1", "demo_box", "demo", trail.Options{Policy: p})
	for _, it := range demo.Items() {
		b.Add(it.Data)
	}
	return b
}

func want(t *testing.T, got string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(got, p) {
			t.Errorf("no %q in\n%s", p, got[:min(len(got), 3000)])
		}
	}
}

func TestAudit(t *testing.T) {
	v := demoBox(t).View()
	var b strings.Builder
	if err := Audit(&b, v, "demo.policy", Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	want(t, b.String(), "demo_box  178 messages, policy demo.policy: some of this mail is not what it claims", "LEVEL", "forged-hop", `"Urgent transfer before noon"`, "hops over public networks without TLS", "slow-relay")
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: Markdown, Level: trail.Bad}); err != nil {
		t.Fatal(err)
	}
	want(t, b.String(), `# Mail route audit: demo\_box`, "no policy", "## Relays", "### bad: Our domain, sent from outside", "*What to do:*")
	if strings.Contains(b.String(), "### warn") {
		t.Error("level ignored")
	}
	b.Reset()
	if err := Audit(&b, v, "", Options{Format: JSON, Code: "weak-tls", Limit: 1}); err != nil {
		t.Fatal(err)
	}
	var j struct {
		Summary  struct{ Messages int }
		Findings []struct{ Code string }
	}
	if err := json.Unmarshal([]byte(b.String()), &j); err != nil || j.Summary.Messages != 178 || len(j.Findings) != 1 || j.Findings[0].Code != "weak-tls" {
		t.Fatalf("%v %+v", err, j)
	}
	for _, o := range []Options{{}, {Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if Audit(&b, v, "", o) == nil {
			t.Errorf("%+v passed", o)
		}
	}
	if err := Audit(failWriter{}, v, "", Options{Format: Table}); err == nil {
		t.Error("write error lost")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("full") }

func TestEmpty(t *testing.T) {
	v := mailbox.New("1", "none", "none", trail.Options{}).View()
	for _, f := range []string{Table, Markdown, JSON} {
		var b strings.Builder
		if err := Audit(&b, v, "", Options{Format: f}); err != nil {
			t.Fatal(err)
		}
		if f != JSON {
			want(t, b.String(), "0 messages, no policy: clean")
		}
	}
}

func TestLists(t *testing.T) {
	v := demoBox(t).View()
	for _, f := range []string{Table, Markdown, JSON} {
		var m, r, l, c bytes.Buffer
		for _, err := range []error{Messages(&m, v.Messages, f), Relays(&r, v.Relays, f), Legs(&l, v.Legs, f), Checks(&c, f)} {
			if err != nil {
				t.Fatal(err)
			}
		}
		want(t, m.String(), "director@example.com")
		want(t, r.String(), "store.example.com")
		want(t, l.String(), "fax.legacy.example")
		want(t, c.String(), "forged-hop")
		if f == Table {
			want(t, r.String(), "1m 31s ahead")
			want(t, l.String(), "TLS 1.1")
		}
	}
	if Relays(&bytes.Buffer{}, nil, "xml") == nil {
		t.Error("bad format")
	}
}

func TestMessageDetail(t *testing.T) {
	b := demoBox(t)
	id := ""
	for _, f := range b.View().Findings {
		if f.Code == "forged-hop" {
			id = f.Ref
		}
	}
	d, ok := b.Message(id)
	if !ok {
		t.Fatal(id)
	}
	for f, parts := range map[string][]string{
		Table:    {"message " + id, "claimed", "edge", "forged-hop", "mail.example.com [203.0.113.66]"},
		Markdown: {"# Message " + id, "## Hops", "- bad"},
		JSON:     {`"hop_list"`, `"raw"`},
	} {
		var out strings.Builder
		if err := MessageDetail(&out, d, f); err != nil {
			t.Fatal(err)
		}
		want(t, out.String(), parts...)
	}
	if MessageDetail(&bytes.Buffer{}, d, "xml") == nil {
		t.Error("bad format")
	}
	var out strings.Builder
	_ = MessageDetail(&out, trail.MessageDetail{Message: trail.Message{ID: "m9"}}, Table)
	want(t, out.String(), "(no subject)", "None.")
}

func TestHelpers(t *testing.T) {
	if md("a|b_c<d>\n*") != `a\|b\_c&lt;d&gt; \*` {
		t.Error(md("a|b_c<d>\n*"))
	}
	if clock(0) != "-" || clock(-90) != "1m 30s behind" || share(1, 0) != "-" || share(1, 4) != "25%" || plural(1, "hop") != "1 hop" {
		t.Error("helpers")
	}
}
