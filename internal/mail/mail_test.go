package mail

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func readAll(t *testing.T, s string) (Format, []*Message) {
	t.Helper()
	r, err := NewReader(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	var out []*Message
	for {
		m, err := r.Next()
		if errors.Is(err, io.EOF) {
			return r.Format(), out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
}

func TestSingleMessage(t *testing.T) {
	f, ms := readAll(t, "\xef\xbb\xbfReceived: from a\r\n\tby b;\r\n  Tue, 1 Dec 2026 09:00:00 +0000\r\nRECEIVED: second\r\nSubject: =?utf-8?q?Caf=C3=A9?=\r\n\r\nFrom here on it is body\r\n\r\nFrom nobody\r\n")
	if f != EML || len(ms) != 1 {
		t.Fatalf("%s %d", f, len(ms))
	}
	m := ms[0]
	if got := m.All("received"); len(got) != 2 || got[0] != "from a by b; Tue, 1 Dec 2026 09:00:00 +0000" || got[1] != "second" {
		t.Fatalf("%q", got)
	}
	if m.Text("subject") != "Café" || m.Get("nothing") != "" {
		t.Fatal(m.Text("subject"))
	}
}

func TestMbox(t *testing.T) {
	long := strings.Repeat("x", 80<<10)
	f, ms := readAll(t, "From a@example.com Tue Dec  1 09:00:00 2026\nSubject: one\n\nbody\nFrom inside a paragraph\n>From quoted\n"+long+"\n\n"+
		"From b@example.com Tue Dec  1 09:01:00 2026\nSubject: two\n\n\n"+
		"From c@example.com Tue Dec  1 09:02:00 2026\nSubject: three\n"+
		"From d@example.com Tue Dec  1 09:03:00 2026\nSubject: four")
	if f != Mbox || len(ms) != 4 {
		t.Fatalf("%s %d", f, len(ms))
	}
	for i, want := range []string{"one", "two", "three", "four"} {
		if ms[i].Get("Subject") != want {
			t.Errorf("%d: %q", i, ms[i].Get("Subject"))
		}
	}
}

func TestNotMail(t *testing.T) {
	for _, s := range []string{"", "just some words, no header", "\x00\x01\x02: x", "two words: x", strings.Repeat("a", 200) + ": x"} {
		if _, err := NewReader(strings.NewReader(s)); !errors.Is(err, ErrFormat) {
			t.Errorf("%.20q: %v", s, err)
		}
	}
}

func TestLimits(t *testing.T) {
	_, ms := readAll(t, "Subject: kept\nX-Big: "+strings.Repeat("y", MaxHeader+10)+"\nX-After: lost\n\nbody")
	if len(ms) != 1 || !ms[0].Truncated || ms[0].Get("Subject") != "kept" || len(ms[0].Get("X-Big")) > MaxHeader {
		t.Fatalf("%+v", ms[0].Truncated)
	}
	_, ms = readAll(t, strings.Repeat("A: b\n", MaxFields+5)+"\n")
	if len(ms[0].Fields) != MaxFields || !ms[0].Truncated {
		t.Fatal(len(ms[0].Fields))
	}
	// A long field that still fits is kept whole.
	_, ms = readAll(t, "X-Long: "+strings.Repeat("z", 100<<10)+"\nSubject: s\n\n")
	if len(ms[0].Get("X-Long")) != 100<<10 || ms[0].Truncated || ms[0].Get("Subject") != "s" {
		t.Fatal(len(ms[0].Get("X-Long")))
	}
}

func TestJunkLines(t *testing.T) {
	_, ms := readAll(t, "Subject: a\nthis is not a field\n folded onto junk\nTo: b\n\n")
	if ms[0].Get("Subject") != "a" || ms[0].Get("To") != "b" || len(ms[0].Fields) != 2 {
		t.Fatalf("%+v", ms[0].Fields)
	}
}

func TestAddress(t *testing.T) {
	for in, want := range map[string]string{
		`"Sales, East" <Sales@Example.COM>, x@example.net`: "sales@example.com",
		`Broken "name <it@example.com>`:                    "it@example.com",
		"plain@example.org":                                "plain@example.org",
		"nobody":                                           "",
		"":                                                 "",
	} {
		m := &Message{Fields: []Field{{"From", in}}}
		if got := m.Address("from"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if Domain("a@b@Example.com") != "example.com" || Domain("none") != "" {
		t.Fatal("domain")
	}
}

func TestDates(t *testing.T) {
	want := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for _, s := range []string{
		"Tue, 1 Dec 2026 09:00:00 +0000", "Tue, 01 Dec 2026 11:00:00 +0200 (EET)", "1 Dec 2026 09:00:00 -0000",
		"Tue Dec  1 09:00:00 2026", "Tue, 1 Dec 2026 09:00:00", "2026-12-01T09:00:00Z",
	} {
		got, err := ParseDate(s)
		if err != nil || !got.Equal(want) {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	if _, err := ParseDate("yesterday"); err == nil {
		t.Fatal("yesterday is not a date")
	}
	if !(&Message{}).Date().IsZero() {
		t.Fatal("no date")
	}
}

func TestClean(t *testing.T) {
	if got := Decode("a\x1b[31mb\u202ec"); got != "a [31mb c" {
		t.Fatalf("%q", got)
	}
	if got := Decode("=?x-unknown?q?abc?="); got != "=?x-unknown?q?abc?=" {
		t.Fatalf("%q", got)
	}
}
