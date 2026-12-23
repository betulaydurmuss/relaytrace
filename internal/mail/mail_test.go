package mail

import (
	"errors"
	"io"
	"strings"
	"testing"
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
