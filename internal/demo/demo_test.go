package demo

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/betulaydurmuss/relaytrace/internal/mail"
)

func TestSameEveryTime(t *testing.T) {
	a, b := Items(), Items()
	if len(a) != len(b) || len(a) < 150 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if !bytes.Equal(a[i].Data, b[i].Data) || i > 0 && a[i].At.Before(a[i-1].At) {
			t.Fatalf("message %d", i)
		}
	}
}

func TestMboxReadsBack(t *testing.T) {
	var b bytes.Buffer
	n, err := WriteMbox(&b)
	if err != nil || n != len(Items()) {
		t.Fatal(n, err)
	}
	r, err := mail.NewReader(&b)
	if err != nil || r.Format() != mail.Mbox {
		t.Fatal(err)
	}
	got := 0
	for {
		m, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || m.Get("Subject") == "" {
			t.Fatal(err)
		}
		got++
	}
	if got != n {
		t.Fatalf("%d of %d", got, n)
	}
	if _, err := WriteMbox(failWriter{}); err == nil {
		t.Fatal("write error lost")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("full") }
