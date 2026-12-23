package mailbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/betulaydurmuss/relaytrace/internal/demo"
	"github.com/betulaydurmuss/relaytrace/internal/mail"
	"github.com/betulaydurmuss/relaytrace/internal/trail"
)

func demoMbox(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if _, err := demo.WriteMbox(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestReadFrom(t *testing.T) {
	b := New("1", "demo", "demo.mbox", trail.Options{})
	if err := b.ReadFrom(context.Background(), bytes.NewReader(demoMbox(t)), "demo.mbox"); err != nil {
		t.Fatal(err)
	}
	n := len(demo.Items())
	v := b.View()
	if in := b.Info(); in.Messages != n || in.Format != "mbox" || in.Files != 1 || v.Summary.Messages != n || len(v.Messages) != n || len(v.Findings) == 0 {
		t.Fatalf("%+v", in)
	}
	// Single messages may follow.
	b.Add([]byte("Subject: one\r\n\r\n"))
	if err := b.ReadFrom(context.Background(), strings.NewReader("Subject: two\n\n"), "two.eml"); err != nil {
		t.Fatal(err)
	}
	b.Add([]byte("no mail"))
	b.Add(nil)
	if in := b.Info(); in.Messages != n+2 || in.Format != "mixed" || in.Skipped != 2 || len(b.View().Messages) != n+2 {
		t.Fatalf("%+v", in)
	}
	if d, ok := b.Message("m1"); !ok || len(d.HopList) == 0 {
		t.Fatal("message")
	}
	if len(b.Learn().Policy.Relays) == 0 {
		t.Fatal("learn")
	}
}

func TestReadErrors(t *testing.T) {
	b := New("1", "x", "x", trail.Options{})
	if err := b.ReadFrom(context.Background(), strings.NewReader("words"), "x"); !errors.Is(err, mail.ErrFormat) || b.Info().Files != 0 {
		t.Fatal(err)
	}
	broken := io.MultiReader(bytes.NewReader(demoMbox(t)[:60000]), failReader{})
	if err := b.ReadFrom(context.Background(), broken, "x"); err == nil || b.Info().Messages == 0 {
		t.Fatal("what was read before the error should stay", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	big := bytes.Repeat(demoMbox(t), 3)
	if err := b.ReadFrom(ctx, bytes.NewReader(big), "x"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("disk") }

func TestSet(t *testing.T) {
	s := NewSet(trail.Options{})
	ch, stop := s.Subscribe()
	a := s.Add("a", "a")
	<-ch
	a.SetLive(true)
	<-ch
	a.SetError(errors.New("stopped"))
	<-ch
	if in := s.Infos()[0]; !in.Live || in.Error != "stopped" || in.ID != "1" {
		t.Fatalf("%+v", in)
	}
	stop()
	s.Add("b", "b")
	if len(ch) != 0 || s.Get("2") == nil || s.Get("3") != nil || s.Get("0") != nil || s.Get("x") != nil || s.Policy() != nil {
		t.Fatal("set")
	}
}

func TestConcurrent(t *testing.T) {
	s := NewSet(trail.Options{})
	b := s.Add("demo", "demo")
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for _, it := range demo.Items() {
			b.Add(it.Data)
		}
	}()
	for range 2 {
		go func() {
			defer wg.Done()
			for range 20 {
				b.View()
				b.Message("m1")
				s.Infos()
			}
		}()
	}
	wg.Wait()
	if b.View().Summary.Messages != len(demo.Items()) {
		t.Fatal("lost messages")
	}
}
