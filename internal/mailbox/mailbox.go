// Package mailbox ties the pieces together: it reads mail files or takes
// single messages, feeds the analysis and answers questions about the
// result. A Mailbox is safe for concurrent use; a Set holds several and
// tells listeners when any of them changes.
package mailbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/betulaydurmuss/relaytrace/internal/mail"
	"github.com/betulaydurmuss/relaytrace/internal/trail"
)

// Info describes a mailbox.
type Info struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Source  string `json:"source"`
	Format  string `json:"format"`
	Live    bool   `json:"live"`
	Error   string `json:"error,omitempty"`
	Version uint64 `json:"version"`
	Files   int    `json:"files"`
	// Messages counts messages read, and Skipped files that hold none.
	Messages int       `json:"messages"`
	Skipped  int       `json:"skipped"`
	Loaded   time.Time `json:"loaded"`
}

// View is everything the overview needs.
type View struct {
	Info     Info            `json:"info"`
	Summary  trail.Summary   `json:"summary"`
	Messages []trail.Message `json:"messages"`
	Relays   []trail.Relay   `json:"relays"`
	Legs     []trail.Leg     `json:"legs"`
	Findings []trail.Finding `json:"findings"`
}

// Mailbox is one source of messages and what was learned from it.
type Mailbox struct {
	mu      sync.Mutex
	info    Info
	tr      *trail.Trail
	view    *View
	viewVer uint64
	changed func()
}

// New returns an empty mailbox analysed with opt.
func New(id, name, source string, opt trail.Options) *Mailbox {
	return &Mailbox{info: Info{ID: id, Name: name, Source: source, Loaded: time.Now().UTC()}, tr: trail.New(opt)}
}

// update changes the mailbox under its lock and tells its set.
func (b *Mailbox) update(f func()) {
	b.mu.Lock()
	f()
	b.info.Version++
	fn := b.changed
	b.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// Add takes in one message that arrived on its own, as from the demo.
func (b *Mailbox) Add(data []byte) {
	r, err := mail.NewReader(bytes.NewReader(data))
	if err != nil {
		b.Skip()
		return
	}
	m, err := r.Next()
	if err != nil {
		b.Skip()
		return
	}
	b.update(func() {
		b.setFormat(string(r.Format()))
		b.info.Messages++
		b.tr.Add(m, b.info.Name)
	})
}

func (b *Mailbox) setFormat(f string) {
	switch b.info.Format {
	case "", f:
		b.info.Format = f
	default:
		b.info.Format = "mixed"
	}
}

// Skip counts a file that holds no mail.
func (b *Mailbox) Skip() { b.update(func() { b.info.Skipped++ }) }

// SetLive marks whether messages are still arriving.
func (b *Mailbox) SetLive(live bool) { b.update(func() { b.info.Live = live }) }

// SetError records why reading stopped.
func (b *Mailbox) SetError(err error) { b.update(func() { b.info.Error = err.Error() }) }

// batch is how many messages ReadFrom feeds under one lock.
const batch = 200

// ReadFrom reads a whole file of mail from r, named source. Messages
// already read stay in the mailbox when it fails part way.
func (b *Mailbox) ReadFrom(ctx context.Context, r io.Reader, source string) error {
	mr, err := mail.NewReader(r)
	if err != nil {
		return err
	}
	b.update(func() {
		b.setFormat(string(mr.Format()))
		b.info.Files++
	})
	for {
		msgs := make([]*mail.Message, 0, batch)
		var rerr error
		for len(msgs) < batch && rerr == nil {
			var m *mail.Message
			if m, rerr = mr.Next(); m != nil {
				msgs = append(msgs, m)
			}
		}
		if len(msgs) > 0 {
			b.update(func() {
				for _, m := range msgs {
					b.info.Messages++
					b.tr.Add(m, source)
				}
			})
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			return rerr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// Info returns the mailbox's description.
func (b *Mailbox) Info() Info {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.info
}

// View returns the overview of the mailbox. It is computed again only
// when messages arrived since the last call.
func (b *Mailbox) View() View {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.view == nil || b.viewVer != b.info.Version {
		b.view = &View{Info: b.info, Summary: b.tr.Summary(), Messages: b.tr.Messages(), Relays: b.tr.Relays(), Legs: b.tr.Legs(), Findings: b.tr.Findings()}
		b.viewVer = b.info.Version
	}
	return *b.view
}

// Message returns one message in full.
func (b *Mailbox) Message(id string) (trail.MessageDetail, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tr.Message(id)
}

// Learn drafts a policy from the mailbox.
func (b *Mailbox) Learn() trail.Draft {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tr.Learn()
}
