// Package mail reads the header blocks of messages from single message
// files and from mbox files. Bodies are skipped, never kept.
package mail

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"mime"
	netmail "net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits on what is kept of one message.
const (
	// MaxHeader is the largest header block read; the rest is skipped and
	// the message is marked Truncated.
	MaxHeader = 256 << 10
	// MaxFields is the most header fields kept of one message.
	MaxFields = 2000
)

// ErrFormat means the input is neither a message nor an mbox file.
var ErrFormat = errors.New("not a mail message or mbox file")

// Format is the kind of file read.
type Format string

// Formats.
const (
	EML  Format = "eml"
	Mbox Format = "mbox"
)

// Field is one header field, unfolded.
type Field struct {
	Name  string
	Value string
}

// Message is the header block of a message.
type Message struct {
	Fields    []Field
	Truncated bool
}

// Get returns the first field by that name, or "".
func (m *Message) Get(name string) string {
	for _, f := range m.Fields {
		if strings.EqualFold(f.Name, name) {
			return f.Value
		}
	}
	return ""
}

// All returns every field by that name, in the order they appear.
func (m *Message) All(name string) []string {
	var out []string
	for _, f := range m.Fields {
		if strings.EqualFold(f.Name, name) {
			out = append(out, f.Value)
		}
	}
	return out
}

// Text returns a field with encoded words decoded and control characters
// removed.
func (m *Message) Text(name string) string { return Decode(m.Get(name)) }

// Address returns the address of the first mailbox in a field, in lower
// case, or "".
func (m *Message) Address(name string) string {
	v := m.Get(name)
	if v == "" {
		return ""
	}
	if list, err := netmail.ParseAddressList(v); err == nil && len(list) > 0 {
		return strings.ToLower(Clean(list[0].Address))
	}
	// Broken display names are common in junk; take what is in brackets.
	if i := strings.LastIndexByte(v, '<'); i >= 0 {
		if j := strings.IndexByte(v[i:], '>'); j > 0 {
			return strings.ToLower(Clean(strings.TrimSpace(v[i+1 : i+j])))
		}
	}
	return ""
}

// Date returns the time the sender wrote, or the zero time.
func (m *Message) Date() time.Time {
	t, err := ParseDate(m.Get("Date"))
	if err != nil {
		return time.Time{}
	}
	return t
}

// Domain returns what follows the last @ of an address.
func Domain(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return strings.ToLower(addr[i+1:])
	}
	return ""
}

// extra are date layouts seen in the wild that net/mail does not read.
var extra = []string{
	"Mon Jan _2 15:04:05 2006",
	"Mon, 2 Jan 2006 15:04:05",
	"2 Jan 2006 15:04:05",
	time.RFC3339,
}

// ParseDate reads a date as mail headers write it.
func ParseDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	t, err := netmail.ParseDate(s)
	if err == nil {
		return t, nil
	}
	for _, l := range extra {
		if t, e := time.Parse(l, s); e == nil {
			return t, nil
		}
	}
	return time.Time{}, err
}

var words = mime.WordDecoder{}

// Decode decodes encoded words and cleans the result. Words in a
// character set that is not known stay as they are.
func Decode(s string) string {
	if d, err := words.DecodeHeader(s); err == nil {
		s = d
	}
	return Clean(s)
}

// Clean replaces control and formatting characters, which could rewrite a
// terminal or reverse the reading order, with spaces.
func Clean(s string) string {
	bad := func(r rune) bool { return r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }
	if strings.IndexFunc(s, bad) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if bad(r) {
			return ' '
		}
		return r
	}, s)
}

// Reader reads messages one after another.
type Reader struct {
	br     *bufio.Reader
	format Format
	done   bool
}

// NewReader looks at the start of r to tell an mbox file from a single
// message.
func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReaderSize(r, 32<<10)
	start, err := br.Peek(1024)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if b, ok := bytes.CutPrefix(start, []byte("\xef\xbb\xbf")); ok {
		_, _ = br.Discard(3)
		start = b
	}
	rd := &Reader{br: br}
	switch {
	case bytes.HasPrefix(start, []byte("From ")):
		rd.format = Mbox
		if _, _, err := rd.line(); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
	case isField(start):
		rd.format = EML
	default:
		return nil, ErrFormat
	}
	return rd, nil
}

// Format returns the kind of file being read.
func (r *Reader) Format() Format { return r.format }

// isField reports whether b starts with a header field name and a colon.
func isField(b []byte) bool {
	i := bytes.IndexByte(b, ':')
	if i <= 0 || i > 128 {
		return false
	}
	for _, c := range bytes.TrimRight(b[:i], " \t") {
		if c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

// line returns the next line without its ending. A line longer than the
// buffer comes in parts; more is true for all but the last.
func (r *Reader) line() (b []byte, more bool, err error) {
	b, err = r.br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return b, true, nil
	}
	if err != nil && (len(b) == 0 || !errors.Is(err, io.EOF)) {
		return nil, false, err
	}
	return bytes.TrimRight(b, "\r\n"), false, nil
}

// Next returns the next message, or io.EOF after the last.
func (r *Reader) Next() (*Message, error) {
	if r.done {
		return nil, io.EOF
	}
	m, end, err := r.header()
	if err != nil {
		r.done = true
		if errors.Is(err, io.EOF) && len(m.Fields) > 0 {
			return m, nil
		}
		return nil, err
	}
	if end {
		if err := r.skipBody(); err != nil {
			r.done = true
			if !errors.Is(err, io.EOF) {
				return m, err
			}
		}
	}
	return m, nil
}

// header reads fields up to the blank line. end is false when an mbox
// separator came before any blank line.
func (r *Reader) header() (m *Message, end bool, err error) {
	m = &Message{}
	size := 0
	keep := true
	cont := false
	for {
		b, more, err := r.line()
		if err != nil {
			return m, false, err
		}
		if cont {
			// The rest of an overlong line.
			if keep && size+len(b) <= MaxHeader && len(m.Fields) > 0 {
				size += len(b)
				m.Fields[len(m.Fields)-1].Value += string(b)
			} else {
				m.Truncated = true
			}
			cont = more
			continue
		}
		cont = more
		if len(b) == 0 && !more {
			return m, true, nil
		}
		if r.format == Mbox && bytes.HasPrefix(b, []byte("From ")) {
			return m, false, nil
		}
		size += len(b)
		if size > MaxHeader {
			m.Truncated = true
			keep = false
			continue
		}
		if b[0] == ' ' || b[0] == '\t' {
			if keep && len(m.Fields) > 0 {
				m.Fields[len(m.Fields)-1].Value += " " + strings.TrimSpace(string(b))
			}
			continue
		}
		if !isField(b) {
			// Not a field: junk some gateways leave behind.
			keep = false
			continue
		}
		if len(m.Fields) >= MaxFields {
			m.Truncated = true
			keep = false
			continue
		}
		keep = true
		i := bytes.IndexByte(b, ':')
		m.Fields = append(m.Fields, Field{
			Name:  strings.TrimSpace(string(b[:i])),
			Value: strings.TrimSpace(string(b[i+1:])),
		})
	}
}

// skipBody reads past the body: to the end of a single message, or to
// the next separator of an mbox, a line starting with "From " after a
// blank one.
func (r *Reader) skipBody() error {
	if r.format == EML {
		if _, err := io.Copy(io.Discard, r.br); err != nil {
			return err
		}
		return io.EOF
	}
	blank := true
	cont := false
	for {
		b, more, err := r.line()
		if err != nil {
			return err
		}
		if !cont && blank && bytes.HasPrefix(b, []byte("From ")) {
			for more {
				if _, more, err = r.line(); err != nil {
					return err
				}
			}
			return nil
		}
		blank = !cont && !more && len(b) == 0
		cont = more
	}
}
