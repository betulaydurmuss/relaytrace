package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/relaytrace/internal/demo"
	"github.com/betulaydurmuss/relaytrace/internal/mailbox"
	"github.com/betulaydurmuss/relaytrace/internal/policy"
	"github.com/betulaydurmuss/relaytrace/internal/trail"
)

func demoBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WriteMbox(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newTest(t *testing.T, token string, maxUpload int64) (*httptest.Server, *mailbox.Set) {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	set := mailbox.NewSet(trail.Options{Policy: p})
	c := set.Add("demo.mbox", "demo.mbox")
	if err := c.ReadFrom(context.Background(), bytes.NewReader(demoBytes(t)), "demo.mbox"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(Options{Set: set, Token: token, MaxUpload: maxUpload, Heartbeat: 50 * time.Millisecond, Meta: Meta{Version: "test", Mode: "files"}}))
	t.Cleanup(srv.Close)
	return srv, set
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatalf("%s: %v", url, err)
		}
	}
	return resp
}

func TestAPI(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	var meta struct {
		Version   string
		Uploads   bool
		Policy    bool
		Mailboxes []mailbox.Info
	}
	resp := get(t, srv.URL+"/api/meta", &meta)
	if meta.Version != "test" || meta.Uploads || !meta.Policy || len(meta.Mailboxes) != 1 {
		t.Fatalf("%+v", meta)
	}
	if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("headers")
	}
	var v mailbox.View
	get(t, srv.URL+"/api/mailboxes/1", &v)
	n := len(demo.Items())
	if v.Summary.Messages != n || len(v.Messages) != n || v.Summary.Bad != 4 || len(v.Relays) == 0 || len(v.Legs) == 0 || len(v.Findings) == 0 {
		t.Fatalf("%+v", v.Summary)
	}
	var d trail.MessageDetail
	get(t, srv.URL+"/api/mailboxes/1/message?id=m1", &d)
	if d.ID != "m1" || len(d.HopList) == 0 || d.HopList[0].Raw == "" {
		t.Fatalf("%+v", d)
	}
	var draft Draft
	get(t, srv.URL+"/api/mailboxes/1/learn", &draft)
	if !strings.Contains(draft.Text, "relay filter.example.com mx1.example.com") {
		t.Fatalf("%+v", draft)
	}
	var pv PolicyView
	get(t, srv.URL+"/api/policy", &pv)
	if len(pv.Policy.Relays) != 4 || !strings.Contains(pv.Text, "max-hops 10") {
		t.Fatalf("%+v", pv)
	}
	var checks []trail.Check
	get(t, srv.URL+"/api/checks", &checks)
	if len(checks) != len(trail.Checks) {
		t.Fatal(len(checks))
	}
	for path, code := range map[string]int{
		"/api/mailboxes/9":                   http.StatusNotFound,
		"/api/mailboxes/9/message?id=m1":     http.StatusNotFound,
		"/api/mailboxes/1/message?id=m0":     http.StatusNotFound,
		"/api/mailboxes/1/message":           http.StatusNotFound,
		"/api/mailboxes/9/learn":             http.StatusNotFound,
		"/api/mailboxes/9/report":            http.StatusNotFound,
		"/api/mailboxes/1/report?format=pdf": http.StatusBadRequest,
		"/healthz":                           http.StatusOK,
		"/":                                  http.StatusOK,
	} {
		if r := get(t, srv.URL+path, nil); r.StatusCode != code {
			t.Errorf("%s: %d, want %d", path, r.StatusCode, code)
		}
	}
}

func TestNoPolicy(t *testing.T) {
	set := mailbox.NewSet(trail.Options{})
	srv := httptest.NewServer(New(Options{Set: set}))
	defer srv.Close()
	var pv struct {
		Policy *struct{}
		Text   string
	}
	get(t, srv.URL+"/api/policy", &pv)
	if pv.Policy != nil || pv.Text != "" {
		t.Fatalf("%+v", pv)
	}
}

func TestReport(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	resp, err := http.Get(srv.URL + "/api/mailboxes/1/report")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(b), "# Mail route audit: demo.mbox") || !strings.Contains(resp.Header.Get("Content-Disposition"), `filename="relaytrace-demo.md"`) {
		t.Fatalf("%s %s", resp.Header.Get("Content-Disposition"), b[:40])
	}
	r := get(t, srv.URL+"/api/mailboxes/1/report?format=json", nil)
	if r.Header.Get("Content-Type") != "application/json" {
		t.Fatal(r.Header.Get("Content-Type"))
	}
	r = get(t, srv.URL+"/api/mailboxes/1/report?format=table", nil)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain") {
		t.Fatal(r.Header.Get("Content-Type"))
	}
}

func TestToken(t *testing.T) {
	srv, _ := newTest(t, "s3cret", 0)
	if r := get(t, srv.URL+"/api/meta", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=wrong", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=s3cret", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("query token: %d", r.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/meta", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer: %v %v", resp, err)
	}
	resp.Body.Close()
	// The page itself needs no token; it asks for one.
	if r := get(t, srv.URL+"/", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("page: %d", r.StatusCode)
	}
}

func post(t *testing.T, url string, body []byte) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestUpload(t *testing.T) {
	srv, set := newTest(t, "", 64<<20)
	code, m := post(t, srv.URL+"/api/mailboxes?name=../../etc/other%20one.eml", demoBytes(t))
	if code != http.StatusCreated || m["name"] != "other_one.eml" || m["id"] != "2" {
		t.Fatalf("%d %v", code, m)
	}
	if len(set.Infos()) != 2 {
		t.Fatal("mailbox not added")
	}
	code, _ = post(t, srv.URL+"/api/mailboxes?name=x", []byte("plain text, not mail"))
	if code != http.StatusUnsupportedMediaType || len(set.Infos()) != 2 {
		t.Fatalf("text upload: %d, %d mailboxes", code, len(set.Infos()))
	}

	small, _ := newTest(t, "", 1000)
	if code, _ := post(t, small.URL+"/api/mailboxes", demoBytes(t)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", code)
	}
	off, _ := newTest(t, "", 0)
	if code, _ := post(t, off.URL+"/api/mailboxes", demoBytes(t)); code != http.StatusForbidden {
		t.Fatalf("uploads off: %d", code)
	}
}

func TestPolicyCheck(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	code, m := post(t, srv.URL+"/api/policy/check", []byte("relay mx.example.com\nmax-hops 6\n"))
	if code != http.StatusOK || m["ok"] != true || m["policy"] == nil {
		t.Fatalf("%d %v", code, m)
	}
	code, m = post(t, srv.URL+"/api/policy/check", []byte("relay mx.example.com\nmax-hops many\n"))
	if code != http.StatusOK || m["ok"] != false || !strings.HasPrefix(m["error"].(string), "policy:2:") {
		t.Fatalf("%d %v", code, m)
	}
	if code, _ := post(t, srv.URL+"/api/policy/check", bytes.Repeat([]byte("#"), 70<<10)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("long body: %d", code)
	}
}

func TestStream(t *testing.T) {
	srv, set := newTest(t, "", 0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(resp.Header.Get("Content-Type"))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var events []string
	beat := false
	added := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "event: ") {
			events = append(events, strings.TrimPrefix(line, "event: "))
			if !added {
				added = true
				set.Add("second", "x")
			}
		}
		if strings.HasPrefix(line, ": beat") {
			beat = true
		}
		if len(events) >= 2 && beat {
			break
		}
	}
	if len(events) < 2 || events[0] != "hello" || events[1] != "mailboxes" || !beat {
		t.Fatalf("events %v beat %v", events, beat)
	}
}

func TestSafeName(t *testing.T) {
	cases := map[string]string{"": "mailbox", "a b.eml": "a_b.eml", `..\..\x.eml`: "x.eml", "/": "mailbox", strings.Repeat("a", 100): strings.Repeat("a", 80)}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}
