package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

// demoFiles writes the demo mailbox and its policy.
func demoFiles(t *testing.T) (mbox, policyFile string) {
	t.Helper()
	dir := t.TempDir()
	mbox, policyFile = filepath.Join(dir, "demo.mbox"), filepath.Join(dir, "demo.policy")
	if code, out, stderr := call("demo", "-o", mbox, "-policy-out", policyFile); code != 0 {
		t.Fatal(out, stderr)
	}
	return mbox, policyFile
}

func write(t *testing.T, name, text string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

const one = "Received: from out.example.net (out.example.net [198.51.100.25]) by mx.example.com with ESMTPS id 1; Tue, 1 Dec 2026 09:00:04 +0000\nReceived: by out.example.net with HTTP; Tue, 1 Dec 2026 09:00:01 +0000\nFrom: a@example.net\nSubject: one\n\nbody\n"

func TestUsage(t *testing.T) {
	if code, _, stderr := call(); code != 2 || !strings.Contains(stderr, "audit") || !strings.Contains(stderr, "never connects to a server") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, out, _ := call("version"); code != 0 || out != "relaytrace dev\n" {
		t.Fatal(out)
	}
	for _, args := range [][]string{{"nope"}, {"audit"}, {"messages"}, {"trace"}, {"relays"}, {"legs"}, {"learn"}, {"policy"}, {"audit", "-h"}} {
		if code, _, _ := call(args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestBadFiles(t *testing.T) {
	dir := t.TempDir()
	text := write(t, filepath.Join(dir, "notes.txt"), "these are not messages")
	if code, _, stderr := call("audit", text); code != 1 || !strings.Contains(stderr, "not a mail message") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("audit", filepath.Join(dir, "*.nothing")); code != 1 || !strings.Contains(stderr, "no files match") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("audit", filepath.Join(dir, "missing.eml")); code != 1 {
		t.Fatal("missing file")
	}
}

func TestServeChecks(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-addr", "0.0.0.0:0"}, "loopback"},
		{[]string{"-addr", "0.0.0.0:0", "-listen-any"}, "-token"},
		{[]string{"-policy", "x", "-no-policy"}, "contradict"},
		{[]string{"-addr", "127.0.0.1:0", missing}, "missing"},
		{[]string{"-addr", "127.0.0.1:0", "-policy", missing}, "missing"},
		{[]string{"-addr", "127.0.0.1:0", "-"}, "standard input"},
		{[]string{"-log-level", "loud"}, "log level"},
	} {
		if code, _, stderr := call(append([]string{"serve"}, c.args...)...); code != 1 || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: %d %s", c.args, code, stderr)
		}
	}
}

func TestCheckListenAndURL(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if err := checkListen(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if checkListen("nonsense", true) == nil {
		t.Fatal("bad address accepted")
	}
	if got := panelURL("127.0.0.1:8771", "a b"); got != "http://127.0.0.1:8771/?token=a+b" {
		t.Fatal(got)
	}
}
