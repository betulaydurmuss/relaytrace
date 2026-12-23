package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/relaytrace/internal/demo"
	"github.com/betulaydurmuss/relaytrace/internal/logging"
	"github.com/betulaydurmuss/relaytrace/internal/mailbox"
	"github.com/betulaydurmuss/relaytrace/internal/policy"
	"github.com/betulaydurmuss/relaytrace/internal/server"
	"github.com/betulaydurmuss/relaytrace/internal/trail"
)

func init() {
	register(command{"serve", "explore mail in the browser", serveCmd})
	register(command{"demo", "write the demo mailbox to a file", demoCmd})
}

func serveCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("serve", stderr, "[file.eml|file.mbox|maildir...]")
	addr := fs.String("addr", "127.0.0.1:8771", "panel listen address")
	listenAny := fs.Bool("listen-any", false, "permit a panel address other than loopback")
	token := fs.String("token", os.Getenv("RELAYTRACE_TOKEN"), "API token (default $RELAYTRACE_TOKEN)")
	demoMode := fs.Bool("demo", false, "play the built-in demo mail live")
	speed := fs.Float64("speed", 600, "demo playback speed")
	policyFile := fs.String("policy", "", "policy file naming the site's relays, networks and domains (with -demo, the demo policy by default)")
	noPolicy := fs.Bool("no-policy", false, "audit without a policy, even with -demo")
	maxUpload := fs.Int64("max-upload", 256<<20, "largest file the panel may upload, in bytes (0 turns uploads off)")
	logFormat := fs.String("log-format", "text", "log format: text or json")
	logLevel := fs.String("log-level", "info", "log level")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkListen(*addr, *listenAny); err != nil {
		return err
	}
	if *listenAny && *token == "" {
		return errors.New("-listen-any needs -token (or $RELAYTRACE_TOKEN): a mailbox shows who writes to whom and about what")
	}
	log, err := logging.New(stderr, *logFormat, *logLevel)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *noPolicy && *policyFile != "" {
		return errors.New("-policy and -no-policy contradict each other")
	}
	pol, err := loadPolicy(*policyFile)
	if err != nil {
		return err
	}
	if pol == nil && *demoMode && !*noPolicy {
		if pol, err = policy.Load(strings.NewReader(demo.Policy), "demo.policy"); err != nil {
			return err
		}
	}
	set := mailbox.NewSet(trail.Options{Policy: pol})
	mode := "files"
	if *demoMode {
		mode = "demo"
		c := set.Add("demo", "built-in demo")
		c.SetLive(true)
		go func() {
			demo.Replay(ctx, *speed, c.Add)
			c.SetLive(false)
		}()
	}
	if fs.NArg() > 0 {
		// Files named together are one mailbox.
		b, err := load(ctx, set, fs.Args(), nil, stderr)
		if err != nil {
			return err
		}
		if e := b.Info().Error; e != "" {
			log.Warn("reading stopped early", "err", e)
		}
	}

	srv := &http.Server{
		Handler: server.New(server.Options{
			Set: set, Log: log, Token: *token, MaxUpload: *maxUpload,
			Meta: server.Meta{Version: version, Started: time.Now().UTC(), Mode: mode},
		}),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	link := panelURL(ln.Addr().String(), *token)
	polName := "none"
	if pol != nil {
		polName = pol.Source
	}
	log.Info("panel", "url", link, "mailboxes", len(set.Infos()), "mode", mode, "policy", polName)
	fmt.Fprintf(stdout, "panel: %s\n", link)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err = <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

func demoCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("demo", stderr, "")
	out := fs.String("o", "relaytrace-demo.mbox", "file to write")
	policyOut := fs.String("policy-out", "", "also write the demo policy to this file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, err := demo.WriteMbox(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "wrote %d messages to %s\n", n, *out); err != nil {
		return err
	}
	if *policyOut == "" {
		return nil
	}
	if err := os.WriteFile(*policyOut, []byte(demo.Policy), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote the demo policy to %s\n", *policyOut)
	return err
}

// checkListen refuses an address outside loopback unless allowed.
func checkListen(addr string, anyAddr bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if anyAddr || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to listen on %q: use a loopback address or pass -listen-any", addr)
}

func panelURL(addr, token string) string {
	u := url.URL{Scheme: "http", Host: addr, Path: "/"}
	if token != "" {
		u.RawQuery = url.Values{"token": {token}}.Encode()
	}
	return u.String()
}
