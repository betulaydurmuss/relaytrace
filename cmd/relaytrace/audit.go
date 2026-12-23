package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/betulaydurmuss/relaytrace/internal/demo"
	"github.com/betulaydurmuss/relaytrace/internal/mailbox"
	"github.com/betulaydurmuss/relaytrace/internal/policy"
	"github.com/betulaydurmuss/relaytrace/internal/report"
	"github.com/betulaydurmuss/relaytrace/internal/trail"
)

func init() {
	register(command{"audit", "check the route of mail, against a policy if given", auditCmd})
	register(command{"messages", "list messages with how long they took", messagesCmd})
	register(command{"trace", "follow one message hop by hop", traceCmd})
	register(command{"relays", "list the servers with how long they held mail and how their clocks run", relaysCmd})
	register(command{"legs", "list the pairs of servers mail passed between", legsCmd})
	register(command{"learn", "write a policy from mail the site received", learnCmd})
	register(command{"policy", "check a policy file or print an example", policyCmd})
	register(command{"checks", "list the findings relaytrace can raise", checksCmd})
}

const inputs = "file.eml|file.mbox|maildir... (- for stdin)"

// open parses args, reads the policy and the mail they name.
func open(fs *flag.FlagSet, policyFile string, stderr io.Writer) (*mailbox.Mailbox, *policy.Policy, error) {
	p, err := loadPolicy(policyFile)
	if err != nil {
		return nil, nil, err
	}
	b, err := load(context.Background(), mailbox.NewSet(trail.Options{Policy: p}), fs.Args(), os.Stdin, stderr)
	if err != nil {
		return nil, nil, err
	}
	if e := b.Info().Error; e != "" {
		fmt.Fprintf(stderr, "relaytrace: stopped early: %s\n", e)
	}
	return b, p, nil
}

func policyFlag(fs *flag.FlagSet) *string {
	return fs.String("policy", "", "policy file naming the site's relays, networks and domains")
}

func formatFlag(fs *flag.FlagSet) *string {
	return fs.String("format", "table", "output: table, json or markdown")
}

// parse reads flags and checks that files follow.
func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	return nil
}

func auditCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("audit", stderr, inputs)
	pol, format := policyFlag(fs), formatFlag(fs)
	level := fs.String("level", "", "list only findings at this level or worse: info, warn or bad")
	code := fs.String("code", "", "list only this finding, as relaytrace checks names it")
	limit := fs.Int("limit", 0, "list at most this many findings (0 for all)")
	failOn := fs.String("fail-on", "", "exit 1 when there is a finding at this level or worse: warn or bad")
	if err := parse(fs, args); err != nil {
		return err
	}
	o := report.Options{Format: *format, Level: *level, Code: *code, Limit: *limit}
	if err := o.Check(); err != nil {
		return err
	}
	if *failOn != "" && *failOn != trail.Warn && *failOn != trail.Bad {
		return fmt.Errorf("fail-on %q: want warn or bad", *failOn)
	}
	b, p, err := open(fs, *pol, stderr)
	if err != nil {
		return err
	}
	v := b.View()
	name := ""
	if p != nil {
		name = p.Source
	}
	if err := report.Audit(stdout, v, name, o); err != nil {
		return err
	}
	if *failOn != "" && len(report.Pick(v.Findings, report.Options{Level: *failOn})) > 0 {
		return errFailed
	}
	return nil
}

// listCmd is a command that lists one part of the view.
func listCmd(name string, write func(io.Writer, mailbox.View, string) error) func([]string, io.Writer, io.Writer) error {
	return func(args []string, stdout, stderr io.Writer) error {
		fs := newFlags(name, stderr, inputs)
		pol, format := policyFlag(fs), formatFlag(fs)
		if err := parse(fs, args); err != nil {
			return err
		}
		b, _, err := open(fs, *pol, stderr)
		if err != nil {
			return err
		}
		return write(stdout, b.View(), *format)
	}
}

var (
	messagesCmd = listCmd("messages", func(w io.Writer, v mailbox.View, f string) error { return report.Messages(w, v.Messages, f) })
	relaysCmd   = listCmd("relays", func(w io.Writer, v mailbox.View, f string) error { return report.Relays(w, v.Relays, f) })
	legsCmd     = listCmd("legs", func(w io.Writer, v mailbox.View, f string) error { return report.Legs(w, v.Legs, f) })
)

func traceCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("trace", stderr, inputs)
	pol, format := policyFlag(fs), formatFlag(fs)
	id := fs.String("id", "", "message, as messages lists it, such as m12 (the only one by default)")
	if err := parse(fs, args); err != nil {
		return err
	}
	b, _, err := open(fs, *pol, stderr)
	if err != nil {
		return err
	}
	if *id == "" {
		if n := b.Info().Messages; n != 1 {
			return fmt.Errorf("%s here: name one with -id; run messages to list them", count(n, "message"))
		}
		*id = "m1"
	}
	d, ok := b.Message(*id)
	if !ok {
		return errors.New("no message by that id; run messages to list them")
	}
	return report.MessageDetail(stdout, d, *format)
}

func learnCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("learn", stderr, inputs)
	out := fs.String("o", "", "write the policy to this file instead of standard output")
	if err := parse(fs, args); err != nil {
		return err
	}
	b, _, err := open(fs, "", stderr)
	if err != nil {
		return err
	}
	d := b.Learn()
	if len(d.Policy.Relays) == 0 {
		return errors.New("no relay stamped this mail: nothing to learn")
	}
	for _, s := range d.Skipped {
		fmt.Fprintf(stderr, "relaytrace: check %s: %s\n", s.What, s.Why)
	}
	text := d.Text(b.Info().Name)
	if *out == "" {
		_, err := io.WriteString(stdout, text)
		return err
	}
	if err := os.WriteFile(*out, []byte(text), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote a policy with %s and %s to %s\n", count(len(d.Policy.Relays), "relay"), count(len(d.Policy.Domains), "domain"), *out)
	return err
}

func policyCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("policy", stderr, "")
	check := fs.String("check", "", "check a policy file and print it as relaytrace reads it")
	example := fs.Bool("example", false, "print the policy of the demo site as an example")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *check != "":
		p, err := loadPolicy(*check)
		if err != nil {
			return err
		}
		l := p.Limits()
		return policy.Format(stdout, p, fmt.Sprintf("%s: %s, %s, %s.\nA hop may take %s, a message %s and %s; clocks may be %s off; TLS %s or newer.",
			p.Source, count(len(p.Relays), "relay"), count(len(p.Networks), "network"), count(len(p.Domains), "domain"),
			policy.Duration(l.MaxDelay), policy.Duration(l.MaxTotal), count(l.MaxHops, "hop"), policy.Duration(l.MaxSkew), l.MinTLS))
	case *example:
		_, err := io.WriteString(stdout, demo.Policy)
		return err
	}
	fs.Usage()
	return errUsage
}

func checksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("checks", stderr, "")
	format := formatFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	return report.Checks(stdout, *format)
}
