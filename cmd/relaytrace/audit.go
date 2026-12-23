package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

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

func checksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("checks", stderr, "")
	format := formatFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	return report.Checks(stdout, *format)
}
