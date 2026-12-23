package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/betulaydurmuss/relaytrace/internal/mail"
	"github.com/betulaydurmuss/relaytrace/internal/mailbox"
	"github.com/betulaydurmuss/relaytrace/internal/policy"
)

// loadPolicy reads the policy file named, or returns nil for none.
func loadPolicy(name string) (*policy.Policy, error) {
	if name == "" {
		return nil, nil
	}
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.Load(f, filepath.Base(name))
}

// expand resolves glob patterns itself, for shells and containers that do
// not; a pattern that matches nothing is an error.
func expand(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		if !strings.ContainsAny(a, "*?[") {
			out = append(out, a)
			continue
		}
		m, err := filepath.Glob(a)
		if err != nil {
			return nil, err
		}
		if len(m) == 0 {
			return nil, fmt.Errorf("%s: no files match", a)
		}
		out = append(out, m...)
	}
	return out, nil
}

// load reads files, folders and patterns into one mailbox added to set,
// "-" meaning stdin.
func load(ctx context.Context, set *mailbox.Set, args []string, stdin io.Reader, stderr io.Writer) (*mailbox.Mailbox, error) {
	names, err := expand(args)
	if err != nil {
		return nil, err
	}
	label := fmt.Sprintf("%d files", len(names))
	switch {
	case len(names) == 1 && names[0] == "-":
		label = "stdin"
	case len(names) == 1:
		label = filepath.Base(names[0])
	}
	b := set.Add(label, strings.Join(names[:min(len(names), 20)], ", "))
	for _, name := range names {
		if name == "-" {
			if stdin == nil {
				return nil, errors.New("standard input cannot be read here")
			}
			if err := b.ReadFrom(ctx, stdin, "stdin"); err != nil {
				return nil, err
			}
			continue
		}
		st, err := os.Stat(name)
		if err != nil {
			return nil, err
		}
		if st.IsDir() {
			err = readDir(ctx, b, name)
		} else {
			err = readFile(ctx, b, name, filepath.Base(name))
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if n := b.Info().Skipped; n > 0 {
		fmt.Fprintf(stderr, "relaytrace: skipped %s that hold no mail\n", count(n, "file"))
	}
	return b, nil
}

// readFile adds one file. When it breaks off part way, what was read
// stays and the mailbox says so.
func readFile(ctx context.Context, b *mailbox.Mailbox, name, source string) error {
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return err
	}
	defer f.Close()
	before := b.Info().Messages
	if err := b.ReadFrom(ctx, f, source); err != nil {
		if b.Info().Messages == before {
			return err
		}
		b.SetError(fmt.Errorf("%s: %w", source, err))
	}
	return nil
}

// readDir adds every message below a folder, such as a Maildir with its
// subfolders. Hidden files and mail still being delivered are left alone,
// and files that are not mail are counted and skipped.
func readDir(ctx context.Context, b *mailbox.Mailbox, root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "tmp" && isMaildir(filepath.Dir(path)) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = d.Name()
		}
		err = readFile(ctx, b, path, filepath.ToSlash(rel))
		if errors.Is(err, mail.ErrFormat) {
			b.Skip()
			return nil
		}
		return err
	})
}

func isMaildir(dir string) bool {
	return !slices.ContainsFunc([]string{"cur", "new"}, func(sub string) bool {
		st, err := os.Stat(filepath.Join(dir, sub))
		return err != nil || !st.IsDir()
	})
}

// count writes n with its noun, plural when n is not one.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
