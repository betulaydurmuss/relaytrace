# Security

## Reporting a problem

Please report a vulnerability privately through GitHub
[security advisories](https://github.com/betulaydurmuss/relaytrace/security/advisories/new)
rather than in an issue. Say what you ran, on which headers if you can
share them, and what happened. You will get an answer within a week.

## What relaytrace touches

- relaytrace reads mail files, folders or standard input. It never
  connects to a mail server, looks nothing up in DNS and sends no mail. It
  writes nothing except the files `relaytrace demo` and
  `relaytrace learn -o` are asked to create.
- The panel listens on 127.0.0.1:8771 by default. Any other address needs
  `-listen-any` and a token (`-token` or `RELAYTRACE_TOKEN`); the token is
  compared in constant time and every API answer is marked `no-store`.
- The page is served with a strict Content Security Policy: no inline
  script, no inline style, no outside origin.
- Uploads are limited in size (`-max-upload`, 0 turns them off) and are
  read as they arrive, never written to disk.

## Untrusted input

- A message's header block is read up to 256 KiB and 2 000 fields; the
  rest is skipped. Bodies are skipped without being kept.
- At most 50 000 messages, 200 hops of each and 2 000 findings are kept.
  What is dropped is counted.
- Every header can be written by the sender. Control characters and
  characters that change the reading order are replaced before a value is
  shown, and values are always shown as text: in the terminal, in Markdown
  and in the panel.
- Received lines below the point where the site took a message in prove
  nothing. relaytrace marks them as claimed, and only believes DMARC results
  written by a relay the policy names.

## What the headers hold

Headers tell who writes to whom, when and about what, and name the
machines inside a network. relaytrace keeps them in its own process and
sends them nowhere. Treat the mail files, the reports and the panel as you
would treat the mail itself.
