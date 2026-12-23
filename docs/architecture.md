# How relaytrace works

Every mail server that takes a message in puts a `Received` line on top
of it. relaytrace reads those lines from the bottom up, works out how long
the message spent between each pair of servers, and compares what the
lines say with each other and with what the site knows about itself.

```
internal/mail       header blocks from .eml and mbox files, dates, encoded words
internal/received   one Received line: names, address, protocol, TLS, time
internal/policy     the policy format
internal/trail      hops, trust edge, clocks, legs, relays, checks, views
internal/mailbox    one mailbox: reading files into a trail, live updates
internal/report     table, JSON and Markdown output
internal/server     the panel's API, stream and embedded pages
internal/demo       a made-up working day of mail
```

## Reading mail

A file that starts with `From ` is an mbox; one that starts with a header
field is a single message; anything else is refused. A folder is walked,
with the `tmp` part of a Maildir and hidden files left out, and files that
are not mail are counted and skipped. Only header blocks are kept.

RFC 5321 gives `Received` a grammar and every server bends it.
`internal/received` cuts a line into words and comments, takes the clauses
`from`, `by`, `via`, `with`, `id` and `for`, and looks in the comments for
the looked-up name, the address, the HELO name and the TLS version. It
reads the lines of Postfix, Exim, Sendmail, Exchange, Gmail and qmail, and
keeps what it can of others. A hop counts as encrypted when the protocol
says so (`ESMTPS` and its relatives) or a TLS version is named.

## Ours, edge and claimed

A server can only vouch for its own line. Everything below it came with
the message, and a sender can write what they like there. With `relay`
lines in the policy, relaytrace walks down from the newest line:

- lines written by the site's relays are **ours**;
- the walk stops at the line that says the message came from a public
  address outside the site: that line is the **edge**, and it can be
  trusted, because one of our relays wrote it;
- everything below is only **claimed**.

A claimed line that names one of the site's own relays is forged, unless
the host that took the message from it saw the relay's real address. That
exception is what a mailing list looks like when it sends the site's own
mail back.

Without a policy no line can be told from another, and the checks that
need the edge stay quiet.

## Clocks

Each line is stamped with the clock of the server that wrote it, so a
relay that is a minute fast makes mail leave early and arrive late. For
every pair of relays with at least three messages, relaytrace takes the
median time between their stamps. A median further below zero than
`max-skew` means one of the two clocks is off. The one to blame is the one
whose other neighbours show the same difference the other way round; the
Date the sender wrote counts as a neighbour too. When nothing decides, the
site's own relays are believed.

The offset is then taken out of every time that relay stamped, and all
delays are worked out again. The panel and `trace` show both the stamped
and the corrected delay when they differ. A delay that is still below zero
by no more than `max-skew` counts as zero. One message on its own is not
enough to blame a clock and raises `out-of-order` instead.

## Legs and relays

A leg is a pair of hosts that handled a message one after the other. Lines
signed by `localhost` belong to programs a relay calls on its own machine,
so the time a filter takes shows as a leg from the relay to itself. The
first hop of a message has no time to compare with and only counts towards
encryption.

The time a relay **held** a message runs from its own stamp to the next
one. It includes waiting in its queue and the next server's delay in
taking the message, which the headers cannot tell apart.

## Checks

| Code | How it decides |
|---|---|
| `forged-hop` | a claimed line names one of the site's relays, and the next host did not get the message from it |
| `spoofed-domain` | the From address is in one of the site's domains, the message came in from outside, nobody logged in, and no relay of the site recorded `dmarc=pass` |
| `mail-loop` | the message came to the same relay at least three times, with another relay in between |
| `slow-relay` | at least five messages were timed leaving the relay and a fifth of them took longer than `max-delay`; replaces the `slow-leg` findings of its legs |
| `slow-leg` | a hop took longer than `max-delay` |
| `slow-message` | first to last hop took longer than `max-total` |
| `clock-off` | the relay's clock is off by more than `max-skew`, seen in three messages or more |
| `out-of-order` | a hop is stamped more than `max-skew` before the one it came from, with clocks put right |
| `cleartext-leg` | an SMTP hop from a public address without TLS, unless a `cleartext` line names either end |
| `weak-tls` | a hop over a TLS version older than `min-tls` |
| `too-many-hops` | more than `max-hops` lines |
| `date-off` | the Date is more than an hour ahead of the first hop, or more than a day behind it |
| `bad-received` | a line without a date that can be read |
| `no-reverse-name` | the receiving relay found no name for the public address the message came from |
| `chain-gap` | the host that wrote a line and the host the next line names share no domain |
| `no-received` | no Received line at all |

Findings about one message are raised once for the message, findings about
a leg, a relay or an address once with a count and up to eight messages.

## Drafting a policy

`relaytrace learn` takes the organisation that stamps most messages last to
be the site. Its hosts at the top of the messages become `relay` lines,
the addresses those hosts saw each other at become `network` lines, but
only when the name was looked up and not merely claimed, and the domains
at least a tenth of the mail was sent to become `domain` lines. What was
left out or seen only once is listed in the draft and on standard error.

The organisation of a host is a guess: its last two labels, or three when
the second to last is a generic one such as in `example.co.uk`.

## Limits

| What | Bound |
|---|---|
| header block of a message | 256 KiB |
| fields of a message | 2 000 |
| messages in a mailbox | 50 000 |
| hops of a message | 200 |
| findings | 2 000 |
| messages listed in the panel | 2 000, the newest |

## The panel

`relaytrace serve` serves a single page and a JSON API:

| Route | Answer |
|---|---|
| `GET /api/meta` | version, mode, whether uploads and a policy are on, the mailboxes |
| `GET /api/mailboxes` | the mailboxes |
| `POST /api/mailboxes?name=` | read an uploaded file |
| `GET /api/mailboxes/{id}` | summary, messages, relays, legs and findings |
| `GET /api/mailboxes/{id}/message?id=` | one message with its hops |
| `GET /api/mailboxes/{id}/learn` | a draft policy |
| `GET /api/mailboxes/{id}/report?format=` | the audit as Markdown, JSON or text |
| `GET /api/policy`, `POST /api/policy/check` | the policy in force; check a policy text |
| `GET /api/checks` | the catalogue |
| `GET /api/stream` | server-sent events when mailboxes change |

Every answer is `no-store`, the Content Security Policy allows no inline
script or style, and with a token set every route but the page itself
needs it.

## The demo

The demo is a working day at `example.com`, which has two MX hosts, a
filter and a store. Its 178 messages come from six partners, each with its
own way of sending. The filter's queue is stuck from 10:00 to 11:55, one
partner's relay runs a minute and a half fast, one uses TLS 1.1 and an old
fax gateway none at all. In between are two letters that pretend to come
from the director, two forwarders that send a message back and forth, a
greylisted first contact, a scanner that thinks it is 2015, junk with a
line no server writes and a draft no server has seen. Every check fires.
