<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="relaytrace" src="docs/assets/wordmark-light.svg" width="460">
</picture>

Follows mail from server to server. relaytrace reads the `Received` lines
of your messages, works out how long each hop took, corrects for relays
whose clock is wrong, and points out queues that hold mail, hops without
encryption, forged lines, spoofed senders and mail going in circles.

[![ci](https://github.com/betulaydurmuss/relaytrace/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/relaytrace/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/relaytrace/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/relaytrace/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-1f4e5f)
[![MIT](https://img.shields.io/badge/license-MIT-756c5f)](LICENSE)

## What it does

"This mail took forty minutes, why?" is answered in its headers, but they
are written bottom to top, in the format of whatever server wrote them,
each with its own clock, and the lower ones may be made up. relaytrace
reads single messages (`.eml`), mbox files and Maildir folders, and gives:

- **each message's route**: every relay, how long each hop took, the
  protocol and TLS version, and the line where your site took it in;
- **relays**: how long each one holds mail, half the time, 95% of the time
  and at worst, and whether its clock is right;
- **legs**: each pair of servers mail passed between, how it was carried
  and how long it took;
- **findings**: 16 checks, from a relay whose queue is stuck to a message
  that claims to come from your own server.

Give it a **policy** that names your relays, networks and domains, and it
can tell the lines your servers wrote from those a sender could have made
up. `relaytrace learn` drafts one from mail you received.

relaytrace only reads files. It connects to no server, looks nothing up,
and keeps no message bodies. It has no dependencies beyond the Go standard
library.

## Architecture

```mermaid
flowchart LR
    F[.eml / mbox / Maildir<br/>files, stdin, upload] --> M[mail<br/>header blocks]
    D[demo day<br/>178 messages] --> M
    M --> R[received<br/>one line: hosts, TLS, time]
    R --> T[trail<br/>edge, clocks, legs, relays, checks]
    P[policy] --> T
    T --> O[report<br/>table, json, markdown]
    T --> S[panel<br/>API + SSE]
```

How the trust edge is found, how a wrong clock is told from a slow hop,
how each check decides and the limits are described in
[docs/architecture.md](docs/architecture.md).

## Screenshots

The overview: every message at the time it arrived, against how long it
took, on a scale where each line is about ten times the one below. The
arc in the middle is a filter whose queue was stuck for two hours.

![Overview](docs/screenshots/overview.png)

One message. Each postmark is a server with the time it stamped. Grey
ones are only claimed, a dashed wave had no encryption, and the dotted
line is where the site took the message in. The red postmark is a line
the sender made up.

![A message with a forged line](docs/screenshots/message-forged.png)

| | |
|---|---|
| ![A mail loop](docs/screenshots/message-loop.png) | ![Findings](docs/screenshots/findings.png) |
| ![Relays](docs/screenshots/relays.png) | ![Legs](docs/screenshots/legs.png) |
| ![Policy](docs/screenshots/policy.png) | ![Mailboxes](docs/screenshots/mailboxes.png) |

## Install

```sh
go install github.com/betulaydurmuss/relaytrace/cmd/relaytrace@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/relaytrace/releases).

## Usage

```sh
# Follow one message, saved from a mail client with its full headers
relaytrace trace message.eml

# Audit a mailbox or a Maildir against the site's policy
relaytrace audit -policy site.policy mail.mbox
relaytrace audit -policy site.policy ~/Maildir

# Only the serious findings, as Markdown for a ticket
relaytrace audit -policy site.policy -level bad -format markdown mail.mbox > audit.md

# Fail a cron job when anything serious turns up
relaytrace audit -policy site.policy -fail-on bad mail.mbox

# Messages, relays and legs; json for other tools
relaytrace messages mail.mbox
relaytrace relays -policy site.policy mail.mbox
relaytrace legs -format json mail.mbox

# One message of a mailbox, or one from a pipe
relaytrace trace -id m34 -policy site.policy mail.mbox
cat message.eml | relaytrace audit -

# Draft a policy from mail the site received, check it
relaytrace learn -o site.policy mail.mbox
relaytrace policy -check site.policy

# Every finding relaytrace can raise
relaytrace checks

# The panel, on files or on the demo
relaytrace serve -policy site.policy mail.mbox
relaytrace serve -demo                    # http://127.0.0.1:8771/

# Write the demo mailbox and its policy
relaytrace demo -o demo.mbox -policy-out demo.policy
```

Flags come before file names.

```
$ relaytrace audit -policy demo.policy -limit 7 demo.mbox
demo.mbox  178 messages, policy demo.policy: some of this mail is not what it claims to be, or goes in circles
820 hops through 18 relays; half took at most 15s, 95% at most 28m 35s, the longest 35m 40s
14 of 702 hops over public networks without TLS
from 2026-12-01 07:33:26 to 2026-12-01 15:54:07 UTC
findings: 4 bad, 21 warn, 4 info

LEVEL  FINDING         SUBJECT                                  MESSAGES  DETAIL
bad    forged-hop      m34 "Urgent transfer before noon"        1         hop 1 claims mx1.example.com, but the message came in from mail.example.com [203.0.113.66] at hop 2
bad    spoofed-domain  m34 "Urgent transfer before noon"        1         from director@example.com, handed to mx2.example.com by mail.example.com [203.0.113.66]
bad    spoofed-domain  m137 "Urgent transfer before noon"       1         from director@example.com, handed to mx1.example.com by mail.example.com [203.0.113.66]
bad    mail-loop       m51 "Fwd: Fwd: cannot log in"            1         passed alias.member.example 4 times, fwd.example.net 5 times
warn   slow-relay      filter.example.com                       45        held 45 of 177 messages longer than 5m: half of all within 6s, the longest 35m 33s
warn   slow-leg        smtp.newcomer.example > mx1.example.com  1         1 of 1 messages took longer than 5m, the longest 26m
warn   slow-message    m53 "Delivery note 461"                  1         took 32m 20s, 32m 16s of it from filter.example.com to store.example.com
```

```
$ relaytrace trace -id m34 -policy demo.policy demo.mbox
...
HOPS
HOP  TIME                 AFTER  FROM                              BY                  WITH             LINE IS  FINDINGS
1    2026-12-01 09:11:20  -      desk-14.example.com [192.0.2.30]  mx1.example.com     ESMTPSA TLS 1.3  claimed  forged-hop
2    2026-12-01 09:12:01  41s    mail.example.com [203.0.113.66]   mx2.example.com     ESMTP            edge     cleartext-leg no-reverse-name spoofed-domain
3    2026-12-01 09:12:04  3s     mx2.example.com [192.0.2.12]      filter.example.com  ESMTPS TLS 1.3   ours     -
4    2026-12-01 09:12:09  5s     filter.example.com [192.0.2.13]   store.example.com   LMTPS TLS 1.3    ours     -
```

### Policy

```
# Mail of example.com: two MX hosts, a filter and a store.
relay mx1.example.com mx2.example.com filter.example.com store.example.com
network 192.0.2.0/27
domain example.com

max-delay 5m
max-hops 10
```

| Statement | Meaning | Default |
|---|---|---|
| `relay HOST...` | the site's own mail servers, as they name themselves after `by`; `*.example.com` covers every host below | none: no line can be trusted over another |
| `network CIDR...` | the site's own addresses | none |
| `domain NAME...` | domains the site sends for, with those below them | none |
| `cleartext HOST...` | hosts that may exchange mail without TLS | none |
| `max-delay 5m` | the longest one hop may take | 5m |
| `max-total 30m` | the longest a message may take | 30m |
| `max-skew 30s` | how far a clock may be off | 30s |
| `max-hops 15` | the most servers a message may pass | 15 |
| `min-tls 1.2` | the oldest TLS version accepted | 1.2 |

### Findings

| Level | Code | Raised when |
|---|---|---|
| bad | `forged-hop` | a line from before the message came in names one of your relays (needs a policy) |
| bad | `spoofed-domain` | mail from your domain came in from outside without a DMARC pass (needs a policy) |
| bad | `mail-loop` | the message keeps coming back to the same relay |
| warn | `slow-relay` | a fifth of a relay's mail waits longer than allowed |
| warn | `slow-leg`, `slow-message` | one hop, or the whole way, took longer than allowed |
| warn | `clock-off` | a relay's clock is ahead or behind; its delays are corrected |
| warn | `out-of-order` | a hop is stamped before the one it came from, and no clock explains it |
| warn | `cleartext-leg`, `weak-tls` | a hop over a public network without TLS, or over an old version |
| warn | `too-many-hops` | more servers than allowed |
| warn | `date-off` | the Date is far from the first hop |
| warn | `bad-received` | a line without a date that can be read |
| info | `no-reverse-name` | the sender's address has no name |
| info | `chain-gap` | two lines in a row do not join up |
| info | `no-received` | no server stamped the message |

`relaytrace checks` lists them, and the panel's About page tells why each
one matters.

### Container

```sh
docker build -t relaytrace .
docker run --rm -p 127.0.0.1:8771:8771 -e RELAYTRACE_TOKEN=change-me relaytrace
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the mail in a folder instead, read-only, against the policy beside
it, with uploads off. The container runs as an unprivileged user, who must
be able to read the folder.

## Limits

relaytrace knows what the headers say. It cannot tell a relay's queue from
a next server that was slow to accept, a hop that left no line is not
seen, and stamps are whole seconds. A clock is only called off when three
messages or more agree. Whether TLS was used is what the receiving server
wrote down; certificates are not in the headers. SPF, DKIM and DMARC are
not checked again, only the DMARC result your own relay recorded is read.

## Security note

Every header can be written by the sender, so relaytrace treats all of
them as untrusted: header blocks, hops, messages and findings are bounded,
control characters are removed, and everything is shown as text. The panel
listens on loopback by default; any other address needs `-listen-any` and
a token. Headers are private: they tell who writes to whom and about what.
The demo is made up and uses only example domains and documentation
addresses. See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
