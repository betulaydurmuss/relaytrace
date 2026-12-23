# Contributing

Thank you for wanting to help.

- Keep to the standard library; relaytrace has no dependencies and should
  stay that way.
- Run `gofmt`, `make lint` and `make test` before sending a change.
- A new check needs an entry in `internal/trail/catalog.go`, a test that
  raises it and one that does not, and a message in the demo so that
  `TestDemoFindsEveryCheck` still holds.
- A server whose Received lines are read wrong needs a line in
  `TestServers` in `internal/received`, with its names replaced.
- Names and addresses in code, tests and documents come from the
  documentation ranges: example.com, example.net, example.org, `.example`,
  192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32. Never
  add real mail.

Commits follow [Conventional Commits](https://www.conventionalcommits.org/).
