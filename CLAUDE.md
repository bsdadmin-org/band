# band

band is a FreeBSD daemon, written in Go, that follows log files, counts
abusive events per source address, and bans addresses with pf anchors. It
has a REST API (optionally public over HTTPS), CLI commands (`bans`, `ban`,
`unban`, `peers`), and can share bans with peer band servers.

README.md is the user documentation, written for people who run band;
keep developer material out of it. DEVELOPING.md covers the source layout,
building and testing, packages, the port and releases. CHANGES.md records
every change and the reasons for it. Read them before larger changes. The
man pages are man/band.8 and man/band.conf.5.

## Platform and conventions

- The target is FreeBSD 15 only. Do not add Linux-specific behavior,
  paths or examples to code or docs. Development and the test suite also
  run on Linux (Go builds anything), but FreeBSD is what ships.
- Shell scripts (tools/, rc.d/) are POSIX Bourne shell (`#!/bin/sh`),
  never bash. They must run under FreeBSD's /bin/sh; check with `sh -n`.
  Write `sed -i.bak` (works with BSD and GNU sed), not `sed -i ''`.
- The Makefile is for FreeBSD make(1) (BSD make syntax such as
  `${VAR:D...}`); on Linux use bmake.
- Go 1.23+. Dependencies: fsnotify (kqueue on FreeBSD), chi, and
  modernc.org/sqlite (pure Go, so CGO_ENABLED=0 builds a static binary).
- Messages, comments and docs are plain, short sentences that say what a
  user must do; error messages name the file, the line and what is allowed.

## Building and testing

    make                # ./band
    make test           # go vet, unit tests, install-conf.sh tests, mandoc lint
    make e2e            # end-to-end tests against ./band (about 80 s)
    make e2e-race       # the same against a race-detector build
    make test-package   # as root: build .pkg files, install/upgrade/remove them with pkg
    BAND_UPDATE_SAMPLES=1 go test ./config   # regenerate rules.local override blocks

The e2e tests (e2e/, build tag `e2e`) run the real binary with stand-ins
for pfctl, sendmail and an exec command (e2e/fakes). A change to behavior
gets a unit test and, where it involves the running daemon, an e2e test.
Run the whole suite, race builds included, before calling work done.

## Design decisions to keep

- Configuration is an nginx-style directive syntax with `;` terminators
  (config/directive.go), not YAML. Each file's loader checks every
  directive strictly and reports mistakes in the file's own terms.
- Files: band.conf, logs.conf, actions.conf, rules.local are the user's
  (installed as FILE.sample, copied on first install, never overwritten
  once edited). filters.d/*.conf and rules.d/*.conf are shipped and
  replaced on upgrade; users change shipped rules only through `override`
  blocks in rules.local, and add their own in local.conf files.
- rules.local lists every rule with its shipped settings as a commented
  override block; a test keeps those blocks in step with rules.d/.
- A rule that is not enabled may name a log or action the user's
  logs.conf/actions.conf lacks (a note, not an error), so upgrades that
  add rules never stop band. Enabled rules, and anything named in
  rules.local, must resolve.
- The database is the source of truth for bans: pf anchors are rebuilt
  from it at start and cleared at stop. Each pf action has anchor
  band/<action>; the anchor band-api passes loopback, peers and allow
  lists to the API ports and blocks everyone else. pf.conf needs
  `anchor "band-api"` before `anchor "band/*"`, and `band/*` must not be
  limited to `in`: each anchor also blocks what this host sends a banned
  address, and bans drop connections in both directions by state id
  (`pfctl -k host` misses those this host opened).
- Filters capture the address the server logged, never one an attacker
  can place in client-controlled text (anchor to line start/end, or take
  the first/last occurrence as appropriate). Sample log lines and forged
  lines are tested in config/sample_test.go.
- Peers: each peer has its own secret (the secret identifies the
  caller); peers are not on the ignore list, but always reach the API.
  A peer applies another's reports with its own rules; reports are never
  relayed. Unsent reports wait in the database.
- Shipped authentication-failure rules use `repeat factor 1`. Shipped
  bad-users lists must not contain names that may be real accounts.
- Test data uses documentation addresses only (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and example.com /
  example.org names; never real addresses or host names.

## Packaging and the port

- `make package` builds band-VERSION.pkg with pkg-create(8) (no ports
  tree), `make repo` makes a signed pkg repository (tools/mkpkg.sh,
  tools/mkrepo.sh). Config files get @sample semantics through manifest
  scripts.
- `make port` writes security/band for the ports tree (tools/mkport.sh),
  using `USES=go:modules` with `GO_MODULE`. That needs the module path to
  name the public repository: run `tools/set-module-path.sh
  github.com/ACCOUNT/band` once, then commit with go.sum and push a tag
  `vVERSION` matching VERSION in the Makefile. Never move a pushed tag.
- The port steps (makesum, portlint, portclippy, stage-qa, check-plist,
  poudriere testport, submitting with git format-patch to
  bugs.freebsd.org) are in DEVELOPING.md, "The FreeBSD port". They need a
  FreeBSD host.
- License: BSD 2-Clause (LICENSE, and SPDX lines in the man pages).

## Commits

Commits and pull requests carry only the author's own name. Do not add
`Co-Authored-By` or any other Claude or Anthropic attribution lines.

## Releasing

Raise VERSION in the Makefile (main.go's version is set at build time),
add a CHANGES.md entry, run the full test suite, commit, tag vVERSION,
push the tag, then update the port with `make port` and `make makesum`.
