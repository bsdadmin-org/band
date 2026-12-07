# Working on band

README.md is for people who run band. This file is for working on band
itself: the source layout, building and testing, packages, the FreeBSD
port and releases. CHANGES.md records every change and the reasons for
it.

## Layout

```
logwatcher  ->  matcher  ->  evaluator  ->  executor
(new lines)     (regex)      (rate limit,    (log / email /
                             SQLite)         pf / exec)
```

| Path | Purpose |
|---|---|
| `main.go` | flags, startup, wiring, shutdown |
| `client.go` | the `bans`, `ban`, `unban` and `peers` commands |
| `config/` | parses the configuration syntax (`directive.go`), loads and validates the files |
| `logwatcher/` | follows files and wildcards through rotation |
| `matcher/` | two-phase regex matching, named captures |
| `evaluator/` | per-IP rate limiting against SQLite |
| `executor/` | runs actions, expires bans, keeps pf in step with the database |
| `pf/` | pf anchors, tables and rules via pfctl |
| `peer/` | sends ban reports to peers |
| `database/` | SQLite schema and queries |
| `server/` | REST API |
| `conf/` | sample configuration, installed in `/usr/local/etc/band` |
| `rc.d/band` | rc(8) script (runs band under daemon(8)) |
| `newsyslog/` | rotation entry for band's own log |
| `man/` | the manual pages band(8) and band.conf(5) |
| `e2e/` | end-to-end tests of the built binary, with stand-in pfctl and MTA |
| `tools/install-conf.sh` | installs the configuration without overwriting the user's changes (`make install`) |
| `tools/mkpkg.sh`, `tools/mkrepo.sh` | FreeBSD package and repository (`make package`, `make repo`) |
| `tools/mkport.sh`, `tools/set-module-path.sh` | the FreeBSD port (`make port`) |

## Conventions

- The target is FreeBSD 15 only. Do not add Linux-specific behavior,
  paths or examples to code or docs. The test suite also runs on Linux
  (Go builds anything), but FreeBSD is what ships.
- Shell scripts (tools/, rc.d/) are POSIX Bourne shell (`#!/bin/sh`),
  never bash, and must run under FreeBSD's /bin/sh; check with `sh -n`.
  Write `sed -i.bak` (works with BSD and GNU sed), not `sed -i ''`.
- The Makefile is for FreeBSD make(1); on Linux use bmake.
- Go 1.23 or later. Dependencies: fsnotify (kqueue on FreeBSD), chi, and
  modernc.org/sqlite (pure Go, so CGO_ENABLED=0 builds a static binary).
- Messages, comments and docs are plain, short sentences that say what a
  user must do; error messages name the file, the line and what is
  allowed.
- A change to behavior gets a unit test and, where it involves the
  running daemon, an e2e test. Run the whole suite, race build included,
  before a change is done.
- Test data uses documentation addresses only (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and example.com /
  example.org names; never real addresses or host names.

## Design decisions

- Configuration is an nginx-style directive syntax with `;` terminators
  (config/directive.go). Each file's loader checks every directive
  strictly and reports mistakes in the file's own terms.
- band.conf, logs.conf, actions.conf and rules.local are the user's
  (installed as FILE.sample, copied on first install, never overwritten
  once edited). filters.d/*.conf and rules.d/*.conf are shipped and
  replaced on upgrade; users change shipped rules only through
  `override` blocks in rules.local, and add their own in local.conf
  files.
- A rule that is not enabled may name a log or action the user's
  logs.conf or actions.conf lacks (a note, not an error), so upgrades
  that add rules never stop band. Enabled rules, and anything named in
  rules.local, must resolve.
- The database is the source of truth for bans: pf anchors are rebuilt
  from it at start and cleared at stop. Each pf action has the anchor
  band/ACTION; the anchor band-api passes loopback, peers and allow
  lists to the API ports and blocks everyone else. Each anchor also
  blocks what this host sends a banned address, and bans drop
  connections in both directions by state id (`pfctl -k host` misses
  those this host opened).
- Filters capture the address the server logged, never one an attacker
  can place in client-controlled text (anchor to the line's start or
  end, or take the first or last occurrence as appropriate). Sample log
  lines and forged lines are tested in config/sample_test.go.
- Peers: a report is matched to a peer by its secret (`peer_secret`, or
  the peer's own) and then by its source address; peers sharing a secret
  must not share an address. A peer block with one of the host's own
  single addresses is the host itself, kept in `BandConfig.Self`.
  Peers live in peers.conf, which is refused if it holds a secret and
  the group or others can reach it. Peers
  are not on the ignore list, but always reach the API. A peer
  applies another's reports with its own rules; reports are never
  relayed. Unsent reports wait in the database.
- Shipped authentication-failure rules use `repeat factor 1`. Shipped
  bad-users lists must not contain names that may be real accounts.

## Build and test

The target is FreeBSD 15. Go builds band anywhere, but run the tests on
FreeBSD before calling work done. The Makefile is for FreeBSD make(1); on
other systems use bmake.

```
make                # stripped binary ./band
make test           # go vet, unit tests, install-conf.sh tests, mandoc lint
make e2e            # end-to-end tests against ./band (about 80 s)
make e2e-race       # the same against a race-detector build
make test-package   # as root: build .pkg files, install/upgrade/remove them with pkg
```

`make e2e` runs the built binary with stand-ins for pfctl, the MTA and an
exec command (`e2e/fakes`): bans restored at startup, matching lines, bans
by hand, exec arguments, every API status, two SIGTERMs, a busy API port,
concurrent operation, log rotation, truncation and new wildcard files,
and peers.

`make test-package` builds two versions of the package, signs them into a
repository, and installs, upgrades and removes band with pkg in a scratch
directory, checking how the configuration files are treated (the table
in README.md, "Files").

### The override blocks in rules.local

`conf/rules.local` lists every rule with its shipped settings as a
commented override block. The blocks are generated from `conf/rules.d/`,
and a test fails when they fall out of step. After changing a rule,
regenerate them:

```
BAND_UPDATE_SAMPLES=1 go test ./config
```

## Packages and a repository of your own

`make package` builds a FreeBSD package with pkg-create(8), without a
ports tree; the build host needs Go and pkg.

```
make package                          # packages/FreeBSD:15:amd64/band-VERSION.pkg
make package GOARCH=arm64             # packages/FreeBSD:15:aarch64/band-VERSION.pkg
make repo REPO_KEY=/root/band-repo.key
```

The binary is pure Go and static, so one host can build packages for every
architecture. The package's ABI says which FreeBSD it installs on: by
default this host's major version; `PKG_ABI=FreeBSD:14:amd64` builds for
another. `PKG_MAINTAINER` and `PKG_WWW` set those fields in the package;
`make package` defaults them to admin@bsdadmin.org and
https://github.com/bsdadmin-org/band.
The package installs the same files as `make install`, plus README.md and
CHANGES.md in `/usr/local/share/doc/band`.

`make repo` runs `pkg repo` in each `packages/ABI` directory, signing the
catalogue with `REPO_KEY` when given. Make the key pair once, and keep the
private key on the build host only:

```
openssl genrsa -out /root/band-repo.key 4096
chmod 0400 /root/band-repo.key
openssl rsa -in /root/band-repo.key -pubout -out band-repo.pub
```

Publish `packages/` on a web server, e.g. as
`https://pkg.example.com/band/`, so that each `FreeBSD:15:amd64`
directory is reachable under it. On each server, install the public key
as `/usr/local/etc/ssl/band-repo.pub`, then create
`/usr/local/etc/pkg/repos/band.conf`:

```
band: {
  url: "https://pkg.example.com/band/${ABI}",
  signature_type: "pubkey",
  pubkey: "/usr/local/etc/ssl/band-repo.pub",
  enabled: yes
}
```

and install with `pkg update` and `pkg install band`. From then on, a new
version is `make package` and `make repo` on the build host, then
`pkg upgrade band` and `service band restart` on each server. pkg refuses
a catalogue whose signature does not match the key (`Invalid signature,
removing repository`). For an unsigned repository, leave out `REPO_KEY`
and write `signature_type: "none"` without `pubkey`.

A single package can also be installed without a repository:
`pkg add band-VERSION.pkg`.

## The FreeBSD port

`make port` writes the port, `security/band`, for the FreeBSD ports tree.
The port fetches a release through the Go module proxy
(`USES=go:modules`, `GO_MODULE`), so the module path in go.mod must name
the public repository, `github.com/bsdadmin-org/band`. If the repository
moves, run `tools/set-module-path.sh github.com/ACCOUNT/band` and commit
the result with go.sum.

The port is submitted as a new port. For each release (see Releasing
below), once the tag is pushed and the Go proxy serves it:

1. Write the port:

   ```
   make port
   ```

   This writes `port/security/band`: the Makefile, `pkg-descr`,
   `pkg-plist` (listing the files of `conf/` as they are now),
   `pkg-message` and the rc script. The maintainer address, the one
   FreeBSD will contact about the port, is admin@bsdadmin.org; set
   `PORT_MAINTAINER` to use another.

2. In a git checkout of the ports tree (`git clone
   https://git.FreeBSD.org/ports.git`), copy it over `security/band` and
   make `distinfo`. For a new port, also add `SUBDIR += band` to
   `security/Makefile` in alphabetical order.

   ```
   cd ports/security/band
   make BATCH=yes makesum
   ```

3. Test it, as the Porter's Handbook asks:

   ```
   pkg install portlint portfmt poudriere
   portlint -AC
   portclippy Makefile
   make BATCH=yes DEVELOPER=yes stage stage-qa check-plist
   poudriere testport -j JAIL -p PORTSTREE -b latest -o security/band
   ```

   portclippy lists `GO_LDFLAGS` as unknown; `Mk/Uses/go.mk` supports it.
   Then install the package in a scratch root or a test jail and check
   that `band -t` works, `band.conf` is mode 0600, and the manual pages
   open.

4. Commit in the ports tree and make a patch:

   ```
   git add security/band
   git commit -m "security/band: Update to VERSION"
   git format-patch -1
   ```

   and attach the patch to a bug at <https://bugs.freebsd.org>, product
   "Ports & Packages", component "Individual Port(s)", with the summary
   `security/band: Update to VERSION` (`[NEW PORT] security/band: ...`
   for the first submission). A committer reviews it.

## Releasing

1. Raise `VERSION` in the Makefile (main.go's version is set at build
   time) and add a CHANGES.md entry.
2. Run the whole test suite on FreeBSD, race build and package test
   included.
3. Commit, tag `vVERSION` (matching `VERSION`) and push the tag. Never
   move a tag once it is pushed: the Go proxy keeps the first version it
   saw.
4. Update the port as above.
