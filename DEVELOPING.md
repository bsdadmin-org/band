# Working on band

README.md is for people who run band. This file is for working on band
itself: the source layout, building and testing, packages, the FreeBSD
port and releases. CHANGES.md records every change and the reasons for
it; CLAUDE.md has the project's conventions and the design decisions to
keep.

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
| `CLAUDE.md` | project conventions and design decisions, for working on band with Claude Code |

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
in README.md, "Upgrades") and that an old package origin moves to
`security/band`.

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
another. `PKG_MAINTAINER` and `PKG_WWW` set those fields in the package.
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

The port was first submitted for 0.9.1. For each release (see Releasing
below), once the tag is pushed and the Go proxy serves it:

1. Write the port:

   ```
   make port PORT_MAINTAINER=you@example.com
   ```

   This writes `port/security/band`: the Makefile, `pkg-descr`,
   `pkg-plist` (listing the files of `conf/` as they are now),
   `pkg-message` and the rc script. The maintainer address is the one
   FreeBSD will contact about the port.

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
