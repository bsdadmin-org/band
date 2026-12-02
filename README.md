# band

band watches log files on FreeBSD, rate-limits suspicious events per source
IP, and runs actions (log, email, pf block) when a limit is reached. Bans
expire automatically. Status is available over a small REST API, which can
also listen on a public address over HTTPS. Several band servers can share
their bans as peers.

```
logwatcher  ->  matcher  ->  evaluator  ->  executor
(new lines)     (regex)      (rate limit,    (log / email /
                             SQLite)         pf / exec)
```

## Layout

| Path | Purpose |
|---|---|
| `main.go` | flags, startup, wiring, shutdown |
| `client.go` | the `bans`, `ban` and `unban` commands |
| `config/` | parses the configuration syntax (`directive.go`), loads and validates the files |
| `logwatcher/` | follows files and wildcards through rotation |
| `matcher/` | two-phase regex matching, named captures |
| `evaluator/` | per-IP rate limiting against SQLite |
| `executor/` | runs actions, expires bans, keeps pf in step with the database |
| `pf/` | pf anchors, tables and rules via pfctl |
| `tools/mkpkg.sh`, `tools/mkrepo.sh` | FreeBSD package and repository (`make package`, `make repo`) |
| `tools/mkport.sh`, `tools/set-module-path.sh` | the FreeBSD port (`make port`) |
| `man/` | the manual pages band(8) and band.conf(5) |
| `CLAUDE.md` | project conventions and design decisions, for working on band with Claude Code |
| `database/` | SQLite schema and queries |
| `server/` | REST API |
| `conf/` | sample configuration (see Configuration files) |
| `rc.d/band` | rc(8) script (runs band under daemon(8)) |
| `newsyslog/` | rotation entry for band's own log |
| `tools/install-conf.sh` | installs the configuration without overwriting your changes |
| `e2e/` | end-to-end checks of the built binary, with stand-in pfctl and MTA |

## Build

Requires Go 1.23 or later (`pkg install go`).

```
cd band
go mod tidy        # first build only: downloads modules, writes go.sum
make               # stripped binary ./band
make test          # go vet + unit tests
make e2e           # end-to-end checks against ./band (about two minutes)
```

`make e2e` runs the built binary with stand-ins for pfctl, the MTA and an
exec command (`e2e/fakes`): bans restored at startup, matching lines, bans
by hand, exec arguments, every API status, two SIGTERMs, a busy API port,
concurrent operation, and log rotation, truncation and new wildcard files.
`make e2e-race` does the same with a race-detector build.

## Try it without installing

Copy `conf/` somewhere, point `logs.conf` at a test file, and run in the
foreground (Ctrl+C to stop):

```
./band -t -c conf      # check configuration only
./band -v -c conf      # run; -v logs every match with its count
```

Note that `band.conf` sets the database to `/var/db/band/band.db`. For a
test run as a normal user, point `database` somewhere writable.

## Install (as root)

```
make install
```

This installs:

- `/usr/local/sbin/band`
- `/usr/local/etc/rc.d/band`
- `/usr/local/etc/newsyslog.conf.d/band.conf`
- the manual pages band(8) and band.conf(5)
- the configuration in `/usr/local/etc/band` (see Configuration files and
  Upgrades below; files you have edited are never overwritten).

Then:

1. Edit `/usr/local/etc/band/band.conf`: set the `user` secret, `to` in
   the `email` block, and add your own address to `ignore`.
2. Check the rules to run in `rules.local` (see below). The shipped file
   enables the sshd and mail authentication-failure rules, postscreen and
   mail rejects, and three nginx rules (binary requests, path traversal,
   excessive 40x); comment out the ones for software you do not run, and
   uncomment others you want.
3. Add the band anchors to pf.conf (below) and reload pf.
4. Enable and start:

```
sysrc band_enable=YES
service band configtest
service band start
tail -f /var/log/band.log
```

`service band start` runs the config check first and refuses to start on
an error. `band -t` also lists which rules are enabled and which are not.

## Packages

To install band on other servers, build a FreeBSD package and serve it
from a pkg(8) repository of your own. No ports tree is needed; the build
host needs Go and pkg.

```
make package                          # packages/FreeBSD:15:amd64/band-0.9.1.pkg
make package GOARCH=arm64             # packages/FreeBSD:15:aarch64/band-0.9.1.pkg
make repo REPO_KEY=/root/band-repo.key
```

The binary is pure Go and static, so one host can build packages for every
architecture. The package's ABI says which FreeBSD it installs on: by
default this host's major version; `PKG_ABI=FreeBSD:14:amd64` builds for
another. `PKG_MAINTAINER` and `PKG_WWW` set those fields in the package.

The package installs the same files as `make install`, plus the
documentation in `/usr/local/share/doc/band`. The configuration works as
with FreeBSD ports:

| File | Install | Upgrade | Removal |
|---|---|---|---|
| `band.conf`, `logs.conf`, `actions.conf`, `rules.local` | copied from `FILE.sample` | not edited: replaced by the new default. Edited: kept, with the new default in `FILE.sample` | removed only if not edited |
| `filters.d/*.conf`, `rules.d/*.conf` | installed | replaced | removed |
| `filters.d/local.conf`, `rules.d/local.conf` (yours) | | kept | kept |

pkg prints what to do next after an install (pf.conf, `band -t`, rc.conf),
and after an upgrade reminds you to restart band (`service band
restart`).

### A repository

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

and install:

```
pkg update
pkg install band
```

From then on, a new version is `make package` and `make repo` on the
build host, then `pkg upgrade band` and `service band restart` on each
server. pkg refuses a catalogue whose signature does not match the key
(`Invalid signature, removing repository`). For an unsigned repository,
leave out `REPO_KEY` and write `signature_type: "none"` without `pubkey`.

A single package can also be installed without a repository:
`pkg add band-0.9.1.pkg`.

On a server where band was installed with `make install`, installing the
package keeps your configuration (the files exist, so nothing is copied
over them). `/usr/local/share/examples/band`, which only `make install`
uses, can then be deleted.

`make test-package` (as root) builds two versions of the package, signs
them into a repository, and installs, upgrades and removes band with pkg
in a scratch directory, checking the table above.

## A FreeBSD port

`make port` writes the port, `security/band`, for submitting to the
FreeBSD ports tree. No port of that name exists yet. The port fetches the
release through the Go module proxy (`USES=go:modules`, `GO_MODULE`), so
band must first be published in a public repository, with its module path
naming it:

1. Create the repository (e.g. `github.com/ACCOUNT/band`), then in this
   tree:

   ```
   sh tools/set-module-path.sh github.com/ACCOUNT/band
   go mod tidy
   make test e2e
   ```

   Commit everything, `go.sum` included, push, and tag the release:
   `git tag v0.9.1 && git push origin v0.9.1`. The tag must match
   `VERSION` in the Makefile.

2. Write the port:

   ```
   make port PORT_MAINTAINER=you@example.com
   ```

   This writes `port/security/band`: the Makefile, `pkg-descr`,
   `pkg-plist` (listing the files of `conf/` as they are now),
   `pkg-message` and the rc script. The maintainer address is the one
   FreeBSD will contact about the port.

3. In a ports tree (`git clone https://git.FreeBSD.org/ports.git
   /usr/ports`), copy it to `/usr/ports/security/band`, add
   `SUBDIR += band` to `/usr/ports/security/Makefile` in alphabetical
   order, and make `distinfo`:

   ```
   cd /usr/ports/security/band
   make makesum
   ```

4. Test it, as the Porter's Handbook asks:

   ```
   pkg install portlint portfmt poudriere
   portlint -AC
   portclippy Makefile
   make stage stage-qa check-plist
   poudriere testport -j JAIL -p PORTSTREE -o security/band
   ```

   then install the package in a test jail and check that `band -t`
   works, `band.conf` is mode 0600, and the manual pages open.

5. Submit it: commit in the ports tree and make a patch,

   ```
   git add security/band security/Makefile
   git commit -m "security/band: New port" -m "band watches log files ..."
   git format-patch -1
   ```

   and attach the patch to a new bug at <https://bugs.freebsd.org>,
   product "Ports & Packages", component "Individual Port(s)", with the
   summary `[NEW PORT] security/band: Ban abusive addresses found in
   logs, with pf`. A committer reviews it; this can take from days to
   months.

For each later release: tag it, run `make port` again, copy it over the
port, run `make makesum`, test, and submit the patch as an update
(`security/band: Update to 0.9.2`).

## Configuration files

```
/usr/local/etc/band/
├── band.conf        global settings
├── logs.conf        log files rules can read
├── actions.conf     what a rule can do: log, email, pf block, exec
├── filters.d/       regex filters, one file per program
│   ├── README       how to write filters
│   ├── sshd.conf  postfix.conf  dovecot.conf  nginx.conf
│   ├── wordpress.conf  magento.conf  roundcube.conf  ispconfig.conf
│   └── freeswitch.conf  mysql.conf
├── rules.d/         rules, one file per program
│   ├── README       how to write rules and bad-users lists
│   ├── sshd.conf  mail.conf  nginx.conf  wordpress.conf
│   └── magento.conf  roundcube.conf  ispconfig.conf  freeswitch.conf  mysql.conf
└── rules.local      the rules band runs, and your settings for them
```

The files in `filters.d/` and `rules.d/` are shipped with band and are
not meant to be edited: upgrades replace them (see Upgrades). Everything
specific to your server goes in `band.conf`, `rules.local`, and your own
`filters.d/local.conf` or `rules.d/local.conf`.

band reads every `*.conf` in `filters.d/` and `rules.d/`, in alphabetical
order; other files there (`README`, `*.sample`, editor backups) are
ignored. A filter or rule name may be defined only once across all the
files; a duplicate stops band from starting and names both files.

### Syntax

Every file uses one syntax, in the style of nginx.conf:

```
# a comment
listen  127.0.0.1 8080;
email {
    to  postmaster@example.com;
}
rule ssh-bad-users {
    log     authlog;
    filter  ssh-bad-user bad-users='honeypot-user';
    rate    2 in 10m;
    action  block-ssh bantime 1h;
}
```

- A directive is a name, its arguments, then `;` or a block `{ ... }`.
- Arguments are bare words (names, numbers, paths, durations like `10m`,
  port ranges like `5060-5061`, addresses), `"strings"` (only `\"` and
  `\\` are escapes; they may span lines) or `'literal strings'` with no
  escapes at all, which is how regular expressions are written.
- `name=value`, with no spaces around `=`, sets a filter variable.
- Durations are `90` (seconds), `90s`, `5m`, `12h` or `7d`.
- A value means what the directive that takes it says, so `no` is a user
  name in a list and a boolean in `kill_states`; nothing needs quoting to
  protect it from the parser.

Every mistake stops band before it does anything, naming the file, the
line and what is allowed there:

```
rules.d/sshd.conf: line 23: rule "ssh-bad-users": unknown directive "limt"; a rule takes log, filter, rate, action and repeat
logs.conf: line 2: missing ";" after "log authlog /var/log/auth.log"
```

Rules that are not enabled are checked exactly like enabled ones.

### Logs

`logs.conf` names the logs rules read. A log has one or more paths, and
each path may contain wildcards (`*`, `?`, `[...]`) in file and directory
names:

```
log authlog      /var/log/auth.log;
log nginx-access /var/log/nginx/*access.log
                 /var/log/ispconfig/httpd/*/*access.log;
```

Every rule that uses `nginx-access` reads all the files these match, with
one rate count across them, so an address that probes several sites is
counted once. A file matched by more than one path is read once.
Wildcards are rescanned every minute, so a new site's log is picked up
without a restart; files that appear after startup are read from the
start. `band -t` shows each rule's paths, and `GET /status/logs` lists
every file (`active`), a missing plain path (`missing`, retried every
minute) and a wildcard with no matches yet (`pending`). A log with
several paths names each row `LOG:PATH`.

To have one rule read other files than its shipped log, give it another
log in `rules.local` (`override RULE { log NAME; }`), where `NAME` is a
log in `logs.conf` with the paths you want.

### Choosing rules

`rules.local` lists every rule. The shipped file enables a few that suit
most mail and web servers, and leaves the rest commented out:

```
# ── sshd (rules.d/sshd.conf) ──
#enable ssh-bad-users;
enable ssh-auth-failures;
# ── nginx (rules.d/nginx.conf) ──
enable web-binary-requests;
#enable web-scanners;
...
```

Only the rules enabled there run, and only their logs are watched, so the
files for software you do not run can stay. A name that is not defined
stops band from starting, so a typo cannot quietly switch a rule off.
Rules an upgrade adds start out switched off; `band -t` lists them. When
you switch a rule off, its bans are lifted at the next start.

### Changing a rule's settings

Override them in `rules.local` rather than editing `rules.d/`. Under each
rule's `enable` line, `rules.local` holds an override block, commented
out, with the rule's settings as shipped, so you do not have to look
them up:

```
#enable ssh-bad-users;
#override ssh-bad-users {
#    log    authlog;
#    var    bad-users 'honeypot-user';
#    rate   2 in 10m;
#    action block-ssh bantime 1h;
#    action log;
#}
```

To change a setting, remove the `#` from the `override` line, from the
lines you change, and from the closing `}`:

```
enable ssh-bad-users;
override ssh-bad-users {
#    log    authlog;
#    var    bad-users 'honeypot-user';
#    rate   2 in 10m;
    action block-ssh bantime 24h;
    action log;
}
```

Only what you list changes; lines left commented keep the shipped value,
so an upgrade that improves the rule still reaches them:

| Directive | Effect |
|---|---|
| `var NAME 'VALUE';` | sets the variable on every filter in the rule that takes it (for `mail-bad-users`, both the Postfix and the Dovecot filters) |
| `rate N in DURATION;` | replaces the rule's limit and window |
| `action NAME [bantime D];` | the action lines replace the rule's whole action list, so uncomment every action you want to keep |
| `log NAME;` | reads a different entry from `logs.conf` |
| `repeat [factor N] [lookback D] [max D];` | sets those parts of repeat-offender handling; one left out keeps the rule's value. Rules without a `repeat` line use `repeat` in `band.conf` |

The blocks are generated from `rules.d/` (`BAND_UPDATE_SAMPLES=1 go test
./config` rewrites them), and a test fails if they fall out of step.

An override does not enable a rule; enable it as well. Overriding a rule
that does not exist, or a variable none of its filters takes, stops band
from starting, and the usual mistakes are explained in `rules.local`'s
own terms: `limit 3;` in an override is answered with
`write rate 3 in DURATION;`.

`band -t` prints every enabled rule as it will run, in the rules syntax
(so it can be pasted into a rules file), with a comment on every line
whose values came from `rules.local` or `band.conf`:

```
rule mail-bad-users {                                                              # rules.d/mail.conf
    log     maillog;                                                               # /var/log/maillog
    filter  smtp-sasl-bad-user bad-users='root|admin\d*|info|sales|support';       # rules.local
    ...
    rate    3 in 1m;                                                               # rules.local
    repeat  factor 2 lookback 30d max 15d;                                         # band.conf
    action  block-mail bantime 48h;                                                # rules.local
    action  email-alert;                                                           # rules.local
}
```

### Your own filters and rules

These go in `filters.d/local.conf` and `rules.d/local.conf`, which band
does not ship. Enable your rules in `rules.local` like any other.

### Upgrades

`make install` also puts a copy of every shipped config file in
`/usr/local/share/examples/band`. That copy is what was installed last
time, so on the next install each file in `/usr/local/etc/band` is:

| Installed file | What happens |
|---|---|
| missing | installed |
| the same as the copy in `share/examples/band` (you never edited it) | replaced with the new version |
| different from that copy (you edited it) | kept |

So an upgrade brings new and fixed filters and rules without touching any
file you have changed.

`filters.d/` and `rules.d/` hold only band's files, with no `.sample`
copies. If you have edited one of them and a new version ships, the
install keeps your file, puts the new version beside it as `FILE.sample`
and says so. A file you edited stops receiving updates, which is why
settings belong in `rules.local`: compare the two
(`diff -u rules.d/mail.conf rules.d/mail.conf.sample`), move your changes
into an override, and copy the `.sample` over the file. The next install
then removes the `.sample`.

`band.conf`, `logs.conf`, `actions.conf` and `rules.local` are yours to
edit. As with FreeBSD ports, each keeps a `.sample` of the current shipped
version beside it, so you can see what changed with
`diff -u logs.conf logs.conf.sample`.

### Moving from YAML (0.7.x)

band 0.8.0 replaces the YAML configuration with the syntax above; band
will not start with YAML files. The settings map one to one:

| YAML (0.7.x) | 0.8.0 |
|---|---|
| `server: {ip: 127.0.0.1, port: 8080}` | `listen 127.0.0.1 8080;` |
| `database: {path: ..., retention: 30d}` | `database ...;` and `retention 30d;` |
| `mta: {path: ...}` | `mta ...;` |
| `email: defaults: {to: ...}` | `email { to ...; }` |
| `pf: {pfctl: ..., defaults: {bantime: 1h}}` | `pf { pfctl ...; bantime 1h; }` |
| `bans: ignore: [...]` | `ignore ...;` |
| `bans: repeat: {factor: 2, ...}` | `repeat factor 2 ...;` |
| `peers:` / `users:` lists | `peer NAME { ... }` blocks (see Peers) / `user NAME secret S;` lines |
| `actions: block-ssh: {type: pf, ports: [22]}` | `pf block-ssh ports 22;` |
| `kill_states: false` | `kill_states no` |
| `logs: authlog: {path: ...}` | `log authlog ...;` |
| `enabled: [- rule]` | `enable rule;` |
| `override: rule: {rate: {limit: 3}}` | `override rule { rate 3 in WINDOW; }` (a rate gives both) |

The single-file `filters.conf` and `rules.conf` layout from before 0.5.0
and the `log-only` action name are no longer read.

The shipped `filters.d/` and `rules.d/` files are replaced by
`make install` as usual. Your own `band.conf`, `logs.conf`, `actions.conf`
and `rules.local` are kept, so rewrite them from the `.sample` files
beside them, then check with `band -t`. The database carries over
unchanged.

## MySQL and MariaDB

The `mysql-auth-failures` rule bans an address after 5 failed logins in
10 minutes, on port 3306 (`block-mysql`). It is shipped switched off,
because the database has to be set up to log what it needs. In
`/usr/local/etc/mysql/my.cnf`, under `[mysqld]`:

```
log_error_verbosity = 3     # MySQL 8.0 / 8.4: access denied is logged only at 3
#log_warnings       = 2     # MariaDB: 2 is the default, and logs access denied
skip_name_resolve   = ON    # log client addresses, not host names
log_error           = /var/log/mysql/mysqld.err
```

```
install -d -o mysql -g mysql -m 0750 /var/log/mysql
service mysql-server restart
```

Then `enable mysql-auth-failures;` in `rules.local`. The `mysql` log in
`logs.conf` reads both `/var/log/mysql/mysqld.err` and the default,
`/var/db/mysql/HOSTNAME.err`, so it works with or without `log_error`.

Things to know:

- `skip_name_resolve` makes accounts granted to a host name
  (`'app'@'web1.example.com'`) stop matching; grant them to addresses.
  Without it, the log names clients by host name, and band cannot ban a
  name. Lines from `localhost` (the local socket) are never matched.
- Only a client from an address that some account allows, including
  `'%'`, gets as far as the password check, and only those failures are
  logged. Every other address gets `ERROR 1130 (HY000): Host ... is not
  allowed to connect`, which neither server logs at any level. Those
  clients cannot log in, whatever they try, but band cannot see them
  either. To stop them, limit port 3306 in pf to the hosts that need it,
  or bind the server to 127.0.0.1 if nothing remote uses it.
- To check that failures are logged, create an account for your own
  address, fail its password once, and drop it:

  ```
  mysql -e "CREATE USER 'bandtest'@'192.0.2.50' IDENTIFIED BY 'a-long-unused-password';"
  mysql -h db.example.com -u bandtest -pwrong        # from 192.0.2.50: ERROR 1045
  mysql -e "DROP USER 'bandtest'@'192.0.2.50';"
  ```

  The error log should show `Access denied for user
  'bandtest'@'192.0.2.50' (using password: YES)`.
- `log_error_verbosity = 3` also logs aborted connections and other
  notes, so the log grows faster. To rotate it with newsyslog, add
  `/usr/local/etc/newsyslog.conf.d/mysql.conf`. MySQL reopens its error
  log on SIGUSR1 (30):

  ```
  /var/log/mysql/mysqld.err  mysql:mysql  640  7  1000  *  JC  /var/db/mysql/HOSTNAME.pid  30
  ```

  MariaDB reopens it on `FLUSH ERROR LOGS`, so let newsyslog run a
  command instead (flag `R`):

  ```
  /var/log/mysql/mysqld.err  mysql:mysql  640  7  1000  *  JCR  /usr/local/libexec/mariadb-flush-error-log
  ```

  where `/usr/local/libexec/mariadb-flush-error-log` (mode 0755) is:

  ```
  #!/bin/sh
  exec /usr/local/bin/mariadb-admin flush-error-log
  ```

  band follows the rotation by itself either way.

## pf setup

band blocks addresses with `pf` actions defined in `actions.conf`:

```
pf block-mail ports 25 465 587 110 143 993 995 proto tcp;   # no ports: block everything
```

Each pf action gets its own anchor, `band/<action>`, holding a table named
`banned` and one block rule that band generates from the action, e.g.

```
table <banned> persist
block drop in quick proto tcp from <banned> to any port { 25, 465, 587, 110, 143, 993, 995 }
```

`/etc/pf.conf` needs two lines, in this order, at the start of the filter
rules (after any `nat` and `rdr` lines, before your own `block` and
`pass` rules). They never need changing when you add or edit actions:

```
anchor "band-api"
anchor "band/*"
```

`band-api` controls who reaches band's own API (see Listening on a public
address). For each listener not on loopback, band loads a table of the
addresses allowed to connect (loopback, the peers' addresses and the
listener's `allow` list), passes them to the listener's port, and blocks
everyone else from it:

```
table <allow_1> const { 127.0.0.0/8 ::1 198.51.100.0/24 192.0.2.10 2001:db8::10 }
pass in quick proto tcp from <allow_1> to 203.0.113.5 port 8443
block drop in quick proto tcp from any to 203.0.113.5 port 8443
```

Because `band-api` comes first, a peer that a rule has banned in
`band/*` still reaches the API, and nobody else reaches the port at all,
so you do not need your own pass rule for it. With every listener on
loopback, `band-api` stays empty. band clears it when it stops.

Reload with `pfctl -f /etc/pf.conf`. band warns in its log at startup if
pf is disabled, `anchor "band/*"` is missing, or (with a listener off
loopback) `anchor "band-api"` is missing or comes after `anchor "band/*"`.

Inspecting:

```
pfctl -a band -s Anchors                    # band's anchors
pfctl -a band/block-mail -s rules           # the generated rule
pfctl -a band/block-mail -t banned -T show  # addresses currently blocked
```

Port lists accept single ports and `low-high` ranges:
`ports 80 443 8000-8100`.

### pf defaults

The `pf` block in `band.conf` sets values for pf actions and rules that
leave them out. Anything set on the action or rule wins.

```
pf {
    proto       tcp;    # for actions with ports but no proto (default tcp)
    kill_states yes;    # the default; no keeps a banned IP's open connections
    bantime     1h;     # unset: every rule must give pf actions a bantime
}
```

`proto` never narrows an action without ports; those block every protocol
unless the action sets `proto` itself.

### Existing connections

When an IP is banned, `kill_states` decides whether its existing
connections are dropped, both at the moment of the ban and when band
restores the ban at startup (pf's state table outlives band).

pf passes a packet that belongs to an existing connection (a "state")
before it checks any rule, so a ban only stops new connections unless the
old ones are dropped. A UDP state lasts as long as packets keep arriving,
so a scanner sending from one source port gets through a UDP block
indefinitely; and one TCP connection can carry many login attempts
(sshd, SMTP AUTH and IMAP all allow several).

The default is therefore **yes** for every action. pf can only drop all of
an address's connections, not those on particular ports, so a mail ban
also cuts the address's web connections; for an address being banned, that
is rarely a loss. Set `kill_states no` on an action, or in the `pf` block
of `band.conf`, to keep connections open.

To see whether a banned address is getting through on a state:

```
pfctl -ss | grep 192.0.2.1
pfctl -k 192.0.2.1          # drop its states by hand
```

## How bans are tracked

band's database is the source of truth for bans; the pf tables are only a
copy of it.

- When a rule fires, band adds the IP to the pf action's table and stores
  the ban and its expiry time. Every pf action in a rule needs a `bantime`.
- Every minute, expired bans are removed from the tables.
- Each ban is stored per rule, IP and action, so when a rule bans through
  two actions with different bantimes, each block ends on its own time.
- If two rules ban the same IP through the same action, the IP stays in the
  table until both bans have expired.
- **When band stops**, it clears all of its anchors (rules and tables).
  The bans stay in the database.
- **When band starts**, it reloads every anchor from `actions.conf`, clears
  anchors for actions you have removed, drops bans that expired while it
  was stopped, and re-adds every active ban, before it reads any log.

So after a reboot, a `pfctl -F all`, or a crash, restarting band rebuilds
the anchors. While band is stopped, nothing is blocked.

Do not add addresses to band's tables by hand; they are removed the next
time band starts or stops. Use your own pf table for permanent blocks.

`exec` actions follow the same lifecycle with their `cmd`, `unban` and
optional `flush` commands.

## Ignore list and repeat offenders

Both are set in `band.conf`:

```
ignore 203.0.113.10;          # admin workstation
ignore 198.51.100.0/24;       # office network
repeat factor 2 lookback 30d max 15d;
```

- **ignore**: band never bans these addresses or networks, and does not
  even count their matches. Loopback is always ignored. Peers are not:
  rules can ban a peer like any other address, while pf (`band-api`)
  still lets it reach the API. Add a peer to `ignore` too if it must
  never be banned. A ban made by hand for an ignored address is refused, and
  a stored ban for an address you add to the list is dropped at the next
  start.
- **repeat**: each earlier ban of the same IP within `lookback`, under any
  rule or by hand, multiplies the bantime by `factor`, up to `max`. With
  factor 2, a rule with a 1h bantime bans for 1h, 2h, 4h, 8h... A rule
  whose own bantime is longer than `max` keeps it. `factor 1` turns this
  off.

A rule can change `repeat` for its own bans; anything it leaves out comes
from `band.conf`. The shipped authentication-failure rules turn it off,
since a few mistyped passwords are not worth longer and longer bans:

```
rule ssh-auth-failures {
    ...
    repeat  factor 1;
}
```

`band -t` shows each rule's repeat setting. Bans under such a rule still
count as earlier bans for the other rules.

## Banning by hand

These commands talk to the running daemon through its API, using the
address and first user in `band.conf` (run them as root, which can read
it):

```
band bans                          # list active bans
band bans 192.0.2.                 # only addresses containing 192.0.2.
band ban 192.0.2.1 block-all 7d    # ban with a pf or exec action
band ban 192.0.2.1 block-ssh       # bantime from pf { bantime } in band.conf
band unban 192.0.2.1               # lift every ban of the address
band peers                         # the peers, and how sending to them goes
```

The commands use the first `listen` line without `tls`. When every
listener has `tls`, they use the first one and check that it presents
exactly the certificate in the `tls` block (they connect to the address,
which the certificate does not name).

Manual bans are recorded under the rule name `manual`, survive restarts
like any other ban, and count as earlier bans for repeat offenders.
`band unban` removes every ban of the address, whichever rule or peer made
it, and clears its ban history, so its next ban starts at the normal
bantime. With peers, `band bans` adds a FROM column saying which bans came
from a peer's report.

## REST API

`/health` is open. Everything else needs HTTP Basic auth with a user from
`band.conf`, except `/peer/reports`, which takes a peer's secret (see
Peers).

```
curl http://127.0.0.1:18080/health
curl -u admin:SECRET http://127.0.0.1:18080/status/logs
curl -u admin:SECRET 'http://127.0.0.1:18080/status/violations?limit=20'
curl -u admin:SECRET http://127.0.0.1:18080/status/peers
curl -u admin:SECRET http://127.0.0.1:18080/version

curl -u admin:SECRET http://127.0.0.1:18080/bans
curl -u admin:SECRET -X POST http://127.0.0.1:18080/bans \
     -d '{"ip": "192.0.2.1", "action": "block-all", "bantime": "7d"}'
curl -u admin:SECRET -X DELETE http://127.0.0.1:18080/bans/192.0.2.1
```

### Listening on a public address

`listen` may be given more than once. Every listener takes connections
only from loopback, the peers' addresses and its own `allow` list. pf
enforces this through the `band-api` anchor (see pf setup), passing those
addresses first, even when band has banned them, and blocking everyone
else from the port. band also closes any other connection itself as soon
as it arrives, before TLS or HTTP, and logs it (`server: refused 192.0.2.1 on 203.0.113.5:8443: not loopback, a
peer or in allow`). So a listener without `allow` serves this host and
the peers only, and `allow` adds, say, an admin network.

A plain listener sends passwords unencrypted, so keep it on 127.0.0.1
(band warns about one that is not); add a listener with `tls` for
anything that crosses a network:

```
listen 127.0.0.1 18080;
listen 203.0.113.5 8443 tls allow 198.51.100.0/24;
tls {
    cert /usr/local/etc/band/tls/fullchain.pem;
    key  /usr/local/etc/band/tls/privkey.pem;
}
```

- `tls` serves HTTPS (TLS 1.2 or later) with the certificate in the
  `tls` block: `cert` is the certificate followed by any intermediates,
  `key` its private key. band loads them again within a minute of a
  change, so acme.sh or certbot can renew them without a restart. For a
  self-signed certificate:

  ```
  mkdir -p /usr/local/etc/band/tls
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
      -nodes -days 3650 -subj /CN=mx1.example.com \
      -addext subjectAltName=DNS:mx1.example.com \
      -keyout /usr/local/etc/band/tls/privkey.pem \
      -out /usr/local/etc/band/tls/fullchain.pem
  chmod 0600 /usr/local/etc/band/tls/privkey.pem
  ```

- `allow` (optional) lists the addresses and networks, besides loopback
  and the peers, that may connect.
- An address that fails to log in 10 times in 10 minutes, with a user's
  password or a peer's secret, is refused for 10 minutes. Each failure is
  logged (`server: failed login for user "x" from 192.0.2.1`).
- pf opens the port to exactly those addresses through `band-api`; no
  pass rule of your own is needed.

`band -t` checks that the certificate and key load and belong together.

`/status/logs` shows each watched file as `active`, `missing` (single file
not found; retried every minute) or `pending` (wildcard with no matches yet).

## Peers

band servers can share bans. When a server bans an address, by a rule or
by hand, or an admin lifts a ban by hand, it reports it to each peer. The
peer decides with its own configuration:

| Report | What the peer does |
|---|---|
| a rule's ban | if the same rule is enabled there, bans at once with that server's own pf and exec actions, bantimes and repeat settings; otherwise ignores it |
| a manual ban | bans with the action and bantime in its `manual` line for the sender; without one, ignores it |
| an unban | lifts the bans it made from that sender's reports; its own bans stay |

A peer never acts on an address on its own ignore list, never bans an
address again that is already banned under the same rule, and never
passes a report on, so servers that should all share bans must all list
each other. Email, log and exec-without-bantime actions are not run for
reports, as they act on log lines.

Each server lists the other in `band.conf`, with the same secret:

```
# on mx1                                  # on mx2
peer mx2 {                                peer mx1 {
    url     https://mx2.example.com:8443;     url     https://mx1.example.com:8443;
    secret  "SAME-LONG-SECRET";               secret  "SAME-LONG-SECRET";
    address 192.0.2.20;                       address 192.0.2.10;
    manual  block-all bantime 1d;             manual  block-all bantime 1d;
}                                         }
```

| Setting | Meaning |
|---|---|
| `url` | the peer's API: a `listen ... tls` line on the peer. Plain `http://` works but sends the secret unencrypted (band warns) |
| `secret` | used both ways. It also names the caller, so every peer needs its own; make one with `openssl rand -base64 32` |
| `address` | the peer's own addresses: single addresses or networks, IPv4 or IPv6 (`192.0.2.10 192.0.2.0/28 2001:db8:10::/64`). Always admitted by every listener and passed by pf, even while banned; its secret is only accepted from them. Not on the ignore list, so rules can ban them elsewhere; add them to `ignore` if they must never be banned. A `url` with an IP address adds it. Required unless `receive no` |
| `ca` | a PEM file with the peer's self-signed certificate, or the CA that signed it; without it, the system's trusted CAs are used |
| `manual` | how to act on the peer's manual bans: a pf or exec action and a bantime (or `pf { bantime }`) |
| `send`, `receive` | `yes` (default) or `no`: send reports to the peer; act on its reports |

Reports wait in the database until the peer accepts them, so a peer that
is down, or a restart here, loses nothing; band retries after 10 seconds,
then less often, up to every 5 minutes. Reports more than a day old are
dropped unsent. `band peers` shows each peer and how sending to it is
going:

```
PEER  SEND  RECEIVE  QUEUED  LAST SENT            LAST RECEIVED        RECEIVED
mx2   yes   yes      0       2026-11-06 14:02:11  2026-11-06 13:58:40  12
```

Each report is logged on both sides, with what the receiver did:

```
server: peer mx1: ban 203.0.113.9 (rule ssh-bad-users): banned via block-ssh for 1h
server: peer mx1: ban 203.0.113.7 (rule ssh-auth-failures): ignored: rule ssh-auth-failures is not enabled here
```

A ban made from a peer's report is stored with the peer's name: `band
bans` shows it, and it is dropped at startup if the peer, or its
`manual` setting, is taken out of `band.conf`.

The wire format, for scripts: `POST /peer/reports` with
`Authorization: Bearer SECRET` and

```
{"from": "mx1.example.com", "reports": [
  {"type": "ban", "ip": "203.0.113.9", "rule": "ssh-bad-users", "action": "block-ssh", "bantime": "1h", "time": "2026-11-06T14:02:11Z"},
  {"type": "ban", "ip": "203.0.113.8", "rule": "manual", "time": "..."},
  {"type": "unban", "ip": "203.0.113.9", "time": "..."}]}
```

answered with one result per report: `{"results": ["banned via block-ssh
for 1h", ...]}`. At most 200 reports at a time.

## Email defaults

The `email` block in `band.conf` supplies `to`, `from`, `subject` and
`body` to email actions that leave them out; anything set on the action
wins. `subject` and `body` also have built-in defaults, so the simplest
email action is:

```
email email-alert;
```

and one that only changes the recipient:

```
email email-noc to noc@example.com;
```

## Configuration notes

- Write every regex in `'single quotes'`: nothing inside them is an
  escape. A regex that contains a single quote goes in `"double quotes"`,
  where only `\"` and `\\` are escapes.
- Regexes use Go's RE2 syntax, which guarantees linear-time matching. A
  badly written filter cannot hang band on hostile log input.
- Blocking logins: `smtp-sasl-bad-user` matches whole logins (usernames
  or full email addresses) and `smtp-sasl-bad-domain` matches every
  address at a domain. `rules.d/README` has a table of example entries
  showing what each one blocks; `make test` checks every example.
- Misspelled directives and keywords are errors (`action block-ssh bantme 1h;`
  fails at startup, naming the line).
- A rule's limit counts matches from one IP within the window. When the
  rule fires the count restarts, so a rule without a ban fires once per
  `limit` matches rather than on every later match.
- While an IP is banned under a rule, further matches are written to
  band's log and not counted.
- Violation history older than `retention` (default 30d) is deleted
  hourly.

## Logs

band logs to `/var/log/band.log` (set `band_logfile` in rc.conf to change).
newsyslog rotates it and signals daemon(8), which reopens the file.

## Running as root

band runs as root by default because it reads `/var/log/maillog` and
`/var/log/auth.log` and runs
`pfctl`. That is the simplest setup for a first deployment.
