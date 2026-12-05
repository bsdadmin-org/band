# Changes in 0.9.3

- **A ban now stops a banned address that this host keeps answering.**
  pf passes the packets of an open connection before it checks any rule.
  If a service answered a banned address after the ban (FreeSWITCH
  answers every INVITE it has already received), `pass out ... keep
  state` opened a new connection from this host to the address, and the
  address's packets came in as replies on it, past the ban. A SIP scanner
  sending from one port every fraction of a second kept such a
  connection open for good. Two changes close this:
  - Each pf action's anchor has a second rule that blocks what this host
    sends a banned address from the action's ports (an action without
    ports: everything this host sends it), so such an answer is dropped
    and opens no connection. A ban with an action without ports also
    stops this host from opening connections to the address.
  - `kill_states` drops the address's connections in both directions.
    band lists pf's states and kills each match by its id. It used
    `pfctl -k ADDRESS`, which on FreeBSD 15.1 does not drop a connection
    this host opened to the address, nor does `pfctl -k 0.0.0.0/0 -k
    ADDRESS`. At startup the states are listed once for all restored
    bans, and the log gives the number of connections dropped.
- **pf.conf must not limit `anchor "band/*"` to `in`**, or pf never checks
  the new rule. Write `anchor "band/*"`, or `anchor "band/*" on vtnet0`.
  band warns at startup if the line is limited to `in` or `out`.
  Anchors now have twice as many rules, and the startup log lists both
  directions.

# Changes in 0.9.2

- **The package's origin is security/band**, the same as the FreeBSD
  port (it was sysutils/band), and its only category is security.
- **README.md is written for people installing band for the first
  time.** The setup steps come first (Install, Getting started, pf setup,
  Choosing rules), with links to the sections they refer to, and the
  details follow. Its examples match the sample files, "Your own filters
  and rules" shows a complete example, and "pf setup" only says what
  `/etc/pf.conf` needs.
- **DEVELOPING.md** holds what is for working on band itself: the source
  layout, building and testing, packages and repositories, the FreeBSD
  port and releasing.
- **The examples use port 18443 for HTTPS** (it was 8443), beside 18080
  for the local API, in band.conf, band.conf(5) and README.md.
- band's message for a configuration file in the old YAML format no
  longer points to README.md.

# Changes in 0.9.1

- **The module path is github.com/bsdadmin-org/band**, the repository's
  new home (it was github.com/dsamms/band). Programs that import band's
  packages must use the new path.
- **Examples and test data use documentation addresses only.** Sample log
  lines in `config/sample_test.go` and `config/load_test.go`, and the
  example lines in the comments of `filters.d/nginx.conf` and
  `filters.d/freeswitch.conf`, had real addresses; they now use
  192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32. No
  filter or rule changes.
- **The port's Makefile is in the order portclippy expects.**
  `tools/mkport.sh` writes `PORTDOCS` before `OPTIONS_DEFINE`.
- **CLAUDE.md** records the project's conventions and design decisions,
  for working on band with Claude Code; README.md lists it.

# Changes in 0.9.0

- **rules.local shows every rule's settings.** Under each `enable` line is
  an override block, commented out, with the rule's shipped log,
  variables, rate, actions and repeat. Uncomment the `override` line, the
  lines you change and the closing `}`. The blocks are generated from
  `rules.d/` (`BAND_UPDATE_SAMPLES=1 go test ./config`), and a test fails
  when they fall out of step; another checks that uncommenting them all
  leaves every rule exactly as shipped. The example at the end of the file
  is gone.
- **A public API over HTTPS.** `listen` may be given more than once and
  takes `tls` (serve HTTPS with the certificate in the new `tls { cert;
  key; }` block) and `allow ADDRESS-OR-NETWORK ...`. Every listener takes
  connections only from loopback, the peers' addresses and its allow
  list; any other is closed on arrival, before TLS or HTTP, and logged.
  Without allow, a listener serves this host and the peers only. The certificate is loaded again within a minute of a renewal,
  without a restart; `band -t` checks it loads and matches its key. A
  plain listener off loopback is warned about. An address that fails to
  log in 10 times in 10 minutes is refused for 10 minutes.
- **Peers share bans.** A ban by a rule or by hand, and an unban by hand,
  is reported to every peer. Each peer acts with its own configuration: a
  rule's ban is applied at once if the same rule is enabled there, with
  that server's actions, bantimes and repeat settings; a manual ban uses
  the action and bantime of the new `manual` line in the sender's peer
  block, or is ignored; an unban lifts only the bans made from that
  peer's reports. Reports are not passed on. They wait in the database
  until the peer accepts them (retrying from 10 seconds to every 5
  minutes, for up to a day), so nothing is lost while a peer is down.
  New endpoints: `POST /peer/reports` (peer secret as a Bearer token) and
  `GET /status/peers`; new command `band peers`.
- **Each peer has its own secret**, written as a block:
  `peer mx2 { url https://mx2.example.com:8443; secret "..."; address
  192.0.2.10; ca /path/mx2.pem; manual block-all bantime 1d; send yes;
  receive yes; }`. The secret names the calling peer, so two peers may not
  share one. The 0.8 form `peer IP secret S;` stops band with a message
  showing the new one. A peer's addresses, single addresses or networks
  in IPv4 or IPv6 (`address 192.0.2.0/28 2001:db8:10::/64;`), and a url's
  IP address, may always connect to every listener and are the only ones
  its secret is accepted from; a peer with receive yes must have one.
- **Peers are no longer on the ignore list**: rules can ban a peer like
  any other address (add it to `ignore` if it must never be). pf keeps
  its access to the API instead: band loads a new anchor, `band-api`,
  that passes loopback, the peers and each listener's `allow` list to the
  ports of listeners off loopback, and blocks everyone else from them.
  pf.conf needs `anchor "band-api"` before `anchor "band/*"`, so a banned
  peer still gets through; band warns at startup when it is missing or
  out of order. band clears `band-api` when it stops.
- Bans record the peer whose report made them: `GET /bans` has a `peer`
  field, and `band bans` a FROM column when any ban came from a peer. A
  ban from a peer that is taken out of band.conf, or switched to
  `receive no`, is dropped at the next start. The database gains this
  column, and an outbox table, by itself on first start.
- The client commands use the first listener without `tls`; on a band
  with only `tls` listeners they check that the server presents exactly
  the configured certificate.
- **Manual pages**: band(8), the program, its commands and pf setup, and
  band.conf(5), every configuration file. `make install` and the package
  install them; `make test` checks them with mandoc when it is there.
- **A FreeBSD port.** band is under the BSD 2-Clause license (LICENSE).
  `make port` writes `security/band` for the ports tree, fetching the
  release through the Go module proxy; `tools/set-module-path.sh` gives
  the module its public path first. README.md ("A FreeBSD port") goes
  through publishing, testing with poudriere and submitting.
- band warns at startup when band.conf, which holds secrets, can be read
  by anyone but root.
- **MySQL and MariaDB.** A new rule, `mysql-auth-failures` (shipped
  switched off), bans an address after 5 failed logins in 10 minutes
  with a new pf action, `block-mysql` (port 3306). Its filter reads both
  MySQL 8 and MariaDB "Access denied for user" lines, takes the address
  from the end of the line so a user name cannot fake it, records the
  user name tried, and passes over `localhost` and host-name lines
  quietly. `logs.conf` gains `log mysql /var/log/mysql/mysqld.err
  /var/db/mysql/*.err;`. README.md ("MySQL and MariaDB") and
  rules.d/mysql.conf give the my.cnf settings it needs
  (`log_error_verbosity = 3` for MySQL, `skip_name_resolve`), explain
  why ERROR 1130 is never logged, and show log rotation for both.
- A rule that is not enabled may now read a log, or use an action, that
  your logs.conf or actions.conf does not define: band notes it at start
  and runs, instead of refusing to. Upgrades add rules (mysql-auth-failures
  here) whose log and action arrive only in the `.sample` files when you
  have edited your own. Enabling such a rule, or naming a missing log or
  action in rules.local, is still an error.
- **New shipped defaults.** `rules.local` enables ssh-auth-failures,
  mail-auth-failures, mail-postscreen, mail-rejects, web-binary-requests,
  web-path-traversal and web-excessive-40x; the other rules stay
  commented out. band.conf listens on 127.0.0.1 port 18080 (ISPConfig's
  panel is on 8080), repeat offenders top out at `max 15d`, and the user
  secret placeholder is `CHANGEME`, warned about in any case.
- `smtp-sasl-failure` captures `{username}`, the login tried, when Postfix
  logs `sasl_username=` (e.g. `SASL LOGIN authentication failed: (reason
  unavailable), sasl_username=test002`), for band's log and email alerts.
  The address is captured as before, with or without it.
- **A log can have several paths**, each of which may be a wildcard:
  `log nginx-access /var/log/nginx/*access.log
  /var/log/ispconfig/httpd/*/*access.log;`. The rules using the log read
  every file they match, with one rate count; a file two paths match is
  read once. With several paths, `GET /status/logs` names each row
  `LOG:PATH`; with one, nothing changes.
- **FreeBSD packages.** `make package` builds `band-VERSION.pkg` with
  pkg-create(8), no ports tree needed, for this host's architecture or
  another (`GOARCH=arm64`) and FreeBSD version (`PKG_ABI=...`).
  `make repo` turns them into a pkg(8) repository, signed with
  `REPO_KEY`, so servers install and upgrade band with `pkg install` and
  `pkg upgrade`. Configuration files are handled like ports' `@sample`: an
  upgrade replaces the ones you have not edited and keeps the ones you
  have. `make test-package` checks install, upgrade, a signed repository
  and removal with pkg itself.
- `make e2e` covers two band servers sharing bans over HTTPS, a peer that
  is down and comes back, the peer endpoint's checks, the TLS listener,
  `allow` (from this host's own non-loopback address), the CLI over HTTPS and the failed-login brake. The concurrency
  check now waits for pf and the database to agree, rather than for the
  violation count to settle, which could look a moment too early on a
  slow (race-detector) build.

# Changes in 0.8.0

- **A new configuration syntax replaces YAML.** Every file is written in one
  directive syntax in the style of nginx.conf: `name arguments;` or
  `name arguments { ... }`, with `#` comments. Values are bare words,
  `"strings"` or `'literal strings'` (no escapes, for regexes), and filter
  variables are `name='value'`. Nothing is quoted to protect it from the
  parser, indentation does not matter, and `no` is never turned into false.

      listen 127.0.0.1 8080;
      pf block-ssh ports 22;
      rule ssh-bad-users {
          log     authlog;
          filter  ssh-bad-user bad-users='honeypot-user';
          rate    2 in 10m;
          action  block-ssh bantime 1h;
      }

  band will not start with YAML files, and says so, naming the file. See
  "Moving from YAML" in README.md for how each setting maps; `make install`
  replaces unedited files and names every edited file that is still YAML.
- **band.conf** uses `listen`, `database`, `retention`, `mta`, an `email`
  block, a `pf` block, `ignore`, `repeat`, and one `peer` or `user` line
  each. `email.defaults` and `pf.defaults` are now the `email` and `pf`
  blocks; `kill_states` is `yes` or `no`.
- **actions.conf**: the action's type is the first word of its line
  (`pf`, `email`, `exec`, `log`), so a setting that belongs to another type
  is an unknown keyword.
- **rules.local**: `enable RULE;` lines, and `override RULE { ... }` blocks
  taking `var`, `rate`, `action`, `log` and `repeat`. `var` sets a variable
  on every filter in the rule that takes it, which replaces the YAML anchors
  mail-bad-users used. An override's `rate N in DURATION` sets both the
  limit and the window.
- **Errors name the file, the line and what is allowed there**, in the
  configuration's own terms, including a missing `;` and an unclosed block:

      rules.d/sshd.conf: line 23: rule "ssh-bad-users": unknown directive "limt"; a rule takes log, filter, rate, action and repeat

  The usual mistakes in an override are explained: `limit 3;` is answered
  with `write rate 3 in DURATION;`.
- **band -t prints each enabled rule in the rules syntax**, so it can be
  pasted into a rules file, with a comment on every line whose values came
  from rules.local or band.conf, including a bantime taken from the pf block.
- A filter's `vars` must list exactly the `{placeholders}` its pattern uses,
  and variables are put into a pattern in a single pass.
- No longer read: the single-file `filters.conf` and `rules.conf` layout
  from before 0.5.0, and the `log-only` action name.
- `band bans` shows REMAINING as 23h59m rather than 23h59m0s, and
  `DELETE /bans/{ip}` accepts a percent-encoded IPv6 address.
- **End-to-end checks**: `make e2e` runs the built binary against stand-ins
  for pfctl, the MTA and an exec command, covering bans restored at
  startup, matching lines, bans by hand, exec arguments, every API status,
  two SIGTERMs, a busy API port, concurrent operation, and log rotation.
  `make e2e-race` runs them against a race-detector build.
- The YAML library is no longer a dependency.
- **Fix (FreeBSD):** a log file truncated in place and then written to again
  was not always read from the start. kqueue reports truncation as an
  attribute change rather than a write, which band ignored; when the new
  content reached the old size before the next write event, the new lines
  were skipped. band now checks for truncation on attribute changes too.

# Changes in 0.7.0

- **The log-only action is now called log.** Every shipped rule uses the
  new name. band always has a "log" action, even if actions.conf does not
  define it, so an edited actions.conf that the upgrade keeps still works.
  A rule in rules.local that still names log-only gets a startup error
  saying it is now called log; run `band -t` after upgrading, before
  restarting.
- **A rule can set its own repeat.** `repeat: {factor, lookback, max}` in a
  rule (or in its override in rules.local) changes bans.repeat from
  band.conf for that rule's bans; anything left out comes from band.conf.
  `band -t` shows each rule's setting. ssh-auth-failures,
  mail-auth-failures and sip-auth-failures ship with `factor: 1`, so a few
  mistyped passwords never earn longer and longer bans.
- **More cautious shipped rules.** The bad-users lists no longer contain
  names that may be real accounts (admin, info, sales, test ...): they hold
  only a placeholder, `honeypot-user`, and the bad-domains list
  `example.com`. Put your own lists in rules.local overrides. Limits are
  lower and bantimes shorter:

  | Rule | Limit | Bantime |
  |---|---|---|
  | ssh-bad-users | 2 in 10m | 1h |
  | ssh-auth-failures | 3 in 10m | 15m |
  | mail-bad-users | 1 in 1m | 1h |
  | mail-auth-failures | 3 in 10m | 15m |
  | sip-auth-failures | 3 in 10m | 10m |
  | web-binary-requests, web-path-traversal | 1 in 1m | 1d |

- **Clearer errors in every config file.** An unknown setting is reported
  with its line, its place in the file and the settings allowed there,
  instead of in terms of band's Go types:

      rules.d/sshd.conf: could not parse file: line 23:
      rules.ssh-bad-users.rate: unknown setting "limt"; expected limit or window

  0.6.1 did this for rules.local only. A key defined twice and a YAML
  syntax error are reported without the "yaml: unmarshal errors" prefix.
- band stays in Go. A port to Rust was written and tested, and was not
  adopted: the Go version is already proven in production, Go's standard
  library covers the planned sharing of bans between servers (HTTP client
  and TLS), and it needs 4 modules where the Rust version needed 67 crates.

# Changes in 0.6.1

- **No more .sample files in filters.d/ and rules.d/.** `make install`
  now keeps its copy of each shipped file in
  `/usr/local/share/examples/band` and compares against that. A
  `FILE.sample` appears in `filters.d/` or `rules.d/` only when you have
  edited a shipped file and a new version of it arrives, and is removed
  once the file matches the shipped version again. The `.sample` files
  left there by 0.6.0 are removed. `band.conf`, `logs.conf`,
  `actions.conf` and `rules.local` still keep a `.sample`, as FreeBSD
  ports do.
- Installs that still use a single `filters.conf` and `rules.conf` get
  nothing in `filters.d/` or `rules.d/`; the switch-over steps in
  README.md copy the files from `/usr/local/share/examples/band`.
- **Clearer errors in rules.local.** An unknown setting is reported with
  its line, the override it is in, and what is allowed there, instead of
  as a Go type. Using `filters:` in an override, as in `rules.d/`, now
  says to put `vars:` directly under the rule name:

      rules.local: line 77: override "ssh-bad-users": unknown setting
      "filters"; an override does not name filters: put vars: directly
      under the rule name, and each variable is set on every filter in
      the rule that takes it

  `limit` or `window` outside `rate:`, and `bantime` outside an action,
  get similar hints.

# Changes in 0.6.0

- **Overrides in rules.local.** A new `override:` section changes a
  shipped rule without editing its file: `vars` (applied to every filter
  in the rule that takes the variable, so one `bad-users` list covers
  Postfix and Dovecot), `rate` (limit and/or window), `actions` (replaces
  the list) and `log`. Overrides are validated like any rule; an override
  of an unknown rule or variable is an error. An override does not enable
  a rule.
- **Upgrades replace config files you have not edited.** `make install`
  compares each installed file with the `.sample` from the previous
  install: unchanged files are replaced with the new version, edited ones
  are kept and reported, with the new version in `.sample`. This applies
  to every config file, so the shipped filters and rules now update on
  upgrade.
- `band -t` prints each enabled rule's final settings and marks those set
  in rules.local; the startup log lists which parts of each rule are
  overridden.
- Shipped files in `filters.d/` and `rules.d/` say not to edit them and
  where settings go instead. The sample `rules.local` includes a
  commented override example, which a new test loads.

# Changes in 0.5.0

- **Filters and rules are split into one file per program,** in
  `filters.d/` and `rules.d/`. band reads every `*.conf` there in
  alphabetical order and ignores other files (READMEs, `*.sample`,
  editor backups). A name defined twice, in any files, stops band and
  names both files. Every rule or filter error now names its file.
- **`rules.local` chooses the rules that run.** Only listed rules run, and
  only their logs are watched. The sample lists every rule, commented out,
  so a new install runs nothing until you choose. A listed name that is
  not defined is an error. Rules that are not enabled are still checked.
  Bans made by a rule that is switched off are lifted at the next start.
- `band -t` and the startup log list the enabled rules and the ones that
  are not enabled.
- **Earlier installs keep working.** A single `filters.conf` and
  `rules.conf` are still read, and without `rules.local` every rule runs.
  `make install` (now `tools/install-conf.sh`) leaves them in place and
  installs the per-program files only as `.sample`. README.md explains how
  to switch over.
- The general guidance from the top of the old `filters.conf` and
  `rules.conf` is now in `filters.d/README` and `rules.d/README`.

# Changes in 0.4.5

- `kill_states` now defaults to true for every pf action, TCP-only port
  blocks included. One TCP connection can carry many login attempts
  (sshd, SMTP AUTH, IMAP), so a ban now ends the connection the attack is
  using. Set `kill_states: false` on an action, or in `pf.defaults`, to
  keep a banned IP's connections open.

# Changes in 0.4.4

- **Fixed: UDP blocks could be bypassed.** pf passes packets of an existing
  state before checking rules, and a UDP state stays alive while packets
  keep arriving. `kill_states` defaulted to off for port blocks, so a SIP
  scanner sending from one source port kept reaching FreeSWITCH after it
  was banned. `kill_states` now defaults to on for any action that blocks
  UDP (`proto: udp` or `tcp/udp`), as well as for all-traffic blocks. TCP
  port blocks are unchanged.
- Existing connections are also dropped when band restores bans at
  startup, for actions with `kill_states`, since pf's state table outlives
  band.

# Changes in 0.4.3

- `band bans PATTERN` lists only bans whose address contains PATTERN
  anywhere, e.g. `band bans 192.0.2.` or `band bans 2001:db8:`. Case is
  ignored.

# Changes in 0.4.2

- The startup log lists every rule in each pf anchor, with a count. pf
  expands a port list into one rule per port and protocol, and 0.4.1
  logged only the first.

# Changes in 0.4.1

- **Fixed: pf anchors could end up with no block rule.** Loading an
  anchor first ran `pfctl -a <anchor> -F all`, and if that command failed
  the rule was never loaded. Bans still added addresses with `-T add`,
  which creates the table on its own, so addresses sat in a table no rule
  used and nothing was blocked. Anchors are now loaded with `-f` alone
  (which replaces the anchor's rules) and the table emptied with
  `-T flush`; clearing uses `-F rules` and `-F Tables`. `-F all` is no
  longer used anywhere.
- After loading, band reads each anchor's rules back. It logs the rule pf
  holds for every anchor at startup, or an ERROR saying bans through that
  action will not block anything.
- New pf tests use a stand-in pfctl that refuses `-F all`.

# Sample configuration

- nginx: `nginx-404` is now `nginx-40x` and matches every 4xx status; the
  rule `web-excessive-404` is now `web-excessive-40x`.
- New filter `nginx-binary-request` and rule `web-binary-requests`:
  requests that start with a raw byte (non-HTTP data sent to a web port)
  are banned on the first instance (block-web, 7d).
- New filter `nginx-path-traversal` and rule `web-path-traversal`: a
  traversal in any form (../, ..;/, ....//, name../, ..\, %2e%2e, ..%2f,
  %252e, ..%252f) followed by a protected target from the rule's `targets` list
  (.env, .git/, /etc/passwd, /proc/self, wp-config.php, ...) is banned on
  the first instance (block-web, 7d). A traversal that reaches no target
  is left alone. `/\.\./` was removed from the web-scanners bad-paths
  list, and `/etc/passwd` and `/proc/self/` added to it, to catch those
  requested without a traversal.
- The web-scanners entry for `.env` no longer matches longer names such as
  `/.envelope` (`.env.local` still matches).

- Filters, rules and actions for sshd, Postfix (including postscreen),
  Dovecot 2.3 and 2.4, nginx, WordPress, Magento 2, Roundcube, ISPConfig 3
  and FreeSWITCH.
- New logs: nginx-access and nginx-error (all logs in /var/log/nginx),
  roundcube, ispconfig, freeswitch. nginx-vhosts is replaced by
  nginx-access.
- New actions: block-web, block-sip, block-ispconfig; block-mail now also
  covers ManageSieve (4190).
- Every capture takes the address the server logged, never one an attacker
  can plant in a username, URL or header.
- New FreeSWITCH filter `sip-ip-domain` and rule `sip-scanners`: requests
  addressed to an IP address instead of the SIP domain are banned on the
  first attempt (block-sip, 7d).
- New FreeSWITCH filter `sip-ip-invite`, added to `sip-scanners`: INVITEs
  whose channel name has an IP instead of a domain, on the profiles listed
  in the rule (`internal` in the sample). The address banned is the one
  FreeSWITCH received the INVITE from.
- mail-bad-users and mail-auth-failures cover Dovecot as well as Postfix;
  the bad-users list is shared through a YAML anchor.
- config/sample_test.go runs every sample rule against real log lines,
  including forged-address lines, and fails if a rule has no test lines.

# Changes in 0.4.0

- **Ignore list:** `bans.ignore` in band.conf takes addresses and networks
  band never bans. Loopback and peer addresses are always included.
  Matches from ignored addresses are not counted; stored bans for an
  address added to the list are dropped at startup.
- **Repeat offenders:** `bans.repeat` (`factor`, `lookback`, `max`)
  multiplies the bantime for each earlier ban of the same IP. Off by
  default (factor 1); the sample band.conf sets factor 2.
- **Banning by hand:** `band ban IP ACTION [BANTIME]`, `band unban IP` and
  `band bans`, which use the daemon's API. New API endpoints `GET /bans`,
  `POST /bans` and `DELETE /bans/{ip}`. Manual bans use the rule name
  `manual`, which is now reserved in rules.conf.
- **Fixed:** a rule banning through two actions with different bantimes
  stored one expiry for both, so the longer ban ended with the shorter
  one. Bans are now stored per rule, IP and action. Existing databases
  are upgraded automatically at startup and their bans kept.
- New `ban_history` table, pruned after the longer of
  `database.retention` and `bans.repeat.lookback`.
- `{bantime}` and `{bantime_seconds}` in exec and email templates now give
  the bantime actually applied, after any repeat-offender increase.

# Changes in 0.3.4

- SSH support in the sample configuration: log `authlog`
  (/var/log/auth.log), filters `ssh-bad-user` and `ssh-auth-failure`, and
  rules `ssh-bad-users` and `ssh-auth-failures`, both using `block-ssh`.
- The sshd filters take the IP from the end of the line, so a crafted
  username containing "from <address> port <n>" cannot get another
  address banned.
- `ssh-auth-failure` ignores "Failed none", "Failed publickey" and the
  PAM error line, to avoid false positives and double counting.
- `config/sample_test.go` checks the SSH rules against FreeBSD 15
  sshd-session log lines, including the crafted-username case.

# Changes in 0.3.3

- New filter `smtp-sasl-bad-domain`: blocks logins at any address in the
  rule's `bad-domains` list, and captures `{domain}`.
- `smtp-sasl-bad-user` and `smtp-sasl-bad-domain` ignore case, so `ROOT`
  or `Bob@Example.com` no longer slip past a lowercase list.
- `conf/rules.conf` documents the list syntax with example tables (single
  usernames, single addresses, domains, subdomains). The sample
  `mail-bad-users` rule uses both filters.
- New test `config/sample_test.go` loads the shipped sample configuration
  and checks every example in those tables.

# Changes in 0.3.2

- New `email.defaults` section in band.conf with `to`, `from`, `subject`
  and `body`, used by email actions that leave them out. Values set on an
  action still take precedence.
- `subject` and `body` have built-in defaults, so an email action can be
  just `type: email`. An action with no `to` anywhere is a configuration
  error that names the setting.
- Sample actions.conf: `email-alert` now takes everything from the
  defaults; new `email-noc` example overrides only the recipient.

# Changes in 0.3.1

- New `pf.defaults` section in band.conf with `proto`, `kill_states` and
  `bantime`. Values set on an action or rule still take precedence.
  - `proto` applies to actions that list ports without a proto (default tcp).
  - `kill_states`, when set, replaces the built-in rule (yes for
    all-traffic blocks, no for port blocks).
  - `bantime` lets rules list a pf action without a bantime; without it
    that remains a configuration error, which now names the setting.

# Changes in 0.3.0

- **New `pf` action type.** band manages pf itself: each pf action has its
  own anchor (`band/<action>`) with a table and a generated block rule.
  Actions can block all traffic or only listed ports and ranges
  (`ports: [25, 465, "8000-8100"]`), over `tcp` (default), `udp` or
  `tcp/udp`. pf.conf needs only `anchor "band/*"`.
- `kill_states` controls whether a banned IP's existing connections are
  dropped (default: yes for all-traffic blocks, no for port blocks).
- Anchors for actions removed from actions.conf are cleared at startup.
- Startup warning if pf is disabled or the `band/*` anchor is missing.
- Rules must give pf actions a `bantime`.
- **Fixed:** when two rules banned the same IP through the same action,
  the first ban to expire removed the block although the other ban was
  still active. A block is now only removed when no active ban needs it.
- Fields that belong to another action type (e.g. `ports` on an exec
  action) are config errors.
- New optional `pf.pfctl` setting in band.conf (default `/sbin/pfctl`).
- Removed the `block-ip.sh`, `unban-ip.sh` and `flush-bans.sh` scripts.
  The `exec` action type remains for custom commands.

# Changes in 0.2.1

- **The database is the source of truth for bans.** New optional `flush`
  command on exec actions. band flushes the block list when it stops, and
  when it starts it flushes again and re-applies every active ban from the
  database before reading any log. A reboot or `pfctl -F all` no longer
  leaves IPs unblocked while band believes they are banned.
- New `scripts/flush-bans.sh` (empties the pf table `band`).
- If a rule no longer bans (config changed), its stored bans are dropped
  at startup.
- `cmd`, `unban` and `flush` on a non-exec action are now config errors.

# Changes in 0.2.0 (code review)

## Bugs fixed

- **No IP was captured from SASL failures.** The sample filters looked for
  `client=host[ip]`, which does not appear in Postfix SASL warning lines,
  so those rules could never fire. Filters now match real Postfix lines
  (SASL, reject) and are covered by unit tests.
- **Usernames were lost.** Named groups in `pattern` (such as `username`)
  were discarded; only `capture` groups were kept. Both are now kept.
- **Partial lines were split in two.** A line read before its newline was
  written was sent as two separate lines. Partial lines are now held until
  complete.
- **Lines written just before rotation were lost.** The old file is now
  drained before reopening.
- **A wildcard file that disappeared was marked "missing"** (an error),
  against the agreed behaviour. It is now dropped silently.
- **A single file that disappeared for good was never retried.** Its
  watcher hung in a 500 ms loop forever. It now hands back to the
  once-a-minute retry.
- **A file missing at startup was read from the end when it appeared**,
  losing its first lines. Files that appear later are read from the top.
- **Truncated files** (truncated in place rather than rotated) stopped
  being read. Truncation is now detected.
- **Rules without a ban fired on every match** after the limit was first
  reached, which could flood email. The count now restarts when a rule
  fires.
- **Bans were recorded even if the block command failed.** Now only on
  success. A failed unban is retried the next minute.
- **Bans that expired while band was stopped** waited up to a minute after
  start. They are now processed immediately.
- Wildcards matching files of the same name in different directories
  shared one status row.
- The sample email body printed the log line where it said "Log file".
- `main.go` was missing an import and did not compile.

## Security

- **Argument injection:** values from log lines were substituted into the
  command and then split on spaces, so a username containing spaces could
  add arguments to the ban script. Commands are now split first, and
  values never cross argument boundaries.
- **IP validation:** the captured IP must parse as an IPv4/IPv6 address
  before it is counted or passed to a script.
- **Mail header injection:** subject and recipients are stripped of line
  breaks.
- **REST API authentication:** the `users` in `band.conf` were unused, so
  the API was open. All endpoints except `/health` now need HTTP Basic auth
  (constant-time comparison), and the sample config listens on 127.0.0.1.
- External commands and the MTA time out after 30 seconds.
- HTTP server has read/write/header timeouts.

## Robustness and operations

- Strict config parsing: unknown keys are errors.
- More startup validation: every rule's filters must yield an `ip` group,
  `bantime` only on exec actions, malformed wildcards, IPs, ports and
  email addresses are rejected.
- `-t` checks the configuration and exits; `-v` logs every match; `-V`
  prints the version.
- SQLite in WAL mode with a busy timeout.
- Violation history is pruned after `database.retention` (default 30d).
- `log_status` is cleared at startup so stale rows do not linger.
- A 5-second poll backs up filesystem events in case one is missed.
- Missing-file errors are logged once per outage, not every minute.
- Shutdown stops the API first, then the pipeline from source to sink.
- New endpoints: `/status/bans`, `/status/violations`.
- New: rc.d script (daemon(8), `configtest`), newsyslog entry, pf
  scripts, Makefile with `install`, README.
- New template variables: `{file}`, `{count}`, `{bantime_seconds}`,
  `{hostname}`.
