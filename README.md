# band

band bans abusive addresses found in log files, with pf, on FreeBSD 15.
If you know fail2ban you know the idea: filters match log lines, rules
count matches per address, and actions ban with pf, send email or run a
command. Rules are shipped for sshd, Postfix, Dovecot, nginx, WordPress,
Magento, Roundcube, ISPConfig, FreeSWITCH, MySQL and MariaDB.

What band adds:

- **Peers.** band servers share bans. A ban on one server is reported to
  the others, and each one applies it with its own rules and bantimes.
- **A REST API and commands.** `band bans`, `band ban` and `band unban`
  list, make and lift bans. The API can also listen on a public address
  over HTTPS, and pf limits who can reach it.
- **Bans in a database.** They survive restarts and reboots, and band
  rebuilds its pf anchors from them at startup.
- **Bans cut open connections.** band drops a banned address's open
  connections in both directions, so a session that is already open
  can't keep guessing passwords.
- **Strict checks.** Every file uses one nginx-style syntax, and a
  mistake stops band with its file and line. `band -t` shows each rule
  as it will run.
- **Wildcard logs.** One log can cover every site's log
  (`/var/log/nginx/*access.log`), with one count per address across all
  of them. New files are picked up without a restart.

BSD 2-Clause license.

## Install

```
pkg install band
```

Or build it from source, which needs Go 1.23 or later:

```
git clone https://github.com/bsdadmin-org/band.git
cd band
make
make install        # as root
```

## Setting up

1. Edit `/usr/local/etc/band/band.conf`. Set the API `user`'s secret,
   the `to` address in the `email` block, and add your own address to
   `ignore`, so a few mistyped passwords can't lock you out. Keep the
   file mode 0600.

2. Choose the rules in `/usr/local/etc/band/rules.local`. It lists every
   rule, and only those with `enable` run:

   ```
   enable ssh-auth-failures;
   #enable ssh-bad-users;
   enable web-binary-requests;
   ```

   The shipped file enables the sshd and mail authentication rules, the
   Postfix postscreen and reject rules, and three nginx rules. Comment
   out those for software you don't run.

3. Add band's anchors to `/etc/pf.conf`, in this order, before your own
   filter rules (after any `nat` and `rdr` lines):

   ```
   anchor "band-api"
   anchor "band/*"
   ```

   Don't limit `band/*` to `in`, because band also blocks what this host
   sends a banned address. If there is no pf.conf yet, these two lines
   are enough. Then start pf, or reload it if it is already running:

   ```
   sysrc pf_enable=YES && service pf start     # or: pfctl -f /etc/pf.conf
   ```

4. Check the configuration and start band:

   ```
   band -t
   sysrc band_enable=YES
   service band start
   tail -f /var/log/band.log
   ```

`band -t` lists the enabled and disabled rules and prints each enabled
rule as it will run. Every mistake stops band before it does anything:

```
configuration error: rules.local: line 68: override "ssh-auth-failures": unknown directive "limt"; an override takes log, var, rate, action and repeat
```

At startup band also warns in its log if pf is disabled or the anchor
lines are missing or in the wrong order.

## Changing a rule

Don't edit `filters.d/` or `rules.d/`, because upgrades replace them.
Under each rule's `enable` line in `rules.local` is an `override` block,
commented out, that holds the rule's shipped settings. Uncomment the
block and the lines you change:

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

Lines left commented keep their shipped values. An override takes:

- `rate N in DURATION`: the limit.
- `action NAME [bantime D]`: the actions. These lines replace the
  rule's whole action list.
- `var NAME 'VALUE'`: a filter variable, such as a list of bad user
  names.
- `log NAME`: a different log from `logs.conf`.
- `repeat [factor N] [lookback D] [max D]`: longer bans for repeat
  offenders.

Durations are `90` (seconds), `90s`, `5m`, `12h` or `7d`. Write regular
expressions in `'single quotes'`; nothing inside them is an escape.

### Your own rules

Put your own filters and rules in `filters.d/local.conf` and
`rules.d/local.conf`, then enable them in `rules.local`:

```
# logs.conf
log myapp /var/log/myapp.log;

# filters.d/local.conf
filter myapp-login-failure {
    pattern 'login failed';
    capture ' from (?P<ip>[0-9A-Fa-f:.]+)$';
}

# rules.d/local.conf
rule myapp-login-failures {
    log     myapp;
    filter  myapp-login-failure;
    rate    5 in 10m;
    action  block-all bantime 1h;
}

# rules.local
enable myapp-login-failures;
```

Anchor the capture so that it can only match the address the program
logged, never one a client can put in a user name or URL.
`filters.d/README` and `rules.d/README` describe every directive.

## Banning by hand

```
band bans                          # list active bans
band bans 192.0.2.                 # only addresses containing 192.0.2.
band ban 192.0.2.1 block-all 7d    # ban with an action from actions.conf
band unban 192.0.2.1               # lift every ban of the address
band peers                         # the peers, and how sending to them goes
```

Run these commands as root. They use the API address and the first user
in `band.conf`. `band unban` also clears the address's ban history, so
its next ban starts at the normal bantime.

## REST API

Every request needs HTTP Basic auth with a `user` from `band.conf`,
except `/health` (open) and `/peer/reports` (a peer's secret). Replies
are JSON; errors are `{"error": "..."}` with a 4xx or 5xx status.

| Request | Options | Returns |
|---|---|---|
| `GET /health` | | `{"status":"ok"}` |
| `GET /version` | | `{"version":"..."}` |
| `GET /bans` | `ip`, `limit` | active bans, soonest to expire first: `ip`, `action`, `rule`, `banned_at`, `expires_at`, and `peer` for a ban made from a peer's report |
| `POST /bans` | body `{"ip", "action", "bantime"}` | 201 and the ban. `bantime` may be left out when `pf { bantime }` is set; 409 for an address on the ignore list |
| `DELETE /bans/ADDRESS` | | `{"removed": [bans]}`, or 404 if the address is not banned. Write an IPv6 address as is or percent-encoded |
| `GET /status/bans` | `ip`, `limit` | the same as `GET /bans` |
| `GET /status/violations` | `ip`, `limit` | the newest matched log lines: `id`, `rule`, `ip`, `filter`, `line`, `timestamp`, and `username` and `email` when the filter captured them |
| `GET /status/logs` | | one entry per file followed or path waited for: `name`, `path`, `status` (`active`, `missing` or `pending`), `last_seen`, `last_error`, `updated_at` |
| `GET /status/peers` | | each peer: `name`, `url`, `send`, `receive`, `queued`, `last_sent`, `last_received`, `received`, `last_error`; what `band peers` shows |

Query options:

- `ip=PATTERN` keeps the entries whose address contains PATTERN, case
  ignored: `ip=192.0.2.` for 192.0.2.0/24, `ip=2001:db8:` for
  2001:db8::/32, a whole address for one. `band bans PATTERN` uses it.
- `limit=N` returns at most N entries, 1 to 1000: the bans that expire
  soonest, or the newest violations. Without it, the bans are all listed
  and `/status/violations` returns 50. With `ip`, the limit counts the
  matching entries.

```
curl -u admin:SECRET 'http://127.0.0.1:18080/bans?ip=192.0.2.'
curl -u admin:SECRET -X POST http://127.0.0.1:18080/bans \
     -d '{"ip": "192.0.2.1", "action": "block-all", "bantime": "7d"}'
curl -u admin:SECRET -X DELETE http://127.0.0.1:18080/bans/192.0.2.1
curl -u admin:SECRET 'http://127.0.0.1:18080/status/violations?ip=192.0.2.1&limit=200'
curl -u admin:SECRET http://127.0.0.1:18080/status/logs
```

### On a public address

To reach the API from an admin network, or from peers, add a listener
with `tls`:

```
listen    127.0.0.1 18080;
listen    203.0.113.5 18443 tls allow 198.51.100.0/24;
tls {
    cert /usr/local/etc/ssl/acme/DOMAIN/fullchain.pem;
    key  /usr/local/etc/ssl/acme/private/DOMAIN/key.pem;
}
```

- A listener accepts only loopback, the peers' addresses and its `allow`
  list. pf enforces this through the `band-api` anchor: it passes those
  addresses even when they are banned, and blocks everyone else from the
  port. You don't need a pass rule of your own.
- An address that fails to log in 10 times in 10 minutes is refused for
  10 minutes.
- band reloads the certificate within a minute of a renewal, so acme.sh
  or certbot needs no restart.
- Keep listeners without `tls` on 127.0.0.1, because they send passwords
  unencrypted.

## Peers

Every server lists its peers in `peers.conf`, beside `band.conf`, with
one shared secret. The file can be the same on every server: a peer
block with one of the server's own addresses is that server, and band
skips it. It holds the secret, so band reads it only when it is mode
0600 and owned by root.

```
peer_secret "SAME-LONG-SECRET";     # openssl rand -base64 32

peer mx1 {
    url     https://mx1.example.com:18443;
    address 192.0.2.10 2001:db8::10;
    manual  block-all bantime 1d;
}
peer mx2 {
    url     https://mx2.example.com:18443;
    address 192.0.2.20 2001:db8::20;
    manual  block-all bantime 1d;
}
```

When a server bans an address, it reports the ban to its peers. Each
peer then decides with its own configuration:

- **A rule's ban:** the peer bans the address at once if it runs the same
  rule, with its own actions and bantimes. Otherwise it ignores the
  report.
- **A ban by hand:** the peer uses its `manual` action for that sender,
  or ignores the ban if it has none.
- **`band unban`:** the peer lifts the bans it made from that sender's
  reports and keeps its own.

Things to know:

- `address` lists the peer's own addresses. A report must carry the
  secret and come from one of them; that is how band knows which peer
  sent it. Every listener admits them. They are not on the ignore list.
- `secret` in a peer block gives that peer a secret of its own instead
  of `peer_secret`; the peer then needs the same one in its block for
  this server.
- `ca` names a file with the peer's self-signed certificate or its CA.
- `send no` stops reports to a peer, and `receive no` ignores the peer's
  reports.
- Reports wait in the database until the peer accepts them, so a peer
  that is down misses nothing. Reports more than a day old are dropped.
- Reports are never passed on. Servers that should all share bans must
  all list each other.

`band peers` shows how each peer is doing, and both servers log every
report:

```
server: peer mx1: ban 203.0.113.9 (rule ssh-bad-users): banned via block-ssh for 1h
```

## How band uses pf

- Each pf action in `actions.conf` gets the anchor `band/ACTION`, with
  a table `banned`.
- The database holds the bans. At startup band rebuilds the anchors and
  re-adds every active ban before it reads any log. At stop it clears the
  anchors. **While band is stopped, nothing is blocked.**
- Don't add addresses to band's tables by hand, because the next start
  or stop removes them. Use a pf table of your own for permanent blocks.
- A ban drops the address's open connections (`kill_states yes`). pf
  can't drop only some of them, so a mail ban also cuts the address's
  web connections. Set `kill_states no` in `band.conf` or on an action
  to keep them.

To look inside:

```
pfctl -a band -s Anchors
pfctl -a band/block-ssh -t banned -T show
```

## Repeat offenders

```
repeat factor 2 lookback 30d max 15d;     # in band.conf
```

Each earlier ban of the address within `lookback` doubles the bantime, up
to `max`. The shipped authentication-failure rules use `factor 1`, which
turns this off, because a few mistyped passwords aren't worth longer and
longer bans.

## MySQL and MariaDB

`mysql-auth-failures` is shipped disabled, because the server must first
log failed logins with client addresses. The `my.cnf` settings are in
the comments of `rules.d/mysql.conf`.

## Files

```
/usr/local/etc/band/
├── band.conf      API listeners and users, email, pf, ignore, repeat
├── peers.conf     the peers and their secret (mode 0600)
├── logs.conf      the log files rules read
├── actions.conf   log, email, pf and exec actions
├── rules.local    the rules that run, and your overrides
├── filters.d/     shipped filters, and your local.conf
└── rules.d/       shipped rules, and your local.conf
```

- **Kept on upgrade:** `band.conf`, `peers.conf`, `logs.conf`,
  `actions.conf` and `rules.local`. Each one's `.sample` beside it shows the shipped
  version.
- **Replaced on upgrade:** `filters.d/` and `rules.d/`, except your
  `local.conf` files.
- **Log:** band logs to `/var/log/band.log`, and newsyslog rotates it.
  Run with `-v` (`band_args="-v"` in rc.conf) to log every match with its
  count.

## More

- band(8) and band.conf(5) are the reference for every command and
  setting.
- CHANGES.md lists what each version changed.
- Report problems at <https://github.com/bsdadmin-org/band/issues>.
