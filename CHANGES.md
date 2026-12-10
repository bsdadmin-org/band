# Changes in 0.1.3

- **New rule ssh-invalid-users.** Its filter, ssh-invalid-user, matches
  sshd's "Invalid user NAME from ADDRESS" for any name, where
  ssh-bad-user matches only names in its bad-users list. On servers that
  take only keys sshd never logs "Failed password", so ssh-auth-failures
  never fires and this is the only line a scanner leaves. The rule bans
  for an hour after 5 such logins in 10 minutes. It is off in the
  shipped rules.local.

# Changes in 0.1.2

- **mail-bad-users only bans.** The shipped rule no longer sends an
  email for each ban; add `action email-alert;` in its override in
  rules.local to get one.
- **Peers have their own file, peers.conf.** The peer blocks move from
  band.conf to peers.conf beside it; band.conf no longer takes them.
  band reads a peers.conf that holds a secret only when it is mode 0600
  (no access for the group or others) and owned by root. The package
  and `make install` install it at mode 0600.
- **One secret for all the peers.** `peer_secret "...";` in peers.conf
  is the secret of every peer block without its own `secret`. A report
  is matched to its peer by the secret and then by the address it comes
  from, so peers with one secret must not share an address. A peer block
  with one of this host's own addresses is this server and is skipped,
  so every server can have the same peers.conf. A `secret` in a peer
  block still works as before.
- **`make package` sets the maintainer and web site.** Packages built
  with `make package` had maintainer root@localhost and web site
  https://localhost/band; they now default to admin@bsdadmin.org and
  https://github.com/bsdadmin-org/band. `PKG_MAINTAINER` and `PKG_WWW`
  still change them.
- **The rc script passes rclint.** It has a `desc` line, quotes only
  what needs quoting, and no longer sets an empty `band_args`. The port's
  pkg-plist gives band.conf.sample mode 0600 itself
  (`@sample(root,wheel,0600)`) instead of a chmod in post-install.

# Changes in 0.1.1

The first public release.

- Follows log files, counts the lines that match a rule's filters per
  source address, and bans with pf anchors, sends email, logs or runs a
  command when an address reaches a rule's limit.
- Rules for sshd, Postfix, Dovecot, nginx, WordPress, Magento, Roundcube,
  ISPConfig, FreeSWITCH, MySQL and MariaDB, enabled in `rules.local`.
- nginx-style configuration, checked strictly; `band -t` prints each rule
  as it will run.
- Logs with several paths and wildcards, counted together and rescanned
  every minute.
- Bans kept in a SQLite database and restored into pf at startup; repeat
  offenders get longer bans.
- A ban drops the address's open connections in both directions, and
  each anchor also blocks what this host sends a banned address.
- A REST API, also over HTTPS on a public address guarded by pf, and the
  commands `band bans`, `band ban`, `band unban` and `band peers`.
  `/bans`, `/status/bans` and `/status/violations` take `ip=PATTERN` and
  `limit=N`.
- Peers: band servers share bans, and each applies them with its own
  rules.
- FreeBSD packages (`make package`, `make repo`) and the port
  security/band.
