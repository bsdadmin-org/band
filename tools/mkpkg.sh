#!/bin/sh
#
# mkpkg.sh - build a FreeBSD package (.pkg) of band with pkg-create(8).
#
# usage: mkpkg.sh VERSION BINARY OUTDIR
#
#   VERSION  the package version, e.g. 0.1.0
#   BINARY   the band executable to package (built for the target)
#   OUTDIR   the package goes in OUTDIR/ABI/band-VERSION.pkg, e.g.
#            packages/FreeBSD:15:amd64/band-0.1.0.pkg, ready for
#            tools/mkrepo.sh
#
# Environment (all optional):
#
#   PKG_ABI         the ABI the package is for, e.g. FreeBSD:15:amd64 or
#                   FreeBSD:15:aarch64. Default: this host's FreeBSD major
#                   version and the architecture of GOARCH (or this host's).
#   PKG_MAINTAINER  maintainer address in the package (default root@localhost)
#   PKG_WWW         web site in the package
#   PKG_PREFIX      install prefix (default /usr/local)
#   PKG             the pkg(8) to run (default pkg)
#
# The package needs no ports tree. It installs what "make install" does:
#
#   sbin/band                             the daemon and client commands
#   etc/rc.d/band                         rc(8) script
#   etc/newsyslog.conf.d/band.conf        log rotation
#   etc/band/*.sample                     band.conf, peers.conf, logs.conf, actions.conf
#                                         and rules.local, as FILE.sample
#   etc/band/filters.d, etc/band/rules.d  the shipped filters and rules
#   share/doc/band                        README.md and CHANGES.md
#   share/man/man8/band.8.gz              manual pages
#   share/man/man5/band.conf.5.gz
#   /var/db/band                          the database directory
#
# Configuration works as with FreeBSD ports (@sample): on install, each
# FILE.sample is copied to FILE when FILE does not exist; on removal, FILE
# is deleted only if it still matches FILE.sample. On an upgrade, a FILE
# that still matches the old FILE.sample is replaced by the new default,
# and one you have edited is kept, with the new default in FILE.sample. filters.d/ and rules.d/ belong to the package and are replaced
# on upgrade; your own go in filters.d/local.conf and rules.d/local.conf,
# which the package never touches.

set -e

if [ $# -ne 3 ]; then
	echo "usage: $0 version binary outdir" >&2
	exit 64
fi
version=$1
binary=$2
outdir=$3
prefix=${PKG_PREFIX:-/usr/local}
pkgbin=${PKG:-pkg}
src=$(cd "$(dirname "$0")/.." && pwd)

if [ ! -x "$binary" ]; then
	echo "$0: $binary is not an executable; build band first" >&2
	exit 1
fi

# The ABI: FreeBSD:MAJOR:ARCH, with pkg's names for Go's architectures.
if [ -z "$PKG_ABI" ]; then
	goarch=${GOARCH:-$(go env GOARCH 2>/dev/null || uname -p)}
	case "$goarch" in
	amd64)		arch=amd64 ;;
	arm64|aarch64)	arch=aarch64 ;;
	386|i386)	arch=i386 ;;
	arm|armv7)	arch=armv7 ;;
	riscv64)	arch=riscv64 ;;
	powerpc64)	arch=powerpc64 ;;
	powerpc64le)	arch=powerpc64le ;;
	*)	echo "$0: unknown architecture $goarch; set PKG_ABI, e.g. FreeBSD:15:amd64" >&2
		exit 1 ;;
	esac
	if [ "$(uname -s)" != FreeBSD ]; then
		echo "$0: not on FreeBSD; set PKG_ABI, e.g. FreeBSD:15:$arch" >&2
		exit 1
	fi
	major=$(uname -r | sed 's/\..*//')
	PKG_ABI="FreeBSD:$major:$arch"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/band-pkg.XXXXXX")
trap 'rm -rf "$work"' EXIT
stage=$work/stage
root=$stage$prefix
plist=$work/plist

# file MODE SOURCE DEST: stage one file and list it, owned by root:wheel.
file() {
	install -d "$root/$(dirname "$3")"
	cp "$2" "$root/$3"
	chmod "$1" "$root/$3"
	echo "@(root,wheel,$1) $3" >> "$plist"
}

: > "$plist"
file 0755 "$binary"                 sbin/band
file 0555 "$src/rc.d/band"          etc/rc.d/band
file 0644 "$src/newsyslog/band.conf" etc/newsyslog.conf.d/band.conf
file 0600 "$src/conf/band.conf"     etc/band/band.conf.sample
file 0600 "$src/conf/peers.conf"    etc/band/peers.conf.sample
file 0640 "$src/conf/logs.conf"     etc/band/logs.conf.sample
file 0640 "$src/conf/actions.conf"  etc/band/actions.conf.sample
file 0640 "$src/conf/rules.local"   etc/band/rules.local.sample
for kind in filters rules; do
	file 0644 "$src/conf/$kind.d/README" "etc/band/$kind.d/README"
	for f in "$src/conf/$kind.d/"*.conf; do
		file 0640 "$f" "etc/band/$kind.d/${f##*/}"
	done
done
file 0644 "$src/README.md"          share/doc/band/README.md
file 0644 "$src/CHANGES.md"         share/doc/band/CHANGES.md

# Manual pages, compressed as FreeBSD installs them.
for page in band.8 band.conf.5; do
	gzip -9nc "$src/man/$page" > "$work/$page.gz"
	file 0644 "$work/$page.gz" "share/man/man${page##*.}/$page.gz"
done

# Directories: the configuration is readable by root only, like band.conf.
for d in etc/band/rules.d etc/band/filters.d etc/band; do
	echo "@dir(root,wheel,0750) $d" >> "$plist"
done
echo "@dir share/doc/band" >> "$plist"
install -d "$stage/var/db/band"
echo "@dir(root,wheel,0750) /var/db/band" >> "$plist"

# The configuration files the user owns, copied from FILE.sample.
samples="band.conf peers.conf logs.conf actions.conf rules.local"

cat > "$work/+MANIFEST" <<EOF
name: band
version: "$version"
origin: security/band
comment: "Ban abusive addresses found in logs, with pf"
desc: <<EOD
band watches log files on FreeBSD, rate-limits suspicious events per
source IP, and runs actions (log, email, pf block, a command) when a limit
is reached. Bans expire automatically and survive restarts. Rules are
included for sshd, Postfix, Dovecot, nginx, WordPress, Magento, Roundcube,
ISPConfig and FreeSWITCH. A REST API, which can listen on a public
address over HTTPS, lists and makes bans, and several band servers can
share their bans as peers.
EOD
maintainer: "${PKG_MAINTAINER:-root@localhost}"
www: "${PKG_WWW:-https://localhost/band}"
prefix: "$prefix"
abi: "$PKG_ABI"
categories: [security]
licenselogic: single
licenses: [BSD2CLAUSE]
scripts: {
  pre-install: <<EOS
# On an upgrade: a file still the same as its .sample was not edited, so
# remove it now, while the old .sample is here to compare with, and let
# post-install copy the new default.
cd "\${PKG_ROOTDIR}\${PKG_PREFIX}/etc/band" 2>/dev/null || exit 0
for f in $samples; do
	if [ -e "\$f" ] && [ -e "\$f.sample" ] && cmp -s "\$f" "\$f.sample"; then
		rm -f "\$f"
	fi
done
EOS
  post-install: <<EOS
cd "\${PKG_ROOTDIR}\${PKG_PREFIX}/etc/band" || exit 1
# pkg creates these while extracting their files, before it reaches their
# own entries, so set their mode here: band.conf and peers.conf hold
# secrets.
chmod 0750 . filters.d rules.d
for f in $samples; do
	if [ ! -e "\$f" ]; then
		cp -p "\$f.sample" "\$f"
	fi
done
EOS
  pre-deinstall: <<EOS
cd "\${PKG_ROOTDIR}\${PKG_PREFIX}/etc/band" || exit 1
for f in $samples; do
	if [ -e "\$f" ] && cmp -s "\$f" "\$f.sample"; then
		rm -f "\$f"
	fi
done
EOS
}
messages: [
  { type: install, message: <<EOM
band is installed. Before starting it:

1. Edit ${prefix}/etc/band/band.conf: set the user secret, "to" in the
   email block, and add your own address to ignore.
   To share bans with other band servers, list them in
   ${prefix}/etc/band/peers.conf, which band reads only at mode 0600.
2. Check the rules enabled in ${prefix}/etc/band/rules.local: the sshd
   and mail authentication-failure rules, postscreen, mail rejects and
   three nginx rules are on. Turn off those for software you do not run.
3. Add these two lines, in this order, to /etc/pf.conf before your own
   filter rules, then reload pf (pfctl -f /etc/pf.conf):

       anchor "band-api"
       anchor "band/*"

   Write them without "in": band also blocks what this host sends a
   banned address.

4. Check the configuration, then enable and start band:

       band -t
       sysrc band_enable=YES
       service band start

See band(8), band.conf(5) and ${prefix}/share/doc/band/README.md.
EOM
  },
  { type: upgrade, message: <<EOM
band was upgraded. Configuration files you had not edited now hold the new
defaults; the ones you edited were kept, with the new defaults beside them
in FILE.sample (see ${prefix}/share/doc/band/CHANGES.md).
Check the configuration and restart band:

    band -t
    service band restart
EOM
  }
]
EOF

mkdir -p "$outdir/$PKG_ABI"
"$pkgbin" create -M "$work/+MANIFEST" -r "$stage" -p "$plist" -o "$outdir/$PKG_ABI"
echo "built $outdir/$PKG_ABI/band-$version.pkg"
