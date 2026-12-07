#!/bin/sh
#
# mkport.sh - write the FreeBSD port of band, security/band, from this tree.
#
# usage: mkport.sh VERSION OUTDIR
#
# Environment:
#
#   PORT_MAINTAINER  the port's maintainer address (required to submit)
#
# The port fetches the release through the Go module proxy (USES=go:modules
# with GO_MODULE), so go.mod must name the public repository: run
# tools/set-module-path.sh once, publish the tree there, and tag the
# release vVERSION. The port is written to OUTDIR/security/band, with its
# pkg-plist listing the files of conf/ as they are now. distinfo is made
# on FreeBSD with "make makesum" (see DEVELOPING.md, "The FreeBSD port").

set -e

if [ $# -ne 2 ]; then
	echo "usage: $0 version outdir" >&2
	exit 64
fi
version=$1
outdir=$2
src=$(cd "$(dirname "$0")/.." && pwd)
maintainer=${PORT_MAINTAINER:-CHANGEME@example.com}

module=$(sed -n 's/^module //p' "$src/go.mod")
case "$module" in
*/*) ;;
*)	echo "$0: go.mod names the module \"$module\"; run tools/set-module-path.sh github.com/ACCOUNT/band first" >&2
	exit 1 ;;
esac
goversion=$(sed -n 's/^go \([0-9]*\.[0-9]*\).*/\1/p' "$src/go.mod")

port=$outdir/security/band
rm -rf "$port"
mkdir -p "$port/files"

cat > "$port/Makefile" <<EOF
PORTNAME=	band
DISTVERSIONPREFIX=	v
DISTVERSION=	$version
CATEGORIES=	security

MAINTAINER=	$maintainer
COMMENT=	Ban abusive addresses found in logs, with pf
WWW=		https://$module

LICENSE=	BSD2CLAUSE
LICENSE_FILE=	\${WRKSRC}/LICENSE

USES=		go:$goversion+,modules
USE_RC_SUBR=	band

GO_MODULE=	$module
GO_TARGET=	.:\${PREFIX}/sbin/band
GO_LDFLAGS=	-X main.version=\${DISTVERSION}
CGO_ENABLED=	0

SUB_FILES=	pkg-message

PORTDOCS=	CHANGES.md README.md

OPTIONS_DEFINE=	DOCS

post-install:
	@\${MKDIR} \${STAGEDIR}\${ETCDIR}/filters.d \${STAGEDIR}\${ETCDIR}/rules.d \\
		\${STAGEDIR}\${PREFIX}/etc/newsyslog.conf.d \${STAGEDIR}/var/db/band
.for f in band.conf peers.conf logs.conf actions.conf rules.local
	\${INSTALL_DATA} \${WRKSRC}/conf/\${f} \${STAGEDIR}\${ETCDIR}/\${f}.sample
.endfor
	\${INSTALL_DATA} \${WRKSRC}/conf/filters.d/* \${STAGEDIR}\${ETCDIR}/filters.d
	\${INSTALL_DATA} \${WRKSRC}/conf/rules.d/* \${STAGEDIR}\${ETCDIR}/rules.d
	\${INSTALL_DATA} \${WRKSRC}/newsyslog/band.conf \\
		\${STAGEDIR}\${PREFIX}/etc/newsyslog.conf.d/band.conf
	\${INSTALL_MAN} \${WRKSRC}/man/band.8 \${STAGEDIR}\${PREFIX}/share/man/man8
	\${INSTALL_MAN} \${WRKSRC}/man/band.conf.5 \${STAGEDIR}\${PREFIX}/share/man/man5

post-install-DOCS-on:
	@\${MKDIR} \${STAGEDIR}\${DOCSDIR}
	\${INSTALL_DATA} \${PORTDOCS:S|^|\${WRKSRC}/|} \${STAGEDIR}\${DOCSDIR}

.include <bsd.port.mk>
EOF

# pkg-descr: what the program does, as in the package from mkpkg.sh.
cat > "$port/pkg-descr" <<EOF
band watches log files, rate-limits suspicious events per source address,
and runs actions when a limit is reached: write to its log, send email,
block the address with pf for a while, or run a command. Bans expire by
themselves and survive restarts.

Rules are included for sshd, Postfix, Dovecot, nginx, WordPress, Magento,
Roundcube, ISPConfig, FreeSWITCH, MySQL and MariaDB. A REST API, which can
listen on a public address over HTTPS, lists and makes bans, and several
band servers can share their bans as peers.
EOF

# pkg-plist: every file of conf/ as it is now.
{
	echo "sbin/band"
	for f in band.conf peers.conf logs.conf actions.conf rules.local; do
		case $f in
		band.conf|peers.conf) echo "@sample(root,wheel,0600) %%ETCDIR%%/$f.sample" ;;
		*) echo "@sample %%ETCDIR%%/$f.sample" ;;
		esac
	done
	for kind in filters rules; do
		for f in "$src/conf/$kind.d/"*; do
			echo "%%ETCDIR%%/$kind.d/${f##*/}"
		done
	done
	echo "etc/newsyslog.conf.d/band.conf"
	echo "share/man/man5/band.conf.5.gz"
	echo "share/man/man8/band.8.gz"
	echo "@dir(root,wheel,0750) /var/db/band"
} > "$port/pkg-plist"

# The rc script, with %%PREFIX%% for /usr/local.
sed 's|/usr/local|%%PREFIX%%|g' "$src/rc.d/band" > "$port/files/band.in"

cat > "$port/files/pkg-message.in" <<'EOF'
[
{ type: install
  message: <<EOM
band is installed. Before starting it:

1. Edit %%ETCDIR%%/band.conf: set the user secret, "to" in the email
   block, and add your own address to ignore. Keep it mode 0600.
   To share bans with other band servers, list them in
   %%ETCDIR%%/peers.conf, which band reads only at mode 0600.
2. Check the rules enabled in %%ETCDIR%%/rules.local, and turn off those
   for software you do not run.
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

See band(8) and band.conf(5).
EOM
}
{ type: upgrade
  message: <<EOM
band was upgraded. Check the configuration and restart it:

    band -t
    service band restart

Compare your configuration files with the .sample files beside them for
new settings (see %%DOCSDIR%%/CHANGES.md).
EOM
}
]
EOF

echo "wrote $port (module $module, version $version)"
if [ "$maintainer" = CHANGEME@example.com ]; then
	echo "note: set PORT_MAINTAINER to your address before submitting"
fi
