# Makefile for band. Works with FreeBSD make(1).
#
#   make            build ./band (stripped)
#   make test       go vet, unit tests and the install-conf.sh tests
#   make e2e        end-to-end checks against ./band (about two minutes)
#   make e2e-race   the same against a race-detector build
#   make install    install binary, rc.d script, newsyslog entry and
#                   configuration (run as root)
#   make package    build a FreeBSD package, packages/ABI/band-VERSION.pkg
#                   (GOARCH=arm64 for another architecture, PKG_ABI=... for
#                   another FreeBSD version; see tools/mkpkg.sh)
#   make repo       make packages/ABI a pkg(8) repository; REPO_KEY=key.pem
#                   signs it
#   make test-package  build packages and install, upgrade and remove them
#                   in a scratch directory (run as root)
#   make port       write the FreeBSD port, port/security/band, for this
#                   version (maintainer PORT_MAINTAINER; see
#                   DEVELOPING.md, "The FreeBSD port")

PREFIX?=	/usr/local
VERSION?=	0.1.3
GO?=		go
PKGDIR?=	packages
PORTDIR?=	port
PORT_MAINTAINER?=	admin@bsdadmin.org
PKG_MAINTAINER?=	admin@bsdadmin.org
PKG_WWW?=	https://github.com/bsdadmin-org/band

BINDIR=		${PREFIX}/sbin
MANDIR=		${PREFIX}/share/man
CONFDIR=	${PREFIX}/etc/band
RCDIR=		${PREFIX}/etc/rc.d
NEWSYSLOGDIR=	${PREFIX}/etc/newsyslog.conf.d
EXAMPLESDIR=	${PREFIX}/share/examples/band

.PHONY: all band test e2e e2e-race install package repo test-package port clean

all: band

band:
	${GO} build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o band .

test:
	@if which mandoc > /dev/null 2>&1; then mandoc -T lint -W warning man/band.8 man/band.conf.5; fi
	${GO} vet ./...
	${GO} vet -tags e2e ./e2e
	${GO} test ./...
	sh tools/test-install-conf.sh

e2e: band
	${GO} test -count=1 -tags e2e ./e2e

e2e-race:
	${GO} build -race -o band.race .
	BAND_BIN=$$PWD/band.race ${GO} test -count=1 -tags e2e ./e2e
	rm -f band.race

install: band
	install -m 0755 band ${BINDIR}/band
	install -m 0555 rc.d/band ${RCDIR}/band
	install -d -m 0755 ${NEWSYSLOGDIR}
	install -m 0644 newsyslog/band.conf ${NEWSYSLOGDIR}/band.conf
	install -d -m 0750 /var/db/band
	install -d -m 0755 ${MANDIR}/man8 ${MANDIR}/man5
	gzip -9nc man/band.8 > ${MANDIR}/man8/band.8.gz
	gzip -9nc man/band.conf.5 > ${MANDIR}/man5/band.conf.5.gz
	sh tools/install-conf.sh conf ${CONFDIR} ${EXAMPLESDIR}
	chmod 0600 ${CONFDIR}/band.conf ${CONFDIR}/peers.conf

# The package holds a static binary built for FreeBSD (pure Go, no cgo), so
# it can be built on any FreeBSD architecture for any other.
package:
	env CGO_ENABLED=0 GOOS=freebsd ${GOARCH:DGOARCH=${GOARCH}} \
	    ${GO} build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o band.pkgbin .
	PKG_MAINTAINER=${PKG_MAINTAINER} PKG_WWW=${PKG_WWW} ${GOARCH:DGOARCH=${GOARCH}} \
	    sh tools/mkpkg.sh ${VERSION} band.pkgbin ${PKGDIR}
	rm -f band.pkgbin

repo:
	sh tools/mkrepo.sh ${PKGDIR} ${REPO_KEY}

test-package:
	env CGO_ENABLED=0 GOOS=freebsd ${GO} build -o band.pkgbin .
	sh tools/test-mkpkg.sh band.pkgbin
	rm -f band.pkgbin

port:
	PORT_MAINTAINER=${PORT_MAINTAINER} sh tools/mkport.sh ${VERSION} ${PORTDIR}

clean:
	rm -f band band.race band.pkgbin
