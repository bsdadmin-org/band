#!/bin/sh
#
# mkrepo.sh - turn the packages built by mkpkg.sh into pkg(8) repositories.
#
# usage: mkrepo.sh PKGDIR [KEY]
#
# Each PKGDIR/ABI directory (e.g. packages/FreeBSD:15:amd64) becomes a
# repository: "pkg repo" writes its catalogue (meta, packagesite, data)
# beside the packages. With KEY, an RSA private key in PEM format, the
# catalogue is signed and clients check it with the public key. Make a key
# pair once, and keep the private key off the web server:
#
#   openssl genrsa -out band-repo.key 4096
#   chmod 0400 band-repo.key
#   openssl rsa -in band-repo.key -pubout -out band-repo.pub
#
# Then publish PKGDIR on any web server, so that
# https://pkg.example.com/band/FreeBSD:15:amd64/ is PKGDIR/FreeBSD:15:amd64,
# and give clients the repository file in DEVELOPING.md ("Packages and a
# repository of your own").

set -e

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
	echo "usage: $0 pkgdir [key]" >&2
	exit 64
fi
pkgdir=$1
key=$2
pkgbin=${PKG:-pkg}

found=0
for dir in "$pkgdir"/*; do
	[ -d "$dir" ] || continue
	ls "$dir"/*.pkg > /dev/null 2>&1 || continue
	found=1
	if [ -n "$key" ]; then
		"$pkgbin" repo "$dir" "$key"
	else
		"$pkgbin" repo "$dir"
	fi
	echo "repository: $dir"
done
if [ $found = 0 ]; then
	echo "$0: no packages under $pkgdir; run make package first" >&2
	exit 1
fi
if [ -z "$key" ]; then
	echo "note: the repository is not signed; clients need signature_type: \"none\" (see DEVELOPING.md)"
fi
