#!/bin/sh
#
# set-module-path.sh - give band's Go module its public path.
#
# usage: set-module-path.sh PATH
#
# e.g. set-module-path.sh github.com/ACCOUNT/band
#
# The FreeBSD port fetches band through the Go module proxy, which finds a
# module by its path, so go.mod must name the repository band is published
# in. This rewrites the module line of go.mod and every import of band's own
# packages ("band/config" becomes "PATH/config"). Run it once, from the top
# of the tree, then build and test as usual, and commit the result with
# go.sum.

set -e

if [ $# -ne 1 ]; then
	echo "usage: $0 module-path   (e.g. github.com/ACCOUNT/band)" >&2
	exit 64
fi
new=$1
case "$new" in
*/band) ;;
*) echo "$0: $new: the path should end in /band, the repository's name" >&2; exit 64 ;;
esac

cd "$(dirname "$0")/.."
old=$(sed -n 's/^module //p' go.mod)
if [ "$old" = "$new" ]; then
	echo "go.mod already names $new"
	exit 0
fi

# Escape the paths for sed: "." and "/" are the only special characters
# a module path can hold.
o=$(printf '%s' "$old" | sed 's/[./]/\\&/g')
n=$(printf '%s' "$new" | sed 's/[/]/\\&/g')

sed -i.bak "s/^module $o\$/module $n/" go.mod
rm -f go.mod.bak
# Only exact paths of band's own packages change, such as "band/config":
# a string like the pf anchor "band/*" stays as it is.
pkgs=$(find . -name '*.go' ! -path './vendor/*' -exec dirname {} \; | sort -u |
	sed -n 's|^\./||p')
count=0
for f in $(find . -name '*.go' ! -path './vendor/*'); do
	expr=""
	for p in $pkgs; do
		q=$(printf '%s' "$p" | sed 's/[./]/\\&/g')
		expr="$expr -e s/\"$o\\/$q\"/\"$n\\/$q\"/g"
	done
	cp "$f" "$f.bak"
	sed $expr "$f.bak" > "$f"
	if cmp -s "$f" "$f.bak"; then :; else count=$((count + 1)); fi
	rm -f "$f.bak"
done
echo "module $old is now $new; imports changed in $count file(s)"
