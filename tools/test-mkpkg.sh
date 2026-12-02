#!/bin/sh
#
# test-mkpkg.sh - check the package from mkpkg.sh with pkg(8) itself, the
# way it will be used: publish it in a signed repository (mkrepo.sh), then
# install, upgrade and remove it in a scratch root directory (pkg -r). Run
# as root (pkg sets owners).
#
# usage: test-mkpkg.sh BINARY
#
# PKG and PKG_ABI are passed on to mkpkg.sh.

set -e

if [ $# -ne 1 ]; then
	echo "usage: $0 binary" >&2
	exit 64
fi
binary=$1
src=$(cd "$(dirname "$0")/.." && pwd)
pkgbin=${PKG:-pkg}

work=$(mktemp -d "${TMPDIR:-/tmp}/band-pkgtest.XXXXXX")
trap 'rm -rf "$work"' EXIT
root=$work/root
etc=$root/usr/local/etc/band
mkdir -p "$root/var/db/pkg"
failures=0
checks=0

# mode FILE: its permission bits in octal.
mode() {
	if [ "$(uname -s)" = FreeBSD ]; then
		stat -f %Lp "$1"
	else
		stat -c %a "$1"
	fi
}

check() {
	checks=$((checks + 1))
	if eval "$2"; then
		:
	else
		echo "FAIL: $1"
		failures=$((failures + 1))
	fi
}

# rpkg ARGS: pkg on the scratch root, using only the test repository,
# never asking.
rpkg() {
	env ASSUME_ALWAYS_YES=yes IGNORE_OSVERSION=yes \
	    "$pkgbin" -o PKG_DBDIR="$root/var/db/pkg" -o PKG_CACHEDIR="$work/cache" \
	    -o REPOS_DIR="$work/repos.d" -r "$root" "$@"
}

# publish VERSION: build the package into the repository and sign it.
publish() {
	build "$1"
	PKG="$pkgbin" sh "$work/src/tools/mkrepo.sh" "$work/pkgs" "$work/repo.key" > "$work/out" 2>&1 ||
		{ cat "$work/out"; exit 1; }
}

openssl genrsa -out "$work/repo.key" 2048 2> /dev/null
openssl rsa -in "$work/repo.key" -pubout -out "$work/repo.pub" 2> /dev/null

# build VERSION: a package from a copy of the tree, with the changes given
# to tweak() made to its configuration.
build() {
	rm -rf "$work/src"
	mkdir "$work/src"
	cp -R "$src/conf" "$src/rc.d" "$src/newsyslog" "$src/tools" "$src/man" "$src/README.md" "$src/CHANGES.md" "$work/src/"
	tweak
	sh "$work/src/tools/mkpkg.sh" "$1" "$binary" "$work/pkgs" > /dev/null
}

# The first package has origin sysutils/band, as band 0.9.1 and earlier
# had, so the upgrade below checks the move to security/band.
tweak() {
	sed -i.bak 's|^origin: security/band$|origin: sysutils/band|' "$work/src/tools/mkpkg.sh"
	rm -f "$work/src/tools/mkpkg.sh.bak"
}
publish 1.0.0
abi=$(ls "$work/pkgs")
check "the package is in OUTDIR/ABI" '[ -f "$work/pkgs/$abi/band-1.0.0.pkg" ]'
check "mkrepo.sh writes the catalogue" '[ -f "$work/pkgs/$abi/meta.conf" ] && [ -f "$work/pkgs/$abi/packagesite.pkg" ]'

# The repository file a client would have, as in DEVELOPING.md.
mkdir -p "$work/repos.d"
cat > "$work/repos.d/band.conf" <<EOF
band: {
  url: "file://$work/pkgs/\${ABI}",
  signature_type: "pubkey",
  pubkey: "$work/repo.pub",
  enabled: yes
}
EOF

# ABI and OSVERSION, so a package for another architecture installs here.
export ABI="$abi"
export OSVERSION="$(echo "$abi" | cut -d: -f2)00000"

rpkg update -f > "$work/out" 2>&1 || { cat "$work/out"; exit 1; }
rpkg install band > "$work/out" 2>&1 || { cat "$work/out"; exit 1; }
check "post-install runs cleanly" '! grep -q "script failed" "$work/out"'
check "the install message is shown" 'grep -q "anchor \"band-api\"" "$work/out"'
for f in band.conf logs.conf actions.conf rules.local; do
	check "$f is copied from its .sample" 'cmp -s "$etc/$f" "$etc/$f.sample"'
done
check "band.conf is mode 0600" '[ "$(mode "$etc/band.conf")" = 600 ]'
for d in "$etc" "$etc/filters.d" "$etc/rules.d" "$root/var/db/band"; do
	check "$d is mode 0750" '[ "$(mode "$d")" = 750 ]'
done
check "the binary is installed" '[ -x "$root/usr/local/sbin/band" ]'
check "the rc.d script is installed" '[ -x "$root/usr/local/etc/rc.d/band" ]'
check "the newsyslog entry is installed" '[ -f "$root/usr/local/etc/newsyslog.conf.d/band.conf" ]'
check "the shipped rules are installed" '[ -f "$etc/rules.d/sshd.conf" ] && [ -f "$etc/filters.d/sshd.conf" ]'
check "the documentation is installed" '[ -f "$root/usr/local/share/doc/band/README.md" ]'
check "the manual pages are installed" '[ -f "$root/usr/local/share/man/man8/band.8.gz" ] && [ -f "$root/usr/local/share/man/man5/band.conf.5.gz" ]'
check "the first package has the old origin" '[ "$(rpkg query %o band)" = sysutils/band ]'

# An upgrade with new defaults in band.conf and logs.conf, after the user
# edited band.conf and added rules of their own.
echo "# edited" >> "$etc/band.conf"
echo "# mine" > "$etc/rules.d/local.conf"
tweak() {
	echo "# new default" >> "$work/src/conf/band.conf"
	echo "# new default" >> "$work/src/conf/logs.conf"
	echo "# new rule" >> "$work/src/conf/rules.d/sshd.conf"
}
rm -f "$work/pkgs/$abi/"*.pkg
publish 1.0.1
rpkg update -f > "$work/out" 2>&1 || { cat "$work/out"; exit 1; }
rpkg upgrade > "$work/out" 2>&1 || { cat "$work/out"; exit 1; }
check "the upgrade runs cleanly" '! grep -q "script failed" "$work/out"'
check "the upgrade message is shown" 'grep -q "band was upgraded" "$work/out"'
check "the upgrade installs 1.0.1" 'rpkg info band | grep -q "^Version *: 1.0.1"'
check "the upgrade moves band to origin security/band" '[ "$(rpkg query %o band)" = security/band ]'
check "an edited band.conf is kept" '[ "$(tail -n 1 "$etc/band.conf")" = "# edited" ]'
check "with the new default in band.conf.sample" '[ "$(tail -n 1 "$etc/band.conf.sample")" = "# new default" ]'
check "an unedited logs.conf gets the new default" '[ "$(tail -n 1 "$etc/logs.conf")" = "# new default" ]'
check "shipped rules are replaced" '[ "$(tail -n 1 "$etc/rules.d/sshd.conf")" = "# new rule" ]'
check "rules of the user's own are kept" '[ -f "$etc/rules.d/local.conf" ]'

# A signature that does not match is refused.
openssl genrsa -out "$work/other.key" 2048 2> /dev/null
PKG="$pkgbin" sh "$src/tools/mkrepo.sh" "$work/pkgs" "$work/other.key" > /dev/null 2>&1
rpkg update -f > "$work/out" 2>&1 || true
# (pkg reports this, and drops the repository, but exits 0)
check "a repository signed with another key is refused" 'grep -q "Invalid signature" "$work/out"'

# Removal keeps what the user made or changed, and nothing else.
rpkg delete band > "$work/out" 2>&1 || { cat "$work/out"; exit 1; }
check "removal runs cleanly" '! grep -q "script failed" "$work/out"'
left=$(cd "$root" && find usr/local var/db/band -type f 2>/dev/null | sort | tr '\n' ' ')
check "removal leaves only the edited band.conf and local.conf (left: $left)" \
    '[ "$left" = "usr/local/etc/band/band.conf usr/local/etc/band/rules.d/local.conf " ]'

echo "test-mkpkg.sh: $checks checks, $failures failures"
[ $failures = 0 ]
