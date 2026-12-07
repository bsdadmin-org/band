#!/bin/sh
#
# install-conf.sh - install band's configuration.
#
# usage: install-conf.sh SOURCE_DIR CONFIG_DIR EXAMPLES_DIR
#
# Every shipped file is also installed in EXAMPLES_DIR (normally
# /usr/local/share/examples/band). That copy is what was installed last
# time, so on the next install each file in CONFIG_DIR is:
#
#   missing                          installed
#   the same as the example          replaced: you had not edited it
#   different from the example       kept: you have edited it
#
# so upgrades bring new and fixed rules and filters without ever touching a
# file you have changed.
#
# The files in filters.d/ and rules.d/ are band's: settings belong in
# rules.local. Those directories get a FILE.sample only when you have edited
# a shipped file and a new version of it arrives; it holds the new version,
# and is removed once the file matches the shipped one again. band.conf,
# peers.conf, logs.conf, actions.conf and rules.local are yours to edit, and as with
# FreeBSD ports each keeps a FILE.sample of the current shipped version.
# The READMEs are documentation and are always replaced.

set -e

if [ $# -ne 3 ]; then
	echo "usage: $0 source_dir config_dir examples_dir" >&2
	exit 64
fi
src=$1
dest=$2
examples=$3

# conf FILE MODE SAMPLE: install or update FILE as described above, then
# record the shipped version in the examples directory. SAMPLE is "always"
# for files you edit (FILE.sample is kept current) or "edited" for band's
# own files (FILE.sample only when a new version arrives for a file you
# have edited, and removed once the file matches the shipped one).
conf()
{
	file=$1
	mode=$2
	new=$src/$file
	cur=$dest/$file
	ex=$examples/$file

	# The last shipped version.
	old=
	if [ -e "$ex" ]; then
		old=$ex
	fi

	kept=
	if [ ! -e "$cur" ]; then
		install -m "$mode" "$new" "$cur"
		echo "installed $cur"
	elif cmp -s "$new" "$cur"; then
		:	# already the shipped version
	elif [ -n "$old" ] && cmp -s "$cur" "$old"; then
		install -m "$mode" "$new" "$cur"
		echo "updated $cur"
	elif [ -n "$old" ] && cmp -s "$new" "$old"; then
		:	# edited by you, and nothing new shipped
	else
		kept=yes
		echo "kept $cur: you have edited it; the new version is in $file.sample"
	fi

	if [ "$3" = always ] || [ -n "$kept" ]; then
		install -m "$mode" "$new" "$cur.sample"
	elif cmp -s "$new" "$cur"; then
		rm -f "$cur.sample"	# no longer needed
	fi
	install -m 0644 "$new" "$ex"
}

install -d -m 0750 "$dest" "$dest/filters.d" "$dest/rules.d"
install -d -m 0755 "$examples" "$examples/filters.d" "$examples/rules.d"

conf band.conf 0600 always
conf peers.conf 0600 always
conf logs.conf 0640 always
conf actions.conf 0640 always

for kind in filters rules; do
	install -m 0644 "$src/$kind.d/README" "$dest/$kind.d/README"
	install -m 0644 "$src/$kind.d/README" "$examples/$kind.d/README"
	for f in "$src/$kind.d/"*.conf; do
		conf "$kind.d/${f##*/}" 0640 edited
	done
done

conf rules.local 0640 always
