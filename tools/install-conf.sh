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
# logs.conf, actions.conf and rules.local are yours to edit, and as with
# FreeBSD ports each keeps a FILE.sample of the current shipped version.
# The READMEs are documentation and are always replaced.
#
# band 0.8.0 replaced the YAML configuration of 0.7.x. A file you edited
# under 0.7.x is kept like any other, so the install names every kept file
# that is still YAML; rewrite it from its FILE.sample (see "Moving from
# YAML" in README.md).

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

	# The last shipped version. Installs from 0.6.0 kept it as FILE.sample.
	from060=
	if [ -e "$ex" ]; then
		old=$ex
	elif [ -e "$cur.sample" ]; then
		old=$cur.sample
		from060=yes
	else
		old=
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
		if is_yaml "$cur"; then
			yaml="$yaml $cur"
		fi
	fi

	if [ "$3" = always ] || [ -n "$kept" ]; then
		install -m "$mode" "$new" "$cur.sample"
	elif [ -n "$from060" ] || cmp -s "$new" "$cur"; then
		rm -f "$cur.sample"	# left by 0.6.0, or no longer needed
	fi
	install -m 0644 "$new" "$ex"
}

# is_yaml FILE: true when FILE is in the YAML format of band 0.7.x, whose
# files start a section with a line such as "server:" or "rules:".
is_yaml()
{
	grep -q '^[a-z][a-z_]*:[[:space:]]*\(#.*\)\{0,1\}$' "$1"
}

yaml=

install -d -m 0750 "$dest" "$dest/filters.d" "$dest/rules.d"
install -d -m 0755 "$examples" "$examples/filters.d" "$examples/rules.d"

conf band.conf 0600 always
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

if [ -n "$yaml" ]; then
	echo
	echo "NOTE: band 0.8.0 no longer reads YAML. These files you edited are still"
	echo "      YAML; rewrite each from its .sample (see \"Moving from YAML\" in"
	echo "      README.md) and check with: band -t"
	for f in $yaml; do
		echo "        $f"
	done
fi
