#!/bin/sh
# Tests for install-conf.sh: fresh install, reinstall, edited files kept with
# a .sample, unedited files replaced, .sample removed once restored, and the
# note for a file left in the YAML format of band 0.7.
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d "${TMPDIR:-/tmp}/band-install-test.XXXXXX")
trap 'rm -rf "$t"' EXIT
fails=0
checks=0
ok() { checks=$((checks + 1)); if eval "$1"; then :; else fails=$((fails + 1)); echo "FAIL: $2"; fi; }
run() { sh "$here/tools/install-conf.sh" "$t/src" "$t/conf" "$t/ex" 2>&1; }
tree() { (cd "$t/conf" && find . -type f | sort | while read -r f; do cksum "$f"; done); }

cp -R "$here/conf" "$t/src"

# fresh install
out=$(run)
ok '[ -f "$t/conf/band.conf" ] && [ -f "$t/conf/rules.local" ] && [ -f "$t/conf/filters.d/sshd.conf" ] && [ -f "$t/conf/rules.d/mail.conf" ]' "a fresh install creates every file"
ok '[ -z "$(find "$t/conf/filters.d" "$t/conf/rules.d" -name "*.sample")" ]' "no .sample in filters.d or rules.d after a fresh install"
ok '[ -f "$t/conf/band.conf.sample" ] && [ -f "$t/conf/rules.local.sample" ]' "the administrator's files get a .sample"
ok 'echo "$out" | grep -q "^installed $t/conf/filters.d/sshd.conf$"' "prints installed <path>"
ok '[ "$(ls -l "$t/conf/band.conf" | cut -c1-10)" = "-rw-------" ]' "band.conf is mode 0600"
ok '[ "$(ls -ld "$t/conf" | cut -c1-10)" = "drwxr-x---" ]' "the configuration directory is mode 0750"
ok 'cmp -s "$t/ex/rules.d/sshd.conf" "$t/src/rules.d/sshd.conf"' "the examples directory holds the installed version"

# reinstall: nothing changes
before=$(tree)
out=$(run)
ok '[ -z "$out" ]' "reinstalling prints nothing (got: $out)"
ok '[ "$(tree)" = "$before" ]' "reinstalling changes nothing"

# edit a rules.d file and reinstall the same version: no .sample
echo "# my edit" >> "$t/conf/rules.d/sshd.conf"
out=$(run)
ok '[ ! -f "$t/conf/rules.d/sshd.conf.sample" ] && [ -z "$out" ]' "an edited file and the same version: kept silently, no .sample"

# a new version: unedited files replaced, edited ones kept with .sample
echo "# new version" >> "$t/src/rules.d/sshd.conf"
echo "# new version" >> "$t/src/rules.d/mail.conf"
out=$(run)
ok 'grep -q "# new version" "$t/conf/rules.d/mail.conf"' "an unedited file is replaced"
ok 'echo "$out" | grep -q "^updated $t/conf/rules.d/mail.conf$"' "prints updated <path>"
ok 'grep -q "# my edit" "$t/conf/rules.d/sshd.conf" && ! grep -q "# new version" "$t/conf/rules.d/sshd.conf"' "an edited file is kept"
ok 'cmp -s "$t/conf/rules.d/sshd.conf.sample" "$t/src/rules.d/sshd.conf"' "the new version is in .sample"
ok 'echo "$out" | grep -q "^kept $t/conf/rules.d/sshd.conf: you have edited it"' "prints the kept message"
ok '! echo "$out" | grep -q "YAML"' "no YAML note for a file in the new syntax"

# restoring the file removes the .sample
cp "$t/src/rules.d/sshd.conf" "$t/conf/rules.d/sshd.conf"
out=$(run)
ok '[ ! -f "$t/conf/rules.d/sshd.conf.sample" ]' "restoring the file removes the .sample"

# a file edited under 0.7 and still YAML is named
printf 'server:\n  ip: 127.0.0.1\n  port: 8080\n' > "$t/conf/band.conf"
echo "# newer" >> "$t/src/band.conf"
out=$(run)
ok 'echo "$out" | grep -q "no longer reads YAML" && echo "$out" | grep -q "^        $t/conf/band.conf$"' "a kept YAML file is named in the note"

# wrong arguments
sh "$here/tools/install-conf.sh" a b >/dev/null 2>&1; rc=$?
ok '[ $rc -eq 64 ]' "wrong arguments exit 64"

echo "install-conf.sh: $checks checks, $fails failures"
[ "$fails" -eq 0 ]
