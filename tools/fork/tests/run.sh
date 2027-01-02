#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# The tests of the tools of tools/fork/: each check refuses its file that
# must fail, with the file and the line, and passes its file that must pass.
# Over a commit range a check looks at the lines the range adds to the
# files of the list, in a repository made for the test. The size report
# marks what is over its limits and never fails. The build's own rules
# compile a file again that is new on the list.
#
# usage: run.sh
# Exit: 0 all passed, 1 one failed.
set -u -o pipefail
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
fork=$(dirname "$here")
fail=0

# check NAME FIXTURE WANT-EXIT WANT-LINES: the check's exit and the
# FILE:LINE: prefixes it prints
check() {
	local name=$1 file=$here/$2 want=$3 lines=$4 out rc got

	out=$("$fork/$name" --files "$file" 2> /dev/null)
	rc=$?
	got=$(printf '%s\n' "$out" | sed -nE 's#^[^:]*:([0-9]+):.*#\1#p' | tr '\n' ' ' | sed 's/ $//')
	if [ "$rc" = "$want" ] && [ "$got" = "$lines" ]; then
		echo "$name $2: OK"
	else
		echo "$name $2: exit $rc, lines '$got', want exit $want, lines '$lines': failed"
		fail=1
	fi
}

# range NAME FIXTURE WANT: a commit adds the fixture to fork.c, a fork
# file, and to other.c, which is none: the check of the range prints WANT,
# the FILE:LINE: prefixes
range() {
	local name=$1 fixture=$here/$2 want=$3 repo got

	repo=$(mktemp -d) || exit 2
	(
		cd "$repo" &&
			git init -q &&
			mkdir -p tools/fork &&
			printf '# test\nfork.c\n# also\n' > tools/fork/files.txt &&
			echo "/* base */" > fork.c && cp fork.c other.c &&
			git add -A && git -c user.name=t -c user.email=t@t commit -q -m base &&
			cat "$fixture" >> fork.c && cat "$fixture" >> other.c &&
			git add -A && git -c user.name=t -c user.email=t@t commit -q -m add
	) || exit 2
	got=$("$fork/$name" HEAD~1..HEAD "$repo" 2> /dev/null | sed -nE 's#^([^:]*:[0-9]+):.*#\1#p' |
		tr '\n' ' ' | sed 's/ $//')
	rm -rf "$repo"
	if [ "$got" = "$want" ]; then
		echo "$name range of $2: OK"
	else
		echo "$name range of $2: lines '$got', want '$want': failed"
		fail=1
	fi
}

# range_bgpd NAME FIXTURE WANT: a commit adds the fixture to bgpd/x.c and
# to bgpd/bgp_path.c, the writers' own file: the check of the range prints
# WANT, the FILE:LINE: prefixes
range_bgpd() {
	local name=$1 fixture=$here/$2 want=$3 repo got

	repo=$(mktemp -d) || exit 2
	(
		cd "$repo" &&
			git init -q &&
			mkdir -p bgpd &&
			echo "/* base */" > bgpd/x.c && cp bgpd/x.c bgpd/bgp_path.c &&
			git add -A && git -c user.name=t -c user.email=t@t commit -q -m base &&
			cat "$fixture" >> bgpd/x.c && cat "$fixture" >> bgpd/bgp_path.c &&
			git add -A && git -c user.name=t -c user.email=t@t commit -q -m add
	) || exit 2
	got=$("$fork/$name" HEAD~1..HEAD "$repo" 2> /dev/null | sed -nE 's#^([^:]*:[0-9]+):.*#\1#p' |
		tr '\n' ' ' | sed 's/ $//')
	rm -rf "$repo"
	if [ "$got" = "$want" ]; then
		echo "$name range of $2: OK"
	else
		echo "$name range of $2: lines '$got', want '$want': failed"
		fail=1
	fi
}

check check-goto.sh goto-fails.c.test 1 "7"
check check-goto.sh goto-passes.c.test 0 ""
range check-goto.sh goto-fails.c.test "fork.c:8"
range check-goto.sh goto-passes.c.test ""
check check-xpath-key.sh xpath-key-fails.c.test 1 "4 5 6"
check check-xpath-key.sh xpath-key-passes.c.test 0 ""
range check-xpath-key.sh xpath-key-fails.c.test "fork.c:5 fork.c:6 fork.c:7"
range check-xpath-key.sh xpath-key-passes.c.test ""
check check-path-writers.sh path-writers-fails.c.test 1 "4 5 6 7 8 9"
check check-path-writers.sh path-writers-passes.c.test 0 ""
range_bgpd check-path-writers.sh path-writers-fails.c.test \
	"bgpd/x.c:5 bgpd/x.c:6 bgpd/x.c:7 bgpd/x.c:8 bgpd/x.c:9 bgpd/x.c:10"
range_bgpd check-path-writers.sh path-writers-passes.c.test ""

# the size report marks the function over a complexity of 15, and is
# advisory: its exit is 0
out=$("$fork/report-size.py" --files "$here/size-sample.c.test")
rc=$?
if [ $rc = 0 ] && printf '%s\n' "$out" | grep -qE '^! +[0-9]+ +23 .* branchy\(\)$' &&
	printf '%s\n' "$out" | grep -qE '^ +[0-9]+ +2 .* small\(\)$'; then
	echo "report-size.py size-sample.c.test: OK"
else
	echo "report-size.py size-sample.c.test: exit $rc: failed"
	printf '%s\n' "$out"
	fail=1
fi

# built STEP WANT [PATTERN]: make in $build exits with WANT (0, or 2 for a
# failed compile) and prints PATTERN
built() {
	local step=$1 want=$2 pattern=${3:-} out rc

	# what is there is older than what the next step writes
	find "$build" -exec touch -h -d '1 minute ago' {} +
	[ -z "$list" ] || printf '%s\n' "$list" > "$build/tools/fork/files.txt"
	out=$(make -k -C "$build" 2>&1)
	rc=$?
	if [ $rc = "$want" ] && printf '%s\n' "$out" | grep -q -- "$pattern"; then
		echo "the build, $step: OK"
	else
		echo "the build, $step: exit $rc, want $want: failed"
		printf '%s\n' "$out"
		fail=1
	fi
}

# The rules of Makefile.am for the listed files, around three sources of
# which two have a warning.
build=$(mktemp -d) || exit 2
mkdir -p "$build/tools/fork" "$build/d"
cp "$fork"/*.sh "$build/tools/fork/"
echo 'int clean(void); int clean(void) { return 0; }' > "$build/d/clean.c"
echo 'void late(void); void late(void) { int unused; }' > "$build/d/late.c"
echo 'void other(void); void other(void) { int unused; }' > "$build/d/other.c"
{
	printf 'top_srcdir = .\nCC = cc\nCFLAGS = -Wall\n'
	awk '/^# The fork.s C files \(/ { on = 1 } on && /^$/ { exit } on' "$fork/../../Makefile.am" |
		sed -e '/^if DEV_BUILD$/d' -e '/^endif$/d' -e 's/^#AUTODERP# //'
	printf 'all: d/clean.o d/late.o d/libx_la-late.o d/other.o\n'
	printf 'd/clean.o: d/clean.c\n\t$(CC) $(CFLAGS) -c -o $@ $<\n'
	printf 'd/late.o d/libx_la-late.o: d/late.c\n\t$(CC) $(CFLAGS) -c -o $@ $<\n'
	printf 'd/other.o: d/other.c\n\t$(CC) $(CFLAGS) -c -o $@ $<\n'
	printf '.DEFAULT_GOAL = all\n'
} > "$build/Makefile"
listed=$'# test\nd/clean.c\n# also'
list=$listed
built "a file with a warning that is not listed" 0
inode=$(stat -c %i "$build/d/clean.o")
list=$'# test\nd/clean.c\nd/late.c\n# also'
built "the file is new on the list" 2 'late.c.*error'
list=
built "the same list once more" 2 'late.c.*error'
list=$'# test\nd/clean.c\nd/late.c\n# also\n# warnings wait\nd/late.c'
built "its warnings wait" 0
list=$'# test\nd/clean.c\nd/late.c\n# also'
built "they wait no more" 2 'libx_la-late.o.*Error'
list=$listed
built "it is off the list" 0
if [ "$inode" = "$(stat -c %i "$build/d/clean.o")" ] && [ -n "$inode" ]; then
	echo "the build, a file that was listed before: OK"
else
	echo "the build, a file that was listed before: compiled again: failed"
	fail=1
fi
rm -rf "$build"

exit $fail
