#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# The fork's files, as tools/fork/files.txt defines them.
#
# usage: files.sh list [TREE]     the fork's files TREE has, one a line
#        files.sh filter [TREE]   of the paths on stdin, the fork's files
#        files.sh check [TREE]    whether files.txt is current: every C
#                                 source and header TREE's HEAD added
#                                 since the fork point is listed before
#                                 "# also", every file listed there was
#                                 added and still exists, every file
#                                 after it is one of the fork point, and
#                                 every file after "# warnings wait" is
#                                 listed before it
#        files.sh werror [TREE]   the fork's C files that compile with
#                                 -Werror in the development build
#        files.sh update [TREE]   write the lines before "# also" from git
#
# TREE is a git work tree, the current one by default. list and filter
# read files.txt only and need no git history.
# Exit: 0 done or current, 1 not current (check), 2 usage or setup error.
set -u -o pipefail

FORK_POINT=9665a0db07
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)

usage() {
	sed -n '6,/^set /p' "$0" | sed -e '/^set /d' -e 's/^# \{0,1\}//' >&2
	exit 2
}

[ $# -ge 1 ] || usage
cmd=$1
tree=${2:-.}
list=$tree/tools/fork/files.txt
[ -r "$list" ] || list=$here/files.txt
[ -r "$list" ] || {
	echo "files.sh: no tools/fork/files.txt in $tree" >&2
	exit 2
}

# the listed paths, without comments and blank lines
listed() {
	sed -n "${1:-1,\$}p" "$list" | sed -e 's/[[:space:]]*#.*//' -e '/^$/d'
}

added() {
	git -C "$tree" diff --diff-filter=A --name-only "$FORK_POINT" HEAD -- '*.c' '*.h' |
		LC_ALL=C sort
}

also_line() {
	grep -n '^# also$' "$list" | cut -d: -f1
}

wait_line() {
	grep -n '^# warnings wait$' "$list" | cut -d: -f1
}

case $cmd in
list)
	listed | while read -r f; do [ -e "$tree/$f" ] && echo "$f"; done
	;;
werror)
	w=$(wait_line)
	LC_ALL=C comm -23 <(listed "1,${w:-\$}" | grep '\.c$' | LC_ALL=C sort -u) \
		<(listed "${w:-\$},\$" | LC_ALL=C sort -u)
	;;
filter)
	awk 'NR == FNR { fork[$0] = 1; next } { p = $0; sub(/^\.\//, "", p) } fork[p]' \
		<(listed) -
	;;
check)
	git -C "$tree" rev-parse -q --verify "$FORK_POINT^{commit}" > /dev/null || {
		echo "files.sh: $tree has no fork point $FORK_POINT" >&2
		exit 2
	}
	n=$(also_line)
	[ -n "$n" ] || {
		echo "$list: no line \"# also\"" >&2
		exit 1
	}
	bad=0
	while read -r f; do
		echo "$list: $f was added since $FORK_POINT and is not listed (files.sh update)"
		bad=1
	done < <(LC_ALL=C comm -23 <(added) <(listed "1,${n}" | LC_ALL=C sort))
	while read -r f; do
		echo "$list: $f is listed as added since $FORK_POINT but is not (gone, or upstream's: list it after \"# also\")"
		bad=1
	done < <(LC_ALL=C comm -13 <(added) <(listed "1,${n}" | LC_ALL=C sort))
	w=$(wait_line)
	while read -r f; do
		git -C "$tree" cat-file -e "$FORK_POINT:$f" 2> /dev/null && [ -e "$tree/$f" ] && continue
		echo "$list: $f is listed after \"# also\" but is no file of $FORK_POINT that the tree has"
		bad=1
	done < <(listed "$((n + 1)),${w:-\$}" | grep -v '^# warnings wait$')
	if [ -n "$w" ]; then
		while read -r f; do
			echo "$list: $f waits for its warnings but is no fork file listed above"
			bad=1
		done < <(LC_ALL=C comm -13 <(listed "1,$w" | LC_ALL=C sort -u) \
			<(listed "$((w + 1)),\$" | LC_ALL=C sort -u))
	fi
	exit $bad
	;;
update)
	n=$(also_line)
	[ -n "$n" ] || {
		echo "$list: no line \"# also\"" >&2
		exit 2
	}
	tmp=$(mktemp) || exit 2
	{
		awk '!/^#/ && !/^$/ { exit } /^# also$/ { exit } { print }' "$list"
		added
		sed -n "${n},\$p" "$list"
	} > "$tmp" && cat "$tmp" > "$list"
	rm -f "$tmp"
	;;
*)
	usage
	;;
esac
