# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# The lines the source checks of tools/fork/ look at, sourced by them.
#
# fork_lines RANGE [TREE]   the lines RANGE (A..B, or a commit C for
#                           C~1..C) adds to the fork's files, as the list
#                           of B has them (tools/fork/files.txt)
# fork_lines --files FILE.. every line of the files, whatever they are
#
# Each line is printed as FILE:LINE:TEXT. Comments are blanked: the text of
# a // comment, of a /* */ comment on one line, and a line that starts
# with "*" inside a block comment. String literals are kept.

fork_lines_strip() {
	sed -E -e 's#/\*.*\*/##g' -e 's#^([^:]*:[0-9]+:)[[:space:]]*\*.*#\1#' \
		-e 's#^([^:]*:[0-9]+:)(([^"/]|"([^"\\]|\\.)*"|/[^/"])*)//.*#\1\2#'
}

fork_lines() {
	local range tree base head list

	if [ "${1:-}" = "--files" ]; then
		shift
		awk '{ printf "%s:%d:%s\n", FILENAME, FNR, $0 }' "$@" | fork_lines_strip
		return
	fi
	range=$1
	tree=${2:-.}
	case $range in
	*...*)
		base=$(git -C "$tree" merge-base "${range%%...*}" "${range##*...}") || return 2
		head=${range##*...}
		;;
	*..*)
		base=${range%%..*}
		head=${range##*..}
		;;
	*)
		base=$range~1
		head=$range
		;;
	esac
	list=$(mktemp) || return 2
	git -C "$tree" show "$head:tools/fork/files.txt" > "$list" 2> /dev/null ||
		cat "$tree/tools/fork/files.txt" > "$list" 2> /dev/null || {
		rm -f "$list"
		echo "fork_lines: no tools/fork/files.txt at $head or in $tree" >&2
		return 2
	}
	git -C "$tree" diff -U0 --no-color --no-renames "$base" "$head" -- '*.c' '*.h' |
		awk -v listfile="$list" '
			BEGIN {
				while ((getline l < listfile) > 0) {
					sub(/[[:space:]]*#.*/, "", l)
					if (l != "")
						fork[l] = 1
				}
			}
			/^\+\+\+ / { file = substr($0, 7); if ($2 == "/dev/null") file = ""; next }
			/^@@ / {
				split($3, n, ",")
				line = substr(n[1], 2) + 0
				next
			}
			/^\+/ {
				if (file != "" && (file in fork))
					printf "%s:%d:%s\n", file, line, substr($0, 2)
				line++
			}
		' | fork_lines_strip
	rm -f "$list"
}
