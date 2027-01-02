#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Refuse a write of a path of bgpd outside its writers (bgpd/bgp_path.c):
# the writable twins attr_w and flags_w, the labels of a path
# (extra->labels =) and its place in the list of its destination
# (bgp_dest_set_bgp_path_info(), ->next or ->prev of a path), the selected
# path of a destination (->selected), and the writers of the selection's
# flags and of its selected path (bgp_path_select_flags_set(), _unset()
# and bgp_dest_select()) outside the selection's files (bgp_route.c,
# bgp_mpath.c, bgp_evpn.c, bgp_evpn_mh.c). The build
# refuses a write of attr and flags itself (they are const), this check
# the ways around it and what has no const view. Its scope is bgpd's own
# sources, not the fork's list: the writers of a path are in upstream
# files.
#
# usage: check-path-writers.sh RANGE [TREE]  the lines RANGE adds to
#                                            bgpd/*.[ch] (A..B, or a
#                                            commit C)
#        check-path-writers.sh --files FILE...  every line of the files
#
# Prints FILE:LINE: and the line for each write. A write in a comment or a
# string is not one.
# Exit: 0 none, 1 found, 2 usage or setup error.
set -u -o pipefail
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
# shellcheck source=tools/fork/lines.sh
. "$here/lines.sh"

[ $# -ge 1 ] || {
	sed -n '6,/^set /p' "$0" | sed -e '/^set /d' -e 's/^# \{0,1\}//' >&2
	exit 2
}

# the lines RANGE adds to bgpd's sources other than the writers' own file
path_lines() {
	local range=$1 tree=${2:-.} base head

	case $range in
	*..*)
		base=${range%%..*}
		head=${range##*..}
		;;
	*)
		base=$range~1
		head=$range
		;;
	esac
	git -C "$tree" diff -U0 --no-color --no-renames "$base" "$head" -- 'bgpd/*.c' 'bgpd/*.h' |
		awk '
			/^\+\+\+ / { file = substr($0, 7); if ($2 == "/dev/null") file = ""; next }
			/^@@ / {
				split($3, n, ",")
				line = substr(n[1], 2) + 0
				next
			}
			/^\+/ {
				if (file != "" && file != "bgpd/bgp_path.c")
					printf "%s:%d:%s\n", file, line, substr($0, 2)
				line++
			}
		' | fork_lines_strip
}

if [ "$1" = "--files" ]; then
	shift
	lines=$(fork_lines --files "$@") || exit 2
else
	lines=$(path_lines "$@") || exit 2
fi
hits=$(printf '%s\n' "$lines" | awk '{
	match($0, /^[^:]*:[0-9]+:/)
	code = substr($0, RLENGTH + 1)
	file = substr($0, 1, index($0, ":") - 1)
	gsub(/"([^"\\]|\\.)*"/, "\"\"", code)
	# the declaration of a twin in struct bgp_path_info is none
	if (code ~ /^[[:space:]]*(struct[[:space:]]+attr[[:space:]]*\*|uint32_t[[:space:]]+)(attr_w|flags_w);/)
		next
	if (code ~ /(^|[^A-Za-z0-9_])(attr_w|flags_w)([^A-Za-z0-9_]|$)/ ||
	    code ~ /extra->labels[[:space:]]*=[^=]/ ||
	    code ~ /(^|[^A-Za-z0-9_])bgp_dest_set_bgp_path_info[[:space:]]*\(/ ||
	    code ~ /->selected[[:space:]]*=[^=]/ ||
	    code ~ /(^|[^A-Za-z0-9_])[A-Za-z0-9_]*(pi|path|info|select)[A-Za-z0-9_]*->(next|prev)[[:space:]]*=[^=]/)
		print
	else if (code ~ /(^|[^A-Za-z0-9_])(bgp_path_select_flags_(un)?set|bgp_dest_select)[[:space:]]*\(/ &&
		 file !~ /^bgpd\/bgp_(route|mpath|evpn|evpn_mh)\.c$/ && file != "bgpd/bgp_path.h")
		print
}')
[ -n "$hits" ] || exit 0
printf '%s\n' "$hits" | sed -E 's#^([^:]*:[0-9]+:)#\1 path write: #'
echo "A path of bgpd is written by bgpd/bgp_path.c: use its setters (bgp_path_attr_set(), bgp_path_labels_set(), the flag setters by kind) or its builders for a path in no table. The selection's flags and the selected path of a destination are written by the selection." >&2
exit 1
