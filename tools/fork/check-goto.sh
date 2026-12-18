#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Refuse goto in the fork's files (tools/fork/files.txt).
#
# usage: check-goto.sh RANGE [TREE]     the lines RANGE adds to the fork's
#                                       files (A..B, or a commit C)
#        check-goto.sh --files FILE...  every line of the files
#
# Prints FILE:LINE: and the line for each goto. A goto in a comment or a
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

lines=$(fork_lines "$@") || exit 2
# the text outside string and character literals
hits=$(printf '%s\n' "$lines" | awk '{
	match($0, /^[^:]*:[0-9]+:/)
	code = substr($0, RLENGTH + 1)
	gsub(/"([^"\\]|\\.)*"/, "\"\"", code)
	gsub(/\047([^\047\\]|\\.)*\047/, "\047\047", code)
	if (code ~ /(^|[^A-Za-z0-9_])goto[[:space:]]+[A-Za-z_]/)
		print
}')
[ -n "$hits" ] || exit 0
printf '%s\n' "$hits" | sed -E 's#^([^:]*:[0-9]+:)#\1 goto: #'
echo "The fork's files use no goto: give the cleanup its own function, or return early." >&2
exit 1
