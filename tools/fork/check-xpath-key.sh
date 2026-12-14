#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Refuse an XPath key built by a quoted %s in the fork's files
# (tools/fork/files.txt): "[name='%s']" ends at a quote of the value.
# %pSX writes the value as an XPath literal instead: "[name=%pSX]".
#
# usage: check-xpath-key.sh RANGE [TREE]     the lines RANGE adds to the
#                                            fork's files (A..B, or a
#                                            commit C)
#        check-xpath-key.sh --files FILE...  every line of the files
#
# Prints FILE:LINE: and the line for each key by '%s' or \"%s\", a list
# key or a leaf-list value ([.='%s']). Comments are not looked at.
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
hits=$(printf '%s\n' "$lines" |
	grep -E "^[^:]*:[0-9]+:.*\[[A-Za-z0-9_.:-]+[[:space:]]*=[[:space:]]*('%s|\\\\\"%s)")
[ -n "$hits" ] || exit 0
printf '%s\n' "$hits" | sed -E 's#^([^:]*:[0-9]+:)#\1 XPath key by a quoted %s: #'
echo "Write the key with %pSX (\"[name=%pSX]\"): it quotes the value as an XPath literal." >&2
exit 1
