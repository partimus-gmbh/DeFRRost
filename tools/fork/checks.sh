#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# The checks of the fork's files on a commit range, in this order: the
# list of the fork's files is current (files.sh check), the tests of the
# checks pass (tests/run.sh), no goto (check-goto.sh) and no XPath key by a
# quoted %s (check-xpath-key.sh) in the lines the range adds, no write of
# a path of bgpd outside bgpd/bgp_path.c (check-path-writers.sh, bgpd's
# sources, not only the fork's). Then the length and complexity of the
# functions the range changes, advisory (report-size.py, it never fails). -Werror on the fork's files is the
# development build's (Makefile.am).
#
# usage: checks.sh RANGE [TREE]
# Exit: 0 clean, 1 a check failed, 2 usage or setup error.
set -u -o pipefail
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)

[ $# -ge 1 ] || {
	sed -n '6,/^set /p' "$0" | sed -e '/^set /d' -e 's/^# \{0,1\}//' >&2
	exit 2
}
range=$1
tree=${2:-.}
fail=0

step() {
	local what=$1 out rc
	shift
	out=$("$@" 2>&1)
	rc=$?
	if [ $rc = 0 ]; then
		echo "fork checks: $what: clean"
		return
	fi
	echo "fork checks: $what: FAILED (exit $rc)"
	printf '%s\n' "$out" | sed 's/^/  /'
	[ $rc = 2 ] && fail=2 || { [ $fail = 0 ] && fail=1; }
}

step "the list of the fork's files" "$here/files.sh" check "$tree"
step "the tests of the checks" "$here/tests/run.sh"
step "no goto" "$here/check-goto.sh" "$range" "$tree"
step "no XPath key by a quoted %s" "$here/check-xpath-key.sh" "$range" "$tree"
step "a path of bgpd written by its writers only" "$here/check-path-writers.sh" "$range" "$tree"
echo "fork checks: length and complexity of the changed functions (advisory):"
"$here/report-size.py" "$range" "$tree" | sed 's/^/  /'
exit $fail
