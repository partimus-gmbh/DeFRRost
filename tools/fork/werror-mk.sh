#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# The part of the Makefile that names the C files of tools/fork/files.txt
# which compile with -Werror, as the variable fork_werror_c.
#
# An object does not record the flags it was compiled with. So the objects of
# a file that is new in the variable are removed from the build tree, and make
# compiles it again: a warning in it does not stay hidden behind an object of
# before.
#
# usage: werror-mk.sh SOURCE-TREE OUTPUT, in the top of the build tree
set -e -u -o pipefail
export LC_ALL=C

src=$1
out=$2

strict=$(bash "$src/tools/fork/files.sh" werror "$src")
before=
[ ! -e "$out" ] || before=$(sed -n 's/^fork_werror_c := //p' "$out" | tr ' ' '\n' | sort)

while IFS= read -r f; do
	[ -n "$f" ] || continue
	dir=$(dirname "$f")
	base=$(basename "$f" .c)
	# automake puts the name of a program with flags of its own in front
	rm -f -- "$dir/$base".{o,lo} "$dir"/*-"$base".{o,lo}
done < <(comm -13 <(printf '%s\n' "$before") <(printf '%s\n' "$strict"))

# the objects first: if this stops in between, the next make does it again
printf 'fork_werror_c := %s\n' "$(printf '%s' "$strict" | tr '\n' ' ')" > "$out.new"
mv -f "$out.new" "$out"
