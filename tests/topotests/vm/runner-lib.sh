# shellcheck shell=bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Sourced by run.sh, pve.sh and rm.sh, with VMSRC set to this directory.
#
# The tree under test goes into a job as the list of tracked files that
# its working directory has (tree_files), the same list for the copy,
# the build cache and the tree's own build script.
#
# Every directory a run writes belongs to that run alone. A build cache
# or a log directory is reserved: the run holds an exclusive lock on the
# directory itself (its inode, whatever path names it) from before it
# looks into it until the run and everything it started end, and rm.sh
# takes the same lock before it removes one. A second run of a reserved
# directory is refused before it reads, cleans or writes anything.

# shellcheck source=idmap.sh
. "$VMSRC/idmap.sh"

# The path $2 still names the directory reserved on file descriptor $1
reserved() {
	[ "$(stat -c %d:%i -- "$2" 2> /dev/null)" = "$(stat -L -c %d:%i "/dev/fd/$1" 2> /dev/null)" ]
}

# Reserve the directory $2 on file descriptor $1 for the rest of the
# calling process and its children, $3 names it in messages. With $4
# "make" a missing directory is made, else it must exist.
reserve_dir() {
	local fd=$1 dir=$2 what=$3 make=${4:-} i
	for i in 1 2 3; do
		[ "$make" != make ] || mkdir -p -- "$dir" || return 1
		[ -d "$dir" ] || {
			echo "topotest-vm: no $what $dir" >&2
			return 1
		}
		eval "exec $fd< \"\$dir\"" || return 1
		if ! flock -n "$fd"; then
			eval "exec $fd<&-"
			echo "topotest-vm: $what $dir is in use by another run" >&2
			return 1
		fi
		# rm.sh may have removed it between the open and the lock
		reserved "$fd" "$dir" && return 0
		eval "exec $fd<&-"
	done
	echo "topotest-vm: $what $dir keeps being replaced, not using it" >&2
	return 1
}

# Reserve the log directory $2 on file descriptor $1 and empty it, so
# it holds nothing but the results of this run. A log directory is new,
# empty or one of an earlier run (it has .topotest-vm/), any other is
# refused. The guest's files may belong to subordinate ids (idmap.sh),
# so they are removed with the id map when the user has one.
reserve_logs() {
	local fd=$1 dir=$2
	reserve_dir "$fd" "$dir" "log directory" make || return 1
	if [ ! -d "$dir/.topotest-vm" ] && [ -n "$(ls -A -- "$dir")" ]; then
		echo "topotest-vm: $dir holds files but is no log directory of the topotest VM, use a new or empty directory" >&2
		return 1
	fi
	{
		vm_idmap 2> /dev/null &&
			unshare "${IDMAP[@]}" find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + 2> /dev/null
	} || find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + || {
		echo "topotest-vm: cannot empty the log directory $dir" >&2
		return 1
	}
	mkdir "$dir/.topotest-vm"
}

# Write to $2 the tracked files of the git tree $1 that its working
# directory has, NUL separated and sorted: the file list a job copies
# and builds. A tracked file deleted in the working directory but not
# in the index is left out, so the list names no file the tree lacks
# and an older build script (which syncs the list) does not stop on it.
tree_files() {
	local tree=$1 list=$2
	git -C "$tree" ls-files -z > "$list.all" &&
		git -C "$tree" ls-files -z --deleted > "$list.deleted" || {
		rm -f "$list.all" "$list.deleted"
		echo "topotest-vm: $tree is no git tree" >&2
		return 1
	}
	LC_ALL=C comm -z -23 <(LC_ALL=C sort -zu "$list.all") \
		<(LC_ALL=C sort -zu "$list.deleted") > "$list"
	rm -f "$list.all" "$list.deleted"
}
