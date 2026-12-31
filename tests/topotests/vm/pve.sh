#!/usr/bin/env bash
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# Run the topotests in VMs on a Proxmox VE host, from the rootfs and the
# kernels of build.sh. See README.md.
#
# usage: pve.sh init
#        pve.sh list
#        pve.sh check VMID
#        pve.sh upload [KERNEL...]
#        pve.sh create NAME
#        pve.sh run NAME [pytest args...]
#        pve.sh status NAME [LINES]
#        pve.sh exec NAME COMMAND...
#        pve.sh stop NAME
#        pve.sh destroy NAME
#        pve.sh prune-uploads
#        pve.sh purge-uploads
#        pve.sh builder-create NAME
#        pve.sh builder-ip NAME
#        pve.sh set-role NAME runner|builder
#
# A VM is ours only when all of these hold: its ID is in
# PVE_VMID_MIN..PVE_VMID_MAX, its name starts with PVE_NAME_PREFIX, it
# carries the tag frr-topotest-vm, and its description is exactly the
# owner marker with PVE_OWNER_TOKEN. Every command that changes a VM
# checks this again on the host, in the same SSH call, right before it
# acts, and refuses (exit 3) when a check fails or cannot be made.
#
# Each VM of ours has one persistent role, the tag frr-topotest-role-
# runner (create) or frr-topotest-role-builder (builder-create): run and
# status act on runners only, builder-ip on builders only.
#
# run, stop and destroy first reserve the VM: an SSH session holds a
# lock on the host until the command ends, a second caller is told the
# VM is busy before anything changes. The job in the guest outlives a
# lost caller, so run changes or stops a running VM only when its guest
# reports that no job runs. stop and destroy end a job.

set -eu -o pipefail
shopt -s inherit_errexit

VMSRC=$(dirname "$(readlink -f "$0")")
TAG=frr-topotest-vm
# shellcheck source=guest-sum.sh
. "$VMSRC/guest-sum.sh"
# shellcheck source=runner-lib.sh
. "$VMSRC/runner-lib.sh"

die() {
	echo "pve: $*" >&2
	exit 1
}

conf=${TOPOTEST_PVE_CONF:-${XDG_CONFIG_HOME:-$HOME/.config}/frr-topotest-vm/pve.conf}

cmd=${1:-}
[ -n "$cmd" ] || {
	sed -n '2,/^$/s/^# \{0,1\}//p' "$0" >&2
	exit 1
}
shift

if [ "$cmd" = init ]; then
	[ -r "$conf" ] || die "write $conf first, see $VMSRC/pve.conf.example"
	if grep -q '^PVE_OWNER_TOKEN=' "$conf"; then
		echo "pve: $conf already has an owner token"
	else
		printf 'PVE_OWNER_TOKEN=%s\n' "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" >> "$conf"
		echo "pve: added an owner token to $conf"
	fi
	exit 0
fi

[ -r "$conf" ] || die "no configuration $conf, see $VMSRC/pve.conf.example"
# shellcheck source=/dev/null
. "$conf"

# Every value that reaches a command on the host is checked here, so it
# can go into the remote scripts without quoting surprises.
check_var() {
	local name=$1 re=$2
	[ -n "${!name:-}" ] || die "$name is not set in $conf"
	[[ ${!name} =~ $re ]] || die "$name='${!name}' in $conf is not valid"
}
check_var PVE_HOST '^[A-Za-z0-9_.@:-]+$'
check_var PVE_STORAGE '^[A-Za-z0-9_.-]+$'
check_var PVE_DIR '^/[A-Za-z0-9_./-]+$'
check_var PVE_VMID_MIN '^[1-9][0-9]*$'
check_var PVE_VMID_MAX '^[1-9][0-9]*$'
check_var PVE_NAME_PREFIX '^[a-z][a-z0-9-]*$'
check_var PVE_OWNER_TOKEN '^[0-9a-f]{32}$'
check_var PVE_ISO_STORAGE '^[A-Za-z0-9_.-]+$'
PVE_CORES=${PVE_CORES:-8}
PVE_MEMORY=${PVE_MEMORY:-32768}
PVE_TMPFS=${PVE_TMPFS:-24G}
PVE_CACHE_GB=${PVE_CACHE_GB:-64}
for v in PVE_CORES PVE_MEMORY PVE_CACHE_GB; do
	check_var "$v" '^[1-9][0-9]*$'
done
check_var PVE_TMPFS '^[1-9][0-9]*[MG]$'
POLL=${TOPOTEST_PVE_POLL:-10}
if [ "$PVE_VMID_MIN" -lt 100 ] || [ "$PVE_VMID_MAX" -lt "$PVE_VMID_MIN" ]; then
	die "bad VM ID range $PVE_VMID_MIN..$PVE_VMID_MAX"
fi
[ "${#PVE_DIR}" -gt 4 ] || die "PVE_DIR=$PVE_DIR is too short"
: "${TOPOTEST_VM_DIR:?TOPOTEST_VM_DIR must be set (environment or $conf)}"
OUT=${TOPOTEST_VM_OUT:-$TOPOTEST_VM_DIR/out}
MARKER="frr-topotest-vm-owner=$PVE_OWNER_TOKEN"
# The runner's own directory below PVE_DIR: everything pve.sh publishes
# on the host lives there, and only what it recorded there is removed.
UP=$PVE_DIR/owner-$PVE_OWNER_TOKEN

# The functions every remote script starts with. is_ours prints why a VM
# is not ours and fails, require_ours stops the script then.
prelude() {
	cat <<-EOF
	set -eu -o pipefail
	shopt -s inherit_errexit
	MIN=$PVE_VMID_MIN MAX=$PVE_VMID_MAX PREFIX='$PVE_NAME_PREFIX' TAG='$TAG'
	MARKER='$MARKER' STORAGE='$PVE_STORAGE' DIR='$PVE_DIR' UP='$UP'
	ISOSTORE='$PVE_ISO_STORAGE' TOKEN='$PVE_OWNER_TOKEN'
	EOF
	cat <<-'EOF'
	refuse() {
		echo "pve: $*" >&2
		exit 3
	}
	is_ours() {
		local id=$1 cfg name tags desc
		[[ $id =~ ^[0-9]+$ ]] || { echo "'$id' is no VM ID"; return 1; }
		{ [ "$id" -ge "$MIN" ] && [ "$id" -le "$MAX" ]; } ||
			{ echo "VM $id is outside the ID range $MIN..$MAX"; return 1; }
		cfg=$(qm config "$id" --current 2>/dev/null < /dev/null) ||
			{ echo "cannot read the configuration of VM $id"; return 1; }
		name=$(printf '%s\n' "$cfg" | sed -n 's/^name: //p')
		tags=$(printf '%s\n' "$cfg" | sed -n 's/^tags: //p')
		desc=$(printf '%s\n' "$cfg" | sed -n 's/^description: //p')
		[[ $name == "$PREFIX"* ]] ||
			{ echo "VM $id is named '$name', not $PREFIX..."; return 1; }
		printf '%s\n' "$tags" | tr ';, ' '\n\n\n' | grep -qxF "$TAG" ||
			{ echo "VM $id lacks the tag $TAG"; return 1; }
		[ "$desc" = "$MARKER" ] ||
			{ echo "VM $id lacks our owner marker"; return 1; }
	}
	require_ours() {
		local why
		why=$(is_ours "$1") || refuse "refusing to touch VM $1: $why"
	}
	# What VM $1 has to get as scsi1, the build cache disk ($2 GB when it
	# is new), if $3 is what it has: nothing when that can stay. With
	# discard the storage gets back what the guest trims. The volume of a
	# disk stays, a disk that names its discard is as somebody wants it.
	cache_disk() {
		local id=$1 size=$2 cur=$3
		if [ -z "$cur" ]; then
			echo "$STORAGE:$size,iothread=1,discard=on,serial=topotest-cache"
			return 0
		fi
		[[ ,$cur, == *,serial=topotest-cache,* ]] ||
			refuse "VM $id has a scsi1 that is no build cache"
		[[ ${cur%%,*} =~ ^$STORAGE:vm-$id-disk-[0-9]+$ ]] ||
			refuse "VM $id: the volume of its scsi1 is not its own"
		[[ ,$cur, == *,discard=* ]] || echo "$cur,discard=on"
	}
	# Give VM $1, reserved for job $2, the new disk "$3 $4". PVE ends the
	# creation of a ZFS volume after some seconds, too few for a pool under
	# load: that error alone gets one more try. The volume of the first try
	# may still appear, unused, destroy takes it along with the VM.
	set_new_disk() {
		local id=$1 job=$2 opt=$3 value=$4 err
		if err=$(qm set "$id" "$opt" "$value" 2>&1 < /dev/null > /dev/null); then
			return 0
		fi
		printf '%s\n' "$err" >&2
		grep -q "zfs create .*failed: got timeout" <<< "$err" || return 255
		echo "pve: VM $id: the host took too long for the new volume of $opt, once more" >&2
		sleep 10
		require_reserved "$id" "$job" runner
		qm set "$id" "$opt" "$value" < /dev/null > /dev/null
	}
	# The role of VM $1: its one frr-topotest-role-* tag, else none
	vm_role() {
		local r
		r=$(qm config "$1" --current < /dev/null | sed -n 's/^tags: //p' | tr ';, ' '\n\n\n' |
			sed -n 's/^frr-topotest-role-//p')
		if [ "$(printf '%s\n' "$r" | grep -c .)" = 1 ]; then
			echo "$r"
		else
			echo none
		fi
	}
	# Our VM $1 has the role $2
	require_role() {
		local r
		require_ours "$1"
		r=$(vm_role "$1")
		[ "$r" = "$2" ] || refuse "refusing to touch VM $1: its role is $r, not $2"
	}
	# Every VM ID of the cluster. Fails when the inventory cannot be
	# read completely: a failed query is never taken for an empty
	# cluster.
	inventory() {
		local j
		j=$(pvesh get /cluster/resources --type vm --output-format json < /dev/null) ||
			refuse "cannot read the VM inventory"
		printf '%s' "$j" | python3 -c '
	import json, sys
	r = json.load(sys.stdin)
	assert isinstance(r, list)
	print(" ".join(str(int(v["vmid"])) for v in r))' || refuse "the VM inventory is not valid"
	}
	# Our VM IDs. Fails on a foreign VM in our range, since then the
	# range is not ours alone.
	our_vms() {
		local id why ids
		ids=$(inventory)
		for id in $ids; do
			[ "$id" -ge "$MIN" ] && [ "$id" -le "$MAX" ] || continue
			why=$(is_ours "$id") || refuse "VM $id in our ID range is not ours ($why), stopping"
			echo "$id"
		done
	}
	# Our VM with this exact name, or nothing.
	find_vm() {
		local want=$1 id ids found=""
		ids=$(our_vms)
		for id in $ids; do
			if [ "$(qm config "$id" --current < /dev/null | sed -n 's/^name: //p')" = "$want" ]; then
				found=$id
			fi
		done
		echo "$found"
	}
	# The job ISO of our VM ID: the name carries the prefix, the ID and
	# the owner token, nothing else is ever written or removed.
	iso_name() {
		echo "${PREFIX}vm$1-$TOKEN.iso"
	}
	iso_path() {
		pvesm status --content iso < /dev/null | awk 'NR > 1 { print $1 }' | grep -qxF "$ISOSTORE" ||
			refuse "$ISOSTORE is no ISO storage"
		pvesm path "$ISOSTORE:iso/$(iso_name "$1")" < /dev/null
	}
	# The runner's directory: made with the owner marker, or exactly
	# ours. It is made under a temporary name and renamed, so two first
	# callers cannot both make it.
	own_dir() {
		local t
		if [ ! -d "$UP" ]; then
			mkdir -p "$DIR"
			t=$(mktemp -d "$UP.new.XXXXXX")
			printf '%s\n' "$MARKER" > "$t/.owner"
			touch "$t/.inuse" "$t/published"
			mv -T "$t" "$UP" 2> /dev/null || rm -rf "$t"
		fi
		[ "$(cat "$UP/.owner" 2> /dev/null)" = "$MARKER" ] || refuse "$UP is not ours"
	}
	# Reserve VM $1 for job $2 until the caller closes our stdin. Runs
	# and uploads hold .inuse shared, so pruning never removes what one
	# of them is about to use.
	reserve_vm() {
		local id=$1 job=$2
		require_ours "$id"
		own_dir
		exec 8< "$UP/.inuse"
		flock -s 8
		exec 9> "$UP/.vm-$id.lock"
		flock -n 9 || { echo BUSY; refuse "VM $id is busy, another caller holds it"; }
		echo "$job" > "$UP/.vm-$id.job"
		echo RESERVED
		cat > /dev/null
	}
	# Hold the uploads until the caller closes our stdin, as a run does:
	# pruning waits until the caller has made its VM from them.
	hold_uploads() {
		own_dir
		exec 8< "$UP/.inuse"
		flock -s 8
		echo HELD
		cat > /dev/null
	}
	# The caller holds the reservation of VM $1 for job $2, and the VM
	# has the role $3 when given
	require_reserved() {
		require_ours "$1"
		[ -z "${3:-}" ] || require_role "$1" "$3"
		[ "$(cat "$UP/.vm-$1.job" 2> /dev/null)" = "$2" ] ||
			refuse "VM $1 is not reserved for job $2"
		! flock -n "$UP/.vm-$1.lock" true ||
			refuse "the reservation of VM $1 for job $2 is gone"
	}
	# An artifact: a directory below $UP with its files and SHA256SUMS,
	# which is written only after the files were verified.
	artifact_ok() {
		local rel=$1 sums=$2
		[ -r "$UP/$rel/SHA256SUMS" ] && [ "$(cat "$UP/$rel/SHA256SUMS")" = "$sums" ]
	}
	# Publish artifact $1 with the sums $2 from a tar on stdin: once,
	# under a lock per artifact, from a staging directory of its own.
	# A verified artifact is reused and never removed.
	publish() {
		local rel=$1 sums=$2 stage
		[[ $rel =~ ^(images|kernels)/[a-z0-9.-]+-[0-9a-f]{12}$ ]] || refuse "bad artifact name $rel"
		own_dir
		exec 8< "$UP/.inuse"
		flock -s 8
		mkdir -p "$UP/${rel%%/*}"
		exec 7> "$UP/.lock-${rel//\//_}"
		flock 7
		if artifact_ok "$rel" "$sums"; then
			cat > /dev/null
			return 0
		fi
		[ ! -e "$UP/$rel" ] || refuse "$UP/$rel exists and differs, not touching it"
		stage=$(mktemp -d "$UP/.stage.XXXXXX")
		tar -C "$stage" --no-same-owner -xf -
		(cd "$stage" && printf '%s\n' "$sums" | sha256sum -c --quiet --strict -) ||
			{ rm -rf "$stage"; refuse "the upload of $rel is damaged"; }
		printf '%s\n' "$sums" > "$stage/SHA256SUMS"
		mv -T "$stage" "$UP/$rel"
		echo "$rel" >> "$UP/published"
	}
	# The guest of VM $1 has opened the port of its agent, by QEMU's
	# word. An agent asked before that costs the time limit of qm and
	# leaves an error in the host's log.
	agent_open() {
		echo 'info qtree' | timeout 10 qm monitor "$1" 2> /dev/null |
			grep -A8 'name = "org.qemu.guest_agent.0"' |
			grep 'port [0-9]*, guest on' > /dev/null
	}
	# guest-exec through the agent: prints the output, exits with the
	# command's exit code
	gexec() {
		local id=$1 t=$2
		shift 2
		require_ours "$id"
		qm guest exec "$id" --timeout "$t" -- "$@" < /dev/null | python3 -c '
	import json, sys
	r = json.load(sys.stdin)
	sys.stdout.write(r.get("out-data", ""))
	sys.stderr.write(r.get("err-data", ""))
	sys.exit(r.get("exitcode", 1) if r.get("exited") else 124)'
	}
	# One file of the guest through the agent's file-read
	gread() {
		require_ours "$1"
		pvesh get "/nodes/$(hostname)/qemu/$1/agent/file-read" --file "$2" \
			--output-format json < /dev/null |
			python3 -c 'import json,sys; r = json.load(sys.stdin); assert not r.get("truncated"); sys.stdout.write(r["content"])'
	}
	EOF
}

remote() {
	local script=$1
	shift
	ssh -o BatchMode=yes -o ServerAliveInterval=30 "$@" "$PVE_HOST" \
		"bash -c $(printf '%q' "$(prelude)
$script")"
}

vmname() {
	[[ ${1:-} =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "bad VM name '${1:-}'"
	echo "$PVE_NAME_PREFIX$1"
}

# The ID of our VM NAME, or fail.
vmid_of() {
	local id
	id=$(remote "find_vm '$(vmname "$1")'")
	[ -n "$id" ] || die "no VM $(vmname "$1") of ours"
	echo "$id"
}

# Reserve VM $1: sets JOB. The SSH session holding the reservation reads
# from a pipe of this script, so the reservation ends with the script.
JOB=""
reserve() {
	local line=""
	JOB=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
	coproc RES { remote "reserve_vm $1 $JOB" 2>&1; }
	IFS= read -r -t 120 line <&"${RES[0]}" || true
	[ "$line" = RESERVED ] || die "cannot reserve VM $1: $line"
}

# Hold the uploads on the host until this script ends: from the upload
# of an artifact until the VM made from it exists, prune-uploads and
# purge-uploads refuse to remove anything.
hold_uploads() {
	local line=""
	coproc HOLD { remote "hold_uploads" 2>&1; }
	IFS= read -r -t 120 line <&"${HOLD[0]}" || true
	[ "$line" = HELD ] || die "cannot hold the uploads: $line"
}

# Publish the files $3... of local directory $2 as artifact $1, unless
# the host has it verified already.
publish() {
	local rel=$1 dir=$2 sums
	shift 2
	sums=$(cd "$dir" && sha256sum "$@")
	if remote "artifact_ok '$rel' '$sums'"; then
		return 0
	fi
	echo "pve: uploading $rel" >&2
	tar -C "$dir" -cf - "$@" | remote "publish '$rel' '$sums'"
}

# The outputs of build.sh are read under a shared lock on them, as
# run.sh does: build.sh replaces them only when nobody reads them, so
# the image, its checksum and the kernels come from one build.
lock_out() {
	[ -d "$OUT" ] || die "no build in $OUT, run build.sh first"
	exec 7>> "$OUT/.lock"
	flock -s 7
}
unlock_out() {
	exec 7>&-
}

# The root disk: rootfs.img of build.sh as compressed qcow2. Sets DISK
# (artifact) and DISKSUM (12 hex digits of the rootfs). The conversion
# runs once per rootfs, under a lock of its own: a second caller waits
# for it and takes its result.
DISK="" DISKSUM=""
upload_disk() {
	local img=$OUT/rootfs.img d t
	if [ ! -r "$img" ] || [ ! -r "$OUT/manifest/rootfs.img.sha256" ]; then
		die "no $img, run build.sh first"
	fi
	DISKSUM=$(cut -c1-12 "$OUT/manifest/rootfs.img.sha256")
	[[ $DISKSUM =~ ^[0-9a-f]{12}$ ]] || die "no checksum in $OUT/manifest/rootfs.img.sha256"
	guest_matches "$OUT" || die "the rootfs in $OUT has other guest scripts than $VMSRC, run build.sh"
	d=$TOPOTEST_VM_DIR/pve-upload/rootfs-$DISKSUM
	mkdir -p "$d"
	exec 6> "$d/.lock"
	flock 6
	if [ ! -r "$d/rootfs.qcow2" ]; then
		# what an interrupted conversion left, nobody else converts now
		rm -f "$d"/.rootfs.qcow2.*
		t=$(mktemp "$d/.rootfs.qcow2.XXXXXX")
		echo "pve: converting $img" >&2
		qemu-img convert -c -O qcow2 "$img" "$t"
		mv "$t" "$d/rootfs.qcow2"
	fi
	exec 6>&-
	DISK=images/rootfs-$DISKSUM
	publish "$DISK" "$d" rootfs.qcow2
}

# A kernel and its initramfs (with its modules). Sets KDIR (artifact).
KDIR=""
upload_kernel() {
	local k=$1 K=$OUT/kernels/$1 sum
	[[ $k =~ ^[a-z0-9][a-z0-9.-]*$ ]] || die "bad kernel name $k"
	if [ ! -r "$K/vmlinuz" ] || [ ! -r "$K/initramfs.img" ]; then
		die "no kernel $k in $OUT, run build.sh"
	fi
	sum=$(cat "$K/vmlinuz" "$K/initramfs.img" | sha256sum | cut -c1-12)
	KDIR=kernels/$k-$sum
	publish "$KDIR" "$K" vmlinuz initramfs.img
}

# The kernels of the current build, as artifact names
current_kernels() {
	local K k
	for K in "$OUT"/kernels/*/; do
		if [ ! -r "$K/vmlinuz" ] || [ ! -r "$K/initramfs.img" ]; then
			continue
		fi
		k=$(basename "$K")
		echo "kernels/$k-$(cat "$K/vmlinuz" "$K/initramfs.img" | sha256sum | cut -c1-12)"
	done
}

# Remove the published artifacts that no VM of ours boots and that are
# not in $1 (artifact names). Only names recorded in published, only
# while no run or upload is active, only after the full inventory.
remove_uploads() {
	remote "
	[ -d \"\$UP\" ] || { echo 'pve: nothing published'; exit 0; }
	[ \"\$(cat \"\$UP/.owner\" 2> /dev/null)\" = \"\$MARKER\" ] || refuse \"\$UP is not ours\"
	exec 8< \"\$UP/.inuse\"
	flock -x -n 8 || refuse 'a run or an upload is active, try later'
	ids=\$(our_vms)
	keep=' $1 '
	for id in \$ids; do
		k=\$(qm config \$id --current < /dev/null | sed -n 's#^args: -kernel [^ ]*/\\(kernels/[^/ ]*\\)/vmlinuz.*#\\1#p')
		[ -z \"\$k\" ] || keep=\"\$keep\$k \"
	done
	freed=0
	: > \"\$UP/published.new\"
	while read -r rel; do
		[[ \$rel =~ ^(images|kernels)/[a-z0-9.-]+-[0-9a-f]{12}\$ ]] || continue
		case \"\$keep\" in *\" \$rel \"*)
			echo \"\$rel\" >> \"\$UP/published.new\"
			continue ;;
		esac
		if [ -d \"\$UP/\$rel\" ]; then
			freed=\$((freed + \$(du -sb \"\$UP/\$rel\" | cut -f1)))
			echo \"pve: removing \$rel\"
			rm -rf \"\${UP:?}/\$rel\"
		fi
	done < \"\$UP/published\"
	mv \"\$UP/published.new\" \"\$UP/published\"
	# the staging of interrupted uploads, no upload is active
	rm -rf \"\$UP\"/.stage.*
	echo \"pve: freed \$((freed / 1048576)) MiB in \$UP\"
	"
}

# The job ISO in directory $1 for tree $2 and the arguments $3...: no
# file system, a 2048 byte header and a zstd tar of the tracked files
# of the tree as they are in the working directory, the file list and
# the job. The list has only the files the working directory has
# (tree_files), so a file tar cannot read is an error.
make_job_iso() {
	local stage=$1 tree=$2
	shift 2
	tree_files "$tree" "$stage/git-ls-files"
	{
		for v in TOPOTEST_CLEAN TOPOTEST_VERBOSE TOPOTEST_DOC TOPOTEST_SANITIZER; do
			printf 'export %s=%q\n' "$v" "${!v:-}"
		done
		# the guest's /tmp is in memory, the build cache on its disk
		echo 'export TOPOTEST_RUNDIR_DISK=/root/persist/.topotest-rundir'
		printf 'set --'
		printf ' %q' "$@"
		printf '\n'
	} > "$stage/job"
	(cd "$tree" && tar --null -T "$stage/git-ls-files" \
		--transform 's,^,tree/,S' -cf "$stage/in.tar")
	# TOPOTEST_USR_LOCAL: tarballs (whitespace separated paths) that the
	# build script unpacks under /usr/local before it configures FRR, for
	# a library the root image lacks. They travel as files of the tree in
	# .topotest-usr-local/, listed like tracked files.
	local t n=0
	for t in ${TOPOTEST_USR_LOCAL:-}; do
		[ -r "$t" ] || die "TOPOTEST_USR_LOCAL: cannot read $t"
		n=$((n + 1))
		mkdir -p "$stage/tree/.topotest-usr-local"
		cp "$t" "$stage/tree/.topotest-usr-local/$n-$(basename "$t")"
		printf '.topotest-usr-local/%s\0' "$n-$(basename "$t")" >> "$stage/git-ls-files"
	done
	[ "$n" = 0 ] || tar -C "$stage" -rf "$stage/in.tar" tree/.topotest-usr-local
	tar -C "$stage" -rf "$stage/in.tar" ./job ./git-ls-files
	zstd -q -T0 -3 --rm "$stage/in.tar" -o "$stage/in.tar.zst"
	printf 'TOPOTEST-IO 1 %d %s\n' "$(stat -c %s "$stage/in.tar.zst")" \
		"$(sha256sum < "$stage/in.tar.zst" | cut -d' ' -f1)" > "$stage/job.iso"
	truncate -s 2048 "$stage/job.iso"
	cat "$stage/in.tar.zst" >> "$stage/job.iso"
	truncate -s $((($(stat -c %s "$stage/job.iso") + 2047) / 2048 * 2048)) "$stage/job.iso"
}

case "$cmd" in
list)
	# shellcheck disable=SC2016 # expanded on the host
	remote '
	ids=$(inventory)
	for id in $ids; do
		[ "$id" -ge "$MIN" ] && [ "$id" -le "$MAX" ] || continue
		if why=$(is_ours "$id"); then
			echo "$id $(qm config "$id" --current | sed -n "s/^name: //p") $(vm_role "$id") $(qm status "$id" | sed "s/status: //")"
		else
			echo "$id NOT OURS: $why"
		fi
	done'
	;;
check)
	# read-only: tells whether VMID passes every ownership check
	[[ ${1:-} =~ ^[0-9]+$ ]] || die "usage: pve.sh check VMID"
	remote "if why=\$(is_ours $1); then echo 'VM $1 is ours'; else echo \"VM $1 is not ours: \$why\"; exit 3; fi"
	;;
upload)
	lock_out
	upload_disk
	ks=${*:-$(ls "$OUT/kernels")}
	for k in $ks; do upload_kernel "$k"; done
	unlock_out
	echo "pve: uploads done"
	;;
create)
	name=$(vmname "${1:-}")
	hold_uploads
	lock_out
	upload_disk
	unlock_out
	remote "
	found=\$(find_vm '$name')
	[ -z \"\$found\" ] || refuse '$name exists as VM '\$found
	used=\$(inventory)
	id=''
	for c in \$(seq \$MIN \$MAX); do
		case \" \$used \" in *\" \$c \"*) continue ;; esac
		id=\$c
		break
	done
	[ -n \"\$id\" ] || refuse 'no free VM ID in our range'
	# qm create fails when the ID exists, it never overwrites a VM
	qm create \$id --name '$name' --tags \"\$TAG;frr-topotest-role-runner;frr-topotest-disk-$DISKSUM\" --description \"\$MARKER\" \
		--ostype l26 --cpu host --cores $PVE_CORES --memory $PVE_MEMORY \
		--serial0 socket --vga std --agent enabled=1 \
		--scsihw virtio-scsi-single \
		--scsi0 \"\$STORAGE:0,import-from=\$UP/$DISK/rootfs.qcow2,iothread=1,ro=1\" \
		--scsi1 \"\$(cache_disk \$id $PVE_CACHE_GB '')\" \
		--ide2 none,media=cdrom --boot order=scsi0 --onboot 0 < /dev/null > /dev/null
	require_ours \$id
	echo \"pve: created VM \$id $name\"
	"
	;;
run)
	name=$(vmname "${1:-}")
	shift
	kernel=${TOPOTEST_VM_KERNEL:-mainline}
	logs=${TOPOTEST_LOGS:?TOPOTEST_LOGS must be set}
	tree=${TOPOTEST_FRR:-$(git rev-parse --show-toplevel)}
	# The log directory is this run's alone and starts empty, as in
	# run.sh: the results in it are this job's. The staging directory
	# is this invocation's.
	mkdir -p "$logs"
	logs=$(readlink -f "$logs")
	reserve_logs 4 "$logs" || exit 1
	mkdir -p "$TOPOTEST_VM_DIR/pve-stage"
	work=$(mktemp -d "$TOPOTEST_VM_DIR/pve-stage/run.XXXXXX")
	trap 'rm -rf "$work"' EXIT
	short=${name#"$PVE_NAME_PREFIX"}
	id=$(vmid_of "$short")
	remote "require_role $id runner"
	reserve "$id"
	lock_out
	upload_disk
	upload_kernel "$kernel"
	unlock_out
	args="-kernel $UP/$KDIR/vmlinuz -initrd $UP/$KDIR/initramfs.img -append 'console=tty0 console=ttyS0 panic=-1 loglevel=4 mitigations=off topotest.pve topotest.overlay=$PVE_TMPFS topotest.userland=$DISKSUM'"

	stage=$work/in
	mkdir "$stage"
	make_job_iso "$stage" "$tree" "$@"

	echo "pve: VM $id ($name), kernel $kernel, job $JOB, logs $logs"
	# Every job runs on a fresh boot, so nothing of the last job is left
	# in the guest: no file it installed into the overlay, no process,
	# no kernel state it changed. The VM is stopped (once its guest
	# reported that no job runs), brought to the current disks, kernel
	# and job ISO, and started. The tag frr-topotest-disk-<sum> records
	# which root disk it has, another one is replaced. The job ISO comes
	# on stdin.
	remote "
	require_reserved $id $JOB runner
	cfg=\$(qm config $id --current < /dev/null)
	tags=\$(printf '%s\n' \"\$cfg\" | sed -n 's/^tags: //p' | tr ';, ' '\n\n\n')
	# A job outlives the caller that started it: a running VM is stopped
	# only when its guest says no job runs.
	if [ \"\$(qm status $id < /dev/null)\" != 'status: stopped' ]; then
		why=\$(gexec $id 60 /usr/local/sbin/topotest-vm-job idle 2>&1) ||
			refuse \"VM $id may still run a job (\$why), see pve.sh status $short, end it with pve.sh stop $short\"
		require_reserved $id $JOB runner
		qm stop $id < /dev/null
	fi
	[ \"\$(qm status $id < /dev/null)\" = 'status: stopped' ] || refuse 'VM $id did not stop'
	if ! grep -qxF 'frr-topotest-disk-$DISKSUM' <<< \"\$tags\"; then
		# The root disk of a runner is a read-only volume of its own. It is
		# swapped, and exactly the volume this swap detaches goes: no other
		# volume of the VM is ever unlinked.
		old=\$(printf '%s\n' \"\$cfg\" | sed -n 's/^scsi0: //p')
		vol=\${old%%,*}
		if ! [[ \$vol =~ ^\$STORAGE:vm-$id-disk-[0-9]+\$ ]] || [[ ,\$old, != *,ro=1,* ]]; then
			refuse \"VM $id: scsi0 '\$old' is no read-only root disk of its own\"
		fi
		echo 'pve: VM $id gets the root disk $DISK' >&2
		require_reserved $id $JOB runner
		set_new_disk $id $JOB --scsi0 \"\$STORAGE:0,import-from=\$UP/$DISK/rootfs.qcow2,iothread=1,ro=1\"
		u=\$(qm config $id < /dev/null | awk -v v=\"\$vol\" '\$1 ~ /^unused[0-9]+:\$/ && \$2 == v { print substr(\$1, 1, length(\$1) - 1) }')
		if [ \"\$(printf '%s\n' \"\$u\" | grep -c .)\" = 1 ]; then
			require_reserved $id $JOB runner
			qm disk unlink $id --idlist \$u --force 1 < /dev/null > /dev/null
		else
			echo \"pve: VM $id: the old root disk \$vol is not unused once, left in place\" >&2
		fi
		require_reserved $id $JOB runner
		qm set $id --tags \"\$TAG;frr-topotest-role-runner;frr-topotest-disk-$DISKSUM\" < /dev/null > /dev/null
	fi
	disk=\$(cache_disk $id $PVE_CACHE_GB \"\$(printf '%s\n' \"\$cfg\" | sed -n 's/^scsi1: //p')\")
	if [ -n \"\$disk\" ]; then
		echo 'pve: VM $id gets a build cache disk with discard' >&2
		require_reserved $id $JOB runner
		set_new_disk $id $JOB --scsi1 \"\$disk\"
	fi
	require_reserved $id $JOB runner
	path=\$(iso_path $id)
	cat > \"\$path.part\"
	mv \"\$path.part\" \"\$path\"
	require_reserved $id $JOB runner
	qm set $id --args \"$args\" --ide2 \"\$ISOSTORE:iso/\$(iso_name $id),media=cdrom\" < /dev/null > /dev/null
	require_reserved $id $JOB runner
	qm start $id < /dev/null
	# The guest agent answers once the guest init runs. After a minute
	# it is asked also without QEMU's word that its port is open.
	begin=\$SECONDS
	while [ \$((SECONDS - begin)) -lt 600 ]; do
		if agent_open $id || [ \$((SECONDS - begin)) -ge 60 ]; then
			qm agent $id ping < /dev/null > /dev/null 2>&1 && exit 0
		fi
		[ \"\$(qm status $id < /dev/null)\" = 'status: running' ] || break
		sleep 0.5
	done
	echo 'pve: VM $id did not come up, its console: qm terminal $id' >&2
	require_reserved $id $JOB runner
	qm stop $id < /dev/null
	exit 3
	" < "$stage/job.iso"
	rm -rf "$stage"
	remote "require_reserved $id $JOB runner; gexec $id 300 /usr/local/sbin/topotest-vm-job start $JOB"
	echo "pve: job started, progress: $0 status $short, console: qm terminal $id"

	# Follow the job output until the job ends. A lost agent reply is
	# retried a few times before giving up.
	off=0
	fails=0
	while :; do
		if ! reply=$(remote "gexec $id 60 /usr/local/sbin/topotest-vm-job poll $JOB $off"); then
			fails=$((fails + 1))
			[ $fails -lt 5 ] || die "lost the guest agent of VM $id, see: $0 status $short"
			sleep "$POLL"
			continue
		fi
		fails=0
		read -r st rc size <<< "$(head -n 1 <<< "$reply")"
		delta=$(sed -n 2p <<< "$reply")
		if [ -n "$delta" ]; then
			base64 -d <<< "$delta"
			off=$((off + $(base64 -d <<< "$delta" | wc -c)))
		fi
		[ "$off" -lt "$size" ] && continue
		[ "$st" = "done" ] && break
		[ "$st" = running ] || die "VM $id has no job running (state $st)"
		sleep "$POLL"
	done

	# The results: the guest packs them into parts the agent can read
	manifest=$(remote "gexec $id 900 /usr/local/sbin/topotest-vm-job pack $JOB ${TOPOTEST_PVE_LOGS:-}") ||
		die "VM $id cannot pack the results of job $JOB"
	read -r magic ver nparts total <<< "$(head -n 1 <<< "$manifest")"
	[ "$magic" = TOPOTEST-OUT ] || die "VM $id packed no results: $manifest"
	[ "$ver" = 2 ] || die "VM $id packs its results in format $ver, rebuild its rootfs with build.sh"
	parts=$(sed -n '2,$p' <<< "$manifest" | awk '{ print $1 "=" $2 }')
	stage=$work/out
	mkdir "$stage"
	remote "
	require_reserved $id $JOB runner
	for p in $(echo "$parts" | tr '\n' ' '); do
		sum=\${p%%=*}
		f=/run/topotest-vm-out/\${p#*=}
		b=\$(gread $id \$f)
		[ \"\$(printf '%s' \"\$b\" | sha256sum | cut -d' ' -f1)\" = \"\$sum\" ] ||
			refuse \"part \$f of VM $id is damaged\"
		printf '%s' \"\$b\" | base64 -d
	done
	" > "$stage/stream.zst"
	[ "$(echo "$parts" | grep -c .)" = "$nparts" ] || die "VM $id: manifest lists $nparts parts"
	[ "$(sha256sum < "$stage/stream.zst" | cut -d' ' -f1)" = "$total" ] ||
		die "the results of VM $id are damaged"
	reserved 4 "$logs" || die "$logs was replaced during the run, not writing the results of job $JOB there"
	# one tar archive: the results first, then the logs
	zstd -q -d < "$stage/stream.zst" | tar -C "$logs" --warning=no-timestamp -xf -
	rm -rf "$stage"
	exit "$rc"
	;;
status)
	# the last lines of the job output, through the guest agent
	id=$(vmid_of "${1:-}")
	remote "
	require_role $id runner
	if [ \"\$(qm status $id < /dev/null)\" != 'status: running' ]; then
		echo 'pve: VM $id is stopped'
		exit 0
	fi
	gexec $id 30 /usr/local/sbin/topotest-vm-job status ${2:-20}
	"
	;;
exec)
	# a command in the guest through the agent, for debugging
	id=$(vmid_of "${1:-}")
	shift
	[ $# -gt 0 ] || die "usage: pve.sh exec NAME COMMAND..."
	remote "gexec $id 300 $(printf '%q ' "$@")"
	;;
stop)
	id=$(vmid_of "${1:-}")
	reserve "$id"
	# ends a running job, an idle guest writes its build cache out first
	remote "
	require_reserved $id $JOB
	if [ \"\$(qm status $id < /dev/null)\" = 'status: running' ]; then
		gexec $id 60 /usr/local/sbin/topotest-vm-job idle > /dev/null 2>&1 || true
	fi
	require_reserved $id $JOB
	qm stop $id < /dev/null
	"
	;;
destroy)
	id=$(vmid_of "${1:-}")
	reserve "$id"
	echo "pve: destroying our VM $id ($(vmname "$1"))"
	remote "
	require_reserved $id $JOB
	if [ \"\$(qm status $id < /dev/null)\" != 'status: stopped' ]; then
		require_reserved $id $JOB
		qm stop $id < /dev/null
	fi
	require_reserved $id $JOB
	qm destroy $id --destroy-unreferenced-disks 1 --purge 1 < /dev/null
	# its job ISO, by the exact name with ID and owner token
	path=\$(iso_path $id)
	rm -f \"\$path\" \"\$path.part\"
	"
	;;
prune-uploads)
	# what neither the current build nor one of our VMs uses
	keep=""
	lock_out
	if [ -r "$OUT/manifest/rootfs.img.sha256" ]; then
		keep="images/rootfs-$(cut -c1-12 "$OUT/manifest/rootfs.img.sha256")"
	fi
	keep="$keep $(current_kernels | tr '\n' ' ')"
	unlock_out
	remove_uploads "$keep"
	;;
purge-uploads)
	# everything published, except the kernels our VMs boot
	remove_uploads ""
	;;
builder-create)
	# A build VM for kernels: network, a disk of its own, cloud-init
	# with the key PVE_BUILDER_SSH_KEY for the image's default user.
	name=$(vmname "${1:-}")
	check_var PVE_BRIDGE '^[A-Za-z0-9_.-]+$'
	PVE_BUILDER_CORES=${PVE_BUILDER_CORES:-32}
	PVE_BUILDER_MEMORY=${PVE_BUILDER_MEMORY:-32768}
	PVE_BUILDER_DISK_GB=${PVE_BUILDER_DISK_GB:-200}
	for v in PVE_BUILDER_CORES PVE_BUILDER_MEMORY PVE_BUILDER_DISK_GB; do
		check_var "$v" '^[1-9][0-9]*$'
	done
	[ -r "${PVE_BUILDER_SSH_KEY:-}" ] || die "PVE_BUILDER_SSH_KEY in $conf names no public key file"
	key=$(head -n 1 "$PVE_BUILDER_SSH_KEY")
	[[ $key =~ ^ssh-[a-z0-9-]+\ [A-Za-z0-9+/=]+ ]] || die "$PVE_BUILDER_SSH_KEY holds no SSH public key"
	key=${key%% *}\ $(cut -d' ' -f2 <<< "$key")
	read -r file sum512 url < <(grep -v '^#' "$VMSRC/builder-image.lock" | awk 'NF' | head -n 1)
	dl=$TOPOTEST_VM_DIR/downloads
	mkdir -p "$dl"
	# once per file under a lock of its own, verified before it is kept
	exec 6> "$dl/.$file.lock"
	flock 6
	if [ ! -e "$dl/$file" ]; then
		echo "pve: downloading $file" >&2
		t=$(mktemp "$dl/.$file.XXXXXX")
		curl -sSfL --retry 3 -o "$t" "$url"
		echo "$sum512  $t" | sha512sum -c --quiet - || { rm -f "$t"; die "checksum mismatch for $file"; }
		mv "$t" "$dl/$file"
	fi
	exec 6>&-
	echo "$sum512  $dl/$file" | sha512sum -c --quiet - || die "checksum mismatch for $file"
	img=images/builder-${sum512:0:12}
	d=$TOPOTEST_VM_DIR/pve-upload/builder-${sum512:0:12}
	mkdir -p "$d"
	ln -f "$dl/$file" "$d/builder.qcow2" 2> /dev/null || cp "$dl/$file" "$d/builder.qcow2"
	hold_uploads
	publish "$img" "$d" builder.qcow2
	remote "
	found=\$(find_vm '$name')
	[ -z \"\$found\" ] || refuse '$name exists as VM '\$found
	used=\$(inventory)
	id=''
	for c in \$(seq \$MIN \$MAX); do
		case \" \$used \" in *\" \$c \"*) continue ;; esac
		id=\$c
		break
	done
	[ -n \"\$id\" ] || refuse 'no free VM ID in our range'
	keyf=\$(mktemp)
	printf '%s\n' '$key' > \"\$keyf\"
	qm create \$id --name '$name' --tags \"\$TAG;frr-topotest-role-builder\" --description \"\$MARKER\" \
		--ostype l26 --cpu host --cores $PVE_BUILDER_CORES --memory $PVE_BUILDER_MEMORY \
		--serial0 socket --vga serial0 --agent enabled=1 \
		--scsihw virtio-scsi-single \
		--scsi0 \"\$STORAGE:0,import-from=\$UP/$img/builder.qcow2,iothread=1,discard=on\" \
		--ide2 \"\$STORAGE:cloudinit\" --boot order=scsi0 --onboot 0 \
		--net0 virtio,bridge=$PVE_BRIDGE --ipconfig0 ip=dhcp \
		--sshkeys \"\$keyf\" < /dev/null > /dev/null
	rm -f \"\$keyf\"
	require_ours \$id
	qm disk resize \$id scsi0 ${PVE_BUILDER_DISK_GB}G < /dev/null > /dev/null
	require_ours \$id
	qm start \$id < /dev/null
	echo \"pve: created and started build VM \$id $name\" >&2
	# cloud-init prints the address on the serial console
	timeout 300 socat -u UNIX-CONNECT:/var/run/qemu-server/\$id.serial0 STDOUT 2> /dev/null |
		grep -a -m 1 -oE 'ci-info: \\| *[a-z0-9]+ *\\| *True *\\| *[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+' |
		sed 's/.*| *//' || true
	"
	;;
builder-ip)
	# the IPv4 address of a build VM, through its guest agent
	id=$(vmid_of "${1:-}")
	remote "
	require_role $id builder
	qm guest cmd $id network-get-interfaces < /dev/null |
		python3 -c 'import json, sys; a = [x[\"ip-address\"] for i in json.load(sys.stdin) if i.get(\"name\") != \"lo\" for x in i.get(\"ip-addresses\", []) if x.get(\"ip-address-type\") == \"ipv4\"]; print(a[0]) if a else sys.exit(1)'
	"
	;;
set-role)
	# the role of a VM made before roles existed: only a VM without one
	# gets it, a role is never changed
	id=$(vmid_of "${1:-}")
	role=${2:-}
	case "$role" in runner | builder) ;; *) die "usage: pve.sh set-role NAME runner|builder" ;; esac
	reserve "$id"
	remote "
	require_reserved $id $JOB
	[ \"\$(vm_role $id)\" = none ] || refuse \"VM $id has the role \$(vm_role $id) already\"
	! qm config $id --current < /dev/null | sed -n 's/^tags: //p' | tr ';, ' '\n\n\n' | grep -q '^frr-topotest-role-' ||
		refuse 'VM $id has more than one role tag, fix its tags by hand'
	tags=\$(qm config $id --current < /dev/null | sed -n 's/^tags: //p')
	require_reserved $id $JOB
	qm set $id --tags \"\$tags;frr-topotest-role-$role\" < /dev/null > /dev/null
	echo \"pve: VM $id is a $role\"
	"
	;;
*)
	die "unknown command $cmd"
	;;
esac
