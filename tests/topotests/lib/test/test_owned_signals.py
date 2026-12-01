#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
No topotest code signals a process it does not hold.

The nodes of a topology share one PID namespace with every other test
running on the machine. A PID read from a pidfile, from `echo $!` or from
an earlier listing names the process it was read for only until that
process is reaped, then the kernel gives the number to the next process
anywhere on the machine. On the runner VMs (pid_max 32768, 32 workers)
that takes about a second: a `kill -KILL` of a bgpd that had already
exited killed the namespace process of another test's host, and a stop
that waited for /proc/<pid> to go away waited on a stranger and sent it
SIGXCPU.

So a process that is not our own unreaped child is signalled only through
munet.ownedproc.OwnedProcess, which holds it by a pidfd after proving it
is the node's process (node.claim_process(), node.claim_pidfile()). This
test fails on every line that signals or probes a process by number, or
by name (pkill and killall reach every node on the machine).
"""

import os
import re
import shutil
import subprocess
import tempfile

import pytest

TOPOTESTS = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
)

RULES = [
    # the operand may be quoted, $$ is the shell itself, $(jobs -rp) the
    # jobs the shell has not reaped (it is their only reaper)
    (
        re.compile(
            r"\bkill\s+(-[A-Za-z0-9]+\s+)*(--\s+)?[\"']?"
            r"(?!\$\$|\$\(jobs -rp\))[$`%{0-9]"
        ),
        "shell kill of a PID number",
    ),
    (
        re.compile(r"[\"']kill[\"']\s*,"),
        "kill(1) of a PID number from an argument list",
    ),
    (re.compile(r"\bos\.kill(pg)?\("), "os.kill() of a PID number"),
    (re.compile(r"\b(pkill|killall)\b"), "kill by name reaches every node"),
    (re.compile(r"test\s+-[de]\s+/proc/[$%{]"), "liveness probe by PID number"),
    (
        re.compile(r"\bpidof\b|\bpgrep\s+(?!-P\b|=)"),
        "lookup by name sees every node",
    ),
]

# Own children that only the signalling process itself reaps, so the
# number cannot be reused while it signals, with the reason
ALLOWED = {
    # mutini forwards signals to the one child it forked and exits as soon
    # as it has reaped it
    "munet/mutini.py": "own child, reaped only by mutini, which then exits",
    # the legacy probe it shows taking a stranger for the daemon, in a PID
    # namespace of its own
    "lib/test/test_ownedproc.py": "the legacy probe under test",
}

# A child is reaped by its owner alone: the Popen or the asyncio
# transport that started it, or the holder of its pidfd. A sweep that
# reaps any exited child takes the status from its owner, and the
# owner's later wait by number reaches whatever process got the number
# next.
REAP_RULES = [
    (
        re.compile(r"\bos\.waitpid\(\s*(-1|0)\s*,"),
        "waitpid() of any child",
    ),
    (re.compile(r"\bos\.wait[34]?\("), "wait() of any child"),
    (re.compile(r"\bos\.waitid\(\s*os\.P_(ALL|PGID)\b"), "waitid() of any child"),
]

# The init of a PID namespace reaps every orphan in it, nobody else can
REAP_ALLOWED = {
    "munet/mutini.py": "init of its PID namespace",
    "munet/mutestshare.py": "init of its PID namespace",
}


def is_shell(path):
    "A shell script: *.sh, or a shell in its #! line."
    if path.endswith(".sh"):
        return True
    try:
        with open(path, "rb") as f:
            first = f.readline(200)
    except OSError:
        return False
    return re.match(rb"#!\s*\S*/(env\s+)?(ba|da|k|z)?sh\b", first) is not None


def source_files():
    "The Python and the shell scripts of the topotests and their tools."
    for top, dirs, files in os.walk(TOPOTESTS):
        dirs[:] = [d for d in dirs if not d.startswith((".", "__pycache__"))]
        for name in files:
            path = os.path.join(top, name)
            if name.endswith(".py") or is_shell(path):
                yield path


def violations(rules=None, allowed=None):
    rules = RULES if rules is None else rules
    allowed = ALLOWED if allowed is None else allowed
    found = []
    for path in sorted(source_files()):
        rel = os.path.relpath(path, TOPOTESTS)
        if rel in allowed or rel == "lib/test/test_owned_signals.py":
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for number, line in enumerate(f, 1):
                if line.lstrip().startswith("#"):
                    continue
                for rule, why in rules:
                    if rule.search(line):
                        found.append("%s:%d: %s: %s" % (rel, number, why, line.strip()))
    return found


def test_rules_catch_the_forms_seen():
    "Each form that signalled a stranger on the runner VMs is caught."
    seen = [
        "self.cmd_status('kill -KILL {}'.format(daemonpid))",
        'self.cmd("kill -SIGXCPU %d" % pid)',
        'rc, _, _ = self.cmd_status("test -d /proc/{}".format(pid), warn=False)',
        'router.cmd("kill -TERM %s >/dev/null 2>&1 || true" % pid)',
        'out = router.cmd("kill -0 %s 2>/dev/null; echo $?" % pid).strip()',
        "os.kill(pid, signal.SIGTERM)",
        'r1.run("kill -KILL $(cat /var/run/frr/bgpd.pid)")',
        "router.cmd(f\"pkill -f 'tshark -i {iface}'\")",
        'pid = router.cmd("pidof ospfd").strip()',
        # vm/run.sh, the EXIT trap after QEMU was waited for
        'kill "$p" 2>/dev/null || true',
        'kill -0 "$(cat "$PIDF")" 2> /dev/null',
        "kill -- '$pid'",
        'subprocess.run(["kill", "-0", str(pid)])',
        "subprocess.call(('kill', '-TERM', pid))",
    ]
    for line in seen:
        assert any(rule.search(line) for rule, _ in RULES), line
    # the shell itself, and the jobs it has not reaped
    for line in ["kill -STOP $$", "kill $(jobs -rp) 2> /dev/null || true"]:
        assert not any(rule.search(line) for rule, _ in RULES), line


def test_no_signal_to_a_process_not_held():
    found = violations()
    assert not found, (
        "%d places signal or probe a process they do not hold, use "
        "node.claim_process() or node.claim_pidfile() (munet/ownedproc.py):\n%s"
        % (len(found), "\n".join(found))
    )


def test_reap_rules_catch_the_sweeps():
    "Each sweep that reaped other owners' children is caught."
    seen = [
        "wpid, status = os.waitpid(-1, os.WNOHANG)",
        "os.waitpid(0, 0)",
        "status = os.wait()",
        "idobj = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG)",
    ]
    for line in seen:
        assert any(rule.search(line) for rule, _ in REAP_RULES), line
    for line in [
        "os.waitpid(cid, 0)",
        "res = os.waitid(os.P_PIDFD, self.pidfd, os.WEXITED | os.WNOHANG)",
    ]:
        assert not any(rule.search(line) for rule, _ in REAP_RULES), line


def test_no_reap_of_a_child_not_owned():
    found = violations(REAP_RULES, REAP_ALLOWED)
    assert not found, (
        "%d places reap children they do not own, let the owner reap it "
        "(Popen.wait(), asyncio, OwnedProcess.reap()):\n%s"
        % (len(found), "\n".join(found))
    )


# The checkout these tests run from can be below a directory the guest
# stand-ins mount over (the runner VM has it in /root/persist/frr-build).
# They mount over it first in every layout, so that none depends on reading it:
# the job script is opened before the namespace is made, the stand-in gets
# it as its standard input and installs it from there, at the path the
# guest has it at, where the job itself looks for it ("finished").
VM_JOB_INSTALL = r"""
set -eu
mount -t tmpfs tmpfs "$CHECKOUT"
mount -t tmpfs tmpfs /usr/local/sbin
JOB=/usr/local/sbin/topotest-vm-job
cat > "$JOB"
chmod 755 "$JOB"
"""


def run_vm_guest(script, timeout):
    "Run script, a guest stand-in, as root of a mount namespace of its own."
    argv = ["unshare", "--mount", "--propagation", "private"]
    if os.geteuid() != 0:
        argv[1:1] = ["--user", "--map-root-user"]
    job = os.path.join(TOPOTESTS, "vm", "guest", "topotest-vm-job")
    with open(job, "rb") as installed:
        return subprocess.run(
            argv + ["bash", "-c", script],
            stdin=installed,
            env=dict(os.environ, CHECKOUT=TOPOTESTS),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )


# The guest's job states in a mount namespace of our own, a tmpfs on
# /run and /tmp: a job that ended and whose number now names another
# process, then a job that runs. The job holds the job lock for its life.
VM_JOB_STATES = (
    VM_JOB_INSTALL
    + r"""
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/.topotest-vm
state() { bash "$JOB" status 0 | sed -n '1s/^topotest-vm-job: \([a-z]*\).*/\1/p'; }
sleep 300 > /dev/null &
echo $! > /run/topotest-vm-job.pid
echo 0 > /tmp/.topotest-vm/rc
echo "ended $(state)"
rm -f /run/topotest-vm-job.pid /tmp/.topotest-vm/rc
(exec 8> /run/topotest-vm-job.running && flock 8 && exec sleep 300) > /dev/null &
while flock -n /run/topotest-vm-job.running true; do sleep 0.01; done
echo "running $(state)"
kill $(jobs -rp)
"""
)


def test_vm_job_state_by_lock():
    "The guest tells a running job by the lock the job holds, not by a number."
    if not shutil.which("unshare") or not shutil.which("flock"):
        pytest.skip("no unshare(1) or flock(1)")
    r = run_vm_guest(VM_JOB_STATES, 60)
    assert r.returncode == 0, r.stdout + r.stderr
    states = dict((line.split() + [""])[:2] for line in r.stdout.splitlines())
    assert states["ended"] == "done", "an ended job taken as running: %s" % states
    assert states["running"] == "running", "a running job not seen: %s" % states


# Four callers at once of the guest's own running(), with the job file
# of an ended job and no job: 30 probes each, the answers one per line.
VM_JOB_PROBES = r"""
set -eu
RUNNING=$DIR/running
: > "$RUNNING"
eval "$(sed -n '/^running() {$/,/^}$/p' "$JOB")"
declare -F running > /dev/null
for c in 1 2 3 4; do
	for _ in $(seq 30); do
		if running; then echo running; else echo free; fi
	done > "$DIR/answers.$c" &
done
wait
cat "$DIR"/answers.*
"""


def test_vm_job_probes_do_not_see_each_other():
    "A status probe is not the job: probes at once all see no job."
    job = os.path.join(TOPOTESTS, "vm", "guest", "topotest-vm-job")
    if not shutil.which("flock"):
        pytest.skip("no flock(1)")
    tmp = tempfile.mkdtemp(prefix="vm-job-probes-")
    try:
        r = subprocess.run(
            ["bash", "-c", VM_JOB_PROBES],
            env=dict(os.environ, JOB=job, DIR=tmp),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    assert r.returncode == 0, r.stdout + r.stderr
    answers = r.stdout.split()
    assert len(answers) == 120, answers
    wrong = answers.count("running")
    assert wrong == 0, "%d of %d probes took another probe for the job" % (
        wrong,
        len(answers),
    )


# The guest in a mount namespace of our own, as VM_JOB_STATES, with a
# job on a CD-ROM image for the real "start": its test run is a stand-in
# that waits for /run/release.
VM_JOB_BOOT = (
    VM_JOB_INSTALL
    + r"""
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /var/lib
mount -t tmpfs tmpfs /root
mkdir /root/persist
trap ': > /run/release' EXIT
ID=0123456789abcdef
S=/run/stage
inner=$S/in/tree/tests/topotests/docker/inner
mkdir -p "$inner"
cat > "$inner/entrypoint.sh" <<'STUB'
for _ in $(seq 3000); do
	[ ! -e /run/release ] || exit 0
	sleep 0.02
done
STUB
: > "$inner/compile_frr.sh"
: > "$inner/funcs.sh"
: > "$S/in/job"
(cd "$S/in/tree" && find . -type f -printf '%P\0') > "$S/in/git-ls-files"
tar -C "$S/in" -cf - tree job git-ls-files | zstd -q > "$S/in.tar.zst"
printf 'TOPOTEST-IO 1 %s %s\n' "$(stat -c %s "$S/in.tar.zst")" \
	"$(sha256sum < "$S/in.tar.zst" | cut -d' ' -f1)" |
	dd of="$S/cd" bs=2048 conv=sync status=none
cat "$S/in.tar.zst" >> "$S/cd"
export TOPOTEST_VM_CD=$S/cd
state() { bash "$JOB" status 0 | sed -n '1s/^topotest-vm-job: \([a-z]*\).*/\1/p'; }
await() {
	for _ in $(seq 500); do
		if "$@"; then return 0; fi
		sleep 0.02
	done
	echo "timed out: $*"
	exit 1
}
"""
)

# A probe arrives between "start" creating the job's lock file and
# locking it, and is still there when "start" takes the lock. The flock
# of BASH_ENV holds each of the two at that point for the other.
VM_JOB_START_GAP = (
    VM_JOB_BOOT
    + r"""
cat > "$S/env" <<'ENV'
flock() {
	case "${ROLE:-}:$*" in
	starter:*7)
		: > /run/gap-open
		for _ in $(seq 500); do
			[ ! -e /run/probe-in ] || break
			sleep 0.02
		done
		command flock "$@"
		;;
	probe:*"/run/topotest-vm-job.running true")
		command flock "${@:1:$#-1}" sh -c ': > /run/probe-in; sleep 1'
		;;
	*)
		command flock "$@"
		;;
	esac
}
ENV
ROLE=starter BASH_ENV=$S/env bash "$JOB" start $ID > "$S/start.out" 2>&1 &
starter=$!
await test -e /run/gap-open
echo "probe $(ROLE=probe BASH_ENV=$S/env state)"
if wait $starter; then
	echo "start ok"
else
	echo "start $(tail -n 1 "$S/start.out")"
fi
echo "after $(state)"
"""
)

# A job that runs, then the same job ended: status, poll and idle keep
# asking while pack collects the results 20 times. The job marks the
# build cache as in use while it runs, its last step ("finished", which
# it runs by the installed path) takes the mark away.
VM_JOB_ENDED = (
    VM_JOB_BOOT
    + r"""
bash "$JOB" start $ID > /dev/null
for c in 1 2 3 4; do
	for _ in 1 2 3 4 5; do state; done > "$S/live.$c" &
done
wait
echo "live $(cat "$S"/live.* | sort | uniq -c | tr -s ' \n' ' ')"
marked() { if [ -e /root/persist/.topotest-job-active ]; then echo yes; else echo no; fi; }
echo "marked_live $(marked)"
: > /run/release
ended() { [ -e /tmp/.topotest-vm/rc ] && flock -sn /run/topotest-vm-job.running true; }
await ended
echo "marked_ended $(marked)"
ask() {
	while [ ! -e /run/stop ]; do
		case $1 in
		status) state ;;
		poll) bash "$JOB" poll $ID 0 | sed -n '1s/ .*//p' ;;
		idle) bash "$JOB" idle 2>&1 || true ;;
		esac
	done > "$S/ended.$2"
}
ask status 1 &
ask status 2 &
ask poll 3 &
ask poll 4 &
ask idle 5 &
failed=0
for _ in $(seq 20); do
	bash "$JOB" pack $ID > /dev/null 2>> "$S/pack.err" || failed=$((failed + 1))
done
: > /run/stop
wait
echo "probes $(cat "$S"/ended.[1-4] | wc -l)"
echo "probes_running $(cat "$S"/ended.[1-4] | grep -c running || true)"
echo "idle $(wc -l < "$S/ended.5")"
echo "idle_refused $(grep -vcx idle "$S/ended.5" || true)"
echo "pack_refused $failed"
"""
)


def run_vm_job(script):
    "The lines of script's output as {first word: rest}, in the guest stand-in."
    for tool in ("unshare", "flock", "zstd", "rsync", "setsid"):
        if not shutil.which(tool):
            pytest.skip("no %s" % tool)
    r = run_vm_guest(script, 300)
    assert r.returncode == 0, r.stdout + r.stderr
    return dict((line.split(None, 1) + [""])[:2] for line in r.stdout.splitlines())


def test_vm_job_start_waits_for_a_probe():
    "A probe that holds the job's lock file delays the start, no more."
    got = run_vm_job(VM_JOB_START_GAP)
    assert got["probe"] == "idle", got
    assert got["start"] == "ok", "a probe kept the job from starting: %s" % got
    assert got["after"] == "running", got


def test_vm_job_only_a_live_job_runs():
    "Probes and pack at once: the job that runs is running, the ended one not."
    got = run_vm_job(VM_JOB_ENDED)
    assert got["live"].split() == ["20", "running"], got
    assert got["marked_live"] == "yes", got
    assert got["marked_ended"] == "no", "the job's last step did not run: %s" % got
    assert int(got["probes"]) > 0 and int(got["idle"]) > 0, got
    wrong = [got[k] for k in ("probes_running", "idle_refused", "pack_refused")]
    assert wrong == ["0", "0", "0"], (
        "an ended job taken as running: %s of %s status and poll probes, "
        "%s of %s idle calls, %s of 20 pack calls"
        % (got["probes_running"], got["probes"], wrong[1], got["idle"], wrong[2])
    )


# vm/run.sh with QEMU and virtiofsd standing in: QEMU reports the guest
# ready, leaves a result and exits. The virtiofsd of the logs share exits
# by itself, as virtiofsd does when QEMU goes, the others wait to be
# stopped.
QEMU_STUB = r"""#!/bin/bash
for a; do case $a in file:*) state=$(dirname "${a#file:}") ;; esac; done
echo $$ > "$STUBS/qemu.pid"
echo TOPOTEST-VM-READY
echo 0 > "$state/rc"
"""

UNSHARE_STUB = r"""#!/bin/bash
case " $* " in
*" /usr/lib/virtiofsd "*) ;;
*) exec "$REAL_UNSHARE" "$@" ;;
esac
for a; do case $a in --socket-path=*) sock=${a#*=} ;; esac; done
tag=$(basename "$sock" .sock)
echo $$ > "$STUBS/virtiofsd-$tag.pid"
exec python3 -c '
import signal, socket, sys
s = socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1])
s.listen()
if sys.argv[2] != "logs":
    signal.pause()
' "$sock" "$tag"
"""

# every kill the script runs, with its arguments
KILL_LOG = r"""kill() { echo "$*" >> "$STUBS/kills"; builtin kill "$@"; }
"""


def test_vm_run_signals_no_reaped_job():
    "vm/run.sh signals no job it has reaped already, QEMU least of all."
    vmsrc = os.path.join(TOPOTESTS, "vm")
    real_unshare = shutil.which("unshare")
    if not real_unshare or not shutil.which("flock"):
        pytest.skip("no unshare(1) or flock(1)")
    tmp = tempfile.mkdtemp(prefix="vm-run-")
    stubs = os.path.join(tmp, "stubs")
    out = os.path.join(tmp, "vm", "out")
    kernel = os.path.join(out, "kernels", "stub")
    for d in (stubs, kernel, os.path.join(out, "manifest")):
        os.makedirs(d)
    for name, text in (
        ("qemu-system-x86_64", QEMU_STUB),
        ("unshare", UNSHARE_STUB),
    ):
        with open(os.path.join(stubs, name), "w") as f:
            f.write(text)
        os.chmod(os.path.join(stubs, name), 0o755)
    for name in ("vmlinuz", "initramfs.img"):
        open(os.path.join(kernel, name), "w").close()
    with open(os.path.join(kernel, "release"), "w") as f:
        f.write("0.0-stub\n")
    open(os.path.join(out, "rootfs.img"), "w").close()
    with open(os.path.join(out, "manifest", "rootfs.img.sha256"), "w") as f:
        f.write("0123456789ab  rootfs.img\n")
    guest = subprocess.run(
        ["sha256sum", "guest/topotest-vm-init", "guest/topotest-vm-job"],
        cwd=vmsrc,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    with open(os.path.join(out, "manifest", "rootfs-guest.sha256"), "w") as f:
        f.write(guest)
    bash_env = os.path.join(tmp, "kill-log.sh")
    with open(bash_env, "w") as f:
        f.write(KILL_LOG)

    env = dict(
        os.environ,
        PATH=stubs + ":" + os.environ["PATH"],
        BASH_ENV=bash_env,
        STUBS=stubs,
        REAL_UNSHARE=real_unshare,
        TOPOTEST_VM_DIR=os.path.join(tmp, "vm"),
        TOPOTEST_VM_KERNEL="stub",
        TOPOTEST_VM_RAW="1",
        TOPOTEST_VM_CPUS="1",
        TOPOTEST_VM_MEM="128",
        TOPOTEST_LOGS=os.path.join(tmp, "logs"),
        TOPOTEST_BUILDCACHE=os.path.join(tmp, "cache"),
        TOPOTEST_FRR=os.path.dirname(os.path.dirname(TOPOTESTS)),
    )
    r = subprocess.run(
        [os.path.join(vmsrc, "run.sh"), "true"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if "needs a range in /etc/subuid" in r.stderr:
        pytest.skip("no subordinate id range for the virtiofsd id map")
    assert r.returncode == 0, r.stdout + r.stderr

    def pid(name):
        with open(os.path.join(stubs, name + ".pid")) as f:
            return f.read().strip()

    kills = []
    if os.path.exists(os.path.join(stubs, "kills")):
        with open(os.path.join(stubs, "kills")) as f:
            kills = [line.split() for line in f]
    # every PID operand, a kill may name several
    signalled = {w for k in kills for w in k if w.isdigit()}
    assert pid("qemu") not in signalled, "QEMU was signalled after it was reaped"
    assert pid("virtiofsd-logs") not in signalled, "an exited virtiofsd was signalled"
    for tag in ("frr", "persist"):
        assert pid("virtiofsd-" + tag) in signalled, "virtiofsd %s was left" % tag
