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


# The guest's job states in a mount namespace of our own, a tmpfs on
# /run and /tmp: a job that ended and whose number now names another
# process, then a job that runs. The job holds the job lock for its life.
VM_JOB_STATES = r"""
set -eu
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


def test_vm_job_state_by_lock():
    "The guest tells a running job by the lock the job holds, not by a number."
    job = os.path.join(TOPOTESTS, "vm", "guest", "topotest-vm-job")
    argv = ["unshare", "--mount", "--propagation", "private"]
    if os.geteuid() != 0:
        argv[1:1] = ["--user", "--map-root-user"]
    if not shutil.which("unshare") or not shutil.which("flock"):
        pytest.skip("no unshare(1) or flock(1)")
    r = subprocess.run(
        argv + ["bash", "-c", VM_JOB_STATES],
        env=dict(os.environ, JOB=job),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    states = dict((line.split() + [""])[:2] for line in r.stdout.splitlines())
    assert states["ended"] == "done", "an ended job taken as running: %s" % states
    assert states["running"] == "running", "a running job not seen: %s" % states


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
