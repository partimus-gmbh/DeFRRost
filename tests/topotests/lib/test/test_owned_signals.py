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
    # OPEN, not allowed: the guest tells a running job by kill -0 of the
    # job's PID number. The fix changes the guest image (a rootfs rebuild
    # and new runner VMs), so it waits for that decision.
    "vm/guest/topotest-vm-job": "OPEN: job liveness by PID number",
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


def violations():
    found = []
    for path in sorted(source_files()):
        rel = os.path.relpath(path, TOPOTESTS)
        if rel in ALLOWED or rel == "lib/test/test_owned_signals.py":
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for number, line in enumerate(f, 1):
                if line.lstrip().startswith("#"):
                    continue
                for rule, why in RULES:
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
