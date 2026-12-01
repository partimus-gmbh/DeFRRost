#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
munet.ownedproc: a process held by a pidfd is never confused with the
next process that gets its number.

The scenario runs in a PID namespace of its own, where nothing else
forks, so writing ns_last_pid gives the next child exactly the number of
a process that just exited: the reuse that took about a second on the
runner VMs, made deterministic. A user namespace makes it work without
root.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

# pylint: disable=C0413
from munet import ownedproc
from munet.ownedproc import OwnedProcess, ns_identity, runs_program

PY = os.path.realpath(sys.executable)


def node_proof(netns, program):
    "The proof node.claim_process() makes: the node's netns and program."
    return lambda pid: ns_identity(pid) == netns and runs_program(pid, program)


def spawn_at(pid, argv):
    "Start argv as process pid (nothing else forks in this PID namespace)."
    with open("/proc/sys/kernel/ns_last_pid", "w") as f:
        f.write(str(pid - 1))
    p = subprocess.Popen(argv)
    assert p.pid == pid, "wanted pid %d, got %d" % (pid, p.pid)
    return p


def until(cond, timeout=10):
    end = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.01)


def legacy_probe(pid):
    "What the harness did: kill -0 of the number."
    return subprocess.run(["kill", "-0", str(pid)]).returncode == 0


def scenario():
    ours = ns_identity(os.getpid())
    sleep = ["sleep", "300"]

    # a daemon of our node, held
    daemon = subprocess.Popen(sleep)
    pid = daemon.pid
    held = OwnedProcess.claim(pid, node_proof(ours, "sleep"))
    assert held is not None and held.running()

    # it exits, not yet reaped: exited for the handle, and no new claim
    daemon.send_signal(signal.SIGTERM)
    assert held.wait(10)
    assert not held.running()
    assert OwnedProcess.claim(pid, node_proof(ours, "sleep")) is None
    daemon.wait()

    # another test's process in another netns gets the number
    stranger = spawn_at(pid, ["unshare", "--net", "sleep", "300"])
    until(lambda: ns_identity(pid) not in (None, ours) and runs_program(pid, "sleep"))
    assert legacy_probe(pid), "the legacy probe takes the stranger for the daemon"
    assert not held.running()
    assert not held.signal(signal.SIGKILL), "the old handle reached the stranger"
    assert OwnedProcess.claim(pid, node_proof(ours, "sleep")) is None
    assert stranger.poll() is None, "the stranger was signalled"
    stranger.kill()
    stranger.wait()

    # another program of our own netns gets it
    other = spawn_at(pid, [sys.executable, "-c", "import time; time.sleep(300)"])
    until(lambda: runs_program(pid, os.path.basename(sys.executable)))
    assert OwnedProcess.claim(pid, node_proof(ours, "sleep")) is None
    other.kill()
    other.wait()

    # the node's program again: that is the node's process, claimed
    again = spawn_at(pid, sleep)
    until(lambda: runs_program(pid, "sleep"))
    proc = OwnedProcess.claim(pid, node_proof(ours, "sleep"))
    assert proc is not None
    assert proc.stop(timeout=10)
    again.wait()
    assert not proc.signal(0)

    # no such process, garbage
    assert OwnedProcess.claim(pid, node_proof(ours, "sleep")) is None
    assert OwnedProcess.claim("", node_proof(ours, "sleep")) is None
    assert OwnedProcess.claim(0, node_proof(ours, "sleep")) is None

    programs()
    print("scenario ok")


def programs():
    """runs_program() names the program a process runs, never one of its
    arguments: `vtysh -d bgpd` in the router is no bgpd."""
    tmp = tempfile.mkdtemp()
    helper = os.path.join(tmp, "helper.py")
    with open(helper, "w") as f:
        f.write("#!%s\nimport time\nprint('up', flush=True)\ntime.sleep(300)\n" % PY)
    os.chmod(helper, 0o755)
    sleeper = "import time; print('up', flush=True); time.sleep(300)"
    cases = [
        # (argv, program, whether it runs that program)
        ([PY, "-c", sleeper, "-d", "bgpd"], "bgpd", False),
        ([PY, "-c", sleeper, "--daemon", "/usr/lib/frr/zebra"], "zebra", False),
        ([PY, "-c", sleeper, "helper.py"], "helper.py", False),
        ([PY, "-I", "-c", sleeper, "-m", "helper.py"], "helper.py", False),
        ([PY, "-u", helper, "-d", "bgpd"], "bgpd", False),
        (["sh", "-c", "echo up; sleep 300; :", "bgpd"], "bgpd", False),
        ([helper], "helper.py", True),
        ([PY, helper, "-d", "bgpd"], "helper.py", True),
        ([PY, "-u", "-W", "ignore", helper], "helper.py", True),
        ([PY, "-c", sleeper], os.path.basename(PY), True),
        (["sh", "-c", "echo up; sleep 300; :"], "sh", True),
    ]
    netns = ns_identity(os.getpid())
    procs = []
    try:
        for argv, program, expect in cases:
            p = subprocess.Popen(argv, stdout=subprocess.PIPE, text=True)
            procs.append(p)
            assert p.stdout.readline().strip() == "up", argv
            assert runs_program(p.pid, program) == expect, (argv, program)
            held = OwnedProcess.claim(p.pid, node_proof(netns, program))
            assert (held is not None) == expect, (argv, program)
            if held is not None:
                held.close()
    finally:
        for p in procs:
            p.kill()
            p.wait()


def test_reused_pid_is_not_the_process_held():
    argv = ["unshare", "--pid", "--fork", "--mount-proc"]
    if os.geteuid() != 0:
        argv[1:1] = ["--user", "--map-root-user"]
    try:
        r = subprocess.run(
            argv + [sys.executable, __file__, "scenario"],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except FileNotFoundError:
        pytest.skip("no unshare(1)")
    if r.returncode and "unshare failed" in r.stderr:
        pytest.skip("no PID namespace here: %s" % r.stderr.strip())
    assert r.returncode == 0 and "scenario ok" in r.stdout, r.stdout + r.stderr


if __name__ == "__main__" and sys.argv[1:] == ["scenario"]:
    # unshare --fork of util-linux 2.37 (the topotest image) leaves SIGTERM
    # ignored in its child, and so in every process the scenario starts
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    scenario()


def test_wait_for_exits_is_bounded():
    """The wait of the final cleanup ends at its deadline: a kept child
    that is still running then is returned, stays kept and keeps running,
    one that was killed is collected, and a child not named is not waited
    for."""
    late, killed, other = (subprocess.Popen(["sleep", "300"]) for _ in range(3))
    try:
        for p in (late, killed, other):
            ownedproc.keep_until_exit(p)
        killed.kill()
        start = time.monotonic()
        got = ownedproc.wait_for_exits({late.pid, killed.pid}, 0.3)
        assert got == [late], got
        assert time.monotonic() - start < 5
        assert killed.returncode == -signal.SIGKILL, killed.returncode
        assert late.returncode is None and other.returncode is None
        # still kept: collected once it has exited
        late.kill()
        assert ownedproc.wait_for_exits({late.pid}, 10) == []
        assert late.returncode == -signal.SIGKILL, late.returncode
    finally:
        for p in (late, killed, other):
            p.kill()
            p.wait()
        ownedproc.collect_exits()
