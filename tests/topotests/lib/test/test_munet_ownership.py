#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A munet node claims, signals and cleans up only its own processes.

Each scenario runs real munet nodes in a PID namespace of its own (as
root, so in the topotest image or the runner VM), where nothing else
forks: writing ns_last_pid hands a chosen number to the next process,
the reuse that took about a second on the runner VMs.

The FRR daemons here are stand-ins that do what lib/pid_output.c does:
open the pidfile, take a POSIX write lock on it, then write their PID.
"""

import asyncio
import os
import signal
import subprocess
import sys
import tempfile
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../../"))

PY = os.path.realpath(sys.executable)
RUN = "/var/run/frr"

# lib/pid_output.c: open, lock, write. "lock" stops before the write (a
# daemon starting), "open" before the lock.
DAEMON = (
    """#!%s
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o644)
if sys.argv[2] != "open":
    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
if sys.argv[2] == "write":
    os.write(fd, b"%%d\\n" %% os.getpid())
print("up", flush=True)
time.sleep(300)
"""
    % PY
)

# valgrind runs the daemon in its own process, the daemon's path further
# down its arguments
VALGRIND = (
    """#!%s
import runpy, sys
sys.argv = sys.argv[2:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
    % PY
)


def until(cond, timeout=10):
    end = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.01)


def set_next_pid(pid):
    "The next process forked in this PID namespace gets pid."
    with open("/proc/sys/kernel/ns_last_pid", "w") as f:
        f.write(str(pid - 1))


def bindir():
    "Stand-in programs, named as the programs they stand in for."
    d = tempfile.mkdtemp(prefix="ownership-bin-")
    for name in ("bgpd", "ospfd", "zebra", "mgmtd"):
        with open(os.path.join(d, name), "w") as f:
            f.write(DAEMON)
        os.chmod(os.path.join(d, name), 0o755)
    with open(os.path.join(d, "valgrind"), "w") as f:
        f.write(VALGRIND)
    os.chmod(os.path.join(d, "valgrind"), 0o755)
    return d


def start(node, argv):
    "argv in node, our child, once it said it is up."
    p = node.popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    assert p.stdout.readline().strip() == "up", argv
    return p


def stop(*procs):
    for p in procs:
        if p.poll() is None:
            p.kill()
        p.wait()


def daemon(node, bins, program, pidname=None, mode="write"):
    pidfile = "%s/%s.pid" % (RUN, pidname or program)
    return start(node, [os.path.join(bins, program), pidfile, mode])


def exists(node, path):
    return node.cmd_status(["test", "-e", path], warn=False)[0] == 0


def make_router_class():
    # pylint: disable=import-outside-toplevel
    from lib.topotest import Router
    from munet.base import LinuxNamespace

    class FakeRouter(Router):
        "A topotest Router with only the namespace set up, no FRR."

        def __init__(self, name, **kwargs):  # pylint: disable=W0231
            LinuxNamespace.__init__(self, name, **kwargs)
            self.routertype = "frr"
            self.core_checks = 0

        def checkRouterCores(self, reportLeaks=True, reportOnce=False):
            self.core_checks += 1
            return ""

    return FakeRouter


def topology(pidns=False):
    # pylint: disable=import-outside-toplevel
    from munet.base import BaseMunet

    return BaseMunet(pid=pidns, rundir=tempfile.mkdtemp(prefix="ownership-run-"))


def listed(router):
    return {name: proc.pid for name, proc in router.listDaemons()}


def scenario_daemon_instance():
    """Only the exact instance's locked pidfile names a daemon: not a
    vtysh -d bgpd of the router, not ospfd instance 2 for instance 1."""
    bins = bindir()
    unet = topology()
    r1 = unet.add_host("r1", cls=make_router_class(), private_mounts=[RUN])
    procs = []
    try:
        ospf1 = daemon(r1, bins, "ospfd", "ospfd-1")
        ospf2 = daemon(r1, bins, "ospfd", "ospfd-2")
        zebra = start(
            r1,
            [
                os.path.join(bins, "valgrind"),
                "--tool=memcheck",
                os.path.join(bins, "zebra"),
                RUN + "/zebra.pid",
                "write",
            ],
        )
        vtysh = start(
            r1,
            [PY, "-c", "import time; print('up', flush=True); time.sleep(300)"]
            + ["-d", "bgpd"],
        )
        procs += [ospf1, ospf2, zebra, vtysh]
        assert listed(r1) == {
            "ospfd-1": ospf1.pid,
            "ospfd-2": ospf2.pid,
            "zebra": zebra.pid,
        }

        # instance 1 is gone, its number now names instance 2, and a stale
        # bgpd.pid names the router's vtysh -d bgpd
        stop(ospf1)
        r1.cmd_raises("echo %d > %s/ospfd-1.pid" % (ospf2.pid, RUN))
        r1.cmd_raises("echo %d > %s/bgpd.pid" % (vtysh.pid, RUN))
        assert listed(r1) == {"ospfd-2": ospf2.pid, "zebra": zebra.pid}
        assert vtysh.poll() is None and ospf2.poll() is None
    finally:
        stop(*procs)
        asyncio.run(unet.async_delete())


def scenario_leader_replaced():
    """The process that stood for a node is reaped and its number goes to
    another node's namespace process: the old node claims, reads and
    cleans up nothing of the other node."""
    bins = bindir()
    unet = topology()
    a = unet.add_host("a", cls=make_router_class(), private_mounts=[RUN])
    procs = []
    try:
        mine = daemon(a, bins, "bgpd")
        procs.append(mine)
        assert listed(a) == {"bgpd": mine.pid}
        netns_a = a.netns_identity()
        leader = a.pid
        assert a.p.pid == leader

        # a's namespace process exits and a reaper of the worker (a
        # waitpid(-1) sweep of a concurrent teardown) reaps it
        a.p.kill()
        until(lambda: os.waitpid(leader, os.WNOHANG)[0] == leader)

        # another node's namespace process gets the number: its own
        # netns, mount namespace and /var/run/frr with a bgpd in it
        other = os.path.join(bins, "other.sh")
        with open(other, "w") as f:
            f.write(
                "mkdir -p {r} && mount -t tmpfs tmpfs {r}\n"
                "{b}/bgpd {r}/bgpd.pid write > /dev/null &\n"
                "until [ -s {r}/bgpd.pid ]; do sleep 0.01; done\n"
                "echo up $(cat {r}/bgpd.pid)\nexec sleep 300\n".format(r=RUN, b=bins)
            )
        set_next_pid(leader)
        stranger = subprocess.Popen(
            ["unshare", "--net", "--mount", "--uts", "--propagation", "private"]
            + ["sh", other],
            stdout=subprocess.PIPE,
            text=True,
        )
        procs.append(stranger)
        assert stranger.pid == leader
        up, theirs = stranger.stdout.readline().split()
        assert up == "up"
        theirs = int(theirs)

        assert a.netns_identity() == netns_a, "a took the other node's netns"
        assert a.claim_process(theirs, "bgpd") is None
        assert a.claim_pidfile(RUN + "/bgpd.pid", "bgpd") is None
        assert listed(a) == {}, "a listed the other node's bgpd"
        asyncio.run(a.async_delete())
        assert stranger.poll() is None, "a's cleanup signalled the other node"
        assert os.path.exists("/proc/%d" % theirs)
    finally:
        stop(*procs)
        asyncio.run(unet.async_delete())


def scenario_child_number_reused():
    """A node's namespace process is reaped by a sweep of the worker and
    the number goes to the worker's next child: the node's cleanup
    leaves that child alone."""
    unet = topology()
    a = unet.add_host("a", private_mounts=[RUN])
    child = None
    try:
        leader = a.pid
        assert a.p.pid == leader
        a.p.kill()
        until(lambda: os.waitpid(-1, os.WNOHANG)[0] == leader)
        set_next_pid(leader)
        child = subprocess.Popen(["sleep", "300"])
        assert child.pid == leader
        asyncio.run(a.async_delete())
        assert child.poll() is None, "a's cleanup signalled the next child"
    finally:
        if child is not None:
            stop(child)
        asyncio.run(unet.async_delete())


def scenario_nested_teardown():
    """With a PID namespace for the topology (top_level_pidns), a node's
    namespace process is the child of an nsenter wrapper: deleting the
    node ends both."""
    unet = topology(pidns=True)
    a = unet.add_host("a", private_mounts=[RUN])
    try:
        assert unet.nsenter_fork and a.pid != a.p.pid
        wrapper, inner = a.p.pid, a.pid
        asyncio.run(a.async_delete())

        def gone(pid):
            try:
                with open("/proc/%d/stat" % pid) as f:
                    return f.read().split(") ")[1][0] in "ZX"
            except OSError:
                return True

        assert gone(wrapper), "the nsenter wrapper outlived its node"
        assert gone(inner), "the node's namespace process outlived its node"
    finally:
        asyncio.run(unet.async_delete())


def scenario_list_daemons_pidfiles():
    """listDaemons() removes only a pidfile that is stale for sure: one
    with a PID and no daemon holding its lock."""
    bins = bindir()
    unet = topology()
    r1 = unet.add_host("r1", cls=make_router_class(), private_mounts=[RUN])
    procs = []
    try:
        # starting: locked but empty, and created but not locked yet
        bgpd = daemon(r1, bins, "bgpd", mode="lock")
        zebra = daemon(r1, bins, "zebra", mode="open")
        procs += [bgpd, zebra]
        assert listed(r1) == {"bgpd": bgpd.pid}
        assert exists(r1, RUN + "/bgpd.pid"), "removed a starting daemon's pidfile"
        assert exists(r1, RUN + "/zebra.pid"), "removed a starting daemon's pidfile"

        # crashed: its PID in the file, nobody holds the lock
        ospfd = daemon(r1, bins, "ospfd")
        procs.append(ospfd)
        stop(ospfd)
        assert listed(r1) == {"bgpd": bgpd.pid}
        assert not exists(r1, RUN + "/ospfd.pid"), "kept a stale pidfile"
    finally:
        stop(*procs)
        asyncio.run(unet.async_delete())


def scenario_kill_daemons():
    """killRouterDaemons() reports what it killed by the exact names asked
    for, and checks for cores also when a daemon had exited already."""
    bins = bindir()
    FakeRouter = make_router_class()

    class RacingRouter(FakeRouter):
        "The claimed daemons exit before they are signalled."

        def listDaemons(self):
            ret = super().listDaemons()
            for p in self.racing:
                stop(p)
            return ret

    unet = topology()
    r1 = unet.add_host("r1", cls=RacingRouter, private_mounts=[RUN])
    r1.racing = []
    procs = []
    try:
        # killed
        bgpd = daemon(r1, bins, "bgpd")
        procs.append(bgpd)
        assert r1.killRouterDaemons(["bgpd"]) == ""
        assert bgpd.wait(10) == -signal.SIGKILL
        assert r1.core_checks == 1

        # crashed before: its stale pidfile is all that is left
        bgpd = daemon(r1, bins, "bgpd")
        procs.append(bgpd)
        stop(bgpd)
        result = r1.killRouterDaemons(["bgpd"])
        assert result and result[-1] == ["bgpd"], result
        assert r1.core_checks == 2, "no core check for a crashed daemon"

        # exits between the claim and the signal
        bgpd = daemon(r1, bins, "bgpd")
        procs.append(bgpd)
        r1.racing = [bgpd]
        result = r1.killRouterDaemons(["bgpd"])
        r1.racing = []
        assert result and result[-1] == ["bgpd"], result
        assert r1.core_checks == 3

        # exact names: an instance, all instances, not a prefix
        ospf1 = daemon(r1, bins, "ospfd", "ospfd-1")
        ospf2 = daemon(r1, bins, "ospfd", "ospfd-2")
        procs += [ospf1, ospf2]
        result = r1.killRouterDaemons(["ospf"])
        assert result and result[-1] == ["ospf"], result
        assert ospf1.poll() is None and ospf2.poll() is None
        assert r1.killRouterDaemons(["ospfd-1"]) == ""
        assert ospf1.wait(10) == -signal.SIGKILL and ospf2.poll() is None
        assert r1.killRouterDaemons(["ospfd"]) == ""
        assert ospf2.wait(10) == -signal.SIGKILL
    finally:
        stop(*procs)
        asyncio.run(unet.async_delete())


SCENARIOS = {
    "daemon_instance": scenario_daemon_instance,
    "leader_replaced": scenario_leader_replaced,
    "child_number_reused": scenario_child_number_reused,
    "nested_teardown": scenario_nested_teardown,
    "list_daemons_pidfiles": scenario_list_daemons_pidfiles,
    "kill_daemons": scenario_kill_daemons,
}


def run_scenario(name):
    if os.geteuid() != 0:
        pytest.skip("munet nodes need root (topotest image or runner VM)")
    argv = ["unshare", "--pid", "--fork", "--mount-proc"]
    r = subprocess.run(
        argv + [PY, __file__, name],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=os.path.join(CWD, "../.."),
    )
    assert r.returncode == 0 and "scenario ok" in r.stdout, r.stdout + r.stderr[-6000:]


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_node_ownership(name):
    run_scenario(name)


if __name__ == "__main__" and len(sys.argv) == 2 and sys.argv[1] in SCENARIOS:
    # unshare --fork of util-linux 2.37 (the topotest image) leaves SIGTERM
    # ignored in its child, and so in every process the scenario starts
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    SCENARIOS[sys.argv[1]]()
    print("scenario ok")
