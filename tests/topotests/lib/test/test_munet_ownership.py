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
            self.killed_by_test = set()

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
    cleans up nothing of the other node, and still its own daemons (it
    holds its namespaces)."""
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

        # a's namespace process exits and is reaped behind a's back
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
        claimed = a.claim_pidfile(RUN + "/bgpd.pid", "bgpd")
        assert claimed is not None and claimed.pid == mine.pid, "not a's own bgpd"
        claimed.close()
        assert listed(a) == {"bgpd": mine.pid}, "a listed the other node's bgpd"
        asyncio.run(a.async_delete())
        assert stranger.poll() is None, "a's cleanup signalled the other node"
        assert os.path.exists("/proc/%d" % theirs)
    finally:
        stop(*procs)
        asyncio.run(unet.async_delete())


def replace_leader(node, bins):
    """node's namespace process exits and is reaped, then its number goes
    to another node's namespace process: its own netns, mount namespace
    and /var/run/frr with only the file "theirs" in it. Returns it, our
    child."""
    leader = node.pid
    assert node.p.pid == leader
    node.p.kill()
    until(lambda: os.waitpid(leader, os.WNOHANG)[0] == leader)
    other = os.path.join(bins, "other-leader.sh")
    with open(other, "w") as f:
        f.write(
            "mkdir -p {r} && mount -t tmpfs tmpfs {r} && touch {r}/theirs\n"
            "echo up\nexec sleep 300\n".format(r=RUN)
        )
    set_next_pid(leader)
    stranger = subprocess.Popen(
        ["unshare", "--net", "--mount", "--uts", "--propagation", "private"]
        + ["sh", other],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert stranger.pid == leader
    assert stranger.stdout.readline().strip() == "up"
    return stranger


def in_netns_of(proc, argv):
    "argv in the network namespace of proc, our unreaped child."
    return subprocess.run(
        ["nsenter", "--net=/proc/%d/ns/net" % proc.pid] + argv,
        capture_output=True,
        text=True,
        check=False,
    )


def scenario_commands_enter_held_namespaces():
    """The process that stood for a node is reaped and its number goes to
    another node's namespace process: every way of running a command in
    the old node still enters the old node's own namespaces, and none
    enters anything once the node is deleted."""
    # pylint: disable=import-outside-toplevel,protected-access
    import shlex

    from munet import base as munet_base

    bins = bindir()
    unet = topology()
    a = unet.add_host("a", cls=make_router_class(), private_mounts=[RUN])
    b = unet.add_host("b", private_mounts=[RUN])
    procs = []
    try:
        a.cmd_raises("touch %s/a" % RUN)
        a.cmd_raises("ip link add d0 type dummy")
        netns_a = a.netns_identity()[1]
        stranger = replace_leader(a, bins)
        procs.append(stranger)

        # where a command ran: its netns inode and what /var/run/frr has
        where = ["sh", "-c", "stat -L -c %%i /proc/self/ns/net; ls %s" % RUN]
        expect = "%d\na" % netns_a
        wrong = []

        def check(how, out):
            if (out or "").strip() != expect:
                wrong.append("%s: %r" % (how, out))

        check("cmd_status", a.cmd_status(where)[1])
        check("cmd_raises, shell", a.cmd_raises(shlex.join(where)))
        check("async_cmd_status", asyncio.run(a.async_cmd_status(where))[1])
        p = a.popen(where, stdout=subprocess.PIPE, text=True)
        check("popen", p.communicate()[0])
        if munet_base.have_pexpect:  # in the VM image, not in docker
            spawned, _ = a._spawn(where)
            check("spawn", spawned.read())
        # what a window, a debugger or a person runs, as another process
        root = shlex.split(a._get_pre_cmd(True, True, root_level=True))
        r = subprocess.run(root + where, capture_output=True, text=True, check=False)
        check("root-level pre-command", r.stdout)
        # set by Router.__init__ before, which FakeRouter does not run
        enter = shlex.split(getattr(a, "ns_cmd", "sudo nsenter -a -t %d" % a.pid))
        enter = enter[1:] if enter[0] == "sudo" else enter
        r = subprocess.run(enter + where, capture_output=True, text=True, check=False)
        check("Router.ns_cmd", r.stdout)

        # an interface moved out and back, a link made after the
        # replacement: both end up in a, none in the other node
        for how, step in (
            ("ip netns add", lambda: a.cmd_raises("ip netns add away")),
            ("set_intf_netns", lambda: a.set_intf_netns("d0", "away")),
            ("reset_intf_netns", lambda: a.reset_intf_netns("d0")),
            ("add_link", lambda: unet.add_link(a, b, "eth9", "eth9")),
        ):
            try:
                step()
            except Exception as error:  # pylint: disable=broad-except
                wrong.append("%s: %s" % (how, str(error).splitlines()[0]))
        for ifname in ("d0", "eth9"):
            if in_netns_of(stranger, ["ip", "link", "show", ifname]).returncode == 0:
                wrong.append("%s moved into the other node" % ifname)
            if a.cmd_status(["ip", "link", "show", ifname])[0]:
                wrong.append("%s is not in a" % ifname)
        a.cmd_status(["ip", "netns", "delete", "away"])
        assert not wrong, "commands of a left a's namespaces:\n" + "\n".join(wrong)

        # deleted: a enters nothing, not even what took its descriptors
        asyncio.run(a.async_delete())
        assert stranger.poll() is None, "a's cleanup signalled the other node"
        c = unet.add_host("c", private_mounts=[RUN])
        assert c.cmd_status(where)[0] == 0
        assert a.cmd_status(where)[0] != 0, "a deleted node ran a command"
        root = shlex.split(a._get_pre_cmd(True, True, root_level=True))
        r = subprocess.run(root + where, capture_output=True, text=True, check=False)
        assert r.returncode != 0, "a deleted node's pre-command entered " + r.stdout
    finally:
        stop(*procs)
        asyncio.run(unet.async_delete())


def zombie_children():
    "Our exited children nobody reaped, as {pid: comm}."
    found = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/stat" % entry) as f:
                stat = f.read()
        except OSError:
            continue
        comm = stat[stat.index("(") + 1 : stat.rindex(")")]
        state, ppid = stat[stat.rindex(")") + 2 :].split()[:2]
        if state == "Z" and int(ppid) == os.getpid():
            found[int(entry)] = comm
    return found


def scenario_teardown_reaps_only_own():
    """Tearing nodes and the topology down reaps the children munet owns
    and no other: a child the test holds (a Popen, as a helper of a test
    or of another node) keeps its exit status for its owner, and munet
    leaves no zombie of its own."""
    # pylint: disable=import-outside-toplevel
    from munet.cleanup import cleanup_current

    unet = topology()
    a = unet.add_host("a", private_mounts=[RUN])
    unet.add_host("b", private_mounts=[RUN])
    unet.add_link(a, unet.hosts["b"], "eth0", "eth0")
    mine = [subprocess.Popen(["sh", "-c", "exit %d" % (7 + i)]) for i in range(3)]
    try:
        # exited, not yet waited for by their owner
        until(lambda: all(p.pid in zombie_children() for p in mine))
        asyncio.run(a.async_delete())
        asyncio.run(unet.async_delete())
        cleanup_current()
        got = [p.wait(10) for p in mine]
        assert got == [7, 8, 9], "the owner lost its children's status: %s" % got
        assert not zombie_children(), "teardown left zombies: %s" % zombie_children()
    finally:
        for p in mine:
            if p.returncode is None:
                p.wait()


def scenario_node_reaps_its_popens():
    """A test kills a helper it started in a node and never waits for it
    (the helper is a zombie, its Popen lives on in a fixture or a
    traceback): deleting the node reaps it through that Popen, which keeps
    the status for its owner."""
    unet = topology()
    a = unet.add_host("a", private_mounts=[RUN])
    helper = a.popen(["sleep", "300"])
    try:
        helper.kill()
        until(lambda: helper.pid in zombie_children())
        asyncio.run(a.async_delete())
        assert helper.pid not in zombie_children(), "a left its helper a zombie"
        assert helper.returncode == -signal.SIGKILL, helper.returncode
    finally:
        if helper.returncode is None:
            helper.wait()
        asyncio.run(unet.async_delete())


def held_helper(node, status):
    "A helper in node that exits with status once its stdin, returned, closes."
    r, w = os.pipe()
    try:
        return node.popen(["sh", "-c", "read x; exit %d" % status], stdin=r), w
    finally:
        os.close(r)


def scenario_helper_exits_after_delete():
    """A helper still runs when its node is deleted and exits afterwards,
    its owner has not waited for it yet: the next teardown step (any
    node's deletion, the zombie check of stop_topology() and cleanup) collects
    the exit through the helper's Popen, so no zombie is left or reported
    and the owner gets the exact status."""
    # pylint: disable=import-outside-toplevel
    from munet.cleanup import zombie_children as reported_zombies

    unet = topology()
    a = unet.add_host("a", private_mounts=[RUN])
    b = unet.add_host("b", private_mounts=[RUN])
    ha, wa = held_helper(a, 23)
    hb, wb = held_helper(b, 24)
    fds = [wa, wb]
    try:
        # alive through the poll of a's deletion, released after it
        asyncio.run(a.async_delete())
        assert ha.returncode is None and ha.pid not in zombie_children()
        os.close(fds.pop(0))
        until(lambda: ha.pid in zombie_children())
        # the next deletion, of another node, b's helper alive through it
        asyncio.run(b.async_delete())
        assert ha.pid not in zombie_children(), "a's helper stayed a zombie"
        assert ha.returncode == 23, ha.returncode
        assert hb.returncode is None and hb.pid not in zombie_children()
        os.close(fds.pop(0))
        until(lambda: hb.pid in zombie_children())
        # no deletion is left: the zombie check collects before it reports
        assert hb.pid not in reported_zombies(), "b's helper reported a zombie"
        assert hb.pid not in zombie_children(), "b's helper stayed a zombie"
        assert hb.returncode == 24, hb.returncode
        assert [ha.wait(10), hb.wait(10)] == [23, 24]
    finally:
        for fd in fds:
            os.close(fd)
        stop(ha, hb)
        asyncio.run(unet.async_delete())


def scenario_final_cleanup_reaps_what_it_kills():
    """A helper still runs after its node is deleted and no teardown step
    follows but the worker's final cleanup, which kills it: the cleanup
    returns with the helper's exit collected through its Popen, not with
    the signal on its way and a zombie to come that nothing looks for."""
    # pylint: disable=import-outside-toplevel
    from munet.cleanup import cleanup_current

    unet = topology()
    a = unet.add_host("a", private_mounts=[RUN])
    helper = a.popen(["sleep", "300"])
    try:
        asyncio.run(a.async_delete())
        asyncio.run(unet.async_delete())
        # running, and not looked at here before the cleanup looks
        assert helper.returncode is None and helper.pid not in zombie_children()
        cleanup_current()
        status = helper.returncode
        assert status == -signal.SIGKILL, "cleanup left its kill uncollected: %s" % (
            status
        )
        assert helper.pid not in zombie_children(), "cleanup left a zombie"
    finally:
        stop(helper)


NS_LINK = (
    "net:[",
    "mnt:[",
    "uts:[",
    "ipc:[",
    "pid:[",
    "pid_for_children:[",
    "user:[",
    "cgroup:[",
    "time:[",
    "time_for_children:[",
)


def namespace_fds():
    "The fds of this process that hold a namespace, as their link texts."
    found = []
    for fd in os.listdir("/proc/self/fd"):
        try:
            target = os.readlink("/proc/self/fd/" + fd)
        except OSError:
            continue
        if target.startswith(NS_LINK):
            found.append(target)
    return sorted(found)


def scenario_failed_construction_frees_namespaces():
    """A node whose constructor fails after it took the fds on its
    namespaces (a private mount that fails, the constructor of a derived
    class) is never registered, so nobody deletes it: its fds are closed
    all the same, at once and not when the object is collected."""
    # pylint: disable=import-outside-toplevel
    from munet.base import LinuxNamespace

    class Derived(LinuxNamespace):
        "Fails in its own setup, after LinuxNamespace's."

        def __init__(self, name, **kwargs):
            super().__init__(name, **kwargs)
            raise RuntimeError("derived setup failed")

    unet = topology()
    errors = []
    try:
        base = namespace_fds()
        assert base, "the topology holds no namespace fd"
        for attempt in range(3):
            for how, kwargs, expected in (
                ("mount", {"private_mounts": ["/proc/no/such"]}, "mkdir"),
                ("derived", {"cls": Derived, "private_mounts": [RUN]}, "derived"),
            ):
                name = "%s%d" % (how, attempt)
                try:
                    unet.add_host(name, **kwargs)
                except (subprocess.CalledProcessError, RuntimeError) as error:
                    # held, with its traceback and so the failed node
                    errors.append(error)
                    assert expected in str(error), error
                else:
                    raise AssertionError("add_host(%s) did not fail" % name)
                assert name not in unet.hosts
                left = len(namespace_fds()) - len(base)
                assert left == 0, "%s: a failed add_host left %d namespace fds" % (
                    name,
                    left,
                )
        # a node that is set up holds its fds until it is deleted
        a = unet.add_host("a", private_mounts=[RUN])
        assert len(namespace_fds()) > len(base)
        a.cmd_raises("true")
        asyncio.run(a.async_delete())
        assert len(namespace_fds()) == len(base)
    finally:
        asyncio.run(unet.async_delete())
    assert not namespace_fds(), namespace_fds()


def scenario_child_number_reused():
    """A node's namespace process is reaped behind the node's back and
    the number goes to the worker's next child: the node's cleanup
    leaves that child alone."""
    unet = topology()
    a = unet.add_host("a", private_mounts=[RUN])
    child = None
    try:
        leader = a.pid
        assert a.p.pid == leader
        a.p.kill()
        until(lambda: os.waitpid(leader, os.WNOHANG)[0] == leader)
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
    for, and checks for cores also when a daemon had exited already. Only
    the names a daemon was killed for are recorded as killed by the test:
    a daemon that had exited before stays expected to run."""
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
        assert r1.killed_by_test == {"bgpd"}
        r1.killed_by_test.clear()

        # crashed before: its stale pidfile is all that is left
        bgpd = daemon(r1, bins, "bgpd")
        procs.append(bgpd)
        stop(bgpd)
        result = r1.killRouterDaemons(["bgpd"])
        assert result and result[-1] == ["bgpd"], result
        assert r1.core_checks == 2, "no core check for a crashed daemon"
        assert r1.killed_by_test == set(), "a crashed daemon counts as killed"

        # exits between the claim and the signal
        bgpd = daemon(r1, bins, "bgpd")
        procs.append(bgpd)
        r1.racing = [bgpd]
        result = r1.killRouterDaemons(["bgpd"])
        r1.racing = []
        assert result and result[-1] == ["bgpd"], result
        assert r1.core_checks == 3
        assert r1.killed_by_test == set()

        # exact names: an instance, all instances, not a prefix
        ospf1 = daemon(r1, bins, "ospfd", "ospfd-1")
        ospf2 = daemon(r1, bins, "ospfd", "ospfd-2")
        procs += [ospf1, ospf2]
        result = r1.killRouterDaemons(["ospf"])
        assert result and result[-1] == ["ospf"], result
        assert ospf1.poll() is None and ospf2.poll() is None
        assert r1.killed_by_test == set()
        assert r1.killRouterDaemons(["ospfd-1"]) == ""
        assert ospf1.wait(10) == -signal.SIGKILL and ospf2.poll() is None
        assert r1.killed_by_test == {"ospfd-1"}
        assert r1.killRouterDaemons(["ospfd"]) == ""
        assert ospf2.wait(10) == -signal.SIGKILL
        assert r1.killed_by_test == {"ospfd-1", "ospfd"}
    finally:
        stop(*procs)
        asyncio.run(unet.async_delete())


def scenario_killed_daemons_restored():
    """A daemon the test killed with killRouterDaemons() is not reported
    as crashed by checkRouterRunning(), and check_router_status() starts
    it again and clears its mark. A crashed daemon is reported, and
    check_router_status() starts it too, then fails naming it and leaves
    the error with tgen. A daemon the test recorded as ended by what it did
    (daemonsEndedByTest()) is no crash either. An ospfd is killed by the test
    only when each of its instances is."""
    # pylint: disable=import-outside-toplevel
    from lib.common_config import check_router_status
    from lib.topogen import TopoRouter

    bins = bindir()
    FakeRouter = make_router_class()

    class LoggingRouter(FakeRouter):
        """vtysh "show logging" lists the stand-ins that run, and
        startRouterDaemons() starts stand-ins."""

        def cmd(self, cmd, *args, **kwargs):  # pylint: disable=W0221
            if isinstance(cmd, str) and "show logging" in cmd:
                return "".join(
                    "Logging configuration for %s:\n" % name
                    for name, _ in self.listDaemons()
                )
            return super().cmd(cmd, *args, **kwargs)

        def startRouterDaemons(self, daemons=None, tgen=None, replay_config=True):
            self.expectDaemons(daemons)
            for name in daemons:
                self.started.append(name)
                for inst in self.daemon_instances.get(name, []):
                    self.procs.append(daemon(self, bins, name, "%s-%s" % (name, inst)))
                if not self.daemon_instances.get(name):
                    self.procs.append(daemon(self, bins, name))
            return ""

    class Gear:
        "The part of TopoRouter that check_router_status() uses."

        daemons_not_running = TopoRouter.daemons_not_running

        def __init__(self, net):
            self.net = net

        def check_router_running(self):
            return self.net.checkRouterRunning()

        def startDaemons(self, daemons):
            return self.net.startRouterDaemons(daemons)

    class Tgen:
        def __init__(self, gears):
            self.gears = gears
            self.errorsd = {}

        def set_error(self, message, code=None):
            self.errorsd[code] = message

        def routers(self):
            return self.gears

    unet = topology()
    r1 = unet.add_host("r1", cls=LoggingRouter, private_mounts=[RUN])
    r1.logdir = tempfile.mkdtemp(prefix="ownership-log-")
    os.makedirs(os.path.join(r1.logdir, "r1"))
    for name in ("bgpd", "zebra", "ospfd"):
        open(os.path.join(r1.logdir, "r1", name + ".err"), "w").close()
    r1.daemons = {"zebra": 1, "bgpd": 1, "ospfd": 0, "snmpd": 1}
    r1.daemon_instances = {"ospfd": []}
    r1.started = []
    r1.procs = []
    tgen = Tgen({"r1": Gear(r1)})
    try:
        r1.procs.append(daemon(r1, bins, "zebra"))
        r1.procs.append(daemon(r1, bins, "bgpd"))
        assert r1.checkRouterRunning() == ""
        assert r1.daemonsNotRunning() == []

        # killed by the test: down, not a crash, started again
        assert r1.killRouterDaemons(["bgpd"]) == ""
        assert r1.killed_by_test == {"bgpd"}
        assert r1.checkRouterRunning() == "", "a killed daemon taken for a crash"
        assert r1.daemonsNotRunning() == ["bgpd"]
        assert check_router_status(tgen) is True
        assert r1.started == ["bgpd"], r1.started
        assert r1.killed_by_test == set()
        assert r1.checkRouterRunning() == ""
        assert r1.daemonsNotRunning() == []

        # crashed: reported before the restart, started again as well,
        # and the caller fails
        stop(r1.procs[-1])
        assert r1.checkRouterRunning() == "r1: Daemon bgpd not running"
        assert r1.daemonsNotRunning() == ["bgpd"]
        try:
            check_router_status(tgen)
        except AssertionError as error:
            assert "r1: Daemon bgpd not running" in str(error), error
        else:
            assert False, "check_router_status() passed over a crash"
        assert tgen.errorsd == {"router_error": "r1: Daemon bgpd not running"}
        tgen.errorsd.clear()
        assert r1.started == ["bgpd", "bgpd"], r1.started
        assert r1.checkRouterRunning() == ""

        # one name given as a string is that name, not its letters
        assert r1.killRouterDaemons("bgpd") == ""
        assert r1.killed_by_test == {"bgpd"}
        assert check_router_status(tgen) is True
        assert r1.started == ["bgpd", "bgpd", "bgpd"], r1.started

        # ended by what the test did (a daemon it needs was stopped): it can
        # be recorded only once it ended, then it is no crash and is started
        try:
            r1.daemonsEndedByTest(["bgpd"])
        except AssertionError as error:
            assert "still run" in str(error), error
        else:
            assert False, "a running daemon recorded as ended"
        assert r1.killed_by_test == set()
        stop(r1.procs[-1])
        r1.daemonsEndedByTest("bgpd")
        assert r1.killed_by_test == {"bgpd"}
        assert r1.checkRouterRunning() == "", "an ended daemon taken for a crash"
        assert check_router_status(tgen) is True
        assert r1.started == ["bgpd"] * 4, r1.started
        assert r1.killed_by_test == set()

        # instances: killed by the test when each instance is
        r1.daemons["ospfd"] = 1
        r1.daemon_instances["ospfd"] = ["1", "2"]
        r1.procs.append(daemon(r1, bins, "ospfd", "ospfd-1"))
        r1.procs.append(daemon(r1, bins, "ospfd", "ospfd-2"))
        assert r1.checkRouterRunning() == ""
        assert r1.killRouterDaemons(["ospfd-1"]) == ""
        assert r1.checkRouterRunning() == ""
        assert r1.daemonsNotRunning() == []
        assert r1.killRouterDaemons(["ospfd-2"]) == ""
        assert r1.killed_by_test == {"ospfd-1", "ospfd-2"}
        assert not r1.daemonKilledByTest("bgpd")
        assert r1.daemonKilledByTest("ospfd")
        assert r1.checkRouterRunning() == ""
        assert r1.daemonsNotRunning() == ["ospfd"]
        assert check_router_status(tgen) is True
        assert r1.started == ["bgpd"] * 4 + ["ospfd"], r1.started
        assert r1.killed_by_test == set()
        assert r1.checkRouterRunning() == ""
        assert sorted(listed(r1)) == ["bgpd", "ospfd-1", "ospfd-2", "zebra"]
    finally:
        stop(*r1.procs)
        asyncio.run(unet.async_delete())


def scenario_stop_daemons():
    """stopRouterDaemons() ends exactly the daemons named with SIGTERM, waits
    for them and records them. One that does not run, or stays, fails it."""
    bins = bindir()
    unet = topology()
    r1 = unet.add_host("r1", cls=make_router_class(), private_mounts=[RUN])
    procs = []
    try:
        bgpd = daemon(r1, bins, "bgpd")
        ospf1 = daemon(r1, bins, "ospfd", "ospfd-1")
        ospf2 = daemon(r1, bins, "ospfd", "ospfd-2")
        procs += [bgpd, ospf1, ospf2]
        r1.stopRouterDaemons("bgpd")
        assert bgpd.wait(10) == -signal.SIGTERM
        assert r1.core_checks == 1
        assert r1.killed_by_test == {"bgpd"}
        assert not exists(r1, "%s/bgpd.pid" % RUN)
        r1.stopRouterDaemons(["ospfd-1"])
        assert ospf1.wait(10) == -signal.SIGTERM and ospf2.poll() is None
        assert r1.killed_by_test == {"bgpd", "ospfd-1"}

        for names, limit, what in (
            (["bgpd"], 5, "do not run"),
            (["ospf"], 5, "do not run"),
            (["ospfd"], 1, "did not end"),
        ):
            # it takes no signal while it is stopped
            ospf2.send_signal(signal.SIGSTOP)
            try:
                r1.stopRouterDaemons(names, limit)
            except AssertionError as error:
                assert what in str(error), error
            else:
                assert False, "%s: no failure" % names
        assert r1.killed_by_test == {"bgpd", "ospfd-1"}
        ospf2.send_signal(signal.SIGCONT)
        assert ospf2.wait(10) == -signal.SIGTERM
    finally:
        stop(*procs)
        asyncio.run(unet.async_delete())


def scenario_stop_kills_none_silently():
    """stopRouter() names each daemon that did not end by itself, and says
    nothing of the ones that did."""
    # pylint: disable=import-outside-toplevel
    from lib import topotest

    # the waits between two looks
    topotest.sleep = lambda amount, reason=None: time.sleep(0.02)
    bins = bindir()
    unet = topology()
    r1 = unet.add_host("r1", cls=make_router_class(), private_mounts=[RUN])
    r1.logdir = tempfile.mkdtemp(prefix="ownership-log-")
    procs = []

    def deaf(program):
        "A daemon that SIGTERM does not end: what is ignored stays so in exec."
        argv = [os.path.join(bins, program), "%s/%s.pid" % (RUN, program), "write"]
        return start(r1, ["sh", "-c", "trap '' TERM; exec \"$@\"", "sh"] + argv)

    try:
        procs += [daemon(r1, bins, "zebra"), daemon(r1, bins, "bgpd")]
        assert r1.stopRouter() == ""
        assert [p.wait(10) for p in procs] == [-signal.SIGTERM] * 2

        zebra, bgpd = deaf("zebra"), daemon(r1, bins, "bgpd")
        procs += [zebra, bgpd]
        errors = r1.stopRouter(False)
        assert "r1: zebra did not end within 120 s of SIGTERM" in errors, errors
        assert "bgpd" not in errors, errors
        assert zebra.wait(10) == -signal.SIGXCPU
        assert bgpd.wait(10) == -signal.SIGTERM

        zebra = deaf("zebra")
        procs.append(zebra)
        try:
            r1.stopRouter()
        except AssertionError as error:
            assert "r1: zebra did not end" in str(error), error
        else:
            assert False, "a daemon was killed, and no failure"
        assert zebra.wait(10) == -signal.SIGXCPU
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
    "stop_daemons": scenario_stop_daemons,
    "stop_kills_none_silently": scenario_stop_kills_none_silently,
    "killed_daemons_restored": scenario_killed_daemons_restored,
    "commands_enter_held_namespaces": scenario_commands_enter_held_namespaces,
    "teardown_reaps_only_own": scenario_teardown_reaps_only_own,
    "node_reaps_its_popens": scenario_node_reaps_its_popens,
    "helper_exits_after_delete": scenario_helper_exits_after_delete,
    "final_cleanup_reaps_what_it_kills": scenario_final_cleanup_reaps_what_it_kills,
    "failed_construction_frees_namespaces": scenario_failed_construction_frees_namespaces,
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
