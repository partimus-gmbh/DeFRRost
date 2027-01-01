#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
What a daemon told zebra goes when that daemon ends, and nothing else does.

r1 runs two instances of ospfd, each with segment routing and label blocks of its
own: ospfd-1 towards r2, ospfd-2 towards r3. It runs pbrd and sharpd as well.

    r2 --- s1 --- r1 --- s2 --- r3
"""

import ctypes
import os
import socket

import pytest

from lib import topotest
from lib.common_config import create_interface_in_kernel
from lib.topogen import Topogen

pytestmark = [pytest.mark.ospfd, pytest.mark.pbrd, pytest.mark.sharpd]

CWD = os.path.dirname(os.path.realpath(__file__))

# instance: the label of r1 to the loopback behind it, and its label blocks
LABEL = {"1": "16020", "2": "17030"}
# ospfd takes the lines of segment routing for its own in the part of another instance:
# each gets them alone, and the blocks in front of the one that takes them
SEGMENT_ROUTING = {
    "1": [
        "configure terminal",
        "router ospf 1",
        "segment-routing global-block 16000 16999 local-block 15000 15099",
        "segment-routing on",
    ],
    "2": [
        "configure terminal",
        "router ospf 2",
        "segment-routing global-block 17000 17999 local-block 15100 15199",
        "segment-routing on",
    ],
}
BLOCKS = {"1": {(16000, 16999), (15000, 15099)}, "2": {(17000, 17999), (15100, 15199)}}
OTHER = {"1": "2", "2": "1"}


@pytest.fixture(scope="module", name="r1")
def fixture_r1(request):
    "r1 once both instances forward"
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for n in ("1", "2"):
        create_interface_in_kernel(
            tgen, "r1", "lo" + n, "1.1.1." + n, netmask="255.255.255.255", create=True
        )
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            extra_daemons=["sharpd", "pbrd"] if name == "r1" else None,
        )
    tgen.start_router()
    r1 = tgen.gears["r1"]
    for n in ("1", "2"):
        segment_routing(r1, n)
        comes(r1, n)
    yield r1
    tgen.stop_topology()


def until(what, test, count=120):
    "Wait for test, which says what is wrong or None"
    _, wrong = topotest.run_and_expect(test, None, count=count, wait=0.5)
    assert wrong is None, "%s: %s" % (what, wrong)


def state(r1, n):
    "What zebra and the kernel have of instance n: forwarding, kernel, label blocks"
    table = r1.vtysh_cmd("show mpls table json", isjson=True)
    entry = table.get(LABEL[n], {})
    chunks = r1.vtysh_cmd("show debugging label-table json", isjson=True)["chunks"]
    return {
        "entry": bool(entry.get("installed")),
        "kernel": LABEL[n] in r1.cmd("ip -f mpls route show").split(),
        "blocks": {(c["start"], c["end"]) for c in chunks} & BLOCKS[n],
    }


def wrong_state(r1, n, there):
    "What is wrong with the state of instance n"
    got = state(r1, n)
    want = {"entry": there, "kernel": there, "blocks": BLOCKS[n] if there else set()}
    return None if got == want else "ospfd-%s has %s" % (n, got)


def comes(r1, n):
    until("ospfd-%s starts" % n, lambda: wrong_state(r1, n, True))


def segment_routing(r1, n):
    "The lines of instance n, to it alone: vtysh finds its socket and no other one"
    sockets = "/tmp/ospfd-%s-alone" % n
    r1.net.cmd_raises(
        "mkdir -p {0} && ln -sf /var/run/frr/ospfd-{1}.vty {0}/".format(sockets, n)
    )
    lines = " ".join("-c '%s'" % line for line in SEGMENT_ROUTING[n])
    r1.net.cmd_raises("vtysh --vty_socket %s -d ospfd %s" % (sockets, lines))


def start(r1, n):
    "Start instance n alone"
    instances = r1.net.daemon_instances["ospfd"]
    r1.net.daemon_instances["ospfd"] = [n]
    try:
        r1.startDaemons(["ospfd"])
    finally:
        r1.net.daemon_instances["ospfd"] = instances
    segment_routing(r1, n)


def log_of(r1, daemon):
    path = os.path.join(r1.net.logdir, "r1", daemon + ".log")
    with open(path, encoding="utf-8") as log:
        return log.read()


def held_sessions(r1, name):
    """Second descriptors of the sockets that the daemon has to zebra: zebra sees the
    end of its sessions when they are closed, not when the daemon ends."""
    libc = ctypes.CDLL(None, use_errno=True)
    daemon = r1.claim_locked_pidfile("/var/run/frr/%s.pid" % name)
    assert daemon is not None, "%s does not run" % name
    held = []
    try:
        for fd in os.listdir("/proc/%d/fd" % daemon.pid):
            try:
                link = os.readlink("/proc/%d/fd/%s" % (daemon.pid, fd))
            except FileNotFoundError:
                continue
            if not link.startswith("socket:"):
                continue
            # pidfd_getfd(2)
            copy = libc.syscall(438, daemon.pidfd, int(fd), 0)
            assert copy >= 0, os.strerror(ctypes.get_errno())
            sock = socket.socket(fileno=copy)
            try:
                peer = sock.getpeername()
            except OSError:
                peer = None
            if isinstance(peer, str) and peer.endswith("zserv.api"):
                held.append(sock)
            else:
                sock.close()
    finally:
        daemon.close()
    assert held, "%s has no session to zebra" % name
    return held


@pytest.mark.parametrize("n", ["2", "1"])
def test_one_instance_ends(r1, n):
    "Its entries and label blocks go, those of the other instance stay"
    r1.killDaemons(["ospfd-" + n])
    until("the end of ospfd-" + n, lambda: wrong_state(r1, n, False))
    assert wrong_state(r1, OTHER[n], True) is None
    start(r1, n)
    comes(r1, n)
    assert wrong_state(r1, OTHER[n], True) is None


def test_late_end(r1):
    """zebra sees the end of ospfd-1 when the next one has said all anew. It takes
    nothing of that, and zebra warned of two that are connected."""
    ends = "ospf routes removed from the rib"
    zebra = len(log_of(r1, "zebra"))
    ospfd = len(log_of(r1, "ospfd-1"))
    held = held_sessions(r1, "ospfd-1")
    try:
        r1.killDaemons(["ospfd-1"])
        start(r1, "1")
        until(
            "the next ospfd-1 says its label",
            lambda: None
            if "labels %s/" % LABEL["1"] in log_of(r1, "ospfd-1")[ospfd:]
            else "it is not in its log",
        )
        comes(r1, "1")
        warning = "Two ospf daemons of instance 1 are connected"
        assert log_of(r1, "zebra")[zebra:].count(warning) == len(held)
        ended = log_of(r1, "zebra").count(ends)
    finally:
        for sock in held:
            sock.close()

    def not_ended():
        now = log_of(r1, "zebra").count(ends) - ended
        return None if now == len(held) else "%d of %d" % (now, len(held))

    until("zebra sees the ends", not_ended)
    # what it asks the kernel for comes behind that
    for _ in range(6):
        topotest.sleep(0.5)
        assert wrong_state(r1, "1", True) is None
    assert wrong_state(r1, "2", True) is None


def test_late_end_of_a_rule(r1):
    """zebra sees the end of pbrd when the next one has said its rule again. The kernel
    has the rule once, all the time, and the next pbrd knows of it."""

    def rules():
        return r1.cmd("ip rule show").count("from 192.0.2.0/24 iif r1-eth0")

    def sessions():
        out = r1.vtysh_cmd("show zebra client summary")
        return sum(line.startswith("pbr ") for line in out.splitlines())

    def installed():
        maps = r1.vtysh_cmd("show pbr map json", isjson=True, daemon="pbrd")
        return [p["installed"] for m in maps for p in m["policies"]] == [True]

    def wrong():
        got = {"rules": rules(), "installed": installed()}
        return None if got == {"rules": 1, "installed": True} else str(got)

    until("pbrd's rule", wrong)
    held = held_sessions(r1, "pbrd")
    try:
        r1.killDaemons(["pbrd"])
        r1.startDaemons(["pbrd"])
        until("the rule of the next pbrd", wrong)
        assert sessions() == 1 + len(held)
    finally:
        for sock in held:
            sock.close()
    until("zebra sees the end", lambda: None if sessions() == 1 else "not seen")
    # what it asks the kernel for comes behind that
    for _ in range(6):
        topotest.sleep(0.5)
        assert wrong() is None
    r1.killDaemons(["pbrd"])
    until("the end of the rule", lambda: "%d rules" % rules() if rules() else None)


def test_opaque_registration_ends(r1):
    "The next sharpd does not get the messages that the last one asked for"

    def got(number, start_of_log):
        text = "sharp_opaque_handler: [0] received opaque type %d" % number
        return text in log_of(r1, "sharpd")[start_of_log:]

    def sends(number, start_of_log):
        r1.vtysh_cmd("sharp send opaque type %d 1" % number, daemon="sharpd")
        return None if got(number, start_of_log) else "no message of %d" % number

    at = len(log_of(r1, "sharpd"))
    r1.vtysh_cmd("sharp send opaque reg sharp type 102", daemon="sharpd")
    until("sharpd gets what it asked for", lambda: sends(102, at))
    r1.killDaemons(["sharpd"])
    life = len(log_of(r1, "sharpd"))
    r1.startDaemons(["sharpd"])
    r1.vtysh_cmd("sharp send opaque reg sharp type 103", daemon="sharpd")
    until("the next sharpd gets what it asked for", lambda: sends(103, life))
    r1.vtysh_cmd("sharp send opaque type 102 1", daemon="sharpd")
    # zebra hands them on in order
    at = len(log_of(r1, "sharpd"))
    r1.vtysh_cmd("sharp send opaque type 103 7", daemon="sharpd")
    until("the message behind it", lambda: None if got(103, at) else "not there")
    topotest.sleep(1)
    assert not got(102, life)
