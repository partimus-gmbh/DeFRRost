#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#

"""
How long the port of a leaf that fails is open, and when the other leaf opens.

The lab is that of test_bgp_evpn_mh_lease_ports.py: leaf1 forwards, and leaf2 takes
its VLANs 3 s after its last path to leaf1 is gone. Each way in which bgpd of leaf1
can fail is measured with several hold times. The last accept of leaf1's port has to
go before leaf2's port gets its first one.

A main thread that stands is no failure: the other threads of bgpd go on and the
neighbors hold leaf1. Its port stays open.
"""

import json
import os
import signal
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases as cases
from downstream import Ruler, drop_from, drop_nothing
from lease_lab import (  # pylint: disable=W0611
    LEAVES,
    OTHERS,
    RUN,
    Rows,
    fixture_driver,
    send,
    shut_in_kernel,
    tgen,
    zebra_says,
)
from lib import topotest
from lib.mgmt_edit import edits_ok
from mode_lab import LO, VLANS, one_forwarder, within

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

TIMERS = cases.DEFAULT_BGP + "/neighbor[address='%s']/timers"
CORE = "/proc/sys/kernel/core_pattern"


def hold_time(tgen, seconds):
    "All sessions of the leaves have the hold time, and a KEEPALIVE three times in it."
    timers = {"frr-bgp:timers": {"keepalive": seconds // 3, "holdtime": seconds}}
    for name in LEAVES:
        others = [other for other in LEAVES if other != name]
        edits_ok(
            tgen.gears[name],
            [("merge", TIMERS % LO[other], timers) for other in others],
        )
    for name in LEAVES:
        tgen.gears[name].vtysh_cmd("clear bgp *")

    def agreed():
        for name in LEAVES:
            peers = json.loads(tgen.gears[name].vtysh_cmd("show bgp neighbors json"))
            for other in LEAVES:
                peer = peers.get(LO[other], {})
                if other != name and (
                    peer.get("bgpState") != "Established"
                    or peer["bgpTimerHoldTimeMsecs"] != seconds * 1000
                ):
                    return "%s with %s: %s" % (name, other, peer.get("bgpState"))
        return None

    within(60, agreed, "the hold time of %d s" % seconds)


@pytest.fixture(name="hold")
def fixture_hold(tgen, driver, request):
    "The hold time in seconds, 3 behind the test."
    if request.param != 3:
        hold_time(tgen, request.param)
    yield request.param
    if request.param != 3:
        for name in LEAVES:
            send(tgen.gears[name], "bgpd", signal.SIGCONT)
        hold_time(tgen, 3)


class Fault:
    "What happens to bgpd of leaf1, and how it is over."

    def __init__(self, tgen, hold):
        self.tgen = tgen
        self.leaf = tgen.gears["leaf1"]
        self.hold = hold

    def begins(self):
        raise NotImplementedError

    def ends(self):
        cases.start_daemons(self.tgen, "leaf1", ["bgpd"])


class Killed(Fault):
    def begins(self):
        send(self.leaf, "bgpd", signal.SIGKILL)


class ToldToEnd(Fault):
    def begins(self):
        send(self.leaf, "bgpd", signal.SIGINT)


class Stands(Fault):
    def begins(self):
        send(self.leaf, "bgpd", signal.SIGSTOP)

    def ends(self):
        send(self.leaf, "bgpd", signal.SIGCONT)


class WritesCore(Fault):
    "The kernel keeps the sockets of a process until its core is written."

    def begins(self):
        self.before = self.leaf.cmd_raises("cat " + CORE).strip()
        slow = "|/bin/sleep %d" % (self.hold + 8)
        self.leaf.cmd_raises("echo '%s' > %s" % (slow, CORE))
        send(self.leaf, "bgpd", signal.SIGABRT)

    def ends(self):
        self.leaf.cmd_raises("echo '%s' > %s" % (self.before, CORE))
        gone = "test ! -e /proc/$(cat %sbgpd.pid)" % RUN
        within(
            self.hold + 30,
            lambda: "it is there" if self.leaf.net.cmd_status(gone)[0] else None,
            "the core is written",
        )
        super().ends()


class LineIsCut(Fault):
    "Nobody hears leaf1 any more, and it hears nobody."

    def begins(self):
        for name in OTHERS:
            drop_from(self.tgen, name, "leaf1")
            drop_from(self.tgen, "leaf1", name)

    def ends(self):
        for name in LEAVES:
            drop_nothing(self.tgen, name)


@pytest.mark.parametrize("hold", [3, 9], indirect=True)
@pytest.mark.parametrize("fault", [Killed, ToldToEnd, Stands, WritesCore, LineIsCut])
def test_one_leaf_is_open(tgen, driver, hold, fault):
    "leaf1 closes, and then leaf2 opens."
    fails(tgen, driver, hold, fault)


@pytest.mark.parametrize("hold", [180], indirect=True)
@pytest.mark.parametrize("fault", [Killed, ToldToEnd, Stands, WritesCore, LineIsCut])
def test_a_long_hold_time(tgen, driver, hold, fault):
    "The neighbors hold a leaf that is gone for up to three minutes."
    fails(tgen, driver, hold, fault)


def fails(tgen, driver, hold, fault):
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    what = fault(tgen, hold)
    with Rows(tgen) as rows, Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        began = time.monotonic()
        what.begins()
        try:
            within(hold + 5, lambda: shut_in_kernel(leaf1), "leaf1 closes")
            shut = rows.none_since("leaf1", began)
            reason = zebra_says(leaf1).get("mayNotOpenReason")
            within(
                hold + 20,
                lambda: None if rows.first_since("leaf2", began) else "shut",
                "leaf2 opens",
            )
            opened = rows.first_since("leaf2", began)
        finally:
            what.ends()
        within(40, one_forwarder(tgen), "one forwards")
    topotest.logger.info(
        "MEASURED %s, hold time %d s: leaf1 has its last accept for %.2f s (%s), leaf2"
        " its first after %.2f s",
        fault.__name__,
        hold,
        shut - began,
        reason,
        opened - began,
    )
    assert shut < opened, "both are open for %.2f s" % (shut - opened)
    cases.quiet(ruler)


HOLDER = """
import ctypes, signal, sys, time
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long] * 4
SEIZE, INTERRUPT, DETACH = 0x4206, 0x4207, 17
tid = int(sys.argv[1])
for request in (SEIZE, INTERRUPT):
    if libc.ptrace(request, tid, 0, 0):
        sys.exit("ptrace %x: errno %d" % (request, ctypes.get_errno()))
print("held", flush=True)
sys.stdin.read()
"""


class Held:
    "The main thread of a daemon stands, its other threads go on."

    def __init__(self, node, daemon):
        pid = node.cmd_raises("cat %s%s.pid" % (RUN, daemon)).strip()
        self.node = node
        self.state = "grep State /proc/%s/task/%s/status" % (pid, pid)
        self.command = ["python3", "-c", HOLDER, pid]

    def __enter__(self):
        # the kernel lets the thread go on when the one that holds it ends
        self.proc = self.node.popen(self.command, stdin=-1)
        within(
            10,
            lambda: None if "t (" in self.node.cmd(self.state) else "it runs",
            "the main thread stands",
        )
        return self

    def __exit__(self, *_):
        self.proc.stdin.close()
        self.proc.wait(timeout=30)
        assert "t (" not in self.node.cmd(self.state)


@pytest.mark.parametrize("hold", [3, 9], indirect=True)
@pytest.mark.parametrize("daemon", ["bgpd", "zebra"])
def test_a_main_thread_stands(tgen, driver, hold, daemon):
    "For much longer than the hold time, and no port closes, meanwhile or behind it."
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    with Rows(tgen) as rows, Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        before = [rows.of(name) for name in ("leaf1", "leaf2")]
        with Held(leaf1, daemon):
            time.sleep(2 * hold + 6)
        ruler.passes("it goes on", frames=500)
        time.sleep(hold)
        behind = [rows.of(name) for name in ("leaf1", "leaf2")]
    assert behind == before, "the port closed for a while"
    cases.quiet(ruler)
    assert ruler.silence() < 1, "silent for %.1f s" % ruler.silence()


def test_zebra_starts_anew(tgen, driver):
    "zebra is killed and comes again: its port opens once bgpd has said so to this one."
    cases.start(tgen, driver, "single-active")
    with Rows(tgen) as rows:
        began = time.monotonic()
        send(tgen.gears["leaf1"], "zebra", signal.SIGKILL)
        cases.start_daemons(tgen, "leaf1", ["zebra"])
        started = time.monotonic()
        within(40, one_forwarder(tgen), "one forwards")
        ended = time.monotonic()
        seen = [rows.of(name) for name in ("leaf1", "leaf2")]
    topotest.logger.info(
        "MEASURED zebra starts anew: %.2f s, one forwards %.2f s behind it. Accepts of"
        " leaf1 %s, of leaf2 %s",
        started - began,
        ended - started,
        *[[(round(at - began, 2), n) for at, n in one if at > began] for one in seen],
    )


def test_nothing_is_read_from_the_run_directory(tgen, driver):
    "Whatever lies there under the name bgpd.lease, the port opens."
    leaf1 = tgen.gears["leaf1"]
    path = RUN + "bgpd.lease"
    leaf1.cmd_raises("rm -rf %s; mkdir -p %s/in-the-way" % (path, path))
    try:
        send(leaf1, "bgpd", signal.SIGKILL)
        cases.start_daemons(tgen, "leaf1", ["bgpd"])
        cases.start(tgen, driver, "single-active")
    finally:
        leaf1.cmd_raises("rm -rf " + path)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
