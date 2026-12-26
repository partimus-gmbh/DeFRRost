#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two leaves on one single-active Ethernet segment, and one of them fails.

The topology is that of bgp_evpn_mh_mode (mode_lab.py), without its scripted
neighbor: leaf1, leaf2 and leaf3 have sessions with each other, with a hold time
of 3 s. leaf1 forwards. leaf2 takes a VLAN 3 s after its last path to leaf1 is
gone. The promise is for one failure at a time: a line, a neighbor, bgpd or
zebra that ends, is killed or hangs. The port of leaf1 is closed before leaf2
opens, so no frame comes twice.

A zebra that is killed cannot close its port. The stop script does it, by the
commands that zebra has left in evpn-closed.tc.

Two failures at once are limits. test_limit_...() measures how long both leaves
are open then, and that it ends.
"""

import json
import os
import shlex
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases as cases
from downstream import ES_PORT, Ruler, drop_from, drop_nothing, run
from lib import topotest
from mode_drivers import Configured
from mode_lab import (
    ESI,
    VLANS,
    closed,
    known_unicast_passes,
    lab,
    one_forwarder,
    within,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

RUN = "/var/run/frr/"
CLOSING = RUN + "evpn-closed.tc"
SIGN = RUN + "bgpd.lease"
HOLD = 3
OTHERS = ("leaf2", "leaf3")
LEAVES = ("leaf1",) + OTHERS

# preference and protocol of the drops of a closed port, and of its accepts
DROPS = {(18, "802.1Q"), (19, "all")}
ACCEPT = (17, "802.1Q")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    for tgen in lab(request):
        # a neighbor of leaf1 alone would hold it when the other leaves do not
        tgen.exabgp.stop()
        for name in LEAVES:
            script_ready(tgen.gears[name])
        yield tgen


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    for name in LEAVES:
        all_run(tgen, name)
    cases.clean_up(tgen)


def lives(node, daemon):
    process = node.claim_locked_pidfile(RUN + daemon + ".pid")
    if process:
        process.close()
    return bool(process)


def all_run(tgen, name):
    "What a case that failed left at the leaf: daemons that stand or are gone, frames dropped."
    node = tgen.gears[name]
    for daemon in cases.DAEMONS:
        if lives(node, daemon):
            send(node, daemon, signal.SIGCONT)
    gone = [daemon for daemon in cases.DAEMONS if not lives(node, daemon)]
    if gone:
        cases.start_daemons(tgen, name, gone)
    node.run("tc filter del dev %s-eth0 ingress" % name)


def send(node, daemon, sig):
    assert node.signal_locked_pidfile(RUN + daemon + ".pid", sig), daemon


def has(node, path):
    return node.cmd("test -e %s && echo yes" % path).strip() == "yes"


def there(node, path, yes=True):
    "A check: the file is there, or it is not."
    return lambda: None if has(node, path) == yes else "%s: %s" % (path, not yes)


def script_ready(node):
    "The init script does nothing without its configuration."
    run(node, "test -r /etc/frr/daemons || echo bgpd=yes > /etc/frr/daemons")


def script(node, words):
    "What the init script or watchfrr calls on the node."
    logs = "".join(
        'log_%s_msg() { echo "$@"; }; ' % kind
        for kind in ("success", "warning", "failure")
    )
    command = logs + ". /usr/lib/frr/frrcommon.sh; " + words
    out = node.cmd("bash -c %s" % shlex.quote(command))
    topotest.logger.info("%s: %s: %s", node.name, words, out)
    return out


def rows(node):
    "The filters of the port in the kernel: preference and protocol, by the hook."
    found = {}
    for hook in ("ingress", "egress"):
        out = node.cmd_raises("tc -j filter show dev %s %s" % (ES_PORT, hook))
        found[hook] = {
            (one["pref"], one["protocol"])
            for one in json.loads(out or "[]")
            if one.get("options") and one["pref"] >= 16 and not one.get("chain")
        }
    return found


def zebra_says(leaf):
    "The segment by zebra alone: vtysh waits for each daemon it asks, one may stand."
    out = leaf.vtysh_cmd("show evpn es %s json" % ESI, isjson=True, daemon="zebra")
    return out[0] if isinstance(out, list) else out


def shut_in_kernel(node):
    "None when the port has the drops at both hooks and no accept."
    seen = rows(node)
    for hook, have in seen.items():
        if not DROPS <= have or ACCEPT in have:
            return "%s of %s: %s" % (hook, node.name, sorted(have))
    return None


def takes_over(tgen, ruler, limit=20):
    "leaf1 is closed first, then leaf2 opens."
    within(limit, one_forwarder(tgen, "leaf2"), "leaf2 takes over")
    ruler.passes("h3 hears h1 by leaf2", frames=100)


def test_bgpd_stands(tgen, driver):
    "bgpd of the forwarder stands: closed by its last word, and one forwarder when it goes on."
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        send(leaf1, "bgpd", signal.SIGSTOP)
        try:
            within(HOLD + 4, lambda: shut_in_kernel(leaf1), "leaf1 closes")
            said = zebra_says(leaf1)
            assert said["mayOpen"] is False, said
            assert "bgpd does not answer" in said["mayNotOpenReason"], said
            takes_over(tgen, ruler)
        finally:
            send(leaf1, "bgpd", signal.SIGCONT)
        ruler.passes("h3 hears h1 at the end", frames=300, to_end=True)
    cases.quiet(ruler)
    within(30, one_forwarder(tgen), "one forwards")


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGKILL])
def test_bgpd_ends(tgen, driver, sig):
    "It is told to end, or killed. leaf2 takes over, then a new bgpd comes."
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        send(leaf1, "bgpd", sig)
        within(4, lambda: shut_in_kernel(leaf1), "leaf1 closes")
        takes_over(tgen, ruler)
        cases.start_daemons(tgen, "leaf1", ["bgpd"])
        ruler.passes("h3 hears h1 at the end", frames=300, to_end=True)
    cases.quiet(ruler)
    within(30, one_forwarder(tgen), "one forwards")


@pytest.mark.parametrize("ways", ["out", "both"])
def test_sessions_are_cut(tgen, driver, ways):
    """The others get nothing of leaf1 any more, or neither side hears the other:
    leaf1 closes before they give it up."""
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        for name in OTHERS:
            drop_from(tgen, name, "leaf1")
            if ways == "both":
                drop_from(tgen, "leaf1", name)
        try:
            within(HOLD + 4, lambda: shut_in_kernel(leaf1), "leaf1 closes")
            within(20, one_forwarder(tgen, "leaf2"), "leaf2 takes over")
        finally:
            for name in LEAVES if ways == "both" else OTHERS:
                drop_nothing(tgen, name)
        ruler.passes("h3 hears h1 at the end", frames=300, to_end=True)
    cases.quiet(ruler)
    within(30, one_forwarder(tgen), "one forwards")


def test_healthy_stays_open(tgen, driver):
    "Its neighbors stand for less than the hold time, one of them ends: nothing at the port."
    cases.start(tgen, driver, "single-active")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        for name in OTHERS:
            send(tgen.gears[name], "bgpd", signal.SIGSTOP)
        ruler.passes("they stand", frames=100)
        for name in OTHERS:
            send(tgen.gears[name], "bgpd", signal.SIGCONT)
        # leaf3 holds leaf1, and has the host that hears the frames
        send(tgen.gears["leaf2"], "bgpd", signal.SIGKILL)
        ruler.passes("leaf2 has no bgpd", frames=500)
        cases.start_daemons(tgen, "leaf2", ["bgpd"])
    cases.quiet(ruler)
    assert ruler.silence() < 1, "silent for %.1f s" % ruler.silence()
    within(5, one_forwarder(tgen, "leaf1"), "leaf1 forwards")


def test_zebra_ends(tgen, driver):
    """zebra of the forwarder is told to end: it closes the port first. leaf2 does
    not take over, for bgpd holds the segment."""
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    assert has(leaf1, CLOSING), "a port is open without the file"
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        send(leaf1, "zebra", signal.SIGINT)
        within(5, there(leaf1, CLOSING, False), "zebra has closed the port", wait=0.05)
        assert shut_in_kernel(leaf1) is None, rows(leaf1)
        within(10, lambda: none_open(tgen), "neither leaf is open")
        cases.start_daemons(tgen, "leaf1", ["zebra"])
        within(30, one_forwarder(tgen), "one forwards")
    cases.quiet(ruler)


def none_open(tgen):
    return closed(tgen, "leaf1", "leaf2")()


def test_zebra_cannot_close(tgen, driver):
    """A filter of somebody else in front of the drops lets every frame in. zebra
    does not end with an open port, and the script does not wait for it."""
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    accept = "tc filter %s dev " + ES_PORT + " ingress pref 1"
    run(leaf1, accept % "add" + " protocol all matchall action pass")
    try:
        send(leaf1, "zebra", signal.SIGINT)
        with pytest.raises(AssertionError):
            within(5, there(leaf1, CLOSING, False), "zebra says that it is closed")
        assert lives(leaf1, "zebra"), "zebra has ended"
        said = script(leaf1, "daemon_stop zebra")
        assert "killing it" in said, said
        assert has(leaf1, CLOSING), "the next zebra needs the file"
    finally:
        run(leaf1, accept % "del")
    assert shut_in_kernel(leaf1) is None, rows(leaf1)
    cases.start_daemons(tgen, "leaf1", ["zebra"])
    within(30, one_forwarder(tgen), "one forwards")


@pytest.mark.parametrize("how", ["killed", "stands"])
def test_script_closes(tgen, driver, how):
    """zebra is killed, or stands, and watchfrr has all daemons started anew. The
    script closes the port by what zebra left, before leaf2 may take over."""
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    # an operator's own filter is no concern of the script
    run(
        leaf1,
        "tc filter replace dev %s ingress pref 40 handle 1 protocol all flower"
        " src_mac 00:00:5e:00:54:ff action drop" % ES_PORT,
    )
    leaf1.vtysh_cmd("write memory")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        send(leaf1, "zebra", signal.SIGKILL if how == "killed" else signal.SIGSTOP)
        said = script(leaf1, "all_stop --reallyall")
        assert "they are closed now" in said, said
        assert shut_in_kernel(leaf1) is None, rows(leaf1)
        assert (40, "all") in rows(leaf1)["ingress"], rows(leaf1)
        takes_over(tgen, ruler)
        assert shut_in_kernel(leaf1) is None, rows(leaf1)
        cases.start_daemons(tgen, "leaf1", cases.DAEMONS)
        ruler.passes("h3 hears h1 at the end", frames=300, to_end=True)
    cases.quiet(ruler)
    within(60, one_forwarder(tgen), "one forwards")
    run(leaf1, "tc filter del dev %s ingress pref 40" % ES_PORT)


def test_frr_is_stopped(tgen, driver):
    "The init script stops all daemons of the forwarder, and starts them again."
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        leaf1.vtysh_cmd("write memory")
        said = script(leaf1, "all_stop --reallyall")
        assert "Stopped zebra" in said and "killing" not in said, said
        assert not has(leaf1, CLOSING), "zebra has not closed the port"
        assert shut_in_kernel(leaf1) is None, rows(leaf1)
        takes_over(tgen, ruler)
        assert shut_in_kernel(leaf1) is None, rows(leaf1)
        cases.start_daemons(tgen, "leaf1", cases.DAEMONS)
        ruler.passes("h3 hears h1 at the end", frames=300, to_end=True)
    cases.quiet(ruler)
    within(60, one_forwarder(tgen), "one forwards")


def test_all_active_has_nothing_of_it(tgen, driver):
    """No sign, no file and nothing to wait for without a single-active segment.
    With one both are there, and the file goes with it."""
    cases.start(tgen, driver, "all-active")
    leaf1 = tgen.gears["leaf1"]
    assert not has(leaf1, SIGN) or not held(leaf1), "bgpd says something"
    assert not has(leaf1, CLOSING), "zebra has a file"
    assert "mayOpen" not in zebra_says(leaf1), zebra_says(leaf1)
    within(20, known_unicast_passes(tgen, "leaf1", "leaf2"), "both ports are open")

    for name in ("leaf1", "leaf2"):
        driver.set(name, mode="single-active")
    within(30, one_forwarder(tgen), "one forwards")
    assert has(leaf1, SIGN) and has(leaf1, CLOSING), "no files"
    for name in ("leaf1", "leaf2"):
        driver.set(name, mode="all-active")
    within(30, known_unicast_passes(tgen, "leaf1", "leaf2"), "both ports are open")
    within(10, there(leaf1, CLOSING, False), "the file goes")

    log = os.path.join(leaf1.gearlogdir, "zebra.log")
    before = os.path.getsize(log)
    send(leaf1, "zebra", signal.SIGINT)
    took = within(
        10,
        lambda: "it lives" if lives(leaf1, "zebra") else None,
        "zebra ends",
    )
    topotest.logger.info("zebra of an all-active segment ends in %.1f s", took)
    with open(log, encoding="utf-8", errors="replace") as lines:
        lines.seek(before)
        end = [line for line in lines if "single-active" in line]
    assert not end, end
    cases.start_daemons(tgen, "leaf1", ["zebra"])
    within(60, known_unicast_passes(tgen, "leaf1", "leaf2"), "both ports are open")


def held(leaf):
    lease = json.loads(leaf.vtysh_cmd("show bgp l2vpn evpn es-lease json"))
    return lease["running"] or lease["held"]


def test_limit_neighbor_hangs(tgen, driver):
    """leaf2 and leaf3 have the messages of leaf1 but do not read them. They go on
    behind their hold time and their goodbye does not arrive: two failures. Both
    leaves are open until leaf1 hears nobody any more."""
    cases.start(tgen, driver, "single-active")
    for name in OTHERS:
        send(tgen.gears[name], "bgpd", signal.SIGSTOP)
    for name in OTHERS:
        drop_from(tgen, "leaf1", name)
    try:
        within(HOLD + 5, closed(tgen, "leaf1"), "leaf1 closes")
    finally:
        for name in OTHERS:
            send(tgen.gears[name], "bgpd", signal.SIGCONT)
        drop_nothing(tgen, "leaf1")
    within(30, one_forwarder(tgen), "one forwards again")


def test_limit_both_daemons_die(tgen, driver):
    """zebra and bgpd of the forwarder are killed at once: nobody closes the port
    until they start again. The first pass of the new zebra does."""
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    leaf1.vtysh_cmd("write memory")
    for daemon in ("zebra", "bgpd"):
        send(leaf1, daemon, signal.SIGKILL)
    cases.start_daemons(tgen, "leaf1", ["zebra", "bgpd"])
    within(30, one_forwarder(tgen), "one forwards again")


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
