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
import re
import shlex
import signal
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases as cases
from downstream import ES_PORT, Ruler, drop_from, drop_nothing, run
from lib import topotest
from lib.in_memory import InMemory
from lib.mgmt_edit import edit_ok, edits_ok
from mode_drivers import Configured
from mode_lab import (
    ESI,
    LO,
    PEER,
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
ROUTES = 400000
PART = 20000
OTHERS = ("leaf2", "leaf3")
LEAVES = ("leaf1",) + OTHERS

# preference and protocol of the drops of a closed port, and of its accepts
DROPS = {(18, "802.1Q"), (19, "all")}
ACCEPT = (17, "802.1Q")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    for tgen in lab(request):
        # a neighbor of leaf1 alone would hold it when the other leaves do not. It is gone
        # for good, and says so, or each start waits for it
        tgen.exabgp.stop()
        gone = {"address": PEER, "remote-as": 65000, "admin-state": "disable"}
        bgp = {"frr-bgp:bgp": {"neighbor": [gone]}}
        edit_ok(tgen.gears["leaf1"], "merge", cases.DEFAULT_BGP, bgp)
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


@pytest.mark.parametrize("how", ["killed", "stands", "renamed"])
def test_script_closes(tgen, driver, how):
    """zebra is killed, or stands, and watchfrr has all daemons started anew. The
    script closes the port by what zebra left, before leaf2 may take over, also a
    port that somebody has renamed in between."""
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
        send(leaf1, "zebra", signal.SIGSTOP if how == "stands" else signal.SIGKILL)
        if how == "renamed":
            run(leaf1, "ip link set dev %s name uplink" % ES_PORT)
        said = script(leaf1, "all_stop --reallyall")
        if how == "renamed":
            run(leaf1, "ip link set dev uplink name %s" % ES_PORT)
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


def port_links(leaf):
    "Of each member of the port's bond: whether it is up, and whether it has zebra's mark."
    links = json.loads(leaf.cmd("ip -j link show master %s" % ES_PORT))
    assert links, "no member"
    return {
        (
            "UP" in link["flags"],
            "frr-held-%d" % link["ifindex"] in link.get("altnames", []),
        )
        for link in links
    }


def test_tc_fails_in_the_script(tgen, driver):
    """zebra is dead and tc does not close its port. The script sets the links of the
    port down, and the next zebra sets them up behind its own filters."""
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    leaf1.vtysh_cmd("write memory")
    assert port_links(leaf1) == {(True, False)}, port_links(leaf1)
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        send(leaf1, "zebra", signal.SIGKILL)
        # a program: the script gives each tc its time, and that runs no function
        tools = os.path.join(leaf1.gearlogdir, "tools")
        leaf1.cmd_raises("mkdir -p " + tools)
        with open(os.path.join(tools, "tc"), "w", encoding="ascii") as out:
            out.write(
                '#!/bin/sh\n[ "$1" != -force ] || exit 1\nPATH=${PATH#*:}\nexec tc "$@"\n'
            )
        leaf1.cmd_raises("chmod 755 %s/tc" % tools)
        said = script(leaf1, "PATH=%s:$PATH; all_stop --reallyall" % tools)
        assert "The links of port %s are down" % ES_PORT in said, said
        assert "they are closed now" not in said, said
        assert shut_in_kernel(leaf1), "tc has closed the port"
        assert port_links(leaf1) == {(False, True)}, port_links(leaf1)
        # leaf1 has no frame to be asked with, its links are down
        within(20, cases.opened(tgen, "leaf2"), "leaf2 takes over")
        ruler.passes("h3 hears h1 by leaf2", frames=100)
        cases.start_daemons(tgen, "leaf1", cases.DAEMONS)
        within(
            60,
            lambda: None if port_links(leaf1) == {(True, False)} else port_links(leaf1),
            "the links are up",
        )
        ruler.passes("h3 hears h1 at the end", frames=300, to_end=True)
    cases.quiet(ruler)
    within(60, one_forwarder(tgen), "one forwards")


def test_zebra_ends_before_the_configuration(tgen, driver):
    """A zebra that was killed left its port open. The next one is told to end while
    mgmtd is away: it closes the port that the file names, and ends then."""
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    leaf1.vtysh_cmd("write memory")
    # zebra first, it closes the port when bgpd goes
    for daemon in sorted(cases.DAEMONS, key=lambda each: each != "zebra"):
        send(leaf1, daemon, signal.SIGKILL)
    assert shut_in_kernel(leaf1), "the port is closed already"
    # at once: in a while it closes a port that nobody speaks for by itself
    leaf1.cmd_raises(
        "cd %s && /usr/lib/frr/zebra --command-log-always --log file:zebra.log"
        " --log-level debug -d </dev/null >/dev/null 2>&1" % leaf1.gearlogdir
    )
    send(leaf1, "zebra", signal.SIGINT)
    took = within(
        10, lambda: "it lives" if lives(leaf1, "zebra") else None, "zebra ends"
    )
    topotest.logger.info("zebra without a configuration ends in %.1f s", took)
    assert shut_in_kernel(leaf1) is None, rows(leaf1)
    assert not has(leaf1, CLOSING), "zebra has not closed the port"
    cases.start_daemons(tgen, "leaf1", cases.DAEMONS)
    within(60, one_forwarder(tgen), "one forwards")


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


WATCH = """
import json, subprocess, sys, time
was = None
with open(sys.argv[1], "w", buffering=1) as out:
    while True:
        text = subprocess.run(
            ["tc", "-j", "filter", "show", "dev", sys.argv[2], "ingress", "pref", "17"],
            stdout=subprocess.PIPE, check=False).stdout
        rows = sum("options" in row for row in json.loads(text or b"[]"))
        if rows != was:
            out.write(json.dumps([time.monotonic(), rows]) + "\\n")
            was = rows
        time.sleep(0.005)
"""


class Rows:
    """When the port of each leaf got its accepts and lost them, by the clock that
    all of them have in common: [time, number] for each change."""

    def __init__(self, tgen):
        self.tgen = tgen
        self.procs = []
        self.files = InMemory(tgen.logdir)

    def path(self, name):
        return self.files.path(name + "-accepts")

    def __enter__(self):
        for name in ("leaf1", "leaf2"):
            command = ["python3", "-c", WATCH, self.path(name), ES_PORT]
            self.procs.append(self.tgen.gears[name].popen(command))
        within(10, lambda: None if self.of("leaf2") else "nothing yet", "the watch")
        return self

    def __exit__(self, *_):
        for proc in self.procs:
            proc.terminate()
            proc.wait(timeout=30)
        self.files.keep()

    def of(self, name):
        try:
            with open(self.path(name), encoding="utf-8") as lines:
                return [json.loads(line) for line in lines if line.endswith("\n")]
        except FileNotFoundError:
            return []

    def none_since(self, name, since):
        "When the port had no accept any more, behind since. None: it has some."
        rows = self.of(name)
        if rows[-1][1]:
            return None
        return max(rows[-1][0], since)

    def first_since(self, name, since):
        "When the port got its first accept behind since."
        return next((at for at, rows in self.of(name) if rows and at > since), None)


BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
UNICAST = "/address-family/ipv4-unicast"


def ipv4(tgen, state):
    "The session of leaf1 and leaf3 is one for IPv4 too, or not any more."
    for name, other in (("leaf1", "leaf3"), ("leaf3", "leaf1")):
        path = "%s/neighbor[address='%s']%s" % (BGP, LO[other], UNICAST)
        edits_ok(
            tgen.gears[name],
            [("merge", path, {"frr-bgp:ipv4-unicast": {"admin-state": state}})],
        )


def routes(tgen, come):
    "leaf3 gives leaf1 all routes of its kernel at once, or takes them back."
    path = BGP + UNICAST
    kernel = {"frr-bgp:ipv4-unicast": {"redistribute": [{"protocol": "kernel"}]}}
    edit = ("merge", path, kernel)
    if not come:
        edit = ("remove", path + "/redistribute[protocol='kernel']", None)
    edits_ok(tgen.gears["leaf3"], [edit])


@pytest.fixture(name="load")
def fixture_load(tgen, driver):
    "leaf3 has many routes in its kernel, and a session for IPv4 with leaf1."
    leaf3 = tgen.gears["leaf3"]
    for name in ("leaf1", "leaf3"):
        # a line for each route is another load than this one
        for debug in ("bgp zebra", "bgp evpn mh route", "zebra evpn mh mac"):
            tgen.gears[name].vtysh_cmd("no debug " + debug)
    if counted(leaf3) < ROUTES:
        # in parts: zebra begins anew when it loses events of the kernel
        for part in range(0, ROUTES, PART):
            path = os.path.join(leaf3.gearlogdir, "routes")
            with open(path, "w", encoding="utf-8") as out:
                for i in range(part, part + PART):
                    to = "%d.1.%d.%d" % (100 + (i >> 16), (i >> 8) & 255, i & 255)
                    out.write("route add blackhole %s/32\n" % to)
            leaf3.cmd_raises("ip -batch %s" % path)
            within(
                60,
                lambda want=part + PART: None if counted(leaf3) >= want else "not all",
                "leaf3 has the routes",
            )
    ipv4(tgen, "enable")
    yield
    routes(tgen, False)
    ipv4(tgen, "disable")


def counted(leaf):
    out = leaf.vtysh_cmd("show ip route summary json", isjson=True)
    return out["routesTotal"]


def installed(leaf):
    return int(leaf.cmd("ip route show proto bgp | wc -l"))


def backlog(leaf):
    "The messages in front of zebra, now and at most, for each session of bgpd."
    out = leaf.vtysh_cmd("show zebra client", daemon="zebra")
    return [
        [int(n) for n in re.search("Input Fifo: *([0-9]+):([0-9]+)", client).groups()]
        for client in out.split("Client: ")
        if client.startswith("bgp")
    ]


def was_full(waiting):
    "One of the sessions had as many messages in front of zebra as it takes."
    return max(most for _, most in waiting) >= 999


@pytest.mark.parametrize("held", [0, 6])
def test_bgpd_dies_behind_a_backlog(tgen, driver, load, held):
    """bgpd of the forwarder is killed while zebra works off the routes it had from
    it. held: zebra stood for so many seconds, and goes on when bgpd is dead."""
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    with Rows(tgen) as rows, Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        routes(tgen, True)
        within(
            120,
            lambda: None if installed(leaf1) > ROUTES // 4 else "too few",
            "zebra is in the middle",
            wait=0.05,
        )
        waiting = backlog(leaf1)
        assert was_full(waiting), waiting
        if held:
            send(leaf1, "zebra", signal.SIGSTOP)
            time.sleep(held)
        began, have = time.monotonic(), installed(leaf1)
        send(leaf1, "bgpd", signal.SIGKILL)
        if held:
            send(leaf1, "zebra", signal.SIGCONT)
        within(
            60,
            lambda: None if rows.first_since("leaf2", began) else "shut",
            "leaf2 opens",
        )
        within(60, lambda: shut_in_kernel(leaf1), "leaf1 is closed")
        ruler.passes("h3 hears h1 by leaf2", frames=100, to_end=True)
    shut, opened = rows.none_since("leaf1", began), rows.first_since("leaf2", began)
    topotest.logger.info(
        "MEASURED held %d s, %d of %d routes in, in front of zebra %s: behind the kill"
        " leaf1 has its last accept for %.3f s, leaf2 its first after %.3f s",
        held,
        have,
        ROUTES,
        waiting,
        shut - began,
        opened - began,
    )
    cases.start_daemons(tgen, "leaf1", ["bgpd"])
    cases.quiet(ruler)
    assert shut < opened


def test_backlog_closes_nothing(tgen, driver, load):
    "bgpd lives, and what it says waits behind its routes: the port stays open."
    cases.start(tgen, driver, "single-active")
    leaf1 = tgen.gears["leaf1"]
    with Rows(tgen) as rows, Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        before = rows.of("leaf1")
        for come, want in ((True, ROUTES), (False, 0)):
            began, seen = time.monotonic(), []
            routes(tgen, come)

            def moved():
                seen.append(backlog(leaf1))
                return None if installed(leaf1) == want else "not all"

            within(300, moved, "all routes, come: %s" % come)
            topotest.logger.info(
                "MEASURED routes, come: %s: %.1f s, in front of zebra %s",
                come,
                time.monotonic() - began,
                seen[-1],
            )
    assert was_full(seen[-1]), seen[-1]
    assert rows.of("leaf1") == before, "the port closed for a while"
    cases.quiet(ruler)
    assert ruler.silence() < 1, "silent for %.1f s" % ruler.silence()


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
