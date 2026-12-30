#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A single-active segment at a port that is no bond: the cases that count the frames
which go round, as at a bond, and what is another way here. The port is its own link, so
what holds the link holds the port. The steps are in mode_cases.py, the picture is in
mode_lab.py.
"""

import json
import os
import shlex
import signal
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases as cases
from downstream import ES_PORT, Ruler, run
from mode_drivers import BOTH, Configured
from mode_lab import (
    VLANS,
    closed,
    known_unicast_passes,
    lab,
    one_forwarder,
    plain_port_setup,
    within,
    zebra_segment,
)
from lib.evpn_segment import link_hold_ok
from lib.mgmt_edit import config

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

UPLINK = "leaf1-eth0"
# far longer than the first routes need
LONG = 120


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=plain_port_setup)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen, mode="single-active")
    cases.clean_up(tgen)


def port_state(leaf):
    "What the kernel says of the port, and what zebra says that holds its link."
    said = leaf.vtysh_cmd(
        "show interface %s json" % ES_PORT, isjson=True, daemon="zebra"
    )[ES_PORT]
    return "UP" in kernel_link(leaf)["flags"], said


def kernel_link(leaf):
    return json.loads(leaf.cmd_raises("ip -j link show %s" % ES_PORT))[0]


def altnames(leaf):
    return kernel_link(leaf).get("altnames", [])


def held(leaf, want):
    "A check: these reasons hold the link of the port down, or it is up without one."

    def check():
        up, said = port_state(leaf)
        have = said.get("linkHeldDown", [])
        good = have == want and up == (not want)
        return None if good else "up %s, held by %s" % (up, have)

    return check


# What the node sets for its ports without LACP. None: nothing, and nobody is told anything
SETTINGS = pytest.mark.parametrize("link_hold", (None, "admin-down"))


def settings(leaf, delay, uplink=None):
    "The longest wait for the first routes, and whether the link to the others counts."
    lines = ["configure terminal", "evpn mh startup-delay %d" % delay]
    if uplink is not None:
        lines += ["interface " + UPLINK, "%sevpn mh uplink" % ("" if uplink else "no ")]
    config(leaf, "\n".join(lines + ["end", ""]))


def script(leaf, words):
    "What the init script says that it does."
    run(leaf, "test -r /etc/frr/daemons || echo bgpd=yes > /etc/frr/daemons")
    logs = "".join(
        'log_%s_msg() { echo "$@"; }; ' % kind
        for kind in ("success", "warning", "failure")
    )
    return leaf.cmd(
        "bash -c %s" % shlex.quote(logs + ". /usr/lib/frr/frrcommon.sh; " + words)
    )


def attachment(leaf, state):
    def check():
        shown = zebra_segment(leaf)
        return None if shown.get("attachmentState") == state else str(shown)

    return check


#
# the frames
#


def test_standby_is_closed_both_ways(tgen, driver):
    "The segment is at the port, and each VLAN passes at one leaf alone."
    cases.start(tgen, driver, "single-active")
    for name in BOTH:
        within(10, attachment(tgen.gears[name], "attached"), "the segment of " + name)
        assert zebra_segment(tgen.gears[name])["accessPort"] == ES_PORT
    driver.set("leaf2", preference=300)
    within(20, one_forwarder(tgen, "leaf2"), "leaf2 has the higher preference")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=300)
    cases.quiet(ruler)


def test_flap_of_a_standby(tgen, driver):
    cases.flap_of_a_standby(tgen, driver)


def test_flaps_of_the_forwarder(tgen, driver):
    cases.flaps_of_the_forwarder(tgen, driver)


@pytest.mark.parametrize("how", ("port", "node"))
def test_forwarder_leaves(tgen, driver, how):
    cases.forwarder_leaves(tgen, driver, how)


def test_new_vlan(tgen, driver):
    cases.new_vlan(tgen, driver)


def test_entry_moves(tgen, driver):
    cases.entry_moves(tgen, driver)


def test_admin_state(tgen, driver):
    cases.admin_state(tgen, driver, "single-active")


def test_disable_then_delete(tgen, driver):
    cases.disable_then_delete(tgen, driver)


@pytest.mark.parametrize(
    "election",
    (
        {"algorithm": "modulo"},
        {"algorithm": "hrw"},
        {"algorithm": "lowest-preference"},
        {"preference": 100, "non-revertive": True},
    ),
    ids=lambda election: "-".join(str(v) for v in election.values()),
)
def test_with_each_election(tgen, driver, election):
    def change(each):
        for name in BOTH:
            each.set(name, df_election=dict(election))

    cases.with_other_settings(tgen, driver, change)


def links_down(said):
    "The lines of ip monitor with the port set down."
    return [
        line
        for line in said.splitlines()
        if ES_PORT in line and "<" in line and "UP" not in line.split("<")[1][:60]
    ]


def test_new_entry_leaves_the_link_alone(tgen, driver):
    """A port in service gets the entry, and loses it: its link stays up. The cable of
    leaf2 is out, so an open port is no loop."""
    leaf1 = tgen.gears["leaf1"]
    cases.start(tgen, driver, "single-active")
    cases.link(tgen, driver, "leaf2", "down")
    watch = leaf1.popen(["ip", "-o", "monitor", "link", "dev", ES_PORT])
    for _ in range(3):
        driver.delete("leaf1")
        within(10, known_unicast_passes(tgen, "leaf1"), "an ordinary port")
        driver.write("leaf1")
        within(10, attachment(leaf1, "attached"), "the segment")
        within(20, cases.opened(tgen, "leaf1"), "leaf1 forwards")
    watch.terminate()
    said = watch.communicate()[0]
    assert not links_down(said), links_down(said)
    cases.link(tgen, driver, "leaf2", "up")


def test_all_active_and_back(tgen, driver):
    """All-active is for a bond: the entry has no segment and the port is open, which the
    attachment says. It is back as single-active, and no frame goes round."""
    leaf1 = tgen.gears["leaf1"]
    cases.start(tgen, driver, "single-active")
    cases.link(tgen, driver, "leaf2", "down")
    driver.set("leaf1", mode=None)
    within(10, attachment(leaf1, "not-a-bond"), "no segment")
    within(10, known_unicast_passes(tgen, "leaf1"), "an open port")
    driver.set("leaf1", mode="single-active")
    with Ruler(tgen, VLANS) as ruler:
        within(10, attachment(leaf1, "attached"), "the segment")
        within(10, cases.opened(tgen, "leaf1"), "leaf1 forwards")
        cases.link(tgen, driver, "leaf2", "up")
        ruler.passes("h3 hears h1", frames=500, to_end=True)
    cases.quiet(ruler)


@pytest.mark.parametrize("name", BOTH)
@pytest.mark.parametrize("sig", (signal.SIGINT, signal.SIGKILL))
def test_zebra_starts_again(tgen, driver, sig, name):
    """zebra of the forwarder or of the standby ends or is killed. No frame goes round
    while it is away nor when it is back, and the link of the port stays up."""
    leaf = tgen.gears[name]
    cases.start(tgen, driver, "single-active")
    within(20, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
    leaf.vtysh_cmd("write memory")
    watch = leaf.popen(["ip", "-o", "monitor", "link", "dev", ES_PORT])
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        assert leaf.signal_locked_pidfile("/var/run/frr/zebra.pid", sig)
        time.sleep(3)
        cases.start_daemons(tgen, name, ["zebra"])
        driver.event(name, "starts zebra")
        within(90, one_forwarder(tgen, "leaf1"), "leaf1 is the forwarder again")
        ruler.passes("h3 hears h1 again", frames=300, to_end=True)
    watch.terminate()
    said = watch.communicate()[0]
    cases.quiet(ruler)
    assert not links_down(said), links_down(said)


#
# the link is held
#


@SETTINGS
@pytest.mark.parametrize("delay", (0, LONG))
def test_link_that_was_held(tgen, driver, delay, link_hold):
    """A node starts and finds the port as a zebra leaves it that held the link: down, with
    the mark, and without filters. The other node serves. The port has no LACP, so it waits
    for the first routes only where its link is to be down for that, and there is a startup
    delay. The link comes up behind the filters, and no frame goes round."""
    leaf1 = tgen.gears["leaf1"]
    cases.start(tgen, driver, "single-active")
    within(20, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
    settings(leaf1, delay)
    link_hold_ok(leaf1, link_hold)

    def let_go():
        shown = kernel_link(leaf1)
        good = "UP" in shown["flags"] and mark not in shown.get("altnames", [])
        return None if good else str(shown)

    index = kernel_link(leaf1)["ifindex"]
    mark = "frr-held-%d" % index
    try:
        with Ruler(tgen, VLANS) as ruler:
            ruler.passes("h3 hears h1", frames=100)
            cases.end_daemons(tgen, "leaf1", ["zebra", "bgpd"])
            run(
                leaf1,
                "ip link set %s down" % ES_PORT,
                "ip link property add dev %s altname %s" % (ES_PORT, mark),
                "ip link property del dev %s altname frr-served-%d" % (ES_PORT, index),
                "tc qdisc del dev %s clsact" % ES_PORT,
                "ip link set %s down" % UPLINK,
            )
            ruler.passes("leaf2 serves", frames=100, to_end=True)
            cases.start_daemons(tgen, "leaf1", ["zebra", "bgpd"])
            if delay and link_hold:
                within(30, held(leaf1, ["startup-delay"]), "the port waits for routes")
                time.sleep(5)
                assert held(leaf1, ["startup-delay"])() is None, "no route came"
                leaf1.cmd_raises("ip link set %s up" % UPLINK)
            within(60, let_go, "the link is let go")
            leaf1.cmd_raises("ip link set %s up" % UPLINK)
            within(90, one_forwarder(tgen, "leaf1"), "leaf1 is the forwarder again")
            ruler.passes("h3 hears h1 again", frames=300, to_end=True)
        cases.quiet(ruler)
        assert attachment(leaf1, "attached")() is None
    finally:
        leaf1.cmd_raises("ip link set %s up" % UPLINK)
        settings(leaf1, 0)
        link_hold_ok(leaf1, None)


@SETTINGS
def test_uplinks(tgen, driver, link_hold):
    """A port without LACP has no way to keep the network behind it off but its link, and that
    stays up without an uplink unless it is set otherwise: leaf2 takes over when it misses
    leaf1. A link that is down waits for the routes of the others then, as at a start.
    """
    leaf1 = tgen.gears["leaf1"]
    cases.start(tgen, driver, "single-active")
    within(20, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
    settings(leaf1, LONG, uplink=True)
    link_hold_ok(leaf1, link_hold)
    try:
        with Ruler(tgen, VLANS) as ruler:
            ruler.passes("h3 hears h1", frames=100)
            leaf1.cmd_raises("ip link set %s down" % UPLINK)
            within(10, held(leaf1, ["uplinks-down"] if link_hold else []), "the link")
            ruler.passes("leaf2 takes over", frames=100, to_end=True)
            leaf1.cmd_raises("ip link set %s up" % UPLINK)
            within(60, held(leaf1, []), "the link is up")
            within(60, one_forwarder(tgen, "leaf1"), "the forwarder is back")
            ruler.passes("leaf1 returns", frames=300, to_end=True)
        cases.quiet(ruler)
    finally:
        leaf1.cmd_raises("ip link set %s up" % UPLINK)
        settings(leaf1, 0, uplink=False)
        link_hold_ok(leaf1, None)


@SETTINGS
def test_node_that_boots(tgen, driver, link_hold):
    """No zebra has let the port serve since the boot, and its link is up and stays so: the
    port is closed by its filters until leaf1 is elected. Where that is set, the link is down
    until the first routes are in. A zebra that starts anew afterwards leaves it as it is.
    """
    leaf1 = tgen.gears["leaf1"]
    cases.start(tgen, driver, "single-active")
    within(20, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
    settings(leaf1, LONG)
    link_hold_ok(leaf1, link_hold)
    want = ["startup-delay"] if link_hold else []
    try:
        with Ruler(tgen, VLANS) as ruler:
            ruler.passes("h3 hears h1", frames=100)
            cases.end_daemons(tgen, "leaf1", ["zebra", "bgpd"])
            leaf1.cmd_raises("ip link set %s down" % UPLINK)
            leaf1.cmd_raises("tc qdisc del dev %s clsact" % ES_PORT)
            served = "frr-served-%d" % kernel_link(leaf1)["ifindex"]
            assert served in kernel_link(leaf1).get("altnames", [])
            run(leaf1, "ip link property del dev %s altname %s" % (ES_PORT, served))
            ruler.passes("leaf2 serves", frames=100, to_end=True)
            cases.start_daemons(tgen, "leaf1", ["zebra", "bgpd"])
            within(30, held(leaf1, want), "the link of a new node")
            time.sleep(5)
            assert held(leaf1, want)() is None, "no route came"
            leaf1.cmd_raises("ip link set %s up" % UPLINK)
            within(60, held(leaf1, []), "the first routes are in")
            within(60, one_forwarder(tgen, "leaf1"), "leaf1 is the forwarder again")
            ruler.passes("h3 hears h1 again", frames=300, to_end=True)
        cases.quiet(ruler)
        within(
            10, lambda: None if served in altnames(leaf1) else "no mark", "it serves"
        )

        watch = leaf1.popen(["ip", "-o", "monitor", "link", "dev", ES_PORT])
        cases.end_daemons(tgen, "leaf1", ["zebra"])
        cases.start_daemons(tgen, "leaf1", ["zebra"])
        within(60, one_forwarder(tgen, "leaf1"), "leaf1 forwards with the next zebra")
        watch.terminate()
        said = watch.communicate()[0]
        assert not links_down(said), links_down(said)
    finally:
        leaf1.cmd_raises("ip link set %s up" % UPLINK)
        settings(leaf1, 0)
        link_hold_ok(leaf1, None)


#
# the stop script
#


@pytest.mark.parametrize("tc", ("works", "fails"))
def test_script_closes(tgen, driver, tc):
    """zebra is killed with its port open. The script closes the port by what zebra left,
    and where tc does not do it, it sets the link of the port itself down. The next zebra
    sets that up behind its filters."""
    leaf1 = tgen.gears["leaf1"]
    cases.start(tgen, driver, "single-active")
    within(20, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
    leaf1.vtysh_cmd("write memory")
    mark = "frr-held-%d" % kernel_link(leaf1)["ifindex"]
    # a program: the script gives each tc its time, and that runs no function
    tools = os.path.join(leaf1.gearlogdir, "tools")
    leaf1.cmd_raises("mkdir -p " + tools)
    with open(os.path.join(tools, "tc"), "w", encoding="ascii") as out:
        out.write(
            '#!/bin/sh\n[ "$1" != -force ] || exit 1\nPATH=${PATH#*:}\nexec tc "$@"\n'
        )
    leaf1.cmd_raises("chmod 755 %s/tc" % tools)
    broken = "PATH=%s:$PATH; " % tools
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        assert leaf1.signal_locked_pidfile("/var/run/frr/zebra.pid", signal.SIGKILL)
        said = script(leaf1, (broken if tc == "fails" else "") + "all_stop --reallyall")
        if tc == "works":
            assert "they are closed now" in said, said
        else:
            assert "The links of port %s are down" % ES_PORT in said, said
        up = "UP" in kernel_link(leaf1)["flags"]
        assert (up, mark in altnames(leaf1)) == (tc == "works", tc != "works"), said
        within(20, cases.opened(tgen, "leaf2"), "leaf2 takes over")
        ruler.passes("h3 hears h1 by leaf2", frames=100)
        cases.start_daemons(tgen, "leaf1", cases.DAEMONS)
        within(60, held(leaf1, []), "the link is up")
        within(60, one_forwarder(tgen, "leaf1"), "leaf1 is back")
        ruler.passes("h3 hears h1 at the end", frames=300, to_end=True)
    cases.quiet(ruler)
    assert mark not in altnames(leaf1)


#
# the start of bgpd
#


def test_closed_until_bgpd_is_back(tgen, driver):
    "The VLANs of the forwarder close with its bgpd, and open by the next one."
    cases.start(tgen, driver, "single-active")
    within(20, one_forwarder(tgen, "leaf1"), "leaf1 has the higher preference")
    with Ruler(tgen, VLANS) as ruler:
        ruler.passes("h3 hears h1", frames=100)
        cases.end_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "ends bgpd")
        within(5, closed(tgen, "leaf1"), "leaf1 closes with its bgpd")
        cases.start_daemons(tgen, "leaf1", ["bgpd"])
        driver.event("leaf1", "starts bgpd")
        within(90, one_forwarder(tgen, "leaf1"), "leaf1 is back")
    cases.quiet(ruler)
