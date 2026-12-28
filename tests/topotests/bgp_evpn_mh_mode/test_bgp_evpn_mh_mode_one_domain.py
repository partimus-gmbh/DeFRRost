#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A single-active segment at the port of a bridge that does not filter VLANs. Such a
bridge is one bridge domain with one EVI, so the port is open as a whole or closed
as a whole: for each frame, whatever tag it has. The frames that pass are counted
in both directions.
"""

import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import mode_cases as cases
from mode_drivers import BOTH, Configured
from mode_lab import (
    ES_PORT,
    VLANS,
    closed,
    is_closed,
    is_open,
    lab,
    one_domain_setup,
    one_forwarder,
    openings,
    run,
    text,
    within,
)
from per_vni_cases import start

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

BGPD_PID = "/var/run/frr/bgpd.pid"
# the ports that the stop script closes if zebra cannot
CLOSING = "/var/run/frr/evpn-closed.tc"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab(request, setup=one_domain_setup)


@pytest.fixture(name="driver")
def fixture_driver(tgen):
    yield Configured(tgen)
    filtering(tgen, "leaf1", 0)
    cases.clean_up(tgen)


def filtering(tgen, name, value):
    run(tgen.gears[name], "ip link set br0 type bridge vlan_filtering %d" % value)


def open_in(tgen, name, *vlans):
    "A check: these VLANs are open at the port of the leaf and the others are closed."

    def check():
        got = openings(tgen, (name,))
        right = all(
            is_open(ways) if vlan in vlans else is_closed(ways)
            for vlan, ways in got[name].items()
        )
        return None if right else text(got)

    return check


def test_standby_is_closed_as_a_whole(tgen, driver):
    "The port of the forwarder is open for each tag, the other one for none."
    start(tgen, driver)
    within(30, closed(tgen, "leaf2"), "the standby is closed")
    within(30, one_forwarder(tgen, "leaf1"), "leaf1 forwards")


def test_forwarder_leaves(tgen, driver):
    "The cable of the forwarder is pulled: the other port opens as a whole."
    start(tgen, driver)
    cases.link(tgen, driver, "leaf1", "down")
    within(15, open_in(tgen, "leaf2", *VLANS), "leaf2 forwards")
    cases.link(tgen, driver, "leaf1", "up")
    within(30, one_forwarder(tgen, "leaf1"), "leaf1 forwards again")


def test_filtering_is_switched(tgen, driver):
    """The bridge of the forwarder begins to filter: its port is open for the VLAN of
    the EVI alone. And it ends again: the port is open as a whole."""
    start(tgen, driver)
    filtering(tgen, "leaf1", 1)
    within(30, open_in(tgen, "leaf1", VLANS[0]), "one VLAN is open")
    filtering(tgen, "leaf1", 0)
    within(30, open_in(tgen, "leaf1", *VLANS), "the port is open as a whole")


@pytest.mark.parametrize("value", (1, 0))
def test_filtering_is_switched_without_bgpd(tgen, driver, value):
    """What was open was so for another form of the bridge: while bgpd does not answer,
    the port is closed for every frame."""
    start(tgen, driver)
    if not value:
        filtering(tgen, "leaf1", 1)
        within(30, open_in(tgen, "leaf1", VLANS[0]), "one VLAN is open")
    leaf1 = tgen.gears["leaf1"]
    assert leaf1.signal_locked_pidfile(BGPD_PID, signal.SIGSTOP)
    try:
        filtering(tgen, "leaf1", value)
        within(10, closed(tgen, "leaf1"), "the port is closed")
    finally:
        assert leaf1.signal_locked_pidfile(BGPD_PID, signal.SIGCONT)
    vlans = VLANS[:1] if value else VLANS
    within(60, open_in(tgen, "leaf1", *vlans), "bgpd has answered")


def test_segment_goes(tgen, driver):
    """The segment is removed at both leaves. Both ports are ordinary ones then, the
    one that was open too: zebra waits for none of them at its end, and the stop
    script closes none."""
    start(tgen, driver)
    within(30, closed(tgen, "leaf2"), "the standby is closed")
    leaves = {name: tgen.gears[name] for name in BOTH}

    def named(name):
        return leaves[name].cmd("test -e %s && echo yes" % CLOSING).strip() == "yes"

    assert all(named(name) for name in BOTH), "no port to close"
    cases.clean_up(tgen)
    within(
        10,
        lambda: [name for name in BOTH if named(name)] or None,
        "no port is to be closed at the end",
    )


def test_zebra_stops_behind_the_segment(tgen, driver):
    """The stop script ends zebra after the segment of the open port was removed: it
    has not to kill zebra, and leaves the port of an ordinary host as it is."""
    start(tgen, driver)
    within(30, closed(tgen, "leaf2"), "the standby is closed")
    cases.clean_up(tgen)
    leaf1 = tgen.gears["leaf1"]
    # the init script does nothing without its configuration
    run(leaf1, "test -r /etc/frr/daemons || echo zebra=yes > /etc/frr/daemons")
    try:
        said = leaf1.cmd(
            "bash -c 'for i in success warning failure; do"
            ' eval "log_${i}_msg() { echo \\"\\$@\\"; }"; done;'
            " . /usr/lib/frr/frrcommon.sh; daemon_stop zebra'"
        )
        drops = [
            leaf1.cmd_raises("tc filter show dev %s %s" % (ES_PORT, hook)).strip()
            for hook in ("ingress", "egress")
        ]
        assert "Stopped zebra" in said and "killing" not in said, said
        assert drops == ["", ""], drops
    finally:
        cases.start_daemons(tgen, "leaf1", ["zebra"])
