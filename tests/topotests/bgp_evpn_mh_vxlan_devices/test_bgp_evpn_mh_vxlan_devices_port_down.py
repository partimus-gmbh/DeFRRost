#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An all-active segment on VXLAN devices for one VNI each. No filter tells the
overlay's broadcast apart there: the host would get it from both leaves, and its
own back. So zebra sets the members of the port's bond down for as long, whoever
sets them up, and the host uses the other leaf.

A link that is held has a mark in the kernel, the altname frr-held-INDEX. It
says that the link goes up when the hold is over, also to a new zebra.
"""

import json
import os
import re
import sys
from datetime import datetime

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.mgmt_edit import config, config_loads_ok, edit_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402
from lib.topolog import logger  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_IF,
    ES_LEAVES,
    HM_MEMBER,
    LEAVES,
    VNIS,
    bum_filter,
    converged,
    flooding,
    running,
    start,
    stop,
)
from mh_port_down_common import (  # noqa: E402
    AT_ONCE_S,
    DOWN,
    HELD,
    JUDGED_S,
    OPEN,
    REASON,
    in_form,
    is_now,
    link,
    mark,
    member,
    reasons,
)
from mh_df_common import BROADCAST, FRAMES, copies, send_frames  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "per-vni")


def teardown_module(_mod):
    stop()


def _hm(vni):
    return [("hm", "%s.%d" % (HM_MEMBER[leaf], vni)) for leaf in ES_LEAVES]


def to_host(vni, witness):
    """Broadcast from behind leaf3: the copies of each frame that hm has, through
    leaf1 and leaf2. Only the single homed host at witness is waited for."""
    end = ("h" + witness[len("leaf") :],)
    end += ("%s-eth%d" % (end[0], VNIS.index(vni)),)
    source = "h3-eth%d" % VNIS.index(vni)
    got = send_frames(running(), "h3", source, BROADCAST, _hm(vni) + [end], [end])
    return [copies(got, [point]) for point in _hm(vni)]


NONE = [0] * FRAMES
ONCE = [1] * FRAMES


@pytest.fixture
def leaves():
    "leaf1 and leaf2, both on supported devices with their ports open."
    tgen = running()
    nodes = [tgen.gears[name] for name in ES_LEAVES]
    for node in nodes:
        in_form(node, "external")
        # a test that failed can have left it down
        node.cmd_raises("ip link set %s up" % member(node))
        is_now(node, OPEN)
    return nodes


def test_the_start():
    """zebra started with devices for one VNI on both leaves: both ports are down,
    no frame of the overlay gets to the host."""
    tgen = running()
    for name in LEAVES:
        config_loads_ok(tgen.gears[name])
    flooding(tgen)
    for vni in VNIS:
        topotest.expect_within(
            lambda number=vni: to_host(number, "leaf2"),
            [NONE, NONE],
            JUDGED_S,
            "broadcast from leaf3 in VNI %d, through each leaf" % vni,
        )
    for name in ES_LEAVES:
        is_now(tgen.gears[name], HELD)
        state, reason = bum_filter(tgen.gears[name])
        assert state == "not enforced", (state, reason)


def test_the_other_leaf_serves(leaves):
    """One leaf gets such a device: the host has each broadcast once, through the
    other one, and its own does not come back."""
    converged(running())
    in_form(leaves[0], "per-vni")
    is_now(leaves[0], HELD)
    topotest.expect_within(
        lambda: to_host(100, "leaf2"), [NONE, ONCE], 60, "broadcast from leaf3"
    )
    got = send_frames(
        running(), "hm", _hm(100)[1][1], BROADCAST, _hm(100) + [("h2", "h2-eth0")], []
    )
    assert copies(got, _hm(100)) == NONE, got
    assert copies(got, [("h2", "h2-eth0")]) == ONCE, got


def test_how_long_it_is_open(leaves):
    """From the moment the port and such a device are in one bridge until the link
    is down: as long as zebra needs to see it, with no wait of its own."""
    leaf = leaves[1]
    watch = leaf.popen(["ip", "-ts", "-o", "monitor", "link"], text=True)
    try:
        in_form(leaf, "per-vni")
        is_now(leaf, HELD)
    finally:
        watch.terminate()
        out, _ = watch.communicate(timeout=10)

    # what comes behind the end of the devices that were there before
    lines = out.splitlines()
    lines = lines[1 + max(i for i, l in enumerate(lines) if "] Deleted " in l) :]

    def _first(dev, what):
        came = [l for l in lines if re.search(r" %s[@:]" % dev, l) and what(l)]
        assert came, "no such message of %s in:\n%s" % (dev, "\n".join(lines))
        return datetime.fromisoformat(came[0][1 : came[0].index("]")])

    begin = _first(ES_IF, lambda l: " master br0 " in l)
    end = _first(member(leaf), lambda l: ",UP" not in l)
    took = (end - begin).total_seconds()
    logger.info("the port was open for %.3f s", took)
    assert took < AT_ONCE_S, out


def test_a_sub_interface_of_the_port(leaves):
    "The other way past the filters: the port's sub-interfaces in other bridges."
    in_form(leaves[1], "tagged")
    is_now(leaves[1], HELD)
    in_form(leaves[1], "external")
    is_now(leaves[1], OPEN)


def test_somebody_sets_the_link_up(leaves):
    "It goes down again at once, each time."
    leaf = leaves[1]
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    for _ in range(4):
        leaf.cmd_raises("ip link set %s up" % member(leaf))
        is_now(leaf, HELD, AT_ONCE_S)
    leaf.cmd_raises("ip link property del dev %s altname %s" % mark(leaf))
    leaf.cmd_raises("ip link set %s up" % member(leaf))
    is_now(leaf, HELD, AT_ONCE_S)


def test_what_was_down_stays_down(leaves):
    "A link that somebody had set down is his, before the hold and after it."
    leaf = leaves[1]
    leaf.cmd_raises("ip link set %s down" % member(leaf))
    is_now(leaf, DOWN, AT_ONCE_S)
    in_form(leaf, "per-vni")
    is_now(leaf, ((False, 0), [REASON]))
    in_form(leaf, "external")
    is_now(leaf, DOWN)
    leaf.cmd_raises("ip link set %s up" % member(leaf))
    is_now(leaf, OPEN, AT_ONCE_S)


def test_a_shutdown_beside_the_hold(leaves):
    "The link is up when neither wants it down, in each order."
    leaf = leaves[1]
    shut = "configure terminal\ninterface %s\n%%s" % member(leaf)
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    config(leaf, shut % "shutdown")
    assert reasons(leaf) == ["shutdown", REASON]
    in_form(leaf, "external")
    is_now(leaf, DOWN)
    config(leaf, shut % "no shutdown")
    is_now(leaf, OPEN, AT_ONCE_S)

    config(leaf, shut % "shutdown")
    is_now(leaf, DOWN, AT_ONCE_S)
    in_form(leaf, "per-vni")
    is_now(leaf, ((False, 0), ["shutdown", REASON]))
    config(leaf, shut % "no shutdown")
    is_now(leaf, HELD, AT_ONCE_S)
    in_form(leaf, "external")
    is_now(leaf, OPEN)


def test_a_member_comes_and_goes(leaves):
    "A second member is held with the first, and is let go when it leaves."
    leaf = leaves[1]
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    leaf.cmd_raises("ip link add spare type veth peer name spare-far")
    try:
        leaf.cmd_raises("ip link set spare master %s" % ES_IF)
        topotest.expect_within(
            lambda: (link(leaf, "spare"), reasons(leaf, "spare")),
            HELD,
            AT_ONCE_S,
            "the new member",
        )
        leaf.cmd_raises("ip link set spare nomaster")
        topotest.expect_within(
            lambda: (link(leaf, "spare"), reasons(leaf, "spare")),
            DOWN,
            AT_ONCE_S,
            "the member that left",
        )
    finally:
        leaf.cmd_raises("ip link del spare")
    is_now(leaf, HELD, AT_ONCE_S)


def test_the_uplinks_beside_the_hold(leaves):
    "The uplinks' reason for protodown comes and goes, the hold stays."
    leaf = leaves[1]
    uplink = "configure terminal\ninterface leaf2-eth0\n%s"

    def _protodown():
        name = member(leaf)
        shown = json.loads(leaf.vtysh_cmd("show interface %s json" % name))[name]
        return shown.get("protodownReason", ""), reasons(leaf)

    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    config(leaf, uplink % "evpn mh uplink")
    try:
        leaf.cmd_raises("ip link set leaf2-eth0 down")
        topotest.expect_within(
            _protodown,
            ("(uplinks-down)", [REASON, "uplinks-down"]),
            AT_ONCE_S,
            "both reasons",
        )
    finally:
        leaf.cmd_raises("ip link set leaf2-eth0 up")
        config(leaf, uplink % "no evpn mh uplink")
    is_now(leaf, HELD)


def test_a_segment_that_goes(leaves):
    "Without the segment the port is an ordinary one, and up."
    leaf = leaves[1]
    segment = "/frr-services:services/ethernet-segment[name='%s']" % ES_IF
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    edit_ok(leaf, "delete", segment)
    is_now(leaf, OPEN, AT_ONCE_S)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
