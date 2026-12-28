#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The port of a segment that nothing passes: its bond's members have no link.

A bond that monitors its links loses its carrier then. One without monitoring,
"miimon 0", which is what the kernel makes unless it is told otherwise, has a
carrier all the same. The segment is down at this leaf in both cases, once: the
other leaf is the forwarder, and leaf3 sends nothing here any more.
"""

import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn import (  # noqa: E402
    evpn_kernel_nexthop_group,
    evpn_kernel_vxlan_fdb_entry,
    evpn_zebra_es,
)
from lib.mgmt_edit import config_loads_ok  # noqa: E402
from lib.topogen import get_topogen  # noqa: E402
from lib.topolog import logger  # noqa: E402

from mh_devices_common import (  # noqa: E402
    ES_IF,
    ES_LEAVES,
    ESI,
    HM_MEMBER,
    LEAVES,
    bum_filter,
    converged,
    device,
    running,
    start,
    stop,
    vtep,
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
    member,
    reasons,
)
from mh_df_common import BROADCAST, copies, mac_of, send_frames  # noqa: E402

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

BOTH = [vtep(name) for name in ES_LEAVES]
# through leaf1, through leaf2, the least of 5 frames
BY_LEAF1, BY_LEAF2 = [1, 0], [0, 1]
STATE = re.compile(r"es %s state changed to (\w+)" % re.escape(ESI))


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, "external")


def teardown_module(_mod):
    stop()


def _bond(leaf, mode, miimon):
    name = member(leaf)
    for cmd in (
        "%s nomaster" % name,
        "%s down" % ES_IF,
        "%s type bond mode %s" % (ES_IF, mode),
        "%s type bond miimon %d" % (ES_IF, miimon),
        "%s down" % name,
        "%s master %s" % (name, ES_IF),
        "%s up" % name,
        "%s up" % ES_IF,
    ):
        leaf.cmd_raises("ip link set " + cmd)


@pytest.fixture
def leaf(request):
    "leaf1, the forwarder, with its bond in the mode and with the miimon asked for."
    tgen = running()
    node = tgen.gears["leaf1"]
    mode, miimon = getattr(request, "param", ("active-backup", 0))
    tgen.gears["hm"].cmd_raises("ip link set %s up" % HM_MEMBER["leaf1"])
    in_form(node, "external")
    _bond(node, mode, miimon)
    is_now(node, OPEN)
    converged(tgen)
    return node


def _carrier(leaf):
    shown = json.loads(leaf.cmd_raises("ip -j link show %s" % ES_IF))[0]
    return "LOWER_UP" in shown["flags"]


def _segment(leaf):
    "Whether it is up here, and the leaves that leaf3 has for it."
    peers = evpn_zebra_es(running().gears["leaf3"], ESI).get("vteps", [])
    here = evpn_zebra_es(leaf, ESI).get("flags", [])
    return "operUp" in here, sorted(p["vtep"] for p in peers)


def _to_host(pulled=None):
    """Broadcast from h3: whether hm gets it through leaf1, and through leaf2. No
    one listens at the end of a link that is pulled."""
    points = {n: ("hm", "%s.100" % HM_MEMBER[n]) for n in ES_LEAVES if n != pulled}
    witness = ("h2", "h2-eth0")
    ears = list(points.values()) + [witness]
    got = send_frames(running(), "h3", "h3-eth0", BROADCAST, ears, [witness])
    return [
        min(copies(got, [points[name]])) if name in points else 0 for name in ES_LEAVES
    ]


def _changes(leaf, seen=0):
    "What zebra made of the segment's state, after so many changes."
    log = leaf.cmd_raises("cat %s/zebra.log" % leaf.gearlogdir)
    return STATE.findall(log)[seen:]


def _routes(leaf):
    "What leaf3 has of the segment from leaf: EAD per ES, EAD per EVI and ES routes."
    leaf3 = running().gears["leaf3"]
    shown = json.loads(leaf3.vtysh_cmd("show bgp l2vpn evpn route json"))
    found = set()
    for routes in shown.values():
        for prefix, entry in routes.items() if isinstance(routes, dict) else ():
            hop = '"ip": "%s"' % vtep(leaf.name)
            if ESI not in prefix or hop not in json.dumps(entry):
                continue
            if prefix.startswith("[4]:"):
                found.add("ES")
            elif prefix.startswith("[1]:[4294967295]:"):
                found.add("EAD per ES")
            elif prefix.startswith("[1]:"):
                found.add("EAD per EVI")
    return found


def _way(address):
    "The leaves that leaf3's kernel sends a frame for this address of the segment to."
    leaf3 = running().gears["leaf3"]
    row = evpn_kernel_vxlan_fdb_entry(leaf3, address, 100, device(100)) or {}
    group = evpn_kernel_nexthop_group(leaf3, row["nhid"]) if row.get("nhid") else None
    return sorted(group["member_vteps"].values()) if group else row.get("dst")


def test_the_start():
    tgen = running()
    for name in LEAVES:
        config_loads_ok(tgen.gears[name])
    converged(tgen)


@pytest.mark.parametrize(
    "leaf",
    [("active-backup", 0), ("active-backup", 100), ("802.3ad", 100)],
    ids=["no-monitoring", "active-backup", "lacp"],
    indirect=True,
)
def test_the_cable_is_pulled(leaf, request):
    "The host's end of the one link goes, and comes back."
    end = HM_MEMBER["leaf1"]
    hm = running().gears["hm"]
    assert _segment(leaf) == (True, BOTH)
    seen = len(_changes(leaf))
    hm.cmd_raises("ip link set %s down" % end)
    try:
        topotest.expect_within(
            lambda: _segment(leaf), (False, BOTH[1:]), AT_ONCE_S, "the segment here"
        )
        # what the bond itself says of it is not the same
        assert _carrier(leaf) == ("no-monitoring" in request.node.name)
        topotest.expect_within(
            lambda: _to_host("leaf1"), BY_LEAF2, 60, "broadcast from leaf3"
        )
        assert _changes(leaf, seen) == ["down"]
    finally:
        hm.cmd_raises("ip link set %s up" % end)
    # the end speaks no LACP: a bond that does waits 10 s for it
    limit = 13 if "lacp" in request.node.name else 10
    topotest.expect_within(lambda: _segment(leaf), (True, BOTH), limit, "it is back")
    topotest.expect_within(_to_host, BY_LEAF1, 60, "broadcast from leaf3")
    assert _changes(leaf, seen) == ["down", "up"]


def test_zebra_holds_the_member(leaf):
    """The segment gets a VXLAN device for one VNI: its member is held down. No
    frame passes, and the bond without monitoring has its carrier."""
    logger.info("open: %s", _to_host())
    in_form(leaf, "per-vni")
    is_now(leaf, HELD)
    assert _carrier(leaf)
    logger.info("held: %s", _to_host())
    topotest.expect_within(
        lambda: _segment(leaf), (False, BOTH[1:]), AT_ONCE_S, "the segment here"
    )
    topotest.expect_within(_to_host, BY_LEAF2, 60, "broadcast from leaf3")
    in_form(leaf, "external")
    is_now(leaf, OPEN)
    topotest.expect_within(lambda: _segment(leaf), (True, BOTH), 10, "it is back")
    topotest.expect_within(_to_host, BY_LEAF1, 60, "broadcast from leaf3")


@pytest.mark.parametrize(
    "leaf",
    [("active-backup", 0), ("active-backup", 100), ("802.3ad", 100)],
    ids=["no-monitoring", "active-backup", "lacp"],
    indirect=True,
)
def test_beside_a_device_for_one_vni(leaf):
    """Whatever its bond, the segment is down there, zebra says why, and leaf3 loses
    its EAD per ES and ES routes. The EAD per EVI route stays, as for each segment
    that is down: without the one per ES nobody may use it (RFC 7432, 8.4), and
    leaf3 sends what is for a host of the segment to leaf2 alone. All are back when
    the bridge has the external device again."""
    all_three = {"EAD per ES", "EAD per EVI", "ES"}
    tgen = running()
    port = "%s.100" % HM_MEMBER["leaf2"]
    host = mac_of(tgen.gears["hm"], port)
    far = ("h3", "h3-eth0")

    def _state():
        return _segment(leaf)[0], bum_filter(leaf), reasons(leaf), _routes(leaf)

    topotest.expect_within(lambda: _routes(leaf), all_three, 30, "its routes")
    send_frames(tgen, "hm", port, BROADCAST, [far], [far])
    topotest.expect_within(lambda: _way(host), BOTH, 30, "leaf3's way to the host")
    in_form(leaf, "per-vni")
    why = ("not enforced", "per-VNI device %s unsupported" % device(100))
    topotest.expect_within(
        _state,
        (False, why, [REASON], {"EAD per EVI"}),
        JUDGED_S,
        "beside a per-VNI device",
    )
    topotest.expect_within(lambda: _way(host), BOTH[1:], 10, "leaf3's way to the host")
    points = [("hm", "%s.100" % HM_MEMBER[name]) for name in ES_LEAVES]
    got = send_frames(tgen, *far, host, points, points[1:])
    assert [max(copies(got, [point])) for point in points] == BY_LEAF2
    in_form(leaf, "external")
    topotest.expect_within(
        lambda: (_segment(leaf)[0], reasons(leaf), _routes(leaf)),
        (True, [], all_three),
        60,
        "beside the external device",
    )
    topotest.expect_within(lambda: _way(host), BOTH, 30, "leaf3's way to the host")


@pytest.fixture
def pair(leaf):
    """leaf1, whose bond without link monitoring has a second member, "spare", that
    has no link. Beside it is the bond "other", which is no segment's."""
    for cmd in (
        "add other type bond mode active-backup miimon 0",
        "set other up",
        "add spare type veth peer name spare-end",
        "set spare master %s" % ES_IF,
        "set spare up",
    ):
        leaf.cmd_raises("ip link " + cmd)
    assert _carrier(leaf)
    assert _segment(leaf) == (True, BOTH)
    yield leaf
    for name in ("spare", "other"):
        leaf.cmd_raises("ip link del %s || true" % name)


def _is(leaf, want):
    topotest.expect_within(
        lambda: _segment(leaf), (want, BOTH if want else BOTH[1:]), 10, "the segment"
    )


def test_the_good_member_moves(pair):
    "It goes into another bond, and comes back. The one that is left has no link."
    seen = len(_changes(pair))
    name = member(pair)
    pair.cmd_raises("ip link set %s nomaster" % name)
    pair.cmd_raises("ip link set %s master other" % name)
    try:
        assert _carrier(pair)
        _is(pair, False)
    finally:
        pair.cmd_raises("ip link set %s nomaster" % name)
        pair.cmd_raises("ip link set %s master %s" % (name, ES_IF))
    _is(pair, True)
    assert _changes(pair, seen) == ["down", "up"]


def test_the_good_member_is_unplugged(pair):
    "The device of the only member with a link is deleted."
    pair.cmd_raises("ip link set spare-end up")
    pair.cmd_raises("ip link set %s down" % member(pair))
    is_now(pair, DOWN)
    assert _segment(pair) == (True, BOTH)
    seen = len(_changes(pair))
    pair.cmd_raises("ip link del spare")
    assert _carrier(pair)
    _is(pair, False)
    pair.cmd_raises("ip link set %s up" % member(pair))
    _is(pair, True)
    assert _changes(pair, seen) == ["down", "up"]


def test_the_last_member_leaves_without_a_link(leaf):
    """The bond has no member then, and the kernel takes its carrier: the segment
    does not come up for the moment between the two messages."""
    name = member(leaf)
    seen = len(_changes(leaf))
    leaf.cmd_raises("ip link set %s down" % name)
    _is(leaf, False)
    leaf.cmd_raises("ip link set %s nomaster" % name)
    topotest.expect_within(lambda: _carrier(leaf), False, AT_ONCE_S, "the carrier")
    leaf.cmd_raises("ip link set %s master %s" % (name, ES_IF))
    _is(leaf, True)
    assert _changes(leaf, seen) == ["down", "up"]


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
