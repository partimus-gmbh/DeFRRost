#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Two VNIs of one kind on one VLAN of leaf1's bridge, or on its bridge without
VLAN filtering, with a VXLAN device each. The kernel mixes their frames there.

- The one that had the VLAN alone serves for ten seconds more, whatever others
  come meanwhile. The one that comes is not announced.
- Then none of them is announced, and leaf1 says why and names the others.
- Once one alone is left, that one serves, with the hosts of now.
- Several that come together are not announced at all, also at a start of zebra.
- A VNI of the other kind on the VLAN is not disturbed.
"""

import json
import os
import sys
import time
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import get_topogen

from vlan_owner_common import (
    H1_IP,
    VLAN,
    check_l2vni,
    join,
    leave,
    make_bridge,
    make_vxlan,
    tenant_vrf,
)
from irb_edge_common import (
    LEAF_LO,
    LEAVES,
    ROOT,
    VPLS,
    add_svi,
    addr,
    base_dataplane,
    bd,
    ecomm,
    expect,
    holds,
    host_mac,
    host_ports,
    ip_vrf,
    paths,
    ping,
    services,
    start,
    unique_mac,
    vip,
    vni_map,
    vpls,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

L2, L3 = (100, 200, 300), (4000, 4001)
# the tenant of each L3 VNI, its table, and what leaf1 announces of it
TENANTS = {4000: ("T10", "t10", 10), 4001: ("T20", "t20", 20)}
PREFIX = {4000: "10.77.10.0/24", 4001: "10.77.20.0/24"}
WORD = "vlan-claimed-twice"
# how long the one that was there first goes on, and what a check may take
SHARED, SLACK = 10, 4


def dataplane(leaf):
    """leaf2 has a VLAN for each VNI. leaf1 has the VRFs alone, each case makes
    its bridge."""
    if leaf.name == "leaf2":
        base_dataplane(leaf)
        host_ports(leaf)
        vni_map(leaf, 300)
        return
    tenant_vrf(leaf)
    leaf.cmd_raises("ip link add t20 type vrf table 20")
    leaf.cmd_raises("ip link set t20 up")
    for vni, (_, vrf, _) in TENANTS.items():
        leaf.cmd_raises("ip link add d%d type dummy" % vni)
        leaf.cmd_raises("ip link set d%d master %s up" % (vni, vrf))
        addr(leaf, "d%d" % vni, PREFIX[vni].replace(".0/24", ".1/24"))


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane)
    for name in LEAVES:
        edit_ok(tgen.gears[name], "merge", ROOT, services(vpls(300)))
    leaf1 = tgen.gears["leaf1"]
    entry = {"name": "T20", "type": "tenant", "linux-vrf": "t20"}
    edit_ok(leaf1, "merge", "/frr-vrf:vrf[name='T20']", {"frr-vrf:vrf": [entry]})
    for vni, (vrf, _, _) in TENANTS.items():
        ip_vrf(leaf1, vni, router_id=LEAF_LO["leaf1"], families=("ipv4",), vrf=vrf)
        networks = {"ipv4-unicast": {"network": [{"prefix": PREFIX[vni]}]}}
        edit_ok(
            leaf1,
            "merge",
            "/frr-vrf:vrf[name='%s']/frr-bgp:bgp" % vrf,
            {"frr-bgp:bgp": {"address-family": networks}},
        )


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    # each case makes the bridge anew: one that failed stops none after it
    return get_topogen()


@pytest.fixture(name="leaf1")
def fixture_leaf1():
    leaf1 = _tgen().gears["leaf1"]
    yield leaf1
    for vni in L2 + L3:
        leaf1.cmd("ip link del vxlan%d" % vni)
    for dev in ("vlan%d" % VLAN, "vlan1", "bridge"):
        leaf1.cmd("ip link del %s" % dev)
    for vni in L2 + L3:
        expect(is_down, leaf1, vni, "no-vxlan-device")


def place(leaf, filtering=True):
    "The bridge with h1's port and the SVI of the VLAN, in the VRF of T10."
    mac = unique_mac(leaf.name, VLAN)
    make_bridge(leaf, filtering)
    if filtering:
        svi = add_svi(leaf, VLAN, mac)
        leaf.cmd_raises(
            "bridge fdb replace %s dev bridge vlan %d self local" % (mac, VLAN)
        )
    else:
        svi = "bridge"
        leaf.cmd_raises("ip link set bridge address %s" % mac)
        leaf.cmd_raises("ip link set bridge master t10")
    addr(leaf, svi, vip(VLAN) + "/24")
    return svi


def vni_show(leaf, vni):
    return leaf.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)


def is_up(leaf, vni):
    out = vni_show(leaf, vni)
    return None if out.get("state") == "Up" else "VNI %d: %s" % (vni, out)


def is_down(leaf, vni, reason):
    """The VNI is down for the reason. One that has no device can have no
    instance: there is nothing to show then."""
    out = vni_show(leaf, vni)
    if reason == "no-vxlan-device" and not out.get("vxlanInterface"):
        return None
    if (out.get("state"), out.get("downReason")) == ("Down", reason):
        return None
    return "VNI %d: %s" % (vni, out)


def claimed_by(leaf, vni, *others):
    "The show of the VNI names the others on its VLAN, with their devices."
    want = [{"vni": o, "vxlanIf": "vxlan%d" % o} for o in sorted(others)]
    got = vni_show(leaf, vni).get("claimedBy")
    return None if got == want else "VNI %d is claimed by %s" % (vni, got)


def imet(tgen, vni):
    "leaf1's inclusive multicast routes for the VNI as the spine has them."
    out = tgen.gears["spine"].vtysh_cmd(
        "show bgp l2vpn evpn route type multicast json", isjson=True
    )
    return [
        p
        for rd in out.values()
        if isinstance(rd, dict)
        for prefix, r in rd.items()
        if LEAF_LO["leaf1"] in prefix
        for p in paths(r)
        if "RT:65000:%d" % vni in ecomm(p).split()
    ]


def announced(tgen, vni):
    "The spine has a route of leaf1 that says it takes part in the VNI."
    if vni in L2:
        return bool(imet(tgen, vni))
    out = tgen.gears["spine"].vtysh_cmd(
        "show bgp l2vpn evpn route type prefix json", isjson=True
    )
    return "[%s]" % PREFIX[vni].split("/", maxsplit=1)[0] in json.dumps(out)


def check_announced(tgen, *vnis, silent=()):
    "Of the VNIs these are announced, the silent ones are not."
    got = {v: announced(tgen, v) for v in vnis + tuple(silent)}
    want = {v: v in vnis for v in got}
    return None if got == want else "announced: %s, wanted %s" % (got, want)


def rows_of_peers(leaf, vni):
    "The rows of the VNI's device that FRR wrote."
    out = json.loads(leaf.cmd_raises("bridge -j fdb show dev vxlan%d" % vni))
    return [r for r in out if "extern_learn" in r.get("flags", [])]


def all_down(tgen, *vnis):
    "None of them is announced, each says why and names the others, no row is left."
    leaf1 = tgen.gears["leaf1"]
    for vni in vnis:
        found = is_down(leaf1, vni, WORD) or claimed_by(
            leaf1, vni, *[v for v in vnis if v != vni]
        )
        if found:
            return found
        rows = rows_of_peers(leaf1, vni)
        if rows:
            return "rows of VNI %d: %s" % (vni, rows)
    return check_announced(tgen, silent=vnis)


def within(limit, fn, *args):
    topotest.expect_within(partial(fn, *args), None, limit, desc=fn.__name__)


def host_is_in(tgen, vni):
    "h1 speaks, and the spine has its MAC and address in the VNI from leaf1."
    leaf1, mac = tgen.gears["leaf1"], host_mac(tgen.gears["h1"])
    ping(tgen.gears["h1"], vip(VLAN))
    for cmd, entry in (("mac", mac), ("arp-cache", H1_IP)):
        out = leaf1.vtysh_cmd("show evpn %s vni %d json" % (cmd, vni), isjson=True)
        if entry not in json.dumps(out):
            return "VNI %d has no %s: %s" % (vni, entry, out)
    return None


def second_comes(leaf, first, second, filtering):
    """first is alone on the VLAN and serves, then second comes. The time of
    that, as the loop of the test sees it."""
    vlan = VLAN if filtering else None
    make_vxlan(leaf, first, vlan)
    expect(is_up, leaf, first)
    expect(check_announced, _tgen(), first)
    make_vxlan(leaf, second, vlan)
    return time.monotonic()


def test_convergence(leaf1):
    tgen = _tgen()
    place(leaf1)
    make_vxlan(leaf1, 100, VLAN)
    expect(check_l2vni, tgen, 100, count=60)
    expect(host_is_in, tgen, 100)


@pytest.mark.parametrize("filtering", [True, False], ids=["filtering", "plain"])
@pytest.mark.parametrize("kind", [L2, L3], ids=["L2", "L3"])
@pytest.mark.parametrize("leaves", ["device", "vlan", "declaration"])
def test_two_stay(leaf1, kind, filtering, leaves):
    """The first one serves for ten seconds, then none does. When the first one
    leaves, the second one serves: with h1 if it is an L2 VNI."""
    tgen = _tgen()
    first, second = kind[:2]
    if leaves == "vlan" and not filtering:
        leaves = "bridge"
    if leaves == "declaration" and kind == L3:
        pytest.skip("the VRF of an L3 VNI would go with it")
    svi = place(leaf1, filtering)
    since = second_comes(leaf1, first, second, filtering)
    holds(check_announced, tgen, first, silent=(second,), seconds=SHARED - SLACK)
    expect_down = partial(all_down, tgen, first, second)
    topotest.expect_within(
        expect_down, None, since + SHARED + SLACK - time.monotonic(), desc="both down"
    )
    holds(all_down, tgen, first, second, seconds=3)

    if kind == L3:
        # the tenant of the one that will be left
        leaf1.cmd_raises("ip link set %s master t20" % svi)
    try:
        if leaves == "device":
            leaf1.cmd_raises("ip link del vxlan%d" % first)
        elif leaves == "vlan":
            leave(leaf1, first, VLAN)
        elif leaves == "bridge":
            leaf1.cmd_raises("ip link set vxlan%d nomaster" % first)
        else:
            edit_ok(leaf1, "remove", VPLS.format(bd(first)))
        within(SLACK, is_up, leaf1, second)
        expect(check_announced, tgen, second, silent=(first,))
        if kind == L2:
            expect(host_is_in, tgen, second)
        assert "claimedBy" not in vni_show(leaf1, second)
    finally:
        if leaves == "declaration":
            edit_ok(leaf1, "merge", ROOT, services(vpls(first)))


def test_host_left_meanwhile(leaf1):
    "h1's port goes down while both are down: the one that is left does not announce h1."
    tgen = _tgen()
    place(leaf1)
    make_vxlan(leaf1, 100, VLAN)
    expect(host_is_in, tgen, 100)
    make_vxlan(leaf1, 200, VLAN)
    within(SHARED + SLACK, all_down, tgen, 100, 200)
    leaf1.cmd_raises("ip link set leaf1-eth1 down")
    try:
        leave(leaf1, 200, VLAN)
        within(SLACK, is_up, leaf1, 100)
        out = leaf1.vtysh_cmd("show evpn mac vni 100 json", isjson=True)
        assert host_mac(tgen.gears["h1"]) not in json.dumps(out)
    finally:
        leaf1.cmd_raises("ip link set leaf1-eth1 up")


def test_new_device_on_the_default_vlan(leaf1):
    """A port that joins a bridge is on its default VLAN first, where a VNI
    serves. It gets its own VLAN a second later: the one there does not go
    away, and the new one is never announced in between."""
    tgen = _tgen()
    leaf1.cmd_raises(
        "ip link add bridge type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 1 mcast_snooping 0"
    )
    leaf1.cmd_raises("ip link set bridge addrgenmode none up")
    make_vxlan(leaf1, 100)
    expect(is_up, leaf1, 100)
    expect(check_announced, tgen, 100)
    before = [p.get("lastUpdate") for p in imet(tgen, 100)]
    make_vxlan(leaf1, 200)
    within(SLACK, claimed_by, leaf1, 200, 100)
    holds(check_announced, tgen, 100, silent=(200,), seconds=1)
    leave(leaf1, 200, 1)
    join(leaf1, 200, 200)
    within(SLACK, is_up, leaf1, 200)
    expect(check_announced, tgen, 100, 200)
    holds(check_announced, tgen, 100, 200, seconds=SHARED + SLACK)
    assert [p.get("lastUpdate") for p in imet(tgen, 100)] == before


def test_third_does_not_lengthen_the_time(leaf1):
    tgen = _tgen()
    place(leaf1)
    since = second_comes(leaf1, 100, 200, True)
    holds(check_announced, tgen, 100, silent=(200,), seconds=5)
    make_vxlan(leaf1, 300, VLAN)
    topotest.expect_within(
        partial(all_down, tgen, 100, 200, 300),
        None,
        since + SHARED + SLACK - time.monotonic(),
        desc="all down",
    )


def without(leaf, *vnis):
    edits_ok(leaf, [("remove", VPLS.format(bd(v)), None) for v in vnis])


def test_one_commit_brings_both(leaf1):
    "Neither of the two is announced, also not for the ten seconds."
    tgen = _tgen()
    without(leaf1, 100, 200)
    try:
        place(leaf1)
        make_vxlan(leaf1, 100, VLAN)
        make_vxlan(leaf1, 200, VLAN)
    finally:
        edit_ok(leaf1, "merge", ROOT, services(vpls(100), vpls(200)))
    within(SLACK, all_down, tgen, 100, 200)
    holds(all_down, tgen, 100, 200, seconds=2 * SHARED)


def test_zebra_starts_with_both(leaf1):
    tgen = _tgen()
    place(leaf1)
    second_comes(leaf1, 100, 200, True)
    within(SHARED + SLACK, all_down, tgen, 100, 200)
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["zebra"])
    expect(all_down, tgen, 100, 200)
    holds(check_announced, tgen, silent=(100, 200), seconds=SHARED + SLACK)


def test_one_commit_drops_both(leaf1):
    "Neither is announced on the way out."
    tgen = _tgen()
    place(leaf1)
    second_comes(leaf1, 100, 200, True)
    within(SHARED + SLACK, all_down, tgen, 100, 200)
    without(leaf1, 100, 200)
    try:
        holds(check_announced, tgen, silent=(100, 200), seconds=5)
    finally:
        edit_ok(leaf1, "merge", ROOT, services(vpls(100), vpls(200)))


def test_bridge_domain_gets_another_vni(leaf1):
    """The devices of both VNIs are on the VLAN, one of the two is declared at a
    time: no other one is in its way."""
    tgen = _tgen()
    without(leaf1, 200)
    try:
        place(leaf1)
        make_vxlan(leaf1, 100, VLAN)
        make_vxlan(leaf1, 200, VLAN)
        expect(check_announced, tgen, 100, silent=(200,))
        holds(check_announced, tgen, 100, silent=(200,), seconds=SHARED + SLACK)
        edits_ok(
            leaf1,
            [
                ("remove", VPLS.format(bd(100)), None),
                ("merge", ROOT, services(vpls(200))),
            ],
        )
        within(SLACK, is_up, leaf1, 200)
        expect(check_announced, tgen, 200, silent=(100,))
        holds(check_announced, tgen, 200, silent=(100,), seconds=SHARED + SLACK)
    finally:
        edit_ok(leaf1, "merge", ROOT, services(vpls(100), vpls(200)))


def test_other_kind_is_not_disturbed(leaf1):
    "Two L3 VNIs contend for a VLAN on which an L2 VNI is, whose route stays as it is."
    tgen = _tgen()
    place(leaf1)
    make_vxlan(leaf1, 100, VLAN)
    expect(host_is_in, tgen, 100)
    expect(check_announced, tgen, 100)
    before = [p.get("lastUpdate") for p in imet(tgen, 100)]
    second_comes(leaf1, 4000, 4001, True)
    within(SHARED + SLACK, all_down, tgen, 4000, 4001)
    assert is_up(leaf1, 100) is None
    leaf1.cmd_raises("ip link del vxlan4001")
    within(SLACK, is_up, leaf1, 4000)
    assert [p.get("lastUpdate") for p in imet(tgen, 100)] == before
    expect(host_is_in, tgen, 100)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
