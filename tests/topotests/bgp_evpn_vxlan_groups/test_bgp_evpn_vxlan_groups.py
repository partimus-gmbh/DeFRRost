#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The multicast groups of the VXLAN devices, from zebra to pimd.

r1 has the bridge domains 300 and 400, whose VXLAN devices have a multicast
group. zebra holds one (S,G) for each and tells pimd at its connect and at
every change. pim6d runs beside pimd: zebra knows both as clients of the same
protocol, and only pimd asks for the groups. Each case runs with the default
VRF as the underlay and with one of its own.
"""

import json
import os

import pytest
from lib import topotest
from lib.mgmt_edit import config, edit_ok
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.evpn,
    pytest.mark.mgmtd,
    pytest.mark.pimd,
]

CWD = os.path.dirname(os.path.realpath(__file__))
SOURCE = "10.0.0.1"
OTHER_SOURCE = "10.0.0.2"
TRANSPORT = "/frr-services:services/domain[name='dc']/transport/vxlan"


def group(vni):
    return "239.1.1.%d" % (vni // 10)


def add_vxlan(router, vni, grp=None):
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s"
        " group %s dev r1-eth1 nolearning" % (vni, vni, SOURCE, grp or group(vni))
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


@pytest.fixture(scope="module", params=["default", "UL"])
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1",), "s2": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    source_dev = "lo"
    if request.param != "default":
        r1.cmd_raises("ip link add %s type vrf table 1060" % request.param)
        r1.cmd_raises("ip link set %s up" % request.param)
        r1.cmd_raises("ip link set r1-eth1 master %s" % request.param)
        source_dev = request.param
    r1.cmd_raises("ip addr add %s/32 dev %s" % (SOURCE, source_dev))
    for vni in (300, 400):
        r1.cmd_raises("ip link add br%d type bridge" % vni)
        r1.cmd_raises("ip link set br%d up" % vni)
    add_vxlan(r1, 300)
    r1.load_frr_config(
        os.path.join(CWD, request.param, "r1/frr.conf"),
        extra_daemons=[("bgpd", "--model"), ("pimd", ""), ("pim6d", "")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(fn, *args, count=30, wait=1):
    "Run fn(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=count, wait=wait)
    assert result is None, result


def check_pairs(router, *pairs):
    "pimd has exactly these pairs of a group and a source, beside the (*,G)."
    try:
        out = json.loads(router.vtysh_cmd("show ip pim vxlan-groups json"))
    except ValueError:
        return "pimd gave no JSON answer"
    got = sorted((grp, src) for grp, srcs in out.items() for src in srcs if src != "*")
    want = sorted(pairs)
    return None if got == want else "pimd has %s, not %s" % (got, want)


def check_groups(router, *vnis):
    "pimd has the (S,G) of exactly these VNIs, beside the (*,G)."
    return check_pairs(router, *((group(vni), SOURCE) for vni in vnis))


def check_pim_sessions(router, count):
    "zebra has count sessions of a PIM daemon."
    out = json.loads(router.vtysh_cmd("show zebra client json"))
    got = sum(1 for client in out.get("pim", []) if client.get("asynchronous"))
    return None if got == count else "%d PIM sessions, not %d" % (got, count)


def check_vni(router, vni, present):
    out = json.loads(router.vtysh_cmd("show evpn vni %d json" % vni))
    return None if out.get("instance", False) == present else "VNI %d: %s" % (vni, out)


def stop(router, daemon, left):
    router.net.killRouterDaemons([daemon])
    expect(check_pim_sessions, router, left)


def start(router, daemon, sessions):
    error = router.net.startRouterDaemons([daemon])
    assert error == "", "starting %s: %s" % (daemon, error)
    expect(check_pim_sessions, router, sessions)


def transport(router, state):
    edit_ok(
        router,
        "merge",
        TRANSPORT,
        {"frr-services:vxlan": {"admin-state": state}},
    )


def from_the_start(router, *daemons):
    """zebra holds the group of bd300 and no other. The PIM daemons daemons
    connect anew, in this order."""
    transport(router, "enable")
    router.cmd("ip link del vxlan400")
    expect(check_vni, router, 300, True)
    for daemon in ("pimd", "pim6d"):
        router.net.killRouterDaemons([daemon])
    expect(check_pim_sessions, router, 0)
    for count, daemon in enumerate(daemons, 1):
        start(router, daemon, count)


@pytest.fixture
def vxlan300(tgen):
    "The device of bd300 is the test's to change, it is made again after it."
    r1 = tgen.gears["r1"]
    yield "vxlan300"
    r1.cmd("ip link del vxlan300")
    r1.cmd("ip link del vxlan400")
    add_vxlan(r1, 300)


def test_pimd_restarted(tgen):
    "A pimd that connects while zebra has the group is told it."
    r1 = tgen.gears["r1"]
    from_the_start(r1, "pimd")
    expect(check_groups, r1, 300)


@pytest.mark.parametrize("last", ["pimd", "pim6d"])
def test_group_beside_pim6d(tgen, last):
    """A group that comes and goes while both daemons run is told to pimd,
    whichever of the two connected last."""
    r1 = tgen.gears["r1"]
    from_the_start(r1, *(("pim6d", "pimd") if last == "pimd" else ("pimd", "pim6d")))
    before = check_groups(r1, 300) is None
    add_vxlan(r1, 400)
    expect(check_vni, r1, 400, True)
    expect(check_groups, r1, *((300, 400) if before else (400,)))
    r1.cmd_raises("ip link del vxlan400")
    expect(check_groups, r1, *((300,) if before else ()))


def check_tracked(router, family, address, present):
    "zebra tracks address, of family, for a PIM daemon, or for none."
    out = json.loads(router.vtysh_cmd("show %s nht json" % family))
    table = out["default"]["ipv4" if family == "ip" else "ipv6"]
    clients = [
        client.get("protocol")
        for resolution in table.get(address, {}).get("resolutions", [])
        for client in resolution.get("clientList", [])
    ]
    return None if ("pim" in clients) == present else "%s: %s" % (address, clients)


@pytest.mark.parametrize("last", ["pimd", "pim6d"])
def test_zebra_hears_both_pim_daemons(tgen, last):
    """zebra tracks a rendezvous point of each daemon that is configured while
    both run, whichever of the two connected last."""
    r1 = tgen.gears["r1"]
    from_the_start(r1, *(("pim6d", "pimd") if last == "pimd" else ("pimd", "pim6d")))
    rps = (
        ("ip", "router pim", "192.168.1.77", "239.9.0.0/16"),
        ("ipv6", "router pim6", "2001:db8::77", "ff3e:9::/32"),
    )
    for _, *rp in rps:
        config(r1, "configure terminal\n%s\nrp %s %s\n" % tuple(rp))
    missing = {}
    for family, _, address, _ in rps:
        _, missing[address] = topotest.run_and_expect(
            lambda: check_tracked(r1, family, address, True), None, count=15, wait=1
        )
    for _, *rp in rps:
        config(r1, "configure terminal\n%s\nno rp %s %s\n" % tuple(rp))
    assert not any(missing.values()), missing
    for family, _, address, _ in rps:
        expect(check_tracked, r1, family, address, False)


def test_group_after_the_end_of_pim6d(tgen):
    "pim6d ends, then a group comes: pimd is told."
    r1 = tgen.gears["r1"]
    from_the_start(r1, "pim6d", "pimd")
    before = check_groups(r1, 300) is None
    stop(r1, "pim6d", 1)
    add_vxlan(r1, 400)
    expect(check_vni, r1, 400, True)
    expect(check_groups, r1, *((300, 400) if before else (400,)))


def test_transport_off_and_on(tgen):
    "The groups go with the transport and come back with it."
    r1 = tgen.gears["r1"]
    from_the_start(r1, "pimd")
    transport(r1, "disable")
    expect(check_vni, r1, 300, False)
    expect(check_groups, r1)
    transport(r1, "enable")
    expect(check_vni, r1, 300, True)
    expect(check_groups, r1, 300)


def test_pim6d_ends_while_the_transport_is_off(tgen):
    "The same, and pim6d ends in between."
    r1 = tgen.gears["r1"]
    from_the_start(r1, "pim6d", "pimd")
    transport(r1, "disable")
    expect(check_vni, r1, 300, False)
    expect(check_groups, r1)
    stop(r1, "pim6d", 1)
    transport(r1, "enable")
    expect(check_vni, r1, 300, True)
    expect(check_groups, r1, 300)


def test_pimd_asks_while_the_transport_is_off(tgen):
    """pimd asks for the groups before EVPN runs: it is told them when they
    come, also beside a pim6d that connected after it."""
    r1 = tgen.gears["r1"]
    from_the_start(r1)
    transport(r1, "disable")
    expect(check_vni, r1, 300, False)
    start(r1, "pimd", 1)
    start(r1, "pim6d", 2)
    expect(check_groups, r1)
    transport(r1, "enable")
    expect(check_vni, r1, 300, True)
    expect(check_groups, r1, 300)


def test_shared_group(tgen, vxlan300):
    """Two bridge domains with one group: pimd has it until the last device
    with it goes, and again when one comes."""
    r1 = tgen.gears["r1"]
    from_the_start(r1, "pimd", "pim6d")
    r1.cmd_raises("ip link del %s" % vxlan300)
    expect(check_vni, r1, 300, False)
    expect(check_pairs, r1)
    add_vxlan(r1, 300)
    expect(check_vni, r1, 300, True)
    expect(check_pairs, r1, (group(300), SOURCE))
    add_vxlan(r1, 400, group(300))
    expect(check_vni, r1, 400, True)
    r1.cmd_raises("ip link del %s" % vxlan300)
    expect(check_vni, r1, 300, False)
    expect(check_pairs, r1, (group(300), SOURCE))
    r1.cmd_raises("ip link del vxlan400")
    expect(check_vni, r1, 400, False)
    expect(check_pairs, r1)


def test_source_of_a_group_changes(tgen, vxlan300):
    "The device gets another address: pimd has the group with that one alone."
    r1 = tgen.gears["r1"]
    from_the_start(r1, "pimd", "pim6d")
    r1.cmd_raises("ip link set %s type vxlan local %s" % (vxlan300, OTHER_SOURCE))
    expect(check_pairs, r1, (group(300), OTHER_SOURCE))
