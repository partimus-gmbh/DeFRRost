#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A local Ethernet segment of a bgpd that runs no EVPN. EVPN runs over the VRF
UNDER, whose BGP instance is the only one, so a commit that takes EVPN away
leaves no instance with the EVPN role:

- transport: the VXLAN transport is disabled;
- domain: the domain goes;
- instance: the domain goes with the BGP of UNDER.

zebra follows the same commit and takes the segments back at bgpd, behind or
before bgpd's part of it. The port of pe1's segment goes too (down, out of its
bond, the bond itself, the segment out of the configuration, zebra), behind
the commit or right before it. bgpd lives on, and with EVPN and the port back
pe2 hears of the segment again.

The same with a BGP in vrf default, which has the EVPN role meanwhile. And
the BGP of UNDER goes in a commit of its own behind EVPN, both while zebra is
away: nobody but the end of that instance ends its segment.

pe1 and pe2 have the VRF UNDER with the EVPN session in it and the bridge
br100 with vxlan100 (VNI 100). hostbond1 of pe1 is the segment. The tests run
in order, each leaves EVPN and the segment as they were.
"""

import functools
import json
import os

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import config, edits_ok, typed_merge, vrf_edits, vrf_xpath
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

UNDER = "UNDER"
VTEP = {"pe1": "10.0.0.1", "pe2": "10.0.0.2"}
# type 3 of the es-sys-mac and the es-id of pe1's frr.conf
ESI = "03:44:38:39:ff:ff:01:00:00:01"
SEGMENT = "evpn mh es-id 1\nevpn mh es-sys-mac 44:38:39:ff:ff:01\n"
NO_SEGMENT = "no evpn mh es-id\nno evpn mh es-sys-mac\n"

SERVICES = "/frr-services:services"
DOMAIN = SERVICES + "/domain[name='dc']"
VPLS = SERVICES + "/vpls[name='bd100']"
VXLAN_ADMIN = DOMAIN + "/transport/vxlan/admin-state"


def build_topo(tgen):
    "pe1 and pe2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("pe1", "pe2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


def port_into_bond(pe1):
    pe1.cmd_raises("ip link set port1 down")
    pe1.cmd_raises("ip link set port1 master hostbond1")
    pe1.cmd_raises("ip link set port1 up")


def bond_made(pe1):
    pe1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    pe1.cmd_raises("ip link set hostbond1 master br100")
    pe1.cmd_raises("ip link set hostbond1 up")
    port_into_bond(pe1)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name in ("pe1", "pe2"):
        pe = tgen.gears[name]
        pe.cmd_raises("ip link add %s type vrf table 1001" % UNDER)
        pe.cmd_raises("ip link set %s up" % UNDER)
        pe.cmd_raises("ip link set %s-eth0 master %s" % (name, UNDER))
        pe.cmd_raises("ip link add br100 type bridge")
        pe.cmd_raises("ip link set br100 up")
        pe.cmd_raises(
            "ip link add vxlan100 type vxlan id 100 dstport 4789 local %s nolearning"
            % VTEP[name]
        )
        pe.cmd_raises("ip link set vxlan100 master br100 addrgenmode none")
        pe.cmd_raises("ip link set vxlan100 up")
    # no host is behind the segment, its port only has a carrier
    tgen.gears["pe1"].cmd_raises("ip link add port1 type dummy")
    bond_made(tgen.gears["pe1"])
    for name in ("pe1", "pe2"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


@functools.lru_cache(maxsize=None)
def stored():
    "The tree of pe1's frr.conf."
    with open(os.path.join(CWD, "pe1/frr.conf"), encoding="utf-8") as conf:
        return json.loads(conf.read().split("yang-config json\n", 1)[1])


OFF = {
    "transport": [("merge", VXLAN_ADMIN, {"frr-services:admin-state": "disable"})],
    # without a domain the EVPN session has no setting
    "domain": [
        ("remove", VPLS, None),
        ("remove", DOMAIN, None),
        (
            "remove",
            vrf_xpath(
                UNDER, "/frr-bgp:bgp/neighbor-defaults/address-family/l2vpn-evpn"
            ),
            None,
        ),
    ],
    "instance": [
        ("remove", VPLS, None),
        ("remove", DOMAIN, None),
        ("remove", vrf_xpath(UNDER, "/frr-bgp:bgp"), None),
    ],
}


def evpn_on(pe1, off):
    if off == "transport":
        edits_ok(pe1, [("remove", VXLAN_ADMIN, None)])
    else:
        edits_ok(pe1, vrf_edits("merge", stored()))


# How the segment loses its port, and how it gets it back.
def port_down(tgen):
    tgen.gears["pe1"].cmd_raises("ip link set port1 down")


def port_up(tgen):
    tgen.gears["pe1"].cmd_raises("ip link set port1 up")


def port_leaves(tgen):
    tgen.gears["pe1"].cmd_raises("ip link set port1 nomaster")


def port_joins(tgen):
    port_into_bond(tgen.gears["pe1"])


def bond_goes(tgen):
    tgen.gears["pe1"].cmd_raises("ip link del hostbond1")


def bond_comes(tgen):
    bond_made(tgen.gears["pe1"])


def segment_unset(tgen):
    config(tgen.gears["pe1"], "configure terminal\ninterface hostbond1\n" + NO_SEGMENT)


def segment_set(tgen):
    config(tgen.gears["pe1"], "configure terminal\ninterface hostbond1\n" + SEGMENT)


def zebra_stops(tgen):
    kill_router_daemons(tgen, "pe1", ["zebra"], save_config=False)


def zebra_starts(tgen):
    start_router_daemons(tgen, "pe1", ["zebra"])


EVENTS = {
    "port-down": (port_down, port_up),
    "port-leaves": (port_leaves, port_joins),
    "bond-goes": (bond_goes, bond_comes),
    "unconfigured": (segment_unset, segment_set),
    "zebra-stops": (zebra_stops, zebra_starts),
}


def segment_up(router, there=True):
    "A check: the segment is one of router's bgpd with its port up, or it is not."

    def check():
        out = router.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True)
        flags = out.get("flags", []) if isinstance(out, dict) else []
        return None if ("up" in flags) == there else "the segment: %s" % out

    return check


def heard(tgen):
    """A check: pe2 has the EAD route of the segment from pe1, under an RD of
    the instance of UNDER alone."""

    def check():
        out = tgen.gears["pe2"].vtysh_cmd(
            "show bgp l2vpn evpn route type ead json", isjson=True
        )
        rds = [
            rd
            for rd, routes in out.items()
            if isinstance(routes, dict)
            and any(ESI in prefix and "[4294967295]" in prefix for prefix in routes)
        ]
        if len(rds) == 1 and rds[0].startswith(VTEP["pe1"] + ":"):
            return None
        return "the EAD per ES route of the segment has the RDs %s" % rds

    return check


def without_evpn(router):
    "A check: no instance of router's bgpd runs EVPN."

    def check():
        out = router.vtysh_cmd("show bgp l2vpn evpn vni json", isjson=True)
        return None if not out.get("numVnis") else "EVPN runs: %s" % out

    return check


def runs(router):
    "Every daemon of router runs, and its bgpd answers."
    assert router.check_router_running() == ""
    assert isinstance(router.vtysh_cmd("show bgp vrfs json", isjson=True), dict)


def test_segment(tgen):
    "pe2 hears of pe1's segment."
    expect(segment_up(tgen.gears["pe1"]), "at the start", count=120)
    expect(heard(tgen), "at the start", count=120)


def port_goes(tgen, off, event, order):
    "EVPN and the port of the segment go, both come back and pe2 hears of it."
    pe1 = tgen.gears["pe1"]
    runs(pe1)
    expect(segment_up(pe1), "before")
    goes, comes = EVENTS[event]

    if order == "ahead":
        goes(tgen)
        edits_ok(pe1, OFF[off])
    else:
        edits_ok(pe1, OFF[off])
        expect(without_evpn(pe1), "the commit")
        goes(tgen)
    if event != "zebra-stops":
        # what zebra has said of it is through bgpd
        expect(segment_up(pe1, False), "without its port")
    comes(tgen)
    runs(pe1)

    evpn_on(pe1, off)
    expect(segment_up(pe1), "EVPN back")
    expect(heard(tgen), "EVPN back", count=90)
    runs(pe1)


@pytest.mark.parametrize("order", ["behind", "ahead"])
@pytest.mark.parametrize("event", list(EVENTS))
@pytest.mark.parametrize("off", list(OFF))
def test_port_goes(tgen, off, event, order):
    "No instance has the EVPN role meanwhile."
    port_goes(tgen, off, event, order)


def test_instance_ends_later(tgen):
    "The transport is disabled and then the BGP of UNDER goes, zebra is away."
    pe1 = tgen.gears["pe1"]
    expect(segment_up(pe1), "before")
    zebra_stops(tgen)
    edits_ok(pe1, OFF["transport"])
    expect(without_evpn(pe1), "the commit")
    edits_ok(pe1, [("remove", vrf_xpath(UNDER, "/frr-bgp:bgp"), None)])
    expect(segment_up(pe1, False), "its instance gone")
    zebra_starts(tgen)
    runs(pe1)

    edits_ok(pe1, [("remove", VXLAN_ADMIN, None)] + vrf_edits("merge", stored()))
    expect(segment_up(pe1), "all back")
    expect(heard(tgen), "all back", count=90)
    runs(pe1)


@pytest.fixture(scope="module")
def default_bgp(tgen):
    "pe1 with a BGP in vrf default, which has the EVPN role without EVPN."
    pe1 = tgen.gears["pe1"]
    bgp = {"autonomous-system": 65000, "router-id": "192.0.2.1"}
    edits_ok(pe1, [typed_merge(pe1, "default", {"frr-bgp:bgp": bgp})])
    yield
    edits_ok(pe1, [("remove", vrf_xpath("default", "/frr-bgp:bgp"), None)])


@pytest.mark.parametrize("event", list(EVENTS))
@pytest.mark.parametrize("off", list(OFF))
def test_port_goes_beside_default(tgen, default_bgp, off, event):
    "The default instance has the EVPN role meanwhile."
    port_goes(tgen, off, event, "behind")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
