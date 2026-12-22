#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Commits that end the BGP instance which runs EVPN, or the default instance
beside it.

pe1 and pe2 (zebra, mgmtd, bgpd) run the domain dc over the vrf entry
fabric, whose Linux VRF is ul: the BGP of fabric has the EVPN session. Each
has a default instance without EVPN beside it, and the tenant RED: its L3VNI
4001, its bridge domain bd100 (VNI 100) and a connected subnet of RED
(10.10.1.0/24 at pe1, 10.20.1.0/24 at pe2) that it sends as an IP prefix
route. All tunnels of a router have one address, 10.0.0.1 and 10.0.0.2.
pe2 sends an IP prefix route for the VPN table of a default instance too
(10.71.1.0/24, RD 65007:7).

All changes are commits at pe1:
- fabric replaced in one commit by the entry spine with the same Linux VRF:
  RED's routes go to pe2 again, and back; with the L3VNI removed afterwards;
  twice in a row; with zebra stopped, where no L3VNI may be shown before
  zebra is back;
- the BGP of vrf default removed while RED has its L3VNI: no default
  instance runs, and nothing that RED or bd100 has of pe2 moves; the same in
  one commit with fabric replaced;
- EVPN off and on in an instance that stays, moved to another Linux VRF and
  back, and two entries that exchange their Linux VRFs.

The tests run in order and each leaves the configuration of pe1/frr.conf.
"""

import copy
import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
DOMAIN = SERVICES + "/domain[name='dc']"
DEFAULT_BGP = vrf_xpath("default", "/frr-bgp:bgp")
L3VNI = 4001
VTEP = {"pe1": "10.0.0.1", "pe2": "10.0.0.2"}
SUBNET = {"pe1": "10.10.1", "pe2": "10.20.1"}
VPN_ROUTE = "10.71.1.0/24"
VPN_RD = "65007:7"


def model_tree():
    "The YANG section of pe1's frr.conf."
    with open(os.path.join(CWD, "pe1", "frr.conf"), encoding="utf-8") as conf:
        return json.loads(conf.read().split("yang-config json\n", 1)[1])


def vrf_entry(name):
    "The vrf entry name of pe1's frr.conf."
    entries = [e for e in model_tree()["frr-vrf:vrf"] if e["name"] == name]
    return copy.deepcopy(entries[0])


#
# the edits
#


def put_vrf(entry):
    return ("merge", vrf_xpath(entry["name"]), {"frr-vrf:vrf": [entry]})


def underlay_is(name):
    "The domain runs over the vrf entry name."
    domain = {"name": "dc", "underlay-vrf": name}
    return ("merge", SERVICES, {"frr-services:services": {"domain": [domain]}})


def replace_underlay(old, new):
    """The edits that replace the vrf entry old by new, which has the Linux
    VRF ul and the BGP of fabric in pe1's frr.conf, as the underlay."""
    entry = vrf_entry("fabric")
    entry["name"] = new
    return [("delete", vrf_xpath(old), None), put_vrf(entry), underlay_is(new)]


def default_bgp_back():
    bgp = {"frr-bgp:bgp": vrf_entry("default")["frr-bgp:bgp"]}
    return ("merge", DEFAULT_BGP, bgp)


def admin_state(state):
    vxlan = {"vxlan": {"admin-state": state}}
    domain = {"name": "dc", "transport": vxlan}
    return ("merge", SERVICES, {"frr-services:services": {"domain": [domain]}})


#
# the topology
#


def add_vxlan(router, vni):
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s dev %s-eth0"
        " nolearning" % (vni, vni, VTEP[router.name], router.name)
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    router.cmd_raises("ip link set vxlan%d up" % vni)


def add_vrf(router, name, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (name, table))
    router.cmd_raises("ip link set %s up" % name)


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for name in ("pe1", "pe2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.cmd_raises("sysctl -q -w net.ipv4.conf.all.rp_filter=0")
        router.cmd_raises("sysctl -q -w net.ipv4.conf.default.rp_filter=0")
        # a session of the VRF ul comes in on the listener of that VRF
        router.cmd_raises("sysctl -q -w net.ipv4.tcp_l3mdev_accept=0")
        add_vrf(router, "ul", 1001)
        add_vrf(router, "ul2", 1002)
        add_vrf(router, "RED", 10)
        router.cmd_raises("ip link set %s-eth0 master ul" % name)
        router.cmd_raises("ip link set %s-eth0 up" % name)
        for vni in (100, L3VNI):
            router.cmd_raises("ip link add br%d type bridge" % vni)
            router.cmd_raises("ip link set br%d master RED" % vni)
            router.cmd_raises("ip link set br%d up" % vni)
            add_vxlan(router, vni)
        router.cmd_raises("ip link add red1 type dummy")
        router.cmd_raises("ip link set red1 master RED")
        router.cmd_raises("ip addr add %s.1/24 dev red1" % SUBNET[name])
        router.cmd_raises("ip link set red1 up")
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# what the routers show
#


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def show(router, cmd):
    """The JSON object of cmd at router, None where the reply is none: no
    answer is no empty table."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def key(router_name):
    "The IP prefix route of router_name's subnet of RED."
    return "[5]:[0]:[24]:[%s.0]" % SUBNET[router_name]


def evpn_paths(router, kind, rd, route):
    """The paths of route under rd in router's EVPN table, [] for none, None
    where bgpd did not answer."""
    out = show(router, "show bgp l2vpn evpn route detail type %s json" % kind)
    if out is None:
        return None
    entry = out.get(rd, {}).get(route)
    if not isinstance(entry, dict):
        return []
    return [path for paths in entry.get("paths", []) for path in paths]


def routes_of(router, origin):
    """What router has of the router origin: its IP prefix route and its
    multicast route in the EVPN table, the prefix in RED's table and the
    kernel's route: the time of the last update (the kernel's: its text),
    None for what is not there."""
    vtep = VTEP[origin]
    prefix = SUBNET[origin] + ".0/24"
    out = {}
    for kind, vni, route in (
        ("prefix", L3VNI, key(origin)),
        ("multicast", 100, "[3]:[0]:[32]:[%s]" % vtep),
    ):
        paths = evpn_paths(router, kind, "%s:%d" % (vtep, vni), route)
        out[kind] = paths[0].get("lastUpdate", {}).get("epoch") if paths else None
    table = show(router, "show bgp vrf RED ipv4 unicast %s json" % prefix) or {}
    paths = [p for p in table.get("paths", []) if p.get("valid")]
    out["RED"] = paths[0].get("lastUpdate", {}).get("epoch") if paths else None
    kernel = router.cmd("ip route show vrf RED %s" % prefix).strip()
    out["kernel"] = kernel if vtep in kernel else None
    return out


def all_routes(tgen):
    "What pe1 has of pe2 and pe2 of pe1 (routes_of())."
    return {
        "%s of %s" % (name, other): routes_of(tgen.gears[name], other)
        for name, other in (("pe1", "pe2"), ("pe2", "pe1"))
    }


def moved(before, after):
    """The routes that went or were sent again between the two answers of
    all_routes(). A time is the clock less the route's age, both in whole
    seconds: the time of one update may differ by one."""
    out = {}
    for name, routes in before.items():
        for kind, was in routes.items():
            now = after[name][kind]
            if kind == "kernel" or None in (was, now):
                same = was == now
            else:
                same = abs(was - now) <= 1
            if not same:
                out["%s: %s" % (name, kind)] = (was, now)
    return out


def routes_have_aged(tgen):
    "A check: every route is older than what moved() cannot tell apart."

    def check():
        times = [
            when
            for routes in all_routes(tgen).values()
            for kind, when in routes.items()
            if kind != "kernel"
        ]
        if None in times:
            return "routes missing: %s" % times
        return None if time.time() - max(times) > 5 else "routes of %s" % times

    return check


def has_routes_of(router, origin):
    "A check: router has every route of the router origin, down to the kernel."

    def check():
        got = routes_of(router, origin)
        return (
            None if all(got.values()) else "%s of %s: %s" % (router.name, origin, got)
        )

    return check


def l3vni_shown(pe1):
    """The L3VNI of RED's instance in pe1's bgpd, 0 for none, None without an
    answer."""
    out = show(pe1, "show bgp vrfs RED json")
    return None if out is None else out.get("RED", {}).get("l3vni")


def incarnation(pe1):
    "The incarnation of RED's L3VNI in zebra's domain where it is live, else None."
    out = show(pe1, "show evpn domain json") or {}
    for instance in out.get("instances", []):
        if instance.get("vni") == L3VNI and instance.get("state") == "live":
            return instance.get("incarnation")
    return None


def instances(pe1):
    "The names of the BGP instances of pe1, None without an answer."
    out = show(pe1, "show bgp vrfs json")
    return None if out is None else sorted(out.get("vrfs", {}))


def dropped(tgen):
    "How often pe2's session with pe1 went down, None without an answer."
    out = show(tgen.gears["pe2"], "show bgp vrf ul neighbors 10.0.0.1 json") or {}
    return out.get("10.0.0.1", {}).get("connectionsDropped")


def works(tgen, what):
    """The session is up, pe1 and pe2 have each other's routes, RED's L3VNI is
    live and a packet passes over it."""
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]

    def session():
        out = show(pe2, "show bgp vrf ul neighbors 10.0.0.1 json") or {}
        state = out.get("10.0.0.1", {}).get("bgpState")
        return None if state == "Established" else state

    def ping():
        cmd = "ip vrf exec RED ping -c 1 -W 1 -I %s.1 %s.1" % (
            SUBNET["pe1"],
            SUBNET["pe2"],
        )
        out = pe1.cmd(cmd)
        return None if " 0% packet loss" in out else out

    expect(session, "%s: the session" % what)
    expect(has_routes_of(pe2, "pe1"), what)
    expect(has_routes_of(pe1, "pe2"), what)
    expect(ping, "%s: a packet over RED's L3VNI" % what, count=20)
    assert l3vni_shown(pe1) == L3VNI, "%s: RED has no L3VNI at pe1" % what


def replaced(tgen, edits, what, *more):
    """Commit edits, which end the instance of ul and make another, and then
    each of more in a commit of its own: wait for all of it."""
    before = dropped(tgen)
    for commit in (edits,) + more:
        edits_ok(tgen.gears["pe1"], commit)

    def session_ended():
        now = dropped(tgen)
        return None if now is not None and now > before else "drops %s" % now

    expect(session_ended, "%s: the old instance's session" % what)
    works(tgen, what)


#
# the tests
#


def test_start(tgen):
    "EVPN runs in fabric, the route for the VPN table is in the default instance's."
    works(tgen, "the start")

    def vpn_route():
        out = show(tgen.gears["pe1"], "show bgp ipv4 vpn json") or {}
        rds = out.get("routes", {}).get("routeDistinguishers", {})
        return None if VPN_ROUTE in rds.get(VPN_RD, {}) else rds

    expect(vpn_route, "the route for the VPN table")


def test_underlay_replaced(tgen):
    """fabric is replaced by spine in one commit, and back: RED's and bd100's
    routes are sent by the new instance."""
    replaced(tgen, replace_underlay("fabric", "spine"), "spine for fabric")
    replaced(tgen, replace_underlay("spine", "fabric"), "fabric for spine")


def test_l3vni_removed_after_underlay_replaced(tgen):
    """fabric replaced, then the L3VNI of RED removed: bd100, which has the
    same tunnel address, goes on. The L3VNI comes back."""
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    replaced(tgen, replace_underlay("fabric", "spine"), "spine for fabric")
    edit_ok(pe1, "delete", vrf_xpath("RED", "/frr-services:l3vpn"))

    def l2_alone():
        got = routes_of(pe2, "pe1")
        return None if not got["prefix"] and got["multicast"] else got

    expect(l2_alone, "RED without its L3VNI")
    got = routes_of(pe1, "pe2")
    assert got["multicast"], "pe1 lost bd100's route of pe2: %s" % got
    edits_ok(pe1, [put_vrf(vrf_entry("RED"))])
    works(tgen, "RED's L3VNI back")
    replaced(tgen, replace_underlay("spine", "fabric"), "fabric for spine")


def test_underlay_replaced_twice(tgen):
    "fabric replaced by spine and spine by fabric, the second commit right behind."
    replaced(
        tgen,
        replace_underlay("fabric", "spine"),
        "fabric again",
        replace_underlay("spine", "fabric"),
    )


def test_underlay_replaced_while_zebra_is_stopped(tgen):
    """zebra stopped, fabric replaced: nobody told the new instance of RED's
    L3VNI, so bgpd shows none. zebra started: all is back."""
    pe1 = tgen.gears["pe1"]
    pe1.net.killRouterDaemons(["zebra"])
    try:
        shown_before = l3vni_shown(pe1)
        edits_ok(pe1, replace_underlay("fabric", "spine"))
        shown = l3vni_shown(pe1)
    finally:
        error = pe1.net.startRouterDaemons(["zebra"])
    assert error == "", "starting zebra: %s" % error
    works(tgen, "zebra back")
    replaced(tgen, replace_underlay("spine", "fabric"), "fabric for spine")
    assert shown_before == L3VNI, "RED's L3VNI went with zebra: %s" % shown_before
    assert shown == 0, (
        "bgpd shows RED's L3VNI %s in an instance zebra did not tell of it" % shown
    )


def test_default_bgp_removed_with_an_l3vni(tgen):
    """The BGP of vrf default removed while RED has its L3VNI in fabric: no
    default instance runs, and what pe1 has of pe2 and pe2 of pe1 stays as it
    was. The BGP comes back, and the same holds."""
    pe1 = tgen.gears["pe1"]
    works(tgen, "before")
    expect(routes_have_aged(tgen), "before")
    before = all_routes(tgen)
    live, drops = incarnation(pe1), dropped(tgen)
    assert live, "RED's L3VNI is not live in zebra's domain"
    edit_ok(pe1, "delete", DEFAULT_BGP)
    _, without = topotest.run_and_expect(
        lambda: instances(pe1), ["RED", "ul"], count=15, wait=1
    )
    after = all_routes(tgen)
    live_after, drops_after = incarnation(pe1), dropped(tgen)
    works(tgen, "without the BGP of vrf default")
    edits_ok(pe1, [default_bgp_back()])
    works(tgen, "the BGP of vrf default back")
    back = all_routes(tgen)
    assert without == ["RED", "ul"], (
        "vrf default has no BGP, the BGP instances are %s" % without
    )
    assert not moved(before, after), "the default instance's end moved routes"
    assert (live_after, drops_after) == (live, drops), "the L3VNI or the session went"
    assert not moved(before, back), "the default instance's start moved routes"


def test_default_bgp_removed_and_underlay_replaced(tgen):
    "Both in one commit: no default instance runs, EVPN runs in the new instance."
    pe1 = tgen.gears["pe1"]
    edits = [("delete", DEFAULT_BGP, None)] + replace_underlay("fabric", "spine")
    replaced(tgen, edits, "spine for fabric without the BGP of vrf default")
    without = instances(pe1)
    edits = [default_bgp_back()] + replace_underlay("spine", "fabric")
    replaced(tgen, edits, "fabric for spine with the BGP of vrf default")
    assert without == ["RED", "ul"], (
        "vrf default has no BGP, the BGP instances are %s" % without
    )


def test_evpn_off_and_on(tgen):
    "The domain's VXLAN disabled: pe2 has nothing of pe1, RED no L3VNI. Enabled again."
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    edits_ok(pe1, [admin_state("disable")])
    assert l3vni_shown(pe1) == 0, "RED has an L3VNI with EVPN off"

    def gone():
        got = routes_of(pe2, "pe1")
        return got if any(got.values()) else None

    expect(gone, "pe1's routes at pe2 with EVPN off")
    edits_ok(pe1, [("delete", DOMAIN + "/transport/vxlan/admin-state", None)])
    works(tgen, "EVPN on again")


def test_underlay_moved_and_back(tgen):
    """The domain moved to the entry spare in the Linux VRF ul2, fabric stays
    without its EVPN session, and back."""
    pe1 = tgen.gears["pe1"]
    spare = {
        "name": "spare",
        "linux-vrf": "ul2",
        "type": "underlay",
        "frr-bgp:bgp": {"autonomous-system": 65001, "router-id": "10.0.0.9"},
    }
    session = "/frr-bgp:bgp/neighbor[address='10.0.0.2']/address-family/l2vpn-evpn"
    edits_ok(
        pe1,
        [
            ("delete", vrf_xpath("fabric", session), None),
            put_vrf(spare),
            underlay_is("spare"),
        ],
    )
    assert instances(pe1) == ["RED", "default", "ul", "ul2"], "the instances of pe1"
    edits_ok(pe1, [put_vrf(vrf_entry("fabric")), underlay_is("fabric")])
    works(tgen, "the domain back in fabric")
    edit_ok(pe1, "delete", vrf_xpath("spare"))
    works(tgen, "spare removed")


def test_linux_vrfs_exchanged(tgen):
    """fabric and the entry spare exchange their Linux VRFs in one commit, so
    both instances end and EVPN moves with fabric, and exchange them again."""
    pe1 = tgen.gears["pe1"]
    spare = {
        "name": "spare",
        "linux-vrf": "ul2",
        "type": "underlay",
        "frr-bgp:bgp": {"autonomous-system": 65001, "router-id": "10.0.0.9"},
    }

    def linux_vrf(name, vrf):
        entry = {"name": name, "linux-vrf": vrf}
        return ("merge", vrf_xpath(name), {"frr-vrf:vrf": [entry]})

    edits_ok(pe1, [put_vrf(spare)])
    drops = dropped(tgen)
    edits_ok(pe1, [linux_vrf("fabric", "ul2"), linux_vrf("spare", "ul")])
    assert instances(pe1) == ["RED", "default", "ul", "ul2"], "the instances of pe1"
    edits_ok(pe1, [linux_vrf("fabric", "ul"), linux_vrf("spare", "ul2")])
    expect(
        lambda: None if (dropped(tgen) or 0) > drops else dropped(tgen),
        "the session of fabric's first instance",
    )
    works(tgen, "the Linux VRFs exchanged again")
    edit_ok(pe1, "delete", vrf_xpath("spare"))
    works(tgen, "spare removed")


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
