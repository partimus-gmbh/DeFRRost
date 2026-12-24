#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The multihoming settings of the domain that act on a peer's Ethernet
segment at a model bgpd (r1: zebra, mgmtd, bgpd --model), seen at r1 in
bgpd, zebra and the kernel:

- es-host-routes-use-nexthop-group on, off and unset: the host route of
  h2 in VRF RED goes through the segment's next hop group of bgpd, or
  through a next hop of its own; each change live with the route present,
  then bgpd started cold with the setting off;
- ead-evi-receive on, off and unset with a peer that sends no EAD per EVI
  route: r2 is a VTEP of the segment at r1 (zebra's segment, the MAC of
  h2 in the kernel, the host route) only with the setting off;
- ead-evi-receive with es-host-routes-use-nexthop-group off: the host
  route goes through r2 whether r2 is an active VTEP or not, the MAC
  only when it is.
- the MAC/IP routes RED receives stripped (rt2-irb-model receive), with
  es-host-routes-use-nexthop-group on and off: no host route of h2, h2's
  MAC stays behind the segment, also after r2 left the segment and came
  back, which activates the segment in RED again.
- a summary-only aggregate in RED whose one contributor is h2's host
  route, with RED exporting to the VPN: r1's VPN table has the aggregate
  and not the host route after es-host-routes-use-nexthop-group and a MED
  of r2 changed the attributes of the host route; when h2 leaves, the
  aggregate goes, in RED and in the VPN table, and the host route is in
  neither.

h2's MAC is in r2's bridge before r2's zebra makes hostbond1 a segment:
the first test sees it in r2's zebra as a MAC of the port alone, then
makes the segment. zebra must flush the MAC from the bridge (a bridge
without VLAN filtering), so that the kernel learns it again and zebra has
it on the segment.

After each edit of a setting, the next hop group bgpd had before the edit
is in zebra and the kernel only if it is bgpd's group now and in use.

r1 and r2 have the VRF RED with the L3VNI 4001 (vxlan4001 in br4001) and
the bridge br100 in RED (vxlan100, VNI 100; r1 10.10.100.1/24, r2
10.10.100.2/24). r2 is a VTEP with a model bgpd; h2 (10.10.100.12) sits
behind r2's hostbond1 in br100, the Ethernet segment ESI. r1 and r2
declare the tenant RED with its IP-VRF (L3VNI 4001) and the bridge domain
bd100.

The tests run in order. The first builds the tenant and the host; each
later one needs them and sets the multihoming settings of r1 and the EAD
per EVI sending of r2 it starts from itself (start_from()), whatever the
one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.evpn import (
    evpn_bgp_macip_esis,
    evpn_kernel_nexthop_group,
    evpn_kernel_nexthop_ids,
    evpn_verify_mh_mac,
    evpn_vxlan_dynamic_nh_fdb_reject,
)
from lib.mgmt_edit import (
    config,
    datastore,
    edit_ok,
    edits_ok,
    vrf_xpath,
)
from lib.topogen import Topogen
from lib.topolog import logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, ipvrf_tenant, join, merge_base, with_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
DOMAIN = ROOT + "/domain[name='dc']"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
# the segment of r2's hostbond1: type 3, es-sys-mac and es-id of r2's frr.conf
ESI = "03:44:38:39:ff:ff:02:00:00:01"
H2 = "10.10.100.12"
R2_GW = "10.10.100.2"
# an aggregate in RED whose one contributor is h2's host route
AGGREGATE = "10.10.100.8/29"
# RED's export to the VPN, with a network outside AGGREGATE that it always has
RED_VPN_RD = "65000:21"
ANCHOR = "10.10.210.0/24"

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}


def services(multihoming=None):
    """The domain dc with the leaves multihoming of its multihoming
    container, the tenant RED with its IP-VRF and bd100."""
    domain = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    if multihoming:
        domain["evpn"] = {"multihoming": multihoming}
    bd100 = {"name": "bd100", "domain": [{"name": "dc", "evpn": {"vni": 100}}]}
    red = ipvrf_tenant("RED", 4001, vpls=[bd100])
    return join({MODULE: {"domain": [domain]}}, red)


def multihoming(router, leaves):
    "The domain's multihoming container of router gets leaves (merged)."
    edit_ok(
        router,
        "merge",
        ROOT,
        {MODULE: {"domain": [{"name": "dc", "evpn": {"multihoming": leaves}}]}},
    )


def multihoming_unset(r1):
    edit_ok(r1, "remove", DOMAIN + "/evpn/multihoming")


def find_key(data, key):
    "The value of the first key (with or without a module prefix) in data."
    if isinstance(data, dict):
        for name, value in data.items():
            if name.split(":")[-1] == key:
                return value
        data = list(data.values())
    if isinstance(data, list):
        for value in data:
            found = find_key(value, key)
            if found is not None:
                return found
    return None


def multihoming_running(router):
    "The leaves of the domain's multihoming container in router's running."
    try:
        out = datastore(router, "running", DOMAIN + "/evpn/multihoming")
    except ValueError:
        return {}
    found = find_key(out, "multihoming")
    return found if isinstance(found, dict) else {}


def start_from(tgen, leaves, evi_tx):
    """A test's starting point, whatever the one before left: r1's
    multihoming container holds exactly leaves, r2 sends its EAD per EVI
    routes (evi_tx) or not."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    now = multihoming_running(r1)
    for leaf in now:
        if leaf not in leaves:
            edit_ok(r1, "remove", DOMAIN + "/evpn/multihoming/" + leaf)
    changed = {k: v for k, v in leaves.items() if now.get(k) != v}
    if changed:
        multihoming(r1, changed)
    r2_ead_evi_send(r2, evi_tx)


def r2_ead_evi_send(r2, on):
    "r2 sends its EAD per EVI routes (on), or not."
    if on:
        if "ead-evi-send" in multihoming_running(r2):
            edit_ok(r2, "remove", DOMAIN + "/evpn/multihoming/ead-evi-send")
        return
    multihoming(r2, {"ead-evi-send": "disable"})


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


def add_vni(router, vni, vrf, address=None):
    "VXLAN device vxlan<vni> in the bridge br<vni> of vrf, address on the bridge."
    router.cmd_raises("ip link add br%d type bridge" % vni)
    router.cmd_raises("ip link set br%d master %s" % (vni, vrf))
    router.cmd_raises(
        "ip link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
        % (vni, vni, LO[router.name])
    )
    router.cmd_raises("ip link set vxlan%d master br%d addrgenmode none" % (vni, vni))
    if address:
        router.cmd_raises("ip addr add %s dev br%d" % (address, vni))
    router.cmd_raises("ip link set br%d up" % vni)
    router.cmd_raises("ip link set vxlan%d up" % vni)


def build_topo(tgen):
    "r1 and r2 on s1, h2 behind r2-eth1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h2", "%s/24" % H2, "via %s" % R2_GW)
    switch = tgen.add_switch("s-h2")
    switch.add_link(tgen.gears["r2"])
    switch.add_link(tgen.gears["h2"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for router, address in ((r1, "10.10.100.1/24"), (r2, R2_GW + "/24")):
        add_vrf(router, "RED", 10)
        add_vni(router, 4001, "RED")
        add_vni(router, 100, "RED", address)
    # h2's MAC stays in r2's bridge for the whole module: 3600 s
    r2.cmd_raises("ip link set br100 type bridge ageing_time 360000")
    r2.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r2.cmd_raises("ip link set r2-eth1 down")
    r2.cmd_raises("ip link set r2-eth1 master hostbond1")
    r2.cmd_raises("ip link set hostbond1 master br100")
    r2.cmd_raises("ip link set hostbond1 up")
    r2.cmd_raises("ip link set r2-eth1 up")
    r1.load_frr_config(
        os.path.join(CWD, "mh_remote_es/r1/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    r2.load_frr_config(
        os.path.join(CWD, "mh_remote_es/r2/frr.conf"),
        extra_daemons=[("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# what the routers show
#


def check_session(tgen):
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def established_count(tgen):
    "How often r2's session to r1 was established."
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    return out.get("192.168.1.1", {}).get("connectionsEstablished")


def backend(r1, present=True):
    "A check: bgpd is a backend of mgmtd, or not."

    def check():
        out = r1.vtysh_cmd("show mgmt backend-adapter all")
        return None if ("bgpd" in out) == present else "bgpd backend: %s" % out

    return check


def h2_mac(tgen):
    return tgen.gears["h2"].run("cat /sys/class/net/h2-eth0/address").strip()


def flat(paths):
    "A list of paths, nested lists flattened."
    got = []
    for path in paths or []:
        if isinstance(path, list):
            got += flat(path)
        elif isinstance(path, dict):
            got.append(path)
    return got


def bgp_host_path(r1):
    "bgpd's selected path of h2's host route in VRF RED, None if none."
    out = r1.vtysh_cmd("show bgp vrf RED ipv4 unicast %s/32 json" % H2, isjson=True)
    paths = flat(out.get("paths"))
    for path in paths:
        if path.get("bestpath", {}).get("overall"):
            return path
    return None


def path_nexthops(path):
    return [n.get("ip") for n in path.get("nexthops", []) if isinstance(n, dict)]


def bgp_es_vrf(r1):
    """bgpd's segment in VRF RED (show bgp l2vpn evpn es-vrf): (active,
    the id of its IPv4 next hop group), (False, None) if none, None where
    bgpd did not answer with its list of segments (a failed read is no
    segment). The "vrf" key holds the instance's name_pretty, "VRF RED"."""
    out = r1.vtysh_cmd("show bgp l2vpn evpn es-vrf %s json" % ESI, isjson=True)
    if not isinstance(out, list):
        return None
    for entry in out:
        if entry.get("vrf") == "VRF RED" and entry.get("esi") == ESI:
            return "active" in entry.get("flags", []), entry.get("ipv4NHG")
    return False, None


def group_before_edit(r1):
    """bgpd's next hop group of the segment in RED, read before an edit for
    former_group_gone(); fails where bgpd does not answer with the segment
    and its group: the check after the edit compares with a group read."""
    read = {}

    def check():
        es = bgp_es_vrf(r1)
        if es is None or not es[1]:
            return "bgpd's segment in RED: %s" % (es,)
        read["nhg"] = es[1]
        return None

    expect(check, "no group of the segment before the edit")
    return read["nhg"]


# What a reader below returns where its show or command gave nothing to read:
# a failed read is no absence.
NO_ANSWER = object()


def zebra_host_route(r1):
    """zebra's selected route of h2 in VRF RED, None if none, NO_ANSWER
    where zebra did not answer with JSON."""
    out = r1.vtysh_json("show ip route vrf RED %s/32 json" % H2)
    entries = out.get("%s/32" % H2, []) if out is not None else None
    if not isinstance(entries, list):
        return NO_ANSWER
    for entry in entries:
        if entry.get("selected"):
            return entry
    return None


def zebra_nhg(r1, nhg):
    """zebra's next hop group nhg (show nexthop-group rib), None if none,
    NO_ANSWER where zebra did not answer with JSON."""
    out = r1.vtysh_json("show nexthop-group rib %d json" % nhg)
    if out is None:
        return NO_ANSWER
    entry = out.get(str(nhg))
    if entry is None and len(out) == 1:
        entry = next(iter(out.values()))
    return entry if isinstance(entry, dict) else None


def kernel_host_route(r1):
    """The kernel's route of h2 in VRF RED (ip -j route show vrf), None if
    none, NO_ANSWER where the command printed no JSON list."""
    out = r1.run("ip -j route show vrf RED")
    try:
        routes = json.loads(out)
    except ValueError:
        return NO_ANSWER
    if not isinstance(routes, list):
        return NO_ANSWER
    for route in routes:
        if route.get("dst") in (H2, H2 + "/32"):
            return route
    return None


def kernel_has_nhg(r1, nhid):
    """Whether the kernel has the nexthop object nhid, NO_ANSWER where it
    did not list its nexthop objects."""
    ids = evpn_kernel_nexthop_ids(r1)
    return NO_ANSWER if ids is None else str(nhid) in ids


def kernel_gateways(r1, route):
    """The gateways the kernel reaches route by: through its nexthop object
    (nhid) and that object's members, else the route's own gateway."""
    nhid = route.get("nhid")
    if not nhid:
        return [route.get("gateway")]
    group = evpn_kernel_nexthop_group(r1, nhid)
    if not group:
        return []
    if group["members"]:
        return list(group["member_vteps"].values())
    return [group["entry"].get("gateway")]


def former_group_gone(r1, before, now):
    """None when bgpd's group before an edit (before, group_before_edit()),
    unless it is bgpd's group now, is in neither zebra nor the kernel, else
    where it is."""
    if before == now:
        return None
    group = zebra_nhg(r1, before)
    if group is NO_ANSWER:
        return "zebra did not answer for the group %s" % before
    if group is not None:
        return "bgpd's group %s from before the edit in zebra: %s" % (before, group)
    present = kernel_has_nhg(r1, before)
    if present is NO_ANSWER:
        return "the kernel did not list its nexthop objects"
    if present:
        return "bgpd's group %s from before the edit in the kernel: %s" % (
            before,
            evpn_kernel_nexthop_group(r1, before),
        )
    return None


def host_route_through_group(tgen, use, es_active=True, before=None):
    """A check: h2's host route at r1 through the segment's next hop group
    of bgpd (use), or through a next hop of its own (not use). r2 is an
    active VTEP of the segment, or not (es_active): the group is active in
    RED only with one, and only in use. bgpd's group before the edit
    (before) is gone unless it is the group now (former_group_gone()).

    bgpd: the selected path names r2 as next hop and marks the group in
    use and active, or neither. zebra: the route's next hop group is
    bgpd's group, whose next hop is r2, or another one, and bgpd's group
    is in zebra only in use. The kernel: the route's nexthop object is
    bgpd's group, or another one; r2 is the gateway either way; bgpd's
    group exists in the kernel only in use."""
    r1 = tgen.gears["r1"]

    def check():
        es = bgp_es_vrf(r1)
        if es is None:
            return "bgpd did not answer with its segments"
        active, nhg = es
        if active != (es_active and use) or not nhg:
            return "the segment in RED at bgpd: active %s, group %s" % (active, nhg)
        path = bgp_host_path(r1)
        if not path:
            return "bgpd has no selected path of h2"
        if LO["r2"] not in path_nexthops(path):
            return "bgpd's path of h2 via %s" % path_nexthops(path)
        flags = (path.get("l3nhg"), path.get("l3nhgActive"))
        if flags != (use, use):
            return "bgpd's path of h2: l3nhg, l3nhgActive %s" % (flags,)

        route = zebra_host_route(r1)
        if route is NO_ANSWER:
            return "zebra did not answer for h2's route"
        if not route or not route.get("installed"):
            return "zebra's route of h2: %s" % route
        hops = [n.get("ip") for n in route.get("nexthops", [])]
        if LO["r2"] not in hops:
            return "zebra's route of h2 via %s" % hops
        if (route.get("nexthopGroupId") == nhg) != use:
            return "zebra's route of h2 uses group %s, bgpd's is %s" % (
                route.get("nexthopGroupId"),
                nhg,
            )
        group = zebra_nhg(r1, nhg)
        if group is NO_ANSWER:
            return "zebra did not answer for the group %s" % nhg
        if (group is not None) != use:
            return "bgpd's group %s in zebra: %s" % (nhg, group)
        if use:
            hops = [n.get("ip") for n in group.get("nexthops", [])]
            if group.get("type") != "bgp" or LO["r2"] not in hops:
                return "bgpd's group %s in zebra: %s" % (nhg, group)

        kernel = kernel_host_route(r1)
        if kernel is NO_ANSWER:
            return "the kernel did not list the routes of RED"
        if not kernel:
            return "the kernel has no route of h2 in RED"
        if (kernel.get("nhid") == nhg) != use:
            return "the kernel's route of h2: %s, bgpd's group %s" % (kernel, nhg)
        gateways = kernel_gateways(r1, kernel)
        if LO["r2"] not in gateways:
            return "the kernel reaches h2 via %s: %s" % (gateways, kernel)
        present = kernel_has_nhg(r1, nhg)
        if present is NO_ANSWER:
            return "the kernel did not list its nexthop objects"
        if present != use:
            return "bgpd's group %s in the kernel, in use %s" % (nhg, use)
        if before is None:
            return None
        return former_group_gone(r1, before, nhg)

    return check


def no_host_route(tgen, before=None):
    """A check: bgpd selects h2's host route through the segment's group,
    which is not active, so neither zebra nor the kernel has the route, nor
    the group, nor bgpd's group before the edit (before)."""
    r1 = tgen.gears["r1"]

    def check():
        es = bgp_es_vrf(r1)
        if es is None:
            return "bgpd did not answer with its segments"
        _, nhg = es
        for group in {nhg, before} - {None}:
            entry = zebra_nhg(r1, group)
            if entry is NO_ANSWER:
                return "zebra did not answer for the group %s" % group
            if entry is not None:
                return "bgpd's group %s in zebra: %s" % (group, entry)
            present = kernel_has_nhg(r1, group)
            if present is NO_ANSWER:
                return "the kernel did not list its nexthop objects"
            if present:
                return "bgpd's group %s in the kernel" % group
        path = bgp_host_path(r1)
        if not path:
            return "bgpd has no selected path of h2"
        flags = (path.get("l3nhg"), path.get("l3nhgActive"))
        if flags != (True, False):
            return "bgpd's path of h2: l3nhg, l3nhgActive %s" % (flags,)
        route = zebra_host_route(r1)
        if route is NO_ANSWER:
            return "zebra did not answer for h2's route"
        if route:
            return "zebra has a route of h2: %s" % route
        kernel = kernel_host_route(r1)
        if kernel is NO_ANSWER:
            return "the kernel did not list the routes of RED"
        if kernel:
            return "the kernel has a route of h2: %s" % kernel
        return None

    return check


def host_known(tgen):
    """None when h2 is known from r2's segment up to r1's VRF RED, else the
    first step on the way that does not hold: r2's zebra has h2's MAC as
    local on the segment, r1's bgpd has r2's EAD routes of the segment in
    VNI 100 and h2's MAC/IP route with the segment's ESI, and a selected
    path of h2 in RED."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    mac = h2_mac(tgen)
    if evpn_verify_mh_mac(r2, 100, mac, "local", ESI, "hostbond1"):
        out = r2.vtysh_cmd("show evpn mac vni 100 mac %s json" % mac)
        return "r2's zebra has h2's MAC not as local on the segment: %s" % out
    if not es_evi_flags(r1):
        return "r1's bgpd has no EAD route of r2 of the segment in VNI 100"
    esis = evpn_bgp_macip_esis(r1, mac)
    if not esis or ESI not in esis:
        return "r1's bgpd has h2's MAC/IP route with the ESIs %s" % esis
    if not bgp_host_path(r1):
        return "r1's bgpd has no selected path of h2 in RED"
    return None


#
# the tests
#


def test_base_tenant_and_host(tgen):
    """The base instance, the domain and RED with bd100; h2 talks to r2
    while hostbond1 is no segment: r2's zebra has h2's MAC on the port
    alone. r2 makes hostbond1 the segment: zebra flushes the MAC from the
    bridge, the kernel learns it again, and r2 has it on the segment; r1
    has h2's host route through the segment's group (unset: on)."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    expect(backend(r1), "bgpd is no backend")
    merge_base(r1, BASE)
    edits_ok(r1, with_base(services(), BASE))
    expect(lambda: check_session(tgen), "no session", count=90)

    mac = h2_mac(tgen)

    def port_owned():
        # r2 learns h2's MAC from the ping, on hostbond1 without a segment
        tgen.gears["h2"].run("ping -c 1 -W 1 %s" % R2_GW)
        return evpn_verify_mh_mac(r2, 100, mac, "local", "", "hostbond1")

    expect(port_owned, "h2's MAC at r2 on hostbond1 without a segment")
    config(
        r2,
        "configure terminal\ninterface hostbond1\n"
        "evpn mh es-id 1\nevpn mh es-sys-mac 44:38:39:ff:ff:02\n",
    )

    def learnt():
        # r2 learns h2's MAC and address from the ping
        tgen.gears["h2"].run("ping -c 1 -W 1 %s" % R2_GW)
        return host_known(tgen)

    expect(learnt, "h2's host route at r1", count=90)
    expect(host_route_through_group(tgen, True), "unset", count=90)


def test_es_host_routes_use_nexthop_group(tgen):
    """es-host-routes-use-nexthop-group disable: the host route moves off
    the segment's group (bgpd deletes the group in zebra); enable: back
    onto it; unset: on it. Each live with the route present, the session
    not reset."""
    r1 = tgen.gears["r1"]
    leaf = "es-host-routes-use-nexthop-group"
    start_from(tgen, {}, True)
    expect(host_route_through_group(tgen, True), "%s unset at the start" % leaf)
    count = established_count(tgen)
    assert count, "r2 has no count of established sessions"
    for value, use in (("disable", False), ("enable", True), (None, True)):
        before = group_before_edit(r1)
        if value:
            multihoming(r1, {leaf: value})
        else:
            multihoming_unset(r1)
        expect(
            host_route_through_group(tgen, use, before=before), "%s %s" % (leaf, value)
        )
    assert established_count(tgen) == count, "r2's session was reset"
    assert check_session(tgen) is None, check_session(tgen)


def test_es_host_routes_cold_start(tgen):
    """es-host-routes-use-nexthop-group disable, then bgpd stopped and
    started: it takes the setting from mgmtd before or with the routes, the
    host route is off the group as live. Unset: on it again."""
    r1 = tgen.gears["r1"]
    start_from(tgen, {"es-host-routes-use-nexthop-group": "disable"}, True)
    expect(host_route_through_group(tgen, False), "disable before the restart")
    r1.net.killRouterDaemons(["bgpd"])
    expect(backend(r1, False), "bgpd did not stop")
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert not error, "starting bgpd: %s" % error
    expect(backend(r1), "bgpd did not come back", count=90)
    expect(lambda: check_session(tgen), "no session after the restart", count=90)
    expect(
        host_route_through_group(tgen, False), "disable after the restart", count=120
    )
    multihoming_unset(r1)
    expect(host_route_through_group(tgen, True), "unset after the restart")


def es_evi_flags(r1):
    "The flags of r2's VTEP in bgpd's segment of VNI 100 (es-evi), None if none."
    out = r1.vtysh_cmd("show bgp l2vpn evpn es-evi vni 100 json", isjson=True)
    for entry in out if isinstance(out, list) else []:
        if entry.get("esi") != ESI:
            continue
        for vtep in entry.get("vteps", []):
            if vtep.get("vtep_ip") == LO["r2"]:
                return sorted(vtep.get("flags", []))
    return None


def bgp_es_vtep_active(r1):
    "Whether bgpd's segment lists r2 as an active VTEP."
    out = r1.vtysh_cmd("show bgp l2vpn evpn es %s json" % ESI, isjson=True)
    for vtep in out.get("vteps", []) if isinstance(out, dict) else []:
        if vtep.get("vtep_ip") == LO["r2"]:
            return "active" in vtep.get("flags", [])
    return False


def zebra_es(r1):
    "zebra's segment (show evpn es <esi> json), {} if none."
    out = r1.vtysh_cmd("show evpn es %s json" % ESI, isjson=True)
    return out if isinstance(out, dict) else {}


def kernel_fdb(r1, mac):
    "The kernel's FDB entries of mac on vxlan100."
    out = r1.run("bridge -j fdb show dev vxlan100")
    try:
        entries = json.loads(out or "[]")
    except ValueError:
        return []
    return [e for e in entries if e.get("mac", "").lower() == mac.lower()]


def r2_is_vtep(tgen, active, evi_sent, check_fdb, use=True, before=None):
    """A check: r1 has r2's EAD per ES route of the segment in VNI 100, and
    its EAD per EVI route as evi_sent says; r2 is an active VTEP of the
    segment at r1, or not (active): in bgpd's segment, in zebra's segment
    and its next hop group, the kernel's FDB entry of h2's MAC through that
    group (check_fdb) or none. zebra has h2's MAC behind the segment either
    way. h2's host route: with the segment's group in use (use), through
    the group when r2 is active, else none; without it, through r2 as a
    next hop of its own whether r2 is active or not. bgpd's group before
    the edit (before) is gone unless it is the group now and in use."""
    r1 = tgen.gears["r1"]
    mac = h2_mac(tgen)
    want_flags = ["ead-per-es", "ead-per-evi"] if evi_sent else ["ead-per-es"]
    if use and not active:
        host_route = no_host_route(tgen, before)
    else:
        host_route = host_route_through_group(tgen, use, active, before)

    def check():
        flags = es_evi_flags(r1)
        if flags != want_flags:
            return "r2's VTEP in the segment of VNI 100 at bgpd: %s" % flags
        if bgp_es_vtep_active(r1) != active:
            return "r2 an active VTEP of bgpd's segment: %s" % (not active)
        es = zebra_es(r1)
        vteps = [v.get("vtep") for v in es.get("vteps", [])]
        group_active = "nexthopGroupActive" in es.get("flags", [])
        if (LO["r2"] in vteps) != active or group_active != active:
            return "zebra's segment: %s" % es
        entry = r1.vtysh_cmd("show evpn mac vni 100 mac %s json" % mac, isjson=True)
        info = next((v for k, v in entry.items() if k.lower() == mac.lower()), {})
        if info.get("type") != "remote" or info.get("remoteEs") != ESI:
            return "zebra's MAC of h2: %s" % entry
        if check_fdb:
            fdb = kernel_fdb(r1, mac)
            if active:
                nhg = es.get("nexthopGroup")
                if not any(e.get("nhid") == nhg for e in fdb) or any(
                    "dst" in e for e in fdb
                ):
                    return "the kernel's FDB of h2 not through %s: %s" % (nhg, fdb)
            elif any("nhid" in e or "dst" in e for e in fdb):
                return "the kernel forwards to h2: %s" % fdb
        return host_route()

    return check


def test_ead_evi_receive(tgen):
    """r2 sends no EAD per EVI route (ead-evi-send disable). ead-evi-receive
    unset (enable): r2 is no active VTEP of its segment at r1; disable: it
    is, with h2's MAC and host route through the segment's groups; enable:
    it is not; unset: not. Each live, the session not reset."""
    r1 = tgen.gears["r1"]
    leaf = "ead-evi-receive"
    reject = evpn_vxlan_dynamic_nh_fdb_reject(r1)
    if reject:
        logger.info("not checking the kernel's FDB entry of h2: %s", reject)
    start_from(tgen, {}, False)
    expect(r2_is_vtep(tgen, False, False, not reject), "%s unset" % leaf, count=90)
    count = established_count(tgen)
    assert count, "r2 has no count of established sessions"
    for value, active in (("disable", True), ("enable", False), (None, False)):
        before = group_before_edit(r1)
        if value:
            multihoming(r1, {leaf: value})
        else:
            multihoming_unset(r1)
        expect(
            r2_is_vtep(tgen, active, False, not reject, before=before),
            "%s %s" % (leaf, value),
        )
    assert established_count(tgen) == count, "r2's session was reset"


def test_ead_evi_receive_without_nexthop_group(tgen):
    """r2 sends no EAD per EVI route. es-host-routes-use-nexthop-group
    disable: the host route goes in through r2 as a next hop of its own
    although r2 is no active VTEP of the segment (the group is the only
    place the receive setting reaches a host route), h2's MAC stays out of
    the kernel. Then ead-evi-receive disable: r2 active, the MAC through
    the segment's group, the route unchanged; enable: inactive again;
    unset: inactive. Each live, the session not reset. Both unset and r2
    sending its EAD per EVI route again: active, the route through the
    group."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    reject = evpn_vxlan_dynamic_nh_fdb_reject(r1)
    start_from(tgen, {"es-host-routes-use-nexthop-group": "disable"}, False)
    count = established_count(tgen)
    assert count, "r2 has no count of established sessions"
    expect(
        r2_is_vtep(tgen, False, False, not reject, use=False),
        "use-nexthop-group disable, ead-evi-receive unset",
    )
    for value, active in (("disable", True), ("enable", False)):
        multihoming(r1, {"ead-evi-receive": value})
        expect(
            r2_is_vtep(tgen, active, False, not reject, use=False),
            "use-nexthop-group disable, ead-evi-receive %s" % value,
        )
    edit_ok(r1, "remove", DOMAIN + "/evpn/multihoming/ead-evi-receive")
    expect(
        r2_is_vtep(tgen, False, False, not reject, use=False),
        "use-nexthop-group disable, ead-evi-receive unset again",
    )
    assert established_count(tgen) == count, "r2's session was reset"

    multihoming_unset(r1)
    r2_ead_evi_send(r2, True)
    expect(r2_is_vtep(tgen, True, True, not reject), "the EAD per EVI route back")


def red_receive(r1, value):
    "rt2-irb-model receive of RED in dc, None removes it."
    if value is None:
        edit_ok(
            r1,
            "remove",
            "/frr-vrf:vrf[name='RED']/frr-services:l3vpn/domain[name='dc']"
            "/evpn/rt2-irb-model/receive",
        )
        return
    evpn = {"rt2-irb-model": {"receive": value}}
    red = {
        "name": "RED",
        "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": evpn}]},
    }
    edit_ok(r1, "merge", "/frr-vrf:vrf[name='RED']", {"frr-vrf:vrf": [red]})


def host_stripped(tgen, active):
    """A check: r1 has no host route of h2 in RED, in bgpd, zebra and the
    kernel, while bgpd has h2's MAC/IP route and zebra h2's MAC behind the
    segment. r2 is an active VTEP of the segment at zebra, or not (active)."""
    r1 = tgen.gears["r1"]
    mac = h2_mac(tgen)

    def check():
        path = bgp_host_path(r1)
        if path:
            return "bgpd has h2 in RED: %s" % path
        route = zebra_host_route(r1)
        if route is not None:
            return "zebra's route of h2: %s" % route
        kernel = kernel_host_route(r1)
        if kernel is not None:
            return "the kernel's route of h2: %s" % kernel
        esis = evpn_bgp_macip_esis(r1, mac)
        if not esis or ESI not in esis:
            return "bgpd has h2's MAC/IP route with the ESIs %s" % esis
        vteps = [v.get("vtep") for v in zebra_es(r1).get("vteps", [])]
        if (LO["r2"] in vteps) != active:
            return "zebra's segment has the VTEPs %s" % vteps
        entry = r1.vtysh_cmd("show evpn mac vni 100 mac %s json" % mac, isjson=True)
        info = next((v for k, v in entry.items() if k.lower() == mac.lower()), {})
        if info.get("type") != "remote" or info.get("remoteEs") != ESI:
            return "zebra's MAC of h2: %s" % entry
        return None

    return check


@pytest.mark.parametrize("use", (True, False), ids=("group", "own-nexthop"))
def test_strip_symmetric(tgen, use):
    """RED strips the MAC/IP routes it receives, with
    es-host-routes-use-nexthop-group on (group) and off (own-nexthop): the
    host route of h2 goes, h2 stays behind the segment. r2 leaves the
    segment (no EAD per EVI route) and returns: no host route comes with
    it. Unset, the host route is back as before."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    start_from(
        tgen, {} if use else {"es-host-routes-use-nexthop-group": "disable"}, True
    )
    expect(host_route_through_group(tgen, use), "at the start", count=90)
    red_receive(r1, "strip-symmetric")
    expect(host_stripped(tgen, True), "strip-symmetric")
    r2_ead_evi_send(r2, False)
    expect(host_stripped(tgen, False), "strip-symmetric, r2 left the segment")
    r2_ead_evi_send(r2, True)
    expect(host_stripped(tgen, True), "strip-symmetric, r2 back in the segment")
    red_receive(r1, None)
    expect(host_route_through_group(tgen, use), "receive unset", count=90)


def red_routes(r1):
    """The routes of bgpd's table of VRF RED, None where the show fails or
    answers for another VRF."""
    out = r1.vtysh_cmd("show bgp vrf RED ipv4 unicast json", isjson=True)
    if not isinstance(out, dict) or out.get("vrfName") != "RED":
        return None
    return out.get("routes") if isinstance(out.get("routes"), dict) else None


def red_has(r1, prefix, present):
    "A check: bgpd's table of VRF RED has prefix, or not (present)."

    def check():
        routes = red_routes(r1)
        if routes is None:
            return "no table of VRF RED at bgpd"
        if (prefix in routes) != present:
            return "%s in RED: %s" % (prefix, routes.get(prefix))
        return None

    return check


def red_vpn_routes(r1):
    """The routes under RED's export RD in r1's VPN table, None where the
    show fails or has no ANCHOR there (an answer without RED's export is no
    answer)."""
    out = r1.vtysh_cmd("show bgp ipv4 vpn json", isjson=True)
    routes = out.get("routes") if isinstance(out, dict) else None
    table = routes.get("routeDistinguishers") if isinstance(routes, dict) else None
    rd = table.get(RED_VPN_RD) if isinstance(table, dict) else None
    if not isinstance(rd, dict) or ANCHOR not in rd:
        return None
    return rd


def red_vpn_has(r1, present, absent):
    "A check: RED's export in r1's VPN table has each prefix of present, none of absent."

    def check():
        routes = red_vpn_routes(r1)
        if routes is None:
            return "no export of RED in r1's VPN table"
        missing = [prefix for prefix in present if prefix not in routes]
        extra = [prefix for prefix in absent if prefix in routes]
        if missing or extra:
            return "RED's export lacks %s, has %s" % (missing, extra)
        return None

    return check


def host_metric(r1, metric):
    "A check: bgpd's selected path of h2 in RED has the MED metric."

    def check():
        path = bgp_host_path(r1)
        if not path:
            return "bgpd has no selected path of h2"
        if path.get("metric") != metric:
            return "bgpd's path of h2 has the MED %s" % path.get("metric")
        return None

    return check


def r2_med(r2, on):
    "r2 sends its EVPN routes to r1 with the MED 50 (on), or without."
    leaf = (
        BGP + "/neighbor[address='192.168.1.1']/address-family/l2vpn-evpn"
        "/export-route-map"
    )
    if on:
        med = {
            "sequence": 10,
            "action": "permit",
            "set-action": [
                {"action": "frr-route-map:set-metric", "rmap-set-action": {"value": 50}}
            ],
        }
        maps = {"route-map": [{"name": "MED50", "entry": [med]}]}
        edit_ok(r2, "merge", "/frr-route-map:lib", {"frr-route-map:lib": maps})
        evpn = {"l2vpn-evpn": {"export-route-map": "MED50"}}
        neighbor = {"address": "192.168.1.1", "address-family": evpn}
        edit_ok(r2, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [neighbor]}})
    else:
        edits_ok(
            r2,
            [
                ("remove", leaf, None),
                ("delete", "/frr-route-map:lib/route-map[name='MED50']", None),
            ],
        )


def red_bgp():
    """RED's BGP: the summary-only aggregate AGGREGATE, the network ANCHOR
    and the export to the VPN under RED_VPN_RD."""
    return {
        "network-requires-rib-route": False,
        "address-family": {
            "ipv4-unicast": {
                "aggregate": [{"prefix": AGGREGATE, "summary-only": True}],
                "network": [{"prefix": ANCHOR}],
                "vpn-leaking": {
                    "export-to-vpn": True,
                    "export-route-distinguisher": {
                        "as2": {"administrator": 65000, "assigned-number": 21}
                    },
                    "export-route-target": {
                        "as2": [{"global-admin": 65000, "local-admin": 121}]
                    },
                    "export-label": 121,
                },
            }
        },
    }


def test_aggregate_after_the_host_route_changed(tgen):
    """RED aggregates AGGREGATE summary-only, whose one contributor is h2's
    host route, and exports to the VPN. es-host-routes-use-nexthop-group
    disable, then a MED that r2 sends, change the attributes of the
    imported host route: r1's VPN table has the aggregate and not the host
    route after each. h2's address then leaves r2: the aggregate goes with
    its last contributor, in RED and in the VPN table, and the host route
    is in neither."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    host = H2 + "/32"
    start_from(tgen, {}, True)

    def learnt():
        tgen.gears["h2"].run("ping -c 1 -W 1 %s" % R2_GW)
        return host_known(tgen)

    expect(learnt, "h2's host route at r1", count=90)
    expect(host_route_through_group(tgen, True), "unset")
    edit_ok(
        r1,
        "merge",
        vrf_xpath("RED"),
        {"frr-vrf:vrf": [{"name": "RED", "frr-bgp:bgp": red_bgp()}]},
    )
    expect(red_has(r1, AGGREGATE, True), "the aggregate of h2's host route")
    expect(red_has(r1, host, True), "h2's host route under the aggregate")
    expect(red_vpn_has(r1, [AGGREGATE], [host]), "RED's export with the aggregate")

    multihoming(r1, {"es-host-routes-use-nexthop-group": "disable"})
    expect(host_route_through_group(tgen, False), "the host route changed")
    expect(red_has(r1, AGGREGATE, True), "the aggregate after the change")
    expect(red_vpn_has(r1, [AGGREGATE], [host]), "RED's export after the change")

    r2_med(r2, True)
    expect(host_metric(r1, 50), "h2's host route with r2's MED")
    expect(red_has(r1, AGGREGATE, True), "the aggregate after r2's MED")
    expect(red_vpn_has(r1, [AGGREGATE], [host]), "RED's export after r2's MED")

    r2.cmd_raises("ip neigh del %s dev br100" % H2)
    expect(red_has(r1, host, False), "h2's host route stays")
    expect(red_has(r1, AGGREGATE, False), "the aggregate without a contributor")
    expect(red_vpn_has(r1, [], [AGGREGATE, host]), "RED's export without a contributor")

    r2_med(r2, False)
    edit_ok(r1, "remove", "/frr-vrf:vrf[name='RED']/frr-bgp:bgp")
    multihoming_unset(r1)


def test_memory_leaks(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
