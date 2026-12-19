#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of the families of a tenant share: the topology
tenant_af/, its instances at r1 and the readers of r1's BGP tables, zebra's
VRF tables and bgpd's state text.

r1 runs mgmtd, staticd and bgpd --model: the base instance (AS 65001,
r2 its neighbor), the tenants RED (AS 65010, VRF red, table 10) and BLUE
(AS 65020, VRF blue, table 20). staticd puts 10.254.254.1/32 into the
kernel table 2000 of the default VRF, the route of table-direct 2000. r2
runs bgpd --model (AS 65002) with r1's base instance as its only
neighbor: a route of a tenant must never reach it.

The tenants of the topology have no neighbors:
what their families promise shows in r1's BGP table of the VRF (show bgp
vrf NAME ... json), in zebra's table of the VRF (show ip route vrf NAME
json) and in what bgpd runs with (show bgp state-text).
"""

import os

from lib.mgmt_edit import config_loads_ok, edit_ok, vrf_xpath, edits_ok, typed_merge
from lib.topogen import Topogen

from tenant_lib import (
    BGP,
    backend,
    blocks,
    established,
    instance_is,
    vrf_entry,
    linked,
    make_vrf,
    tenant_path,
    wait_for,
)

CWD = os.path.dirname(os.path.realpath(__file__))
# the directory of the topology's files, for scalars_lib.same_tree()
TOPOLOGY = os.path.join(CWD, "tenant_af")
# the routers of the topology
NAMES = ("r1", "r2")

R1 = "192.0.2.1"
R2 = "192.0.2.2"

# the VRFs of the tenants: the kernel table and the address of the VRF's
# dummy interface (zebra's router-id of the VRF)
VRFS = {"red": (10, "10.0.1.1"), "blue": (20, "10.0.2.1")}

# the keys of blocks() of the instances
RED = "vrf red"
BLUE = "vrf blue"

# the route of the kernel table 2000 (r1's frr.conf), of table-direct 2000
DIRECT = "10.254.254.1/32"
DIRECT_TABLE = 2000

V4 = "address-family ipv4 unicast"
V4M = "address-family ipv4 multicast"
V6 = "address-family ipv6 unicast"
V6M = "address-family ipv6 multicast"

# r1's base instance with r2 as neighbor, tried every second
INSTANCE = {
    "autonomous-system": 65001,
    "router-id": "10.255.0.1",
    "ebgp-requires-policy": False,
    "network-requires-rib-route": False,
    "send-hard-reset-on-administrative-reset": False,
    "neighbor-defaults": {"timers": {"connect-retry": 1}},
    "neighbor": [{"address": R2, "remote-as": 65002}],
}

# the tenants: their service, VRF and AS; their networks are originated
# without a route in their VRF's RIB
TENANTS = {"RED": ("red", 65010), "BLUE": ("blue", 65020)}


def tenant_bgp(name):
    "The BGP of the tenant name as the modules make it."
    return {
        "autonomous-system": TENANTS[name][1],
        "network-requires-rib-route": False,
    }


def start(request, more_vrfs=None, more_daemons=()):
    """r1 with mgmtd, staticd, bgpd --model and more_daemons, the VRFs red
    and blue and those of more_vrfs (as VRFS) made before its daemons
    start; r2 with bgpd --model."""
    tgen = Topogen({"s1": NAMES}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for vrf, (table, address) in dict(VRFS, **(more_vrfs or {})).items():
        make_vrf(r1, vrf, table, address)
    r1.load_frr_config(
        os.path.join(TOPOLOGY, "r1", "frr.conf"),
        extra_daemons=[("bgpd", "--model"), "staticd", *more_daemons],
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(TOPOLOGY, "r2", "frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    return tgen


def up(tgen):
    """The base instance with its session to r2, and the tenants RED and
    BLUE, each linked to its VRF."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for router in (r1, r2):
        config_loads_ok(router)
    wait_for(backend(r1), "bgpd is no backend of mgmtd")
    edits_ok(r1, [typed_merge(r1, "default", {"frr-bgp:bgp": INSTANCE})])
    wait_for(established(r2, R1), "r2 never reached r1")
    for name, (vrf, asn) in TENANTS.items():
        edit_ok(r1, "merge", vrf_xpath(name), vrf_entry(name, vrf, tenant_bgp(name)))
        wait_for(
            instance_is(r1, vrf, linked(r1, vrf, **{"as": asn})),
            "%s does not run in %s" % (name, vrf),
        )


def commit_tenant(router, name, families):
    "A merge of families (the address-family container's data) into the BGP of name."
    edit_ok(
        router,
        "merge",
        vrf_xpath(name),
        vrf_entry(name, bgp={"address-family": families}),
    )


def remove_tenant(router, name, path):
    "The node address-family/ + path of the BGP of name removed (also an absent one)."
    edit_ok(router, "remove", "%s/address-family/%s" % (tenant_path(name), path))


# What a reader gives for a show that did not answer
NO_ANSWER = "no answer"


def vtysh_json(router, cmd):
    """The JSON answer of router to cmd, None where it answers none (a
    daemon away, a refusal, a warning object): TopoRouter.vtysh_json()."""
    return router.vtysh_json(cmd)


def afi_of(prefix):
    return "ipv6" if ":" in prefix else "ipv4"


def bgp_routes(router, vrf, afi="ipv4", among=None):
    """The routes of router's BGP table of IPv4 or IPv6 unicast of the
    VRF vrf (None: the base instance): per prefix the MED of each path,
    sorted (a path without one: 0). Only the prefixes of among where it
    is given. None where the show printed no table of that instance."""
    where = "vrf %s " % vrf if vrf else ""
    out = vtysh_json(router, "show bgp %s%s unicast json" % (where, afi))
    if out is None or "routes" not in out:
        return None
    return {
        prefix: sorted(path.get("metric", 0) for path in paths)
        for prefix, paths in out["routes"].items()
        if among is None or prefix in among
    }


def bgp_has(router, vrf, want, afi="ipv4"):
    """A check: of the prefixes of want (prefix: list of MEDs, None: no
    route), router's BGP table of vrf (bgp_routes()) has exactly that."""

    def check():
        got = bgp_routes(router, vrf, afi)
        if got is None:
            return "%s: no %s table of %s" % (router.name, afi, vrf or "the base")
        differ = {
            prefix: got.get(prefix)
            for prefix, meds in want.items()
            if got.get(prefix) != meds
        }
        if not differ:
            return None
        return "%s %s: %s where %s was due" % (
            vrf or "the base instance",
            afi,
            differ,
            {prefix: want[prefix] for prefix in differ},
        )

    return check


def zebra_route(router, vrf, prefix):
    """The selected BGP route of prefix in zebra's table of the VRF vrf
    (None: the default VRF), {} where it has none, None where zebra did
    not answer."""
    where = "vrf %s " % vrf if vrf else ""
    cmd = "show %s route %s%s json" % ("ipv6" if ":" in prefix else "ip", where, prefix)
    out = vtysh_json(router, cmd)
    if out is None:
        return None
    for route in out.get(prefix, []):
        if route.get("protocol") == "bgp" and route.get("selected"):
            return route
    return {}


def zebra_distance(router, vrf, prefix):
    """The distance of the BGP route of prefix in zebra's table of vrf,
    None: no route, NO_ANSWER: zebra did not answer."""
    route = zebra_route(router, vrf, prefix)
    if route is None:
        return NO_ANSWER
    return route.get("distance")


def zebra_has(router, vrf, want):
    """A check: in zebra's table of vrf each prefix of want has a BGP route
    of that distance (None: no BGP route)."""

    def check():
        got = {prefix: zebra_distance(router, vrf, prefix) for prefix in want}
        if got == want:
            return None
        return "zebra, VRF %s: %s where %s was due" % (vrf or "default", got, want)

    return check


def family_lines(router, key, header):
    """The lines of the family block header ("address-family ipv4
    unicast") of the instance key (blocks(): RED, BLUE, BASE) in what bgpd
    runs with, [] where bgpd prints no such block."""
    lines = blocks(router).get(key, [])
    block = []
    inside = False
    for line in lines:
        if line == header:
            inside = True
        elif line == "exit-address-family":
            inside = False
        elif inside:
            block.append(line)
    return block


def lines_are(router, key, header, start, want):
    """A check: of the lines of the family block header of key that begin
    with start, bgpd prints exactly want (a list)."""

    def check():
        got = [
            line for line in family_lines(router, key, header) if line.startswith(start)
        ]
        if got == want:
            return None
        return "%s, %s (%s): %s where %s was due" % (key, header, start, got, want)

    return check
