#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which VTEPs the hosts of an Ethernet segment are reached by. Two VTEPs announce
the segment, each with a host of its own there. One of them stops saying that
it routes for the tenant: its host has no second label any more, or its L3VNI is
down and its hosts have neither the tenant's route target nor a router MAC. Its
Ethernet A-D routes stay. What is sent to the other VTEP's host takes the other
VTEP alone, and both again when the first is back.

Routes and checks: irb_import_common.py.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import LEAF_LO, expect, set_setting
from irb_receive_common import (
    test_evpn_convergence,
    pytestmark,
    setup_module_l3vni as setup_module,
    teardown_module,
    INJ_IP,
    INJ_RD,
)
from irb_import_common import (
    L2VNI,
    VXLAN,
    check_tenant,
    communities,
    host_route,
    leaf2,
    new_hosts,
    offer,
    prefix_of,
    soon,
)

GROUPS = "multihoming/es-host-routes-use-nexthop-group"
FAR_ESI = "03:44:38:39:ff:ff:0b:00:00:0b"
OTHER = LEAF_LO["leaf1"]
OTHER_VTEP_RMAC = "02:aa:00:00:07:0b"
# the numbers of the other VTEP's route distinguishers
OTHER_ES, OTHER_EVI = 6, 1106


def segment(vtep, es_rd, evi_rd):
    "The Ethernet A-D routes of vtep for the segment and its EVI."
    route = {
        "type": 1,
        "esi": FAR_ESI,
        "rt": "65000:%d" % L2VNI,
        "nexthop": vtep,
    }
    return [
        dict(route, rd=INJ_RD % es_rd, etag=4294967295, vni=0),
        dict(route, rd=INJ_RD % evi_rd, etag=0, vni=L2VNI),
    ]


def one_label(host):
    return host_route(*host, label2=None, esi=FAR_ESI)


def without_l3vni(host):
    route = host_route(*host, label2=None, esi=FAR_ESI)
    return dict(route, ecom=communities((L2VNI,), (VXLAN,), None))


def kernel_vteps(ip):
    "The VTEPs the kernel sends to for the host ip of t10."
    family = "-6" if ":" in ip else "-4"
    run = leaf2().run
    routes = json.loads(run("ip %s -j route show vrf t10 %s" % (family, ip)) or "[]")
    vteps = set()
    for route in routes:
        if "nhid" in route:
            ids = [route["nhid"]]
            top = json.loads(run("ip -j nexthop show id %d" % ids[0]) or "[]")
            ids = [m["id"] for nh in top for m in nh.get("group", [])] or ids
            for one in ids:
                for nh in json.loads(run("ip -j nexthop show id %d" % one) or "[]"):
                    vteps.add(nh.get("gateway") or nh.get("via", {}).get("host"))
        for nh in [route] if "gateway" in route or "via" in route else []:
            vteps.add(nh.get("gateway") or nh["via"]["host"])
    return sorted(v.replace("::ffff:", "") for v in vteps if v)


def check_vteps(ip, vteps):
    have = kernel_vteps(ip)
    return (
        None if have == sorted(vteps) else "%s goes to %s, not %s" % (ip, have, vteps)
    )


def check_members(vteps):
    "bgpd's members of the segment's groups in t10."
    out = leaf2().vtysh_cmd("show bgp l2vpn evpn es-vrf %s json" % FAR_ESI, isjson=True)
    for entry in out if isinstance(out, list) else [out]:
        have = [sorted(entry.get(k, [])) for k in ("ipv4Vteps", "ipv6Vteps")]
        if have != [sorted(vteps)] * 2:
            return "the members are %s, not %s" % (have, vteps)
    return None if out else "no segment in a tenant"


@pytest.fixture
def groups():
    "groups(value) sets whether host routes use the group of their segment."

    # no host route of an earlier test goes through the change
    def bind(value):
        offer([], marker=False)
        set_setting(leaf2(), GROUPS, value, "domain")

    yield bind
    bind(None)


@pytest.mark.parametrize("lost", [one_label, without_l3vni])
@pytest.mark.parametrize("value", [None, "enable", "disable"])
def test_vtep_that_does_not_route_for_the_tenant(groups, value, lost):
    "The first VTEP's only host of the tenant goes and comes back."
    groups(value)
    first, second = new_hosts(), new_hosts()
    ead = segment(INJ_IP, 5, L2VNI) + segment(OTHER, OTHER_ES, OTHER_EVI)
    rest = ead + [
        dict(host_route(*host, rmac=OTHER_VTEP_RMAC, esi=FAR_ESI), nexthop=OTHER)
        for host in second
    ]
    both = rest + [host_route(*host, esi=FAR_ESI) for host in first]
    # without the groups a host is reached by the VTEP that sends it
    grouped = value != "disable"
    all_vteps = [INJ_IP, OTHER] if grouped else [OTHER]

    offer(both, marker=False)
    for _, ip in first + second:
        expect(check_tenant, prefix_of(ip), True)
    for _, ip in second:
        soon(check_vteps, ip, all_vteps)

    offer(rest + [lost(host) for host in first], marker=False)
    for _, ip in first:
        soon(check_tenant, prefix_of(ip), False)
    for _, ip in second:
        soon(check_vteps, ip, [OTHER])
    if grouped:
        soon(check_members, [OTHER])

    offer(both, marker=False)
    for _, ip in second:
        soon(check_vteps, ip, all_vteps)
    if grouped:
        soon(check_members, all_vteps)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
