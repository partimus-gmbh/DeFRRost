#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The type 5 routes of a tenant when what they hang on changes as a whole: the
tenant or its EVPN part ends in one commit and comes back, the RD changes,
another BGP instance becomes the EVPN instance.

The routers are those of sources_lib.py. In every case r1 has type 5 routes of
all three origins, for IPv4 and for IPv6: a route of c1 and c2 (the base), the
default route that the configuration originates, and the subnet of br200, which
zebra tells bgpd. The last two have no route in the tenant's BGP table.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.mgmt_edit import datastore, edit_ok, edits_ok, vrf_entry, vrf_xpath
from sources_lib import (
    BEST,
    FAMILIES,
    GATEWAY,
    IP_PREFIX,
    TENANT,
    daemons_run,
    merge,
    poll,
    record_is_right,
    route_key,
    routers,
    set_mode,
    set_rd,
    show,
    type5_prefixes,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SERVICES = "/frr-services:services"
SUBNETS = ("10.200.0.0/24", "2001:db8:200::/64")
DEFAULTS = ("0.0.0.0/0", "::/0")
RD = "10.0.0.1:%d"
# the VRFs of r1 that can be the underlay, and r2's address there
UNDERLAYS = {"default": "10.0.0.2", "UL": "10.0.9.2"}


@pytest.fixture(scope="module")
def tgen(request):
    yield from routers(request.module.__name__)


@pytest.fixture(autouse=True)
def daemons_and_record(request, tgen):
    "Every daemon runs before a case, the record of copies is right after it."
    daemons_run(tgen)
    yield
    record_is_right(tgen, request.node.name)


@pytest.fixture(params=[BEST, GATEWAY])
def mode(request, tgen):
    "The mode of both families for one case, with the routes of every origin."
    r1 = tgen.gears["r1"]
    for family in FAMILIES:
        set_mode(tgen, family, request.param)
        path = IP_PREFIX + "/" + family.name
        merge(r1, path, TENANT, {"originate-default-route": "enable"})
    evpn = {"vni": 200, "advertise-subnet-prefix-route": "enable"}
    vpls = {"name": "bd200", "vrf": TENANT, "domain": [{"name": "dc", "evpn": evpn}]}
    edit_ok(r1, "merge", SERVICES, {"frr-services:services": {"vpls": [vpls]}})
    exports(tgen, 1, request.param)
    return request.param


def due(name, number, mode):
    """The type 5 routes of the tenant under the RD of this number at r1 or r2.
    r1 sends one route of a prefix, whatever number it has."""
    routes = {route_key(prefix): 1 for prefix in SUBNETS + DEFAULTS}
    for family in FAMILIES:
        both = mode == GATEWAY and name == "r1"
        routes[route_key(family.base)] = 2 if both else 1
    return {RD % number: routes}


def exports(tgen, number, mode):
    "r1 and r2 have the type 5 routes of the tenant, under this RD and no other."
    for name in ("r1", "r2"):
        poll(
            lambda: type5_prefixes(tgen.gears[name]),
            due(name, number, mode),
            "%s: the type 5 routes by RD" % name,
        )


def exports_none(tgen, why):
    for name in ("r1", "r2"):
        poll(
            lambda: type5_prefixes(tgen.gears[name]),
            {},
            "%s: the type 5 routes by RD, %s" % (name, why),
        )


def test_tenant_ends(tgen, mode):
    """The tenant goes in one commit, its bridge domain and its BGP instance
    with it: no type 5 route stays. It comes back as it was."""
    r1 = tgen.gears["r1"]
    tenant = vrf_entry(r1, TENANT)
    path = SERVICES + "/vpls[name='bd200']"
    edits_ok(r1, [("delete", path, None), ("delete", vrf_xpath(TENANT), None)])
    try:
        exports_none(tgen, "without the tenant")
    finally:
        edit_ok(r1, "merge", vrf_xpath(TENANT), {"frr-vrf:vrf": [tenant]})


def test_evpn_of_the_tenant_ends(tgen, mode):
    """The EVPN part of the tenant goes in one commit with the bridge domain,
    its BGP instance and its neighbors stay: no type 5 route stays."""
    r1 = tgen.gears["r1"]
    tenant = vrf_entry(r1, TENANT)
    path = SERVICES + "/vpls[name='bd200']"
    l3vpn = vrf_xpath(TENANT, "/frr-services:l3vpn")
    edits_ok(r1, [("delete", path, None), ("delete", l3vpn, None)])
    try:
        exports_none(tgen, "without the EVPN part of the tenant")
    finally:
        edit_ok(r1, "merge", vrf_xpath(TENANT), {"frr-vrf:vrf": [tenant]})


def test_rd_changes_twice(tgen, mode):
    "Two changes of the RD, one right after the other, to a third RD and back."
    r1 = tgen.gears["r1"]
    try:
        for number in (2, 3):
            set_rd(r1, number)
        exports(tgen, 3, mode)
        for number in (2, 3):
            set_rd(r1, number)
        exports(tgen, 3, mode)
    finally:
        set_rd(r1, 1)
    exports(tgen, 1, mode)


def vrf_underlay(router):
    "The VRF that the EVPN domain of router runs over."
    services = datastore(router, "running", SERVICES)["frr-services:services"]
    return services["domain"][0]["underlay-vrf"]


def underlay(router, old, new):
    """The EVPN domain of router runs over the VRF new, in one commit: the
    instance of new becomes the EVPN instance, its session to r2 carries EVPN and
    the one of old does not."""

    def family(vrf):
        return vrf_xpath(
            vrf,
            "/frr-bgp:bgp/neighbor[address='%s']/address-family/l2vpn-evpn"
            % UNDERLAYS[vrf],
        )

    domain = {"name": "dc", "underlay-vrf": new}
    evpn = {"l2vpn-evpn": {"admin-state": "enable"}}
    peer = {"address": UNDERLAYS[new], "address-family": evpn}
    entry = {"name": new, "frr-bgp:bgp": {"neighbor": [peer]}}
    edits_ok(
        router,
        [
            ("delete", family(old), None),
            ("merge", SERVICES, {"frr-services:services": {"domain": [domain]}}),
            ("merge", vrf_xpath(new), {"frr-vrf:vrf": [entry]}),
        ],
    )


def table_sizes(router):
    "The number of routes in the EVPN table of each VRF of UNDERLAYS."
    sizes = {}
    for vrf in UNDERLAYS:
        found = show(router, "show bgp vrf %s l2vpn evpn statistics" % vrf)
        sizes[vrf] = found["l2VpnEvpn"][0]["totalAdvertisements"]
    return sizes


def test_evpn_instance_moves(tgen, mode):
    """Another BGP instance becomes the EVPN instance, and the first one again:
    the type 5 routes are in its table alone, and at r2 once."""
    r1 = tgen.gears["r1"]
    size = table_sizes(r1)["default"]
    try:
        for old, new in (("default", "UL"), ("UL", "default")):
            underlay(r1, old, new)
            exports(tgen, 1, mode)
            poll(
                lambda: table_sizes(r1),
                {old: 0, new: size},
                "r1: the number of routes in the EVPN tables, %s has the role" % new,
            )
    finally:
        # back also where the first move failed
        if vrf_underlay(r1) == "UL":
            underlay(r1, "UL", "default")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
