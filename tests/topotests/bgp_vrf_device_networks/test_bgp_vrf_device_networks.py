#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A tenant whose VRF has no device has no route of its own: no network, no
aggregate, nothing redistributed, whichever came first, the configuration or the
device's end. When the device comes it has all that its configuration asks for.

r1 has the tenants RED and BLUE and exports both to the VPN of its default
instance. r2 is a neighbor in RED and, on another link, a VPN neighbor of the
default instance: it sees what RED announces both ways. BLUE has its device all
the while: what r2 knows of BLUE tells that r1 is done with a commit.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

RED_RD, BLUE_RD = "65001:1", "65001:2"
# a network with a route of the RIB, one without, the aggregate, the static route
CONNECTED, NETWORK, AGGREGATE, STATIC = (
    "10.1.0.0/24",
    "10.21.0.0/16",
    "10.0.0.0/8",
    "10.23.0.0/16",
)
OWN = {CONNECTED, NETWORK, AGGREGATE, STATIC}
OWN_V6 = "2001:db8:21::/48"
OF_DEFAULT, OF_BLUE, OF_R2 = "10.32.0.0/16", "10.31.0.0/16", "10.92.0.0/16"
# what the commits without the device add to RED and to BLUE
ADDED, ADDED_BLUE = "10.24.0.0/16", "10.33.0.0/16"


def vrf_device(node, vrf, table):
    node.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    node.cmd_raises("ip link set %s up" % vrf)


def red_device(r1, table):
    vrf_device(r1, "RED", table)
    r1.cmd_raises("ip link set r1-eth0 master RED")


@pytest.fixture(scope="module")
def routers(request):
    "r1 and r2, started without a device of RED."

    def topology(tgen):
        for link in ("s1", "s2"):
            switch = tgen.add_switch(link)
            for name in ("r1", "r2"):
                if name not in tgen.gears:
                    tgen.add_router(name)
                switch.add_link(tgen.gears[name])

    tgen = Topogen(topology, request.module.__name__)
    tgen.start_topology()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    vrf_device(r1, "BLUE", 20)
    r1.load_frr_config(extra_daemons=[("bgpd", "--model"), "staticd"])
    r2.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield r1, r2
    tgen.stop_topology()


def valid(routes):
    "The prefixes of a JSON table with a valid path."
    return {
        prefix
        for prefix, paths in routes.items()
        if any(path.get("valid") for path in paths)
    }


def table(node, vrf, family="ipv4"):
    out = node.vtysh_cmd("show bgp vrf %s %s unicast json" % (vrf, family), isjson=True)
    return valid(out.get("routes", {}))


def vpn(node, rd):
    out = node.vtysh_cmd("show bgp ipv4 vpn json", isjson=True)
    rds = out.get("routes", {}).get("routeDistinguishers", {})
    return set(rds.get(rd, {}))


def seen(routers):
    "What RED has and what r2 knows of it, of BLUE and of vrf default."
    r1, r2 = routers
    return {
        "RED": table(r1, "RED"),
        "RED IPv6": table(r1, "RED", "ipv6"),
        "RED at r2": table(r2, "default") - {OF_R2, OF_DEFAULT},
        "RED in the VPN": vpn(r2, RED_RD),
        "BLUE in the VPN": vpn(r2, BLUE_RD),
        "vrf default": table(r1, "default") - {OF_R2},
    }


def expect(routers, own, blue, device):
    "RED has the routes own of its own, and no route at all without its device."
    wanted = {
        "RED": own | ({OF_R2} if device else set()),
        "RED IPv6": {OWN_V6} if NETWORK in own else set(),
        "RED at r2": own,
        "RED in the VPN": own,
        "BLUE in the VPN": blue,
        "vrf default": {OF_DEFAULT},
    }

    def differences():
        now = seen(routers)
        return {
            what: (sorted(now[what]), sorted(wanted[what]))
            for what in wanted
            if now[what] != wanted[what]
        } or None

    _, result = topotest.run_and_expect(differences, None, count=60, wait=1)
    assert result is None, "(what is there, what should be): %s" % result


def merge(vrf, content):
    return ("merge", vrf_xpath(vrf, "/frr-bgp:bgp"), {"frr-bgp:bgp": content})


def unicast(vrf, content):
    return merge(vrf, {"address-family": {"ipv4-unicast": content}})


def rib_check(r1, on):
    edit_ok(r1, *merge("RED", {"network-requires-rib-route": on}))


def test_a_start_without_the_device(routers):
    expect(routers, set(), {OF_BLUE}, device=False)


def test_the_device_comes(routers):
    red_device(routers[0], 10)
    expect(routers, OWN, {OF_BLUE}, device=True)


def test_the_device_goes(routers):
    routers[0].cmd_raises("ip link del RED")
    expect(routers, set(), {OF_BLUE}, device=False)


def test_a_commit_without_the_device(routers):
    "A network more, and the aggregate made anew in two commits."
    r1, _ = routers
    path = "/frr-bgp:bgp/address-family/ipv4-unicast/aggregate[prefix='%s']"
    edit_ok(r1, "delete", vrf_xpath("RED", path % AGGREGATE))
    red = {"network": [{"prefix": ADDED}], "aggregate": [{"prefix": AGGREGATE}]}
    blue = {"network": [{"prefix": ADDED_BLUE}]}
    edits_ok(r1, [unicast("RED", red), unicast("BLUE", blue)])
    expect(routers, set(), {OF_BLUE, ADDED_BLUE}, device=False)


def test_the_device_is_back(routers):
    "The new device has another number."
    red_device(routers[0], 11)
    expect(routers, OWN | {ADDED}, {OF_BLUE, ADDED_BLUE}, device=True)


def test_networks_that_wait_for_the_rib(routers):
    "The check is turned on without the device, and off with it."
    r1, _ = routers
    r1.cmd_raises("ip link del RED")
    expect(routers, set(), {OF_BLUE, ADDED_BLUE}, device=False)
    rib_check(r1, True)
    expect(routers, set(), {OF_BLUE, ADDED_BLUE}, device=False)

    red_device(r1, 12)
    expect(routers, {CONNECTED, AGGREGATE, STATIC}, {OF_BLUE, ADDED_BLUE}, device=True)

    rib_check(r1, False)
    expect(routers, OWN | {ADDED}, {OF_BLUE, ADDED_BLUE}, device=True)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
