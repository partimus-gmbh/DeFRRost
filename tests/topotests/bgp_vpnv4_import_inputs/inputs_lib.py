#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
r"""
The topology of this suite and the questions its modules ask.

        pe2 (AS 65002)   pe3 (AS 65002)   exa (exabgp, AS 65001)
              \                |                /
               +---- 192.168.0.0/24, IPv4 VPN -+
                               |
                              pe1 (AS 65001)
             red   exp-peer   exp-lp   exp-inst      t-* and own have no link
               \       |         |       /
                +---- ce1 (AS 65101) ---+

Everything is about pe1. pe2 and pe3 export with the route target 65002:10,
red with 65001:9, and every instance t-* imports both (frr.conf of pe1).
ce1 sends 10.9.0.0/24 to each of its four instances. pe2 exports an IPv6
route too, t-plain and t-peer import it.
"""

import json
import os

from lib import topotest
from lib.common_config import shutdown_bringup_interface_in_kernel
from lib.mgmt_edit import edit_ok, vrf_xpath

CWD = os.path.dirname(os.path.realpath(__file__))

SOURCES = ["red", "exp-peer", "exp-lp", "exp-inst", "own"]
TARGETS = ["t-plain", "t-other", "t-peer", "t-lp", "t-rpki", "t-inst"]
# the route distinguisher of pe2 and pe3
REMOTE = "65002:10"
LEAK = "/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking"
PORT = 15432


def build_topo(tgen):
    "The topology above."
    for name in ("pe1", "pe2", "pe3", "ce1"):
        tgen.add_router(name)
    exa = tgen.add_exabgp_peer(
        "exa", ip="192.168.0.4/24", defaultRoute="via 192.168.0.1"
    )
    core = tgen.add_switch("s1")
    for name in ("pe1", "pe2", "pe3"):
        core.add_link(tgen.gears[name])
    core.add_link(exa)
    for number in range(2, 6):
        link = tgen.add_switch("s%d" % number)
        link.add_link(tgen.gears["pe1"])
        link.add_link(tgen.gears["ce1"])


def add_vrf(router, name, table):
    "The device of a VRF, up."
    router.cmd_raises("ip link add %s type vrf table %d" % (name, table))
    shutdown_bringup_interface_in_kernel(router.tgen, router.name, name, True)


def start(tgen):
    "Start the routers with their trees, then exa."
    tgen.start_topology()
    pe1 = tgen.gears["pe1"]
    for table, name in enumerate(SOURCES + TARGETS, 1001):
        add_vrf(pe1, name, table)
    for number, name in enumerate(SOURCES[:4], 1):
        pe1.cmd_raises("ip link set pe1-eth%d master %s" % (number, name))
    add_vrf(tgen.gears["pe2"], "cust", 1001)
    add_vrf(tgen.gears["pe3"], "cust", 1001)
    for name in ("pe1", "pe2", "pe3", "ce1"):
        options = "--model -M rpki" if name == "pe1" else "--model"
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", options)]
        )
    tgen.start_router()
    exa = os.path.join(CWD, "exa")
    tgen.gears["exa"].start(exa, os.path.join(exa, "exabgp.env"))


def wait_for(check, what, count=20):
    """Run check once a second until it answers None, at most count times.
    Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def show(router, cmd):
    "The JSON answer to cmd."
    return json.loads(router.vtysh_cmd(cmd))


def vrf_paths(router, vrf, prefix):
    "The paths of prefix in the unicast table of vrf."
    family = "ipv6" if ":" in prefix else "ipv4"
    cmd = "show bgp vrf %s %s unicast %s json" % (vrf, family, prefix)
    return show(router, cmd).get("paths", [])


def vpn_paths(router, rd, prefix):
    "The paths of prefix below rd in the VPN table."
    table = show(router, "show bgp ipv4 vpn rd %s %s json" % (rd, prefix))
    return table.get(rd, table).get("paths", [])


def imported(router, vrf, prefix, **values):
    """None when vrf has one valid path of prefix with these values, else
    what it has."""
    paths = vrf_paths(router, vrf, prefix)
    if len(paths) != 1 or not paths[0].get("valid"):
        return "%s in %s: %s" % (prefix, vrf, paths or "no path")
    return topotest.json_cmp(paths[0], values)


def absent(router, vrf, prefix):
    "None when vrf has no path of prefix, valid or not, else its paths."
    return vrf_paths(router, vrf, prefix) or None


def leak(router, vrf, leaf, value):
    "Set one leaf of the VPN leaking of vrf."
    edit_ok(
        router, "merge", vrf_xpath(vrf, LEAK), {"frr-bgp:vpn-leaking": {leaf: value}}
    )


def leak_again(router, vrf, leaf):
    """Turn a direction of the leaking of vrf off and on, two commits: all
    its routes are decided from nothing."""
    leak(router, vrf, leaf, False)
    leak(router, vrf, leaf, True)


def network(router, vrf, prefix, present=True):
    "Originate prefix in vrf, or stop it."
    path = vrf_xpath(
        vrf,
        "/frr-bgp:bgp/address-family/ipv4-unicast/network[prefix='%s']" % prefix,
    )
    if present:
        edit_ok(router, "merge", path, {"frr-bgp:network": [{"prefix": prefix}]})
    else:
        edit_ok(router, "delete", path)


def converged(tgen):
    "pe1 has the routes of every neighbor, and t-plain and red import them."
    pe1 = tgen.gears["pe1"]

    def check():
        for vrf in ("t-plain", "t-other", "red"):
            for prefix in ("10.2.0.0/24", "10.3.0.0/24", "10.6.0.0/24"):
                missing = imported(pe1, vrf, prefix)
                if missing:
                    return missing
            if len(vrf_paths(pe1, vrf, "10.1.0.0/24")) != 2:
                return "10.1.0.0/24 in %s has not two paths" % vrf
        return imported(pe1, "t-plain", "10.9.0.0/24")

    wait_for(check, "pe1 has not the routes of its neighbors", 60)
