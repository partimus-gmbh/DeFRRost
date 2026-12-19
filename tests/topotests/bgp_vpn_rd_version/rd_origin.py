#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
r1's VPN routes and its peers on a model bgpd.

r1 exports each VPN route from a vrf entry of its own per route distinguisher
(origin1 for 65000:1 with label 100, origin2 for 65000:2 with label 101):
the prefix is a network of that vrf entry's IPv4 unicast.
"""

from lib.mgmt_edit import (
    edit_ok,
    vrf_xpath,
)

BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
ORIGINS = {"65000:1": "origin1", "65000:2": "origin2"}


def make_origin_vrfs(router):
    """The Linux VRFs of r1's origin vrf entries, each with a dummy interface that
    has an address, so that zebra gives the VRF a router-id. Made before the
    daemons start."""
    for number, name in enumerate(sorted(ORIGINS.values()), 1):
        router.cmd_raises("ip link add %s type vrf table %d" % (name, 900 + number))
        router.cmd_raises("ip link set %s up" % name)
        router.cmd_raises("ip link add %s-if type dummy" % name)
        router.cmd_raises("ip link set %s-if master %s" % (name, name))
        router.cmd_raises("ip addr add 10.254.0.%d/32 dev %s-if" % (number, name))
        router.cmd_raises("ip link set %s-if up" % name)


def vrf_entry(name, bgp):
    "The merge data of the BGP of the vrf entry name."
    return {"frr-vrf:vrf": [{"name": name, "frr-bgp:bgp": bgp}]}


def vpn_network(router, prefix, rd, present):
    "router sends (present) or withdraws the VPN route of prefix under rd."
    name = ORIGINS[rd]
    if present:
        tree = {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}}
        edit_ok(router, "merge", vrf_xpath(name), vrf_entry(name, tree))
    else:
        edit_ok(
            router,
            "remove",
            vrf_xpath(name, "/frr-bgp:bgp/address-family/ipv4-unicast")
            + "/network[prefix='%s']" % prefix,
        )


def neighbor_up(router, address, up):
    "The session of router to address is enabled (up) or shut down."
    if up:
        edit_ok(
            router, "remove", "%s/neighbor[address='%s']/admin-state" % (BGP, address)
        )
    else:
        tree = {"neighbor": [{"address": address, "admin-state": "disable"}]}
        edit_ok(router, "merge", vrf_xpath("default"), vrf_entry("default", tree))


def advertised_prefix_limit(router, address, limit):
    "router sends address at most limit IPv4 VPN prefixes."
    af = {"ipv4-vpn": {"advertised-prefix-limit": limit}}
    tree = {"neighbor": [{"address": address, "address-family": af}]}
    edit_ok(router, "merge", vrf_xpath("default"), vrf_entry("default", tree))
