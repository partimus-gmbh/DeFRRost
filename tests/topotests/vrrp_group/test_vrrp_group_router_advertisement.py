#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The router advertisements of the groups of /vrrp: a host gets its default route and the
prefix of its link from the router that is the master, and keeps the route when the other
one takes over. Without the container router-advertisement, or with its admin-state
disable, nobody sends any. The advertisements of the interface itself are another
router's: a host has both.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.keepalived import vrrp_mac
from lib.mgmt_edit import config, edit_ok
from lib.topogen import get_topogen

from vrrp_group_common import (
    LINKS,
    ROUTERS,
    device,
    expect,
    macvlans,
    plain_ip,
    start,
)

pytestmark = [pytest.mark.vrrpd]

ROOT = "/frr-vrrp:vrrp"
PRIORITY = {"r1": 200, "r2": 100}


def setup_module(mod):
    start(mod)
    host = get_topogen().gears["h1"]
    for link in LINKS:
        dev = device(host, link)
        for knob in ("accept_ra=2", "accept_ra_defrtr=1", "autoconf=1"):
            host.cmd_raises("sysctl -w net.ipv6.conf.%s.%s" % (dev, knob))


def teardown_module(mod):
    get_topogen().stop_topology()


def router(link):
    "The link-local address of the link's group."
    return "fe80::%d" % LINKS[link].number


def group(node, link, advertises, **more):
    "advertises: the container router-advertisement, None: there is none."
    spec = LINKS[link]
    ip, length = spec.vip4.split("/")
    entry = {
        "interface": device(node, link),
        "group-id": spec.number,
        "priority": PRIORITY[node.name],
        "ipv4": {"address": [{"ip": ip, "prefix-length": int(length)}]},
        "ipv6": {"link-local": router(link)},
    }
    if not spec.own4:
        entry["ipv4"]["advertisement-family"] = "ipv6"
    if spec.vip6:
        entry["ipv6"]["address"] = [{"ip": plain_ip(spec.vip6)}]
    if advertises is not None:
        entry["ipv6"]["router-advertisement"] = advertises
    entry.update(more)
    return entry


def configure(advertises, names=ROUTERS, **more):
    for name in names:
        node = get_topogen().gears[name]
        groups = [group(node, link, advertises, **more) for link in LINKS]
        edit_ok(node, "replace", ROOT, {"frr-vrrp:vrrp": {"group": groups}})


def _not_serving(name, link):
    "The node has no open device for the IPv6 addresses of the group."
    node, spec = get_topogen().gears[name], LINKS[link]
    for is_ in macvlans(node).values():
        if (is_["parent"], is_["mac"]) == (
            device(node, link),
            vrrp_mac(spec.number, 6),
        ):
            return None if is_["up"] else "%s holds it on %s" % (name, link)
    return "%s has no device on %s" % (name, link)


def _is_held(name, link):
    return None if _not_serving(name, link) else "%s serves on %s" % (name, link)


def routers_of(link):
    "The routers that the host has a default route through on the link."
    host = get_topogen().gears["h1"]
    dev = device(host, link)
    found = set()
    for route in json.loads(host.cmd_raises("ip -j -6 route show default dev " + dev)):
        for hop in route.get("nexthops", [route]):
            if hop.get("gateway"):
                found.add(hop["gateway"])
    return found


def _are_not(link, routers):
    found = routers_of(link)
    return None if found == set(routers) else "%s: %s" % (link, sorted(found))


def forget(link):
    "The host has no router on the link any more, and asks for one."
    host = get_topogen().gears["h1"]
    dev = device(host, link)
    host.cmd("ip -6 route flush default dev %s" % dev)
    host.cmd_raises("ip link set %s down" % dev)
    host.cmd_raises("ip link set %s up" % dev)


def stays_without(links=LINKS):
    "Nobody answers the host for as long as it asks (RFC 4861: three times 4 s)."
    for link in links:
        forget(link)
    _, found = topotest.run_and_expect(
        lambda: any(routers_of(link) for link in links), True, count=20, wait=1
    )
    assert not found, {link: routers_of(link) for link in links}


def _no_prefix(link):
    "The host has made no address of the prefix of the link."
    host, own6 = get_topogen().gears["h1"], LINKS[link].own6
    out = host.cmd_raises(
        "ip -j -6 addr show dev %s dynamic scope global" % device(host, link)
    )
    addrs = [
        a.get("local", "") for e in json.loads(out) for a in e.get("addr_info", [])
    ]
    if own6 is None:
        return addrs or None
    if any(a.startswith(own6[:-1]) for a in addrs):
        return None
    return "%s: %s" % (link, addrs)


def _not_behind(link, mac):
    "The host does not know the router of the link with this MAC."
    host = get_topogen().gears["h1"]
    dev = device(host, link)
    host.cmd("ping -6 -c 1 -W 1 %s%%%s" % (router(link), dev))
    out = host.cmd_raises("ip -j neigh show %s dev %s" % (router(link), dev))
    found = [e.get("lladdr") for e in json.loads(out)]
    return None if found == [mac] else "%s: %s" % (link, found)


def test_unset_from_the_start():
    configure(None)
    for link in LINKS:
        expect(_not_serving, "r1", link)
    stays_without()


def test_master_advertises():
    "With the container alone: admin-state is enable unless it says something else."
    configure({})
    for link in LINKS:
        expect(_not_serving, "r1", link)
        expect(_are_not, link, [router(link)])


@pytest.mark.parametrize("link", LINKS)
def test_host_learns_the_prefix(link):
    expect(_no_prefix, link)


@pytest.mark.parametrize("link", LINKS)
def test_router_has_the_virtual_mac(link):
    expect(_not_behind, link, vrrp_mac(LINKS[link].number, 6))


def test_failover():
    """The host keeps its default route when the master goes: nobody tells it that the
    router stops. One that has forgotten it hears of it from the new master."""
    configure({}, ["r1"], **{"admin-state": "disable"})
    for link in LINKS:
        expect(_not_serving, "r2", link)
        assert routers_of(link) == {router(link)}, link
    for link in LINKS:
        forget(link)
    for link in LINKS:
        expect(_are_not, link, [router(link)])
        expect(_not_behind, link, vrrp_mac(LINKS[link].number, 6))


def test_way_back():
    configure({}, ["r1"])
    for link in LINKS:
        expect(_not_serving, "r1", link)
        expect(_is_held, "r2", link)
        assert routers_of(link) == {router(link)}, link
    for link in LINKS:
        forget(link)
    for link in LINKS:
        expect(_are_not, link, [router(link)])


def test_beside_the_interface_itself():
    "The interface has router advertisements of its own: the host has two routers."
    r1 = get_topogen().gears["r1"]
    dev = device(r1, "plain")
    out = json.loads(r1.cmd_raises("ip -j -6 addr show dev %s scope link" % dev))
    addrs = [a for entry in out for a in entry.get("addr_info", [])]
    own = [a["local"] for a in addrs if "local" in a][0]
    lines = "configure terminal\ninterface %s\n" % dev
    config(r1, lines + "no ipv6 nd suppress-ra\nipv6 nd ra-interval 3\n")
    expect(_are_not, "plain", [router("plain"), own])
    # and says so itself when it stops: that router is gone
    config(r1, lines + "ipv6 nd suppress-ra\nno ipv6 nd ra-interval\n")
    expect(_are_not, "plain", [router("plain")])


def test_admin_state_disable():
    configure({"admin-state": "disable"})
    for link in LINKS:
        expect(_not_serving, "r1", link)
    stays_without()


def test_admin_state_enable():
    configure({"admin-state": "enable"})
    for link in LINKS:
        expect(_are_not, link, [router(link)])


def test_zebra_killed():
    tgen = get_topogen()
    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "r1", ["zebra"])
    for link in LINKS:
        expect(_not_serving, "r1", link, count=60)
        expect(_is_held, "r2", link, count=60)
        forget(link)
    for link in LINKS:
        expect(_are_not, link, [router(link)])


def test_taken_away():
    "The groups go on without it, and no host hears of a router any more."
    configure(None)
    for link in LINKS:
        expect(_not_serving, "r1", link)
    stays_without()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
