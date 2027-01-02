#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A group of /vrrp on each link of two routers: FRR makes the devices, one router serves,
the other one takes over, and nothing is left when the groups go. The interface that
goes and comes, the one that changes its VRF, and a zebra that is killed.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.keepalived import vrrp_mac
from lib.mgmt_edit import edit_ok
from lib.topogen import get_topogen

from vrrp_group_common import (
    LINKS,
    ROUTERS,
    device,
    expect,
    is_not_behind,
    macvlans,
    plain_ip,
    start,
    _addresses,
)

pytestmark = [pytest.mark.vrrpd]

ROOT = "/frr-vrrp:vrrp"
CASES = [
    (link, fam) for link in LINKS for fam in (4, 6) if fam == 4 or LINKS[link].vip6
]
PRIORITY = {"r1": 200, "r2": 100}


def setup_module(mod):
    start(mod)


def teardown_module(mod):
    get_topogen().stop_topology()


def group(node, link, **more):
    spec = LINKS[link]
    ip, length = spec.vip4.split("/")
    entry = {
        "interface": device(node, link),
        "group-id": spec.number,
        "priority": PRIORITY[node.name],
        "ipv4": {"address": [{"ip": ip}]},
    }
    if not spec.own4:
        entry["ipv4"] = {
            "address": [{"ip": ip, "prefix-length": int(length)}],
            "advertisement-family": "ipv6",
        }
    if spec.vip6:
        entry["ipv6"] = {
            "link-local": "fe80::%d" % spec.number,
            "address": [{"ip": plain_ip(spec.vip6)}],
        }
    entry.update(more)
    return entry


def configure(node, groups):
    tree = {"frr-vrrp:vrrp": {"group": groups}}
    edit_ok(node, "replace", ROOT, tree)


def state(node, link):
    out = node.vtysh_cmd("show mgmt get-data %s json" % ROOT, isjson=True)
    for entry in out.get("frr-vrrp:vrrp", {}).get("group", []):
        if (entry["interface"], entry["group-id"]) == (
            device(node, link),
            LINKS[link].number,
        ):
            return entry
    return {}


def is_not(node, link, role, dev):
    for family in ["ipv4"] + (["ipv6"] if LINKS[link].vip6 else []):
        got = state(node, link).get(family, {})
        if got.get("state") != role or got.get("device", {}).get("state") != dev:
            return "%s %s %s: %s, expected %s and %s" % (
                node.name,
                link,
                family,
                got,
                role,
                dev,
            )
    return None


def all_behind(link):
    host, spec = get_topogen().gears["h1"], LINKS[link]
    for fam, vip in ((4, spec.vip4), (6, spec.vip6)):
        if vip:
            mac = vrrp_mac(spec.number, fam)
            expect(is_not_behind, host, link, plain_ip(vip), mac)


def test_groups_begin():
    for name in ROUTERS:
        node = get_topogen().gears[name]
        configure(node, [group(node, link) for link in LINKS])


@pytest.mark.parametrize("link,fam", CASES, ids=["%s-ipv%d" % c for c in CASES])
def test_host_finds_the_gateway(link, fam):
    host, spec = get_topogen().gears["h1"], LINKS[link]
    address = plain_ip(spec.vip4 if fam == 4 else spec.vip6)
    expect(is_not_behind, host, link, address, vrrp_mac(spec.number, fam))


@pytest.mark.parametrize("link", LINKS)
def test_state(link):
    r1, r2 = (get_topogen().gears[name] for name in ROUTERS)
    expect(is_not, r1, link, "master", "serving")
    expect(is_not, r2, link, "backup", "held")


def _no_protocol_state(node, link, priority):
    "zebra knows the device, vrrpd the election: one entry has both."
    for family in ["ipv4"] + (["ipv6"] if LINKS[link].vip6 else []):
        got = state(node, link).get(family, {})
        counters = got.get("counters", {})
        master = node.name == "r1"
        which = "sent" if master else "received"
        if (
            got.get("effective-priority") != priority
            or got.get("master-advertisement-interval") != 100
            or got.get("skew-time") != (256 - priority) * 100 // 256
            or (master and not got.get("source-address"))
            or not int(counters.get("advertisements-" + which, 0))
            or "virtual-mac" not in got
        ):
            return "%s %s %s: %s" % (node.name, link, family, got)
    return None


@pytest.mark.parametrize("link", LINKS)
def test_state_of_the_protocol(link):
    for name in ROUTERS:
        node = get_topogen().gears[name]
        expect(_no_protocol_state, node, link, PRIORITY[name])


@pytest.mark.parametrize("link", LINKS)
def test_show_vrrp(link):
    "vrrpd's own show names the group, and no gateway of a bridge domain."
    node = get_topogen().gears["r1"]
    interface, number = device(node, link), LINKS[link].number
    out = node.vtysh_cmd("show vrrp interface %s json" % interface, isjson=True)
    found = [e for e in out if e["vrid"] == number]
    assert [e.get("group") for e in found] == [{"interface": interface, "id": number}]
    assert "servicesSet" not in found[0]


@pytest.mark.parametrize("link", LINKS)
def test_devices(link):
    "zebra made them: named by it, in the interface's VRF, open on the master alone."
    for name in ROUTERS:
        node = get_topogen().gears[name]
        devs = {
            dev: is_
            for dev, is_ in macvlans(node).items()
            if is_["parent"] == device(node, link)
        }
        assert len(devs) == 2, (name, devs)
        for dev, is_ in devs.items():
            assert dev.startswith("frr-v"), (name, dev)
            assert is_["vrf"] == LINKS[link].vrf, (name, dev, is_)
            assert is_["up"] == (name == "r1"), (name, dev, is_)


def test_failover():
    r1, r2 = (get_topogen().gears[name] for name in ROUTERS)
    configure(r1, [group(r1, link, **{"admin-state": "disable"}) for link in LINKS])
    for link in LINKS:
        expect(is_not, r2, link, "master", "serving")
        all_behind(link)
        assert state(r1, link)["ipv4"]["state-detail"] == "admin-state disable"
    configure(r1, [group(r1, link) for link in LINKS])
    for link in LINKS:
        expect(is_not, r1, link, "master", "serving")
        all_behind(link)


def test_interface_goes_and_comes():
    r1, r2 = (get_topogen().gears[name] for name in ROUTERS)
    r1.cmd_raises("ip link del vlan200")
    expect(is_not, r1, "vlan200", "initialize", "waiting")
    assert "no interface vlan200" in state(r1, "vlan200")["ipv4"]["state-detail"]
    expect(is_not, r2, "vlan200", "master", "serving")
    r1.cmd_raises("ip link add link br0 name vlan200 type vlan id 200")
    _addresses(r1, "vlan200")
    expect(is_not, r1, "vlan200", "master", "serving")
    all_behind("vlan200")


def _not_in(node, link, vrf):
    devs = [d for d in macvlans(node).values() if d["parent"] == device(node, link)]
    if len(devs) == 2 and all(d["vrf"] == vrf for d in devs):
        return None
    return devs


def test_interface_changes_vrf():
    r1 = get_topogen().gears["r1"]
    dev = device(r1, "plain")
    r1.cmd_raises("ip link set %s master blue" % dev)
    expect(_not_in, r1, "plain", "blue")
    r1.cmd_raises("ip link set %s nomaster" % dev)
    expect(_not_in, r1, "plain", None)
    own6 = LINKS["plain"].own6
    r1.cmd("ip addr replace %s2/64 dev %s nodad" % (own6, dev))
    expect(is_not, r1, "plain", "master", "serving")
    all_behind("plain")


def test_zebra_killed():
    tgen = get_topogen()
    r1 = tgen.gears["r1"]
    before = set(macvlans(r1))
    kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
    assert set(macvlans(r1)) == before
    start_router_daemons(tgen, "r1", ["zebra"])
    for link in LINKS:
        expect(is_not, r1, link, "master", "serving", count=60)
        all_behind(link)
    assert set(macvlans(r1)) == before


def _not_gone(node):
    left = macvlans(node)
    filters = node.cmd("tc -j filter show dev %s ingress" % device(node, "plain"))
    return left or (None if filters.strip() in ("", "[]") else filters)


def test_groups_go():
    host = get_topogen().gears["h1"]
    for name in ROUTERS:
        configure(get_topogen().gears[name], [])
    for name in ROUTERS:
        expect(_not_gone, get_topogen().gears[name])
    for link in LINKS:
        expect(is_not_behind, host, link, plain_ip(LINKS[link].vip4), None)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
