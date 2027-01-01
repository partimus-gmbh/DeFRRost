#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two routers whose stored files have the old lines of VRRP groups. convert.py
turns the files, and the routers that start with them are the gateways that
the lines meant.

- rN-eth0: the group 5, version 3, IPv4 and IPv6.
- rN-eth1: the group 6, version 2, two addresses. The lines take the group 7
  away again.
"""

import functools
import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.keepalived import vrrp_mac
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.vrrpd]

CONVERT = os.path.join(CWD, "../../../tools/bgp-convert/convert.py")
ROUTERS = {"r1": 200, "r2": 100}
# (the link, the number of the group, the address)
GATEWAYS = [
    (0, 5, "10.0.2.1"),
    (0, 5, "2001:db8:2::1"),
    (1, 6, "10.0.3.1"),
    (1, 6, "10.0.3.2"),
]


def build_topo(tgen):
    for name in list(ROUTERS) + ["h1"]:
        tgen.add_router(name)
    for link in (1, 2):
        switch = tgen.add_switch("s%d" % link)
        for name in list(ROUTERS) + ["h1"]:
            switch.add_link(tgen.gears[name])


def convert(path):
    "What convert.py prints for the file, and its notes."
    done = subprocess.run(
        [sys.executable, CONVERT, "file", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout, done.stderr


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name in list(ROUTERS) + ["h1"]:
        tgen.gears[name].cmd_raises("sysctl -w net.ipv6.conf.all.disable_ipv6=0")
    h1 = tgen.gears["h1"]
    h1.cmd_raises("ip addr add 10.0.2.100/24 dev h1-eth0")
    h1.cmd_raises("ip addr add 2001:db8:2::100/64 dev h1-eth0 nodad")
    h1.cmd_raises("ip addr add 10.0.3.100/24 dev h1-eth1")
    for name in ROUTERS:
        node = tgen.gears[name]
        text, _ = convert(os.path.join(CWD, name, "frr.conf.old"))
        path = os.path.join(node.logdir, name, "frr.conf.converted")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        for dev in (name + "-eth0", name + "-eth1"):
            node.cmd_raises("sysctl -w net.ipv4.conf.%s.arp_ignore=1" % dev)
        node.load_frr_config(path, extra_daemons=["vrrpd"])
        node.start()


def teardown_module(mod):
    get_topogen().stop_topology()


def groups(node):
    "The groups of the router, what is set and what is their state."
    out = node.vtysh_cmd(
        "show mgmt get-data /frr-vrrp:vrrp with-config json", isjson=True
    )
    return out.get("frr-vrrp:vrrp", {}).get("group", [])


def expect(fn, *args):
    "Until fn returns None: it returns what is still wrong."
    _, result = topotest.run_and_expect(
        functools.partial(fn, *args), None, count=60, wait=1
    )
    assert result is None, result


def test_the_files_load():
    for name in ROUTERS:
        config_loads_ok(get_topogen().gears[name])


def test_the_groups_are_those_of_the_lines():
    "What a line sets is there, and mgmtd has no group beside them."
    for name, priority in ROUTERS.items():
        node = get_topogen().gears[name]
        found = {(e["interface"], e["group-id"]): e for e in groups(node)}
        assert set(found) == {(name + "-eth0", 5), (name + "-eth1", 6)}, found
        five, six = found[(name + "-eth0", 5)], found[(name + "-eth1", 6)]
        # 100 is the default
        assert five.get("priority", 100) == six.get("priority", 100) == priority
        assert five["advertisement-interval"] == 50
        assert [a["ip"] for a in five["ipv4"]["address"]] == ["10.0.2.1"]
        assert five["ipv6"]["link-local"] == "fe80::5"
        assert [a["ip"] for a in five["ipv6"]["address"]] == ["2001:db8:2::1"]
        assert six["ipv4"]["version"] == "2"
        assert sorted(a["ip"] for a in six["ipv4"]["address"]) == [
            "10.0.3.1",
            "10.0.3.2",
        ]


def is_not(name, role):
    "Every election of the router has the role."
    states = [
        entry.get(family, {}).get("state")
        for entry in groups(get_topogen().gears[name])
        for family in ("ipv4", "ipv6")
        if entry.get(family, {}).get("address")
    ]
    if states != [role] * 3:
        return "%s: %s, expected %s three times" % (name, states, role)
    return None


def is_not_behind(link, number, address):
    "The host finds the address behind the MAC of the group."
    h1 = get_topogen().gears["h1"]
    dev, mac = "h1-eth%d" % link, vrrp_mac(number, 6 if ":" in address else 4)
    h1.cmd("ip neigh flush dev %s" % dev)
    if "1 received" not in h1.cmd("ping -c 1 -W 1 -I %s %s" % (dev, address)):
        return "%s does not answer" % address
    out = json.loads(h1.cmd_raises("ip -j neigh show %s dev %s" % (address, dev)))
    found = [entry.get("lladdr") for entry in out]
    return None if found == [mac] else "%s is behind %s, not %s" % (address, found, mac)


def test_r1_is_the_gateway():
    expect(is_not, "r1", "master")
    expect(is_not, "r2", "backup")


@pytest.mark.parametrize("link, number, address", GATEWAYS)
def test_the_host_finds_it(link, number, address):
    expect(is_not_behind, link, number, address)


def test_the_address_has_the_length_of_the_interface():
    "The lines had none, and a master needs the route to its hosts."
    node = get_topogen().gears["r1"]
    found = [
        "%s/%d" % (addr["local"], addr["prefixlen"])
        for entry in json.loads(node.cmd_raises("ip -j -d addr show"))
        if entry.get("linkinfo", {}).get("info_kind") == "macvlan"
        for addr in entry["addr_info"]
    ]
    for want in ("10.0.2.1/24", "2001:db8:2::1/64", "10.0.3.1/24", "10.0.3.2/24"):
        assert want in found, found


def test_r2_takes_over():
    for link in (0, 1):
        get_topogen().gears["r1"].cmd_raises("ip link set r1-eth%d down" % link)
    expect(is_not, "r2", "master")
    for gateway in GATEWAYS:
        expect(is_not_behind, *gateway)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
