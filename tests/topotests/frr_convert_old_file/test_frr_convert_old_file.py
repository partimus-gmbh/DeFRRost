#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two routers with the stored configuration of an older version. frr-convert
turns it in one call, they start with what it wrote, and each daemon says what
the old lines meant.

r1 has one frr.conf.old with everything in it, r2 a file for each daemon. They
are neighbors in OSPF, PIM, LDP, BFD and BGP on r1-eth0 -- r2-eth0. r1-eth1 is
in the VRF red, bond1 is the port of an Ethernet segment.
"""

import functools
import json
import os
import shutil
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bfdd,
    pytest.mark.bgpd,
    pytest.mark.ldpd,
    pytest.mark.ospfd,
    pytest.mark.pimd,
    pytest.mark.staticd,
]

CONVERT = os.path.join(CWD, "../../../tools/bgp-convert/frr-convert")


def build_topo(tgen):
    for name in ("r1", "r2"):
        tgen.add_router(name)
    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])
    tgen.add_switch("s2").add_link(tgen.gears["r1"])


def converted(node):
    "The file that frr-convert makes of the old files of the router."
    name = node.name
    where = os.path.join(node.logdir, name, "old")
    os.makedirs(where)
    for old in os.listdir(os.path.join(CWD, name)):
        # "zebra.conf.old" was /etc/frr/zebra.conf
        shutil.copy(
            os.path.join(CWD, name, old), os.path.join(where, old[: -len(".old")])
        )
    done = subprocess.run(
        [sys.executable, CONVERT, where],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        universal_newlines=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout
    return os.path.join(where, "frr.conf.converted")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add red type vrf table 1001")
    r1.cmd_raises("ip link set red up")
    r1.cmd_raises("ip link set r1-eth1 master red")
    r1.cmd_raises("ip link add bond1 type bond mode 802.3ad")
    r1.cmd_raises("ip link set bond1 up")
    for name in ("r1", "r2"):
        node = tgen.gears[name]
        node.cmd_raises("sysctl -w net.ipv6.conf.all.disable_ipv6=0")
        node.cmd_raises("sysctl -w net.mpls.platform_labels=1000")
        node.cmd_raises("sysctl -w net.mpls.conf.%s-eth0.input=1" % name)
        node.load_frr_config(converted(node))
        node.start()


def teardown_module(mod):
    get_topogen().stop_topology()


def router(name):
    return get_topogen().gears[name]


def show(name, command):
    return router(name).vtysh_cmd(command, isjson=True)


def expect(fn):
    "Until fn returns None: it returns what is still wrong."
    _, result = topotest.run_and_expect(fn, None, count=90, wait=1)
    assert result is None, result


def expect_json(name, command, want):
    expect(functools.partial(topotest.router_json_cmp, router(name), command, want))


def data(name, path):
    "The configuration that mgmtd holds at path."
    out = show(name, "show mgmt get-data %s only-config json" % path)
    return out[path.strip("/").split("/", 1)[0]] if out else {}


def test_the_files_load():
    for name in ("r1", "r2"):
        config_loads_ok(router(name))


def test_the_host_and_the_key_chains():
    for name, host in (("r1", "edge1"), ("r2", "edge2")):
        system = data(name, "/frr-system:system")
        assert system["name"] == host
        assert system["logging"]["syslog"]["severity"] == "info"
        (chain,) = data(name, "/frr-key-chain:key-chains")["key-chain"]
        assert chain["name"] == "OSPF"
    assert data("r1", "/frr-system:system")["logging"]["timestamp-precision"] == 3


def test_the_static_routes():
    expect_json(
        "r1",
        "show ip route static json",
        {
            "10.99.0.0/16": [{"nexthops": [{"ip": "192.0.2.20", "active": True}]}],
            "10.98.0.0/16": [{"nexthops": [{"blackhole": True}]}],
        },
    )
    expect_json(
        "r1",
        "show ipv6 route static json",
        {"2001:db8:99::/48": [{"nexthops": [{"ip": "2001:db8:1::20"}]}]},
    )
    expect_json(
        "r1",
        "show ip route vrf red static json",
        {"10.97.0.0/16": [{"nexthops": [{"ip": "10.1.1.254", "active": True}]}]},
    )
    expect_json("r2", "show ip route static json", {"10.21.0.0/16": [{"tag": 21}]})


def lsas(name):
    "The external routes that the router has from its neighbor or itself."
    out = show(name, "show ip ospf database external json")
    return {
        one["linkStateId"]: one
        for one in out.get("asExternalLinkStates", [])
        if "linkStateId" in one
    }


def test_ospfd_redistributes_by_its_policies():
    "The neighbors share the key of the key chain, or none is there."
    expect_json(
        "r1",
        "show ip ospf neighbor json",
        {"neighbors": {"10.255.0.2": [{"converged": "Full"}]}},
    )

    def wrong(name, want):
        found = {n: one["metric"] for n, one in lsas(name).items()}
        return None if found == want else found

    # r1: the /16 of LAN with the metric 50, not 172.31.0.0/16. r2: the tag 21
    want = {"10.98.0.0": 50, "10.99.0.0": 50, "10.21.0.0": 20}
    for name in ("r1", "r2"):
        expect(functools.partial(wrong, name, want))


def test_zebra_takes_the_address_of_its_filter():
    "ip protocol ospf route-map: a route of OSPF goes out with the address of lo."

    def wrong():
        out = json.loads(router("r1").cmd("ip -j route show 10.255.0.2"))
        return None if [r.get("prefsrc") for r in out] == ["10.255.0.1"] else out

    expect(wrong)
    # ospfd has no router ID of its own and takes that of zebra
    expect_json(
        "r2",
        "show ip ospf neighbor json",
        {"neighbors": {"10.255.0.11": [{"converged": "Full"}]}},
    )
    assert router("r1").cmd("sysctl -n net.ipv4.ip_forward").strip() == "1"


def test_pimd_takes_the_groups_of_its_policy():
    "The join filter lets 239.1.1.1 in, the RP is that of the list."
    expect_json("r1", "show ip pim neighbor json", {"r1-eth0": {"192.0.2.20": {}}})
    expect_json(
        "r1",
        "show ip pim rp-info json",
        {"10.255.0.1": [{"iAmRP": True, "prefixList": "GROUPS"}]},
    )
    node = router("r2")
    for group in ("239.1.1.1", "239.2.2.2"):
        node.vtysh_cmd(
            "configure terminal\ninterface lo\nip pim\nip igmp\nip igmp join-group %s"
            % group
        )
    expect_json("r2", "show ip pim upstream json", {"239.2.2.2": {}, "239.1.1.1": {}})
    expect_json("r1", "show ip pim join json", {"r1-eth0": {"239.1.1.1": {}}})
    joins = show("r1", "show ip pim join json")["r1-eth0"]
    assert "239.2.2.2" not in joins, joins


def test_ldpd_has_its_neighbor():
    expect_json(
        "r1",
        "show mpls ldp neighbor json",
        {"neighbors": [{"neighborId": "10.255.0.2", "state": "OPERATIONAL"}]},
    )


def test_bfdd_has_the_peer_with_its_profile():
    expect_json(
        "r1",
        "show bfd peers json",
        [
            {
                "peer": "192.0.2.20",
                "interface": "r1-eth0",
                "status": "up",
                "receive-interval": 200,
                "transmit-interval": 200,
            }
        ],
    )


def test_bgpd_changes_routes_by_its_policies():
    "r1 prefers what a customer sends, and tells the static routes of LAN alone."
    expect_json(
        "r1",
        "show bgp ipv4 unicast 10.20.0.0/16 json",
        {"paths": [{"valid": True, "locPrf": 200, "metric": 30}]},
    )
    # no community, the next entry alone
    expect_json(
        "r1",
        "show bgp ipv4 unicast 172.20.0.0/16 json",
        {"paths": [{"valid": True, "metric": 30}]},
    )
    paths = show("r1", "show bgp ipv4 unicast 172.20.0.0/16 json")["paths"]
    assert "locPrf" not in paths[0], paths
    told = "show bgp ipv4 unicast neighbors 192.0.2.20 advertised-routes json"
    static = {"10.98.0.0/16": {"metric": 10}, "10.99.0.0/16": {"metric": 10}}
    expect_json("r1", told, {"advertisedRoutes": static})
    assert "172.31.0.0/16" not in show("r1", told)["advertisedRoutes"]
    # not 10.99.0.0/16, whose next hop is r2 itself
    expect_json(
        "r2",
        "show bgp ipv4 unicast 10.98.0.0/16 json",
        {"paths": [{"valid": True, "metric": 10}]},
    )
    assert not show("r2", "show bgp ipv4 unicast 172.31.0.0/16 json").get("paths")


def test_bgpd_takes_the_prefixes_of_its_list():
    expect_json(
        "r1",
        "show bgp ipv6 unicast json",
        {"routes": {"2001:db8:20::/64": [{"valid": True}]}},
    )
    routes = show("r1", "show bgp ipv6 unicast json")["routes"]
    assert "2001:db8:77::/64" not in routes, routes


def test_zebra_has_the_segment():
    esi = "03:02:00:5e:00:00:07:00:00:07"

    def wrong():
        out = show("r1", "show evpn es json")
        found = [one for one in out if one.get("esi") == esi]
        return None if found and found[0].get("accessPort") == "bond1" else out

    expect(wrong)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
