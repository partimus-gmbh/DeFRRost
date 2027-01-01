#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The D-PATH (RFC 10039) that a leaf announces, and where it counts.

Three tenants, each with a domain id. s leaks to t on r1, t to u on r1 and r2:

  r3  s          has the prefix FAR in s
  r1  s, t, u    has the prefix NEAR in t, and in t an aggregate over FAR
  r2  t, u
  r4  s, t, u    leaks nothing and has in t the prefix TWICE, as r3 has it in s
  r5  t          hears the reflector alone
  rr             a reflector of r1, r4 and r5

r1 to r4 have a session with each other. t has one route distinguisher on r1 and
r4, so TWICE is there two times under one: of r4 without a domain and with a
metric of 50, and the copy of r1 with one domain and without a metric.

- Each domain that a route passed is in what the leaf announces, those of its own
  leaks too: behind one leak, behind a second one on another leaf, and for an
  aggregate that leaks where its routes came by a leak. A neighbor in IPv4 unicast
  gets none.
- In the EVPN table of a leaf and of a reflector the domains do not count: the
  metric decides. In the table of t the route with no domain is the better one.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

AS = 65000
TENANTS = {
    "r1": "stu",
    "r2": "tu",
    "r3": "s",
    "r4": "stu",
    "r5": "t",
    "rr": "",
    "c1": "u",
}
LEAVES = ("r1", "r2", "r3", "r4", "r5")
MESH = ("r1", "r2", "r3", "r4")
CLIENTS = ("r1", "r4", "r5")
SOURCE = {"r1": {"t": "s", "u": "t"}, "r2": {"u": "t"}}
ADDRESS = {"r1": 1, "r2": 2, "r3": 3, "r4": 4, "r5": 5, "rr": 9}
VNI = {"s": 4001, "t": 4002, "u": 4003}
ID = {"s": 101, "t": 102, "u": 103}
ONE_RD = "65000:900"

FAR = "10.1.3.0/24"
AGGREGATE = "10.1.0.0/16"
NEAR = "10.2.1.0/24"
TWICE = "10.9.0.0/24"
# where a tenant has a network of its own
HOME = {("r3", "s"): (FAR, TWICE), ("r1", "t"): (NEAR,), ("r4", "t"): (TWICE,)}

LEAK_OF_S = "65000:101:70"
ONE, TWO = [1], [2]


def address(node):
    return "10.0.0.%d" % ADDRESS[node]


def vrf(side):
    return "vrf-" + side


def devices(node):
    "The commands that make the tenants of node."
    out = ["sysctl -qw net.ipv4.ip_forward=1"]
    for side in TENANTS[node]:
        number = VNI[side]
        mac = "02:00:00:00:%02x:%02x" % (ADDRESS.get(node, 0), number & 255)
        out += [
            "ip link add %s type vrf table %d" % (vrf(side), number),
            "ip link set %s up" % vrf(side),
        ]
        if node == "c1":
            continue
        out += [
            "ip link add br%d address %s type bridge" % (number, mac),
            "ip link set br%d master %s addrgenmode none" % (number, vrf(side)),
            "ip link add vx%d type vxlan id %d dstport 4789 local %s nolearning"
            % (number, number, address(node)),
            "ip link set vx%d master br%d addrgenmode none" % (number, number),
            "ip link set br%d up" % number,
            "ip link set vx%d up" % number,
        ]
        for n, prefix in enumerate(HOME.get((node, side), ())):
            lan = "lan%s%d" % (side, n)
            out += [
                "ip link add %s type dummy" % lan,
                "ip link set %s master %s" % (lan, vrf(side)),
                "ip link set %s up" % lan,
                "ip addr add %s dev %s" % (prefix.replace(".0/", ".1/"), lan),
            ]
    if node in ("r2", "c1"):
        out.append(
            "ip link set %s-eth%d master %s"
            % (node, 1 if node == "r2" else 0, vrf("u"))
        )
    return out


def tenant(node, side):
    "The entry of a tenant in /frr-vrf:vrf."
    connected = {"protocol": "connected"}
    if node == "r4":
        connected["metric"] = 50
    unicast = {"redistribute": [connected]}
    leaking = {}
    if side in SOURCE.get(node, {}).values():
        leaking["export-route-distinguisher"] = {
            "ipv4": {"administrator": address(node), "assigned-number": VNI[side]}
        }
    if side in SOURCE.get(node, {}):
        leaking["import-from-instance"] = [{"instance": vrf(SOURCE[node][side])}]
    if leaking:
        unicast["vpn-leaking"] = leaking
    if (node, side) == ("r1", "t"):
        unicast["aggregate"] = [{"prefix": AGGREGATE}]
    bgp = {
        "autonomous-system": AS,
        "router-id": address(node),
        "ebgp-requires-policy": False,
        "address-family": {"ipv4-unicast": unicast},
    }
    if (node, side) == ("r2", "u"):
        bgp["neighbor"] = [
            {
                "address": "10.20.0.2",
                "remote-as": "external",
                "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
            }
        ]
    evpn = {"l3vni": VNI[side], "ip-prefix-routes": {"ipv4": {"advertise": "enable"}}}
    if side == "t" and node in ("r1", "r4"):
        evpn["rd"] = {"as2": {"administrator": AS, "assigned-number": 900}}
    return {
        "name": vrf(side),
        "type": "tenant",
        "frr-services:l3vpn": {
            "domain": [
                {
                    "name": "dc",
                    "domain-path-id": {"global-admin": AS, "local-admin": ID[side]},
                    "evpn": evpn,
                }
            ]
        },
        "frr-bgp:bgp": bgp,
    }


def underlay(node):
    "The entry of the default VRF."
    others = [other for other in MESH if node in MESH and other != node]
    if node in CLIENTS:
        others.append("rr")
    if node == "rr":
        others = CLIENTS
    evpn = {"admin-state": "enable"}
    if node == "rr":
        evpn["route-reflector-client"] = True
    return {
        "name": "default",
        "type": "underlay",
        "frr-bgp:bgp": {
            "autonomous-system": AS,
            "router-id": address(node),
            "neighbor-defaults": {
                "timers": {"keepalive": 3, "holdtime": 9, "connect-retry": 1},
                "address-family": {"ipv4-unicast": {"admin-state": "disable"}},
            },
            "neighbor": [
                {
                    "address": address(other),
                    "remote-as": "internal",
                    "address-family": {"l2vpn-evpn": evpn},
                }
                for other in others
            ],
        },
    }


def customer():
    "The router of a customer in u, which speaks IPv4 unicast with r2."
    return {
        "name": vrf("u"),
        "type": "tenant",
        "frr-bgp:bgp": {
            "autonomous-system": 64601,
            "router-id": "10.20.0.2",
            "ebgp-requires-policy": False,
            "neighbor": [
                {
                    "address": "10.20.0.1",
                    "remote-as": "external",
                    "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
                }
            ],
        },
    }


def config(node):
    "frr.conf of node."
    if node == "c1":
        head = "interface c1-eth0\n ip address 10.20.0.2/24\nexit\n!\n"
        tree = {"frr-vrf:vrf": [customer()]}
    else:
        head = "interface %s-eth0\n ip address %s/24\nexit\n!\n" % (node, address(node))
        if node == "r2":
            head += "interface r2-eth1\n ip address 10.20.0.1/24\nexit\n!\n"
        domain = {"name": "dc", "underlay-vrf": "default", "transport": {"vxlan": {}}}
        tree = {
            "frr-vrf:vrf": [underlay(node)]
            + [tenant(node, side) for side in TENANTS[node]],
            "frr-services:services": {"domain": [domain]},
        }
    return "%syang-config json\n%s\n" % (head, json.dumps(tree, indent=1))


def build(tgen):
    fabric = tgen.add_switch("sw1")
    for node in LEAVES + ("rr",):
        tgen.add_router(node)
        fabric.add_link(tgen.gears[node])
    tgen.add_router("c1")
    link = tgen.add_switch("sw2")
    link.add_link(tgen.gears["r2"])
    link.add_link(tgen.gears["c1"])


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(build, mod.__name__)
    tgen.start_topology()
    for node in TENANTS:
        router = tgen.gears[node]
        router.cmd_raises("set -e\n" + "\n".join(devices(node)))
        path = os.path.join(router.gearlogdir, "frr.conf")
        with open(path, "w", encoding="utf-8") as conf:
            conf.write(config(node))
        router.load_frr_config(path)
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def show(node, command):
    "A show of node, {} while its daemon does not answer."
    try:
        return json.loads(get_topogen().gears[node].vtysh_cmd("show %s json" % command))
    except ValueError:
        return {}


def evpn_paths(node, rd, prefix):
    "The paths of prefix under rd in the EVPN table of node."
    net, size = prefix.split("/")
    shown = show(node, "bgp l2vpn evpn route detail type prefix")
    entry = shown.get(rd, {}).get("[5]:[0]:[%s]:[%s]" % (size, net), {})
    return [
        path
        for held in entry.get("paths", [])
        for path in (held if isinstance(held, list) else [held])
    ]


def domains(path):
    """The domains of a path and how many each segment of the attribute has. None
    without a D-PATH."""
    dpath = path.get("dPath")
    if not dpath:
        return None
    return dpath["string"], [len(s["domains"]) for s in dpath["segments"]]


def heard(side, prefix):
    "What r4 has of prefix in the table of the tenant from each other leaf."
    shown = show("r4", "bgp vrf %s ipv4 unicast %s" % (vrf(side), prefix))
    out = {}
    for path in shown.get("paths", []):
        for hop in path.get("nexthops", []):
            if hop.get("ip") != "0.0.0.0":
                out[hop["ip"]] = domains(path)
    return out


BY_R1, BY_R2, BY_R3 = address("r1"), address("r2"), address("r3")


@pytest.mark.parametrize(
    "side, prefix, due",
    [
        pytest.param("s", FAR, {BY_R3: None}, id="no-leak"),
        pytest.param("t", FAR, {BY_R1: (LEAK_OF_S, ONE)}, id="one-leak"),
        pytest.param(
            "u",
            FAR,
            {BY_R2: ("65000:102:70 " + LEAK_OF_S, TWO)},
            id="a-second-leak-on-another-leaf",
        ),
        pytest.param("u", NEAR, {BY_R1: ("65000:102:0", ONE)}, id="leaked-where-it-is"),
        pytest.param("t", AGGREGATE, {BY_R1: (LEAK_OF_S, ONE)}, id="an-aggregate"),
        pytest.param(
            "u",
            AGGREGATE,
            {
                BY_R1: ("65000:102:0 " + LEAK_OF_S, TWO),
                BY_R2: ("65000:102:70 " + LEAK_OF_S, TWO),
            },
            id="an-aggregate-that-leaks",
        ),
    ],
)
def test_every_domain_is_announced(side, prefix, due):
    _, found = topotest.run_and_expect(
        lambda: {hop: path for hop, path in heard(side, prefix).items() if hop in due},
        due,
        count=60,
        wait=1,
    )
    assert found == due


def test_a_neighbor_in_ipv4_unicast_gets_no_domain():
    def found():
        routes = show("c1", "bgp vrf %s ipv4 unicast detail" % vrf("u")).get(
            "routes", {}
        )
        return {prefix: "dPath" in json.dumps(routes.get(prefix)) for prefix in routes}

    def lacking():
        return {FAR, AGGREGATE} - set(found())

    _, left = topotest.run_and_expect(lacking, set(), count=60, wait=1)
    assert not left
    assert not any(found().values()), found()


def twice_at(node):
    "The metrics of the paths of TWICE under the shared route distinguisher, the best one first."
    paths = evpn_paths(node, ONE_RD, TWICE)
    best = [path for path in paths if path.get("bestpath", {}).get("overall")]
    rest = [path for path in paths if path not in best]
    return (
        [
            (path.get("med", path.get("metric", 0)) or 0, domains(path))
            for path in best + rest
        ],
        best[0]["bestpath"].get("selectionReason") if best else None,
    )


@pytest.mark.parametrize("node", ("r2", "rr"))
def test_domains_do_not_count_in_the_evpn_table(node):
    "r2 is a leaf that hears both, rr a reflector."
    due = ([(0, (LEAK_OF_S, ONE)), (50, None)], "MED")
    _, found = topotest.run_and_expect(lambda: twice_at(node), due, count=60, wait=1)
    assert found == due


def test_domains_count_in_the_table_of_the_tenant():
    "r2 imports both, and the route of the tenant itself wins there."

    def best():
        shown = show("r2", "bgp vrf %s ipv4 unicast %s" % (vrf("t"), TWICE))
        return [
            (
                path["nexthops"][0]["ip"],
                domains(path),
                path["bestpath"].get("selectionReason"),
            )
            for path in shown.get("paths", [])
            if path.get("bestpath", {}).get("overall")
        ]

    due = [(address("r4"), None, "D-PATH")]
    _, found = topotest.run_and_expect(best, due, count=60, wait=1)
    assert found == due


def test_a_leaf_behind_the_reflector_has_its_choice():
    "r5 is told one of the two, the one that the reflector uses."

    def hops():
        shown = show("r5", "bgp vrf %s ipv4 unicast %s" % (vrf("t"), TWICE))
        return [path["nexthops"][0]["ip"] for path in shown.get("paths", [])]

    _, found = topotest.run_and_expect(hops, [address("r1")], count=60, wait=1)
    assert found == [address("r1")]


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
