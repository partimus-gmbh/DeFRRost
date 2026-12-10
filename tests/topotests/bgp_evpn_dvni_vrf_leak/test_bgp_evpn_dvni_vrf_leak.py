#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A downstream VNI route leaked between two l3vpn instances, and the
forwarding path its traffic takes.

    h1 --- r1-eth1 [r1] r1-eth0 --- r2-eth0 [r2]

r1 and r2 are VTEPs with one VXLAN device each (vxlan48, VLAN to VNI
mapping on the bridge br_default). r2 has the l3vpn hub (L3VNI 1000,
SVI vlan100, 203.0.113.0/24 on a dummy) and tenant (L3VNI 3000, SVI
vlan300, 203.0.120.0/24 on a dummy, it imports 65000:1000 too). r1 has
hub (L3VNI 1000, SVI vlan100, it imports 65000:1000 and 65000:3000) and
t2 (no L3VNI, h1's subnet 192.168.2.0/24 on r1-eth1). hub and t2 import
from each other (import-from-instance). The kernel route "default dev hub"
in t2 sends everything else of t2 through hub.

In hub on r1, 203.0.113.0/24 is an ordinary EVPN route (VNI 1000, hub's
own) and 203.0.120.0/24 a downstream VNI route (VNI 3000). Both are leaked
into t2. An nftables rule on r1 that drops what t2 sends out of hub's
interfaces (vlan100, the VRF device hub) stands in for a filter of hub.

The tests state the behaviour of today. Where it is the fault (the leaked
downstream VNI route goes from t2 straight to vxlan48 and never passes
hub), the docstring says so and the assertion states the faulty value.
"""

import json
import os
import re
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

pytestmark = [pytest.mark.bgpd]

R1_VTEP = "10.0.0.1"
R2_VTEP = "10.0.0.2"
HUB_L3VNI = 1000
TENANT_L3VNI = 3000
# hub's own EVPN route and the downstream VNI route, as r2 originates them
# in hub and in tenant, and the address r2 answers on in each.
ORDINARY = "203.0.113.0/24"
ORDINARY_HOST = "203.0.113.1"
DVNI = "203.0.120.0/24"
DVNI_HOST = "203.0.120.1"
H1 = "192.168.2.2"
H1_SUBNET = "192.168.2.0/24"
PINGS = 3


def build_topo(tgen):
    "r1 and r2 on one underlay link, h1 behind r1 in t2."
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth0", "r2-eth0")
    tgen.add_host("h1", "%s/24" % H1, "via 192.168.2.1")
    tgen.add_link(tgen.gears["r1"], tgen.gears["h1"], "r1-eth1", "h1-eth0")


def _run(router, commands):
    for command in commands:
        router.cmd_raises(command)


def _plumb_svd(router, local_vtep, vlans):
    """One VLAN aware bridge and one VXLAN device; vlans maps a VLAN to
    (VNI, VRF of its SVI)."""
    commands = [
        "sysctl -w net.ipv4.conf.all.rp_filter=0",
        "sysctl -w net.ipv4.conf.default.rp_filter=0",
        "ip link add br_default type bridge stp_state 0 vlan_filtering 1",
        "ip link add vxlan48 type vxlan dstport 4789 local %s nolearning "
        "external ttl 64" % local_vtep,
        "ip link set dev vxlan48 master br_default",
        "bridge link set dev vxlan48 vlan_tunnel on",
        "bridge link set dev vxlan48 neigh_suppress on",
        "bridge link set dev vxlan48 learning off",
    ]
    vrfs = sorted({vrf for _, vrf in vlans.values()})
    for table, vrf in enumerate(vrfs, start=1001):
        commands += [
            "ip link add %s type vrf table %d" % (vrf, table),
            "ip link set dev %s up" % vrf,
        ]
    for vid, (vni, vrf) in sorted(vlans.items()):
        commands += [
            "bridge vlan add vid %d dev br_default self" % vid,
            "bridge vlan add dev vxlan48 vid %d" % vid,
            "bridge vlan add dev vxlan48 vid %d tunnel_info id %d" % (vid, vni),
        ]
    commands += [
        "ip link set dev br_default up",
        "ip link set dev vxlan48 up",
    ]
    for vid, (_, vrf) in sorted(vlans.items()):
        commands += [
            "ip link add link br_default name vlan%d type vlan id %d" % (vid, vid),
            "ip link set dev vlan%d master %s" % (vid, vrf),
            "ip link set dev vlan%d up" % vid,
        ]
    _run(router, commands)


def setup_module(mod):
    "Build the VTEPs, t2 and its route through hub, start FRR."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _plumb_svd(r1, R1_VTEP, {100: (HUB_L3VNI, "hub")})
    _run(
        r1,
        [
            "ip link add t2 type vrf table 1002",
            "ip link set dev t2 up",
            "ip link set dev r1-eth1 master t2",
            "ip link set dev r1-eth1 up",
            "ip route add default dev hub vrf t2",
        ],
    )

    _plumb_svd(r2, R2_VTEP, {100: (HUB_L3VNI, "hub"), 300: (TENANT_L3VNI, "tenant")})
    _run(
        r2,
        [
            "ip link add lo113 type dummy",
            "ip link set dev lo113 master hub",
            "ip address add %s/24 dev lo113" % ORDINARY_HOST,
            "ip link set dev lo113 up",
            "ip link add lo120 type dummy",
            "ip link set dev lo120 master tenant",
            "ip address add %s/24 dev lo120" % DVNI_HOST,
            "ip link set dev lo120 up",
        ],
    )
    _nft_counters_r2(r2)

    for router in (r1, r2):
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % router.name))
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


# Kernel state


def _keep_ids(pairs):
    """A JSON object of `ip -j nexthop` with its "id" as a list "ids": an
    older iproute2 prints a VXLAN encap flat, its id (the VNI) under the
    same key as the nexthop's own id."""
    entry = {}
    for key, value in pairs:
        if key == "id":
            entry.setdefault("ids", []).append(value)
        else:
            entry[key] = value
    return entry


def _encap_id(entry):
    "The VNI of a kernel nexthop's encap, None without one."
    encap = entry.get("encap")
    if isinstance(encap, dict):
        return encap["ids"][0]
    if encap in ("ip", "ip6") and len(entry.get("ids", [])) > 1:
        return entry["ids"][-1]
    return None


def _kernel_nexthops(router, vrf, prefix):
    """The leaf nexthops of the kernel route prefix in vrf: dev, gateway,
    onlink and the VXLAN encap id (None without one). [] without the
    route."""
    routes = json.loads(
        router.cmd_raises("ip -4 -j route show vrf %s %s" % (vrf, prefix))
    )
    if not routes:
        return []
    route = routes[0]
    logger.info("%s: kernel route %s in %s: %s", router.name, prefix, vrf, route)

    def leaves(nhid):
        output = router.cmd_raises("ip -j nexthop get id %d" % nhid)
        entry = json.loads(output, object_pairs_hook=_keep_ids)[0]
        if entry.get("group"):
            return [
                leaf for member in entry["group"] for leaf in leaves(member["ids"][0])
            ]
        return [entry]

    entries = leaves(route["nhid"]) if "nhid" in route else [route]
    result = []
    for entry in entries:
        logger.info(
            "%s: kernel nexthop of %s in %s: %s", router.name, prefix, vrf, entry
        )
        result.append(
            {
                "dev": entry.get("dev"),
                "gateway": entry.get("gateway"),
                "onlink": "onlink" in entry.get("flags", []),
                "encap": _encap_id(entry),
            }
        )
    return result


def _expect_kernel(router, vrf, prefix, expected):
    test_func = partial(_kernel_nexthops, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "%s: kernel route %s in %s: %s, expected %s" % (
        router.name,
        prefix,
        vrf,
        result,
        expected,
    )


# zebra's and bgpd's views


def _zebra_nexthops(router, vrf, prefix):
    """zebra's installed route prefix in vrf, nexthop by nexthop: interface,
    VRF of the nexthop, labels, on-link. None without an installed route."""
    output = router.vtysh_cmd(
        "show ip route vrf %s %s json" % (vrf, prefix), isjson=True
    )
    for route in output.get(prefix, []):
        if not route.get("installed"):
            continue
        logger.info("%s: zebra route %s in %s: %s", router.name, prefix, vrf, route)
        return [
            {
                "ip": nh.get("ip"),
                "interfaceName": nh.get("interfaceName"),
                "vrf": nh.get("vrf"),
                "labels": nh.get("labels", []),
                "onLink": nh.get("onLink", False),
            }
            for nh in route.get("nexthops", [])
            if nh.get("active")
        ]
    return None


def _expect_zebra(router, vrf, prefix, expected):
    test_func = partial(_zebra_nexthops, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "%s: zebra route %s in %s: %s, expected %s" % (
        router.name,
        prefix,
        vrf,
        result,
        expected,
    )


def _bgp_best(router, vrf, prefix):
    """bgpd's best path of prefix in vrf: next hop, the VRF of the next hop,
    and what it shows of a VNI or a label. None without a best path."""
    output = router.vtysh_cmd(
        "show bgp vrf %s ipv4 unicast %s json" % (vrf, prefix), isjson=True
    )
    for path in output.get("paths", []):
        if not path.get("bestpath", {}).get("overall"):
            continue
        logger.info("%s: bgp best path %s in %s: %s", router.name, prefix, vrf, path)
        return {
            "nexthops": [nh.get("ip") for nh in path.get("nexthops", [])],
            "nhVrfName": path.get("nhVrfName"),
            "vni": path.get("vni"),
            "remoteLabels": path.get("remoteLabels"),
        }
    return None


def _expect_bgp(router, vrf, prefix, expected):
    test_func = partial(_bgp_best, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "%s: bgp route %s in %s: %s, expected %s" % (
        router.name,
        prefix,
        vrf,
        result,
        expected,
    )


# Filters and pings


def _nft_counters_r2(r2):
    """Counters on r2 of the echo requests that arrive for each address on
    the SVI of its own VNI: vlan100 is VNI 1000 (hub), vlan300 VNI 3000
    (tenant). Prerouting sees the SVI before the VRF device."""
    _run(
        r2,
        [
            "nft add table inet m",
            "nft 'add chain inet m pre { type filter hook prerouting priority -300 ; }'",
            "nft add rule inet m pre iifname vlan100 ip daddr %s icmp type "
            'echo-request counter comment \\"hub-req\\"' % ORDINARY_HOST,
            "nft add rule inet m pre iifname vlan300 ip daddr %s icmp type "
            'echo-request counter comment \\"tenant-req\\"' % DVNI_HOST,
        ],
    )


def _counters(router, table):
    "The packet counters of the rules of the nftables table, by comment."
    output = json.loads(router.cmd_raises("nft -j list table inet %s" % table))
    counters = {}
    for item in output.get("nftables", []):
        rule = item.get("rule")
        if not rule or "comment" not in rule:
            continue
        for expr in rule.get("expr", []):
            if "counter" in expr:
                counters[rule["comment"]] = expr["counter"]["packets"]
    return counters


# The filter of hub on r1 and two counters that only count:
# - hub-out: t2's traffic out of hub's SVI or VRF device (dropped if drop),
# - hub-in: traffic from hub into t2 (dropped if drop_replies),
# - t2-vxlan: t2's traffic straight out of vxlan48 (never dropped).
def _r1_filter(r1, drop=True, drop_replies=False):
    r1.cmd("nft delete table inet f")
    _run(
        r1,
        [
            "nft add table inet f",
            "nft 'add chain inet f c { type filter hook forward priority 0 ; }'",
            "nft add rule inet f c iifname t2 oifname '{ vlan100, hub }' counter %s "
            'comment \\"hub-out\\"' % ("drop" if drop else "accept"),
            "nft add rule inet f c iifname hub oifname '{ r1-eth1, t2 }' counter %s "
            'comment \\"hub-in\\"' % ("drop" if drop_replies else "accept"),
            "nft add rule inet f c iifname t2 oifname vxlan48 counter "
            'comment \\"t2-vxlan\\"',
        ],
    )


def _ping(destination):
    "Echo replies h1 gets for PINGS requests to destination."
    output = (
        get_topogen()
        .gears["h1"]
        .run("ping -c %d -i 0.2 -W 1 %s" % (PINGS, destination))
    )
    logger.info("h1: ping %s:\n%s", destination, output)
    match = re.search(r"(\d+) received", output)
    assert match, output
    return int(match.group(1))


def _ping_counted(destination):
    """Ping destination from h1 and return the replies and the change of
    every counter of r1 and r2."""
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = dict(_counters(r1, "f"), **_counters(r2, "m"))
    replies = _ping(destination)
    after = dict(_counters(r1, "f"), **_counters(r2, "m"))
    delta = {name: after[name] - before[name] for name in after}
    logger.info("ping %s: %d replies, counters %s", destination, replies, delta)
    return replies, delta


def _wait_reachable(destination):
    "Wait until h1 reaches destination without a filter (ARP, FDB, neighbors)."
    _r1_filter(get_topogen().gears["r1"], drop=False)
    _, result = topotest.run_and_expect(
        lambda: _ping(destination) > 0, True, count=30, wait=1
    )
    assert result, "h1 does not reach %s without a filter" % destination


# Tests


def test_routes_converged():
    "hub and t2 on r1 have both routes installed, r2's tenant has h1's subnet."
    tgen = _skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for vrf in ("hub", "t2"):
        for prefix in (ORDINARY, DVNI):
            test_func = partial(_zebra_nexthops, r1, vrf, prefix)
            _, result = topotest.run_and_expect(
                lambda f=test_func: bool(f()), True, count=120, wait=1
            )
            assert result, "r1: %s not installed in %s" % (prefix, vrf)
    for router, vrf in ((r1, "hub"), (r2, "hub"), (r2, "tenant")):
        test_func = partial(_zebra_nexthops, router, vrf, H1_SUBNET)
        _, result = topotest.run_and_expect(
            lambda f=test_func: bool(f()), True, count=120, wait=1
        )
        if not result:
            _dump_state()
        assert result, "%s: %s not installed in %s" % (router.name, H1_SUBNET, vrf)


def _dump_state():
    "Log the BGP and EVPN state of both VTEPs for a failure."
    tgen = get_topogen()
    commands = (
        "show bgp vrf all ipv4 unicast",
        "show bgp ipv4 vpn",
        "show bgp l2vpn evpn route type 5",
        "show bgp vrf all ipv4 unicast %s" % H1_SUBNET,
        "show evpn vni",
        "show ip route vrf all",
    )
    for name in ("r1", "r2"):
        for command in commands:
            logger.info(
                "%s: %s:\n%s", name, command, tgen.gears[name].vtysh_cmd(command)
            )


def test_hub_kernel_routes():
    """In hub, the ordinary EVPN route goes out hub's SVI vlan100 without an
    encap, the downstream VNI route out vxlan48 with encap id 3000."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    _expect_kernel(
        r1,
        "hub",
        ORDINARY,
        [{"dev": "vlan100", "gateway": R2_VTEP, "onlink": True, "encap": None}],
    )
    _expect_kernel(
        r1,
        "hub",
        DVNI,
        [{"dev": "vxlan48", "gateway": R2_VTEP, "onlink": True, "encap": TENANT_L3VNI}],
    )


def test_t2_kernel_routes():
    """The routes leaked into t2. The ordinary one goes out hub's SVI
    vlan100, as in hub.

    The fault: the leaked downstream VNI route carries hub's encap (id
    3000) on vxlan48 in t2's own table, so its traffic leaves t2 without
    passing hub's SVI or VRF device. A route leaked from hub should go
    through hub's forwarding path."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    _expect_kernel(
        r1,
        "t2",
        ORDINARY,
        [{"dev": "vlan100", "gateway": R2_VTEP, "onlink": True, "encap": None}],
    )
    _expect_kernel(
        r1,
        "t2",
        DVNI,
        [{"dev": "vxlan48", "gateway": R2_VTEP, "onlink": True, "encap": TENANT_L3VNI}],
    )


def test_zebra_routes():
    """zebra's view of the same routes. In hub and for the ordinary leak
    the nexthop is hub's SVI. The leaked downstream VNI route in t2 has
    label 3000 on vxlan48 in the default VRF: the fault, as in the kernel."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    svi = {
        "ip": R2_VTEP,
        "interfaceName": "vlan100",
        "vrf": "hub",
        "labels": [],
        "onLink": True,
    }
    svd = {
        "ip": R2_VTEP,
        "interfaceName": "vxlan48",
        "vrf": "default",
        "labels": [TENANT_L3VNI],
        "onLink": True,
    }
    _expect_zebra(r1, "hub", ORDINARY, [dict(svi, vrf=None)])
    _expect_zebra(r1, "hub", DVNI, [svd])
    _expect_zebra(r1, "t2", ORDINARY, [svi])
    _expect_zebra(r1, "t2", DVNI, [svd])


def test_bgp_routes():
    """bgpd's view: in hub the downstream VNI path shows VNI 3000, the
    ordinary one VNI 1000. In t2 both leaked paths have their next hop in
    hub and show no VNI and no label, although bgpd sends label 3000 for
    the downstream VNI one to zebra."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    _expect_bgp(
        r1,
        "hub",
        ORDINARY,
        {
            "nexthops": [R2_VTEP],
            "nhVrfName": None,
            "vni": str(HUB_L3VNI),
            "remoteLabels": None,
        },
    )
    _expect_bgp(
        r1,
        "hub",
        DVNI,
        {
            "nexthops": [R2_VTEP],
            "nhVrfName": None,
            "vni": str(TENANT_L3VNI),
            "remoteLabels": None,
        },
    )
    leaked = {
        "nexthops": [R2_VTEP],
        "nhVrfName": "hub",
        "vni": None,
        "remoteLabels": None,
    }
    _expect_bgp(r1, "t2", ORDINARY, leaked)
    _expect_bgp(r1, "t2", DVNI, leaked)


def test_ping_ordinary_leak_filtered():
    """h1 pings r2's hub address through the ordinary leak: hub's filter
    sees all requests and drops them, none reaches r2."""
    tgen = _skip_on_failure()
    _wait_reachable(ORDINARY_HOST)
    _r1_filter(tgen.gears["r1"])
    replies, delta = _ping_counted(ORDINARY_HOST)
    assert replies == 0, delta
    assert delta["hub-out"] == PINGS, delta
    assert delta["t2-vxlan"] == 0, delta
    assert delta["hub-req"] == 0, delta


def test_ping_dvni_leak_bypasses_filter():
    """h1 pings r2's tenant address through the leaked downstream VNI
    route.

    The fault: hub's filter sees none of the requests, they leave t2
    straight out of vxlan48, reach tenant on r2 with VNI 3000 and get
    their replies. With the fix the filter drops them as in the ordinary
    leak."""
    tgen = _skip_on_failure()
    _wait_reachable(DVNI_HOST)
    _r1_filter(tgen.gears["r1"])
    replies, delta = _ping_counted(DVNI_HOST)
    assert delta["hub-out"] == 0, delta
    assert delta["t2-vxlan"] == PINGS, delta
    assert delta["tenant-req"] == PINGS, delta
    assert replies == PINGS, delta


def test_replies_cross_hub():
    """The reverse direction: tenant's replies to h1 come back with VNI
    1000 into hub and are forwarded from hub into t2, so a filter of hub on
    that direction drops them all.

    The fault is the asymmetry: the requests skip hub (they all reach
    tenant), only the replies cross it. With the fix both directions pass
    hub."""
    tgen = _skip_on_failure()
    logger.info(
        "hub route to h1: %s", _kernel_nexthops(tgen.gears["r1"], "hub", H1_SUBNET)
    )
    _wait_reachable(DVNI_HOST)
    _r1_filter(tgen.gears["r1"], drop=False, drop_replies=True)
    replies, delta = _ping_counted(DVNI_HOST)
    assert replies == 0, delta
    assert delta["hub-in"] == PINGS, delta
    assert delta["hub-out"] == 0, delta
    assert delta["t2-vxlan"] == PINGS, delta
    assert delta["tenant-req"] == PINGS, delta


def test_source_vrf_device_route_form():
    """The form the report proposes, set by hand: a kernel route in t2 for
    r2's tenant address with hub's VRF device as next hop, more specific
    than the leaked route. Its requests pass hub's filter (dropped with
    it) and, without the filter, reach tenant with VNI 3000 through hub's
    own downstream VNI route. This is kernel behaviour, not FRR's."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    host = "%s/32" % DVNI_HOST
    r1.cmd_raises("ip route add %s dev hub vrf t2" % host)
    try:
        _wait_reachable(DVNI_HOST)
        _r1_filter(r1)
        replies, delta = _ping_counted(DVNI_HOST)
        assert replies == 0, delta
        assert delta["hub-out"] == PINGS, delta
        assert delta["t2-vxlan"] == 0, delta
        assert delta["tenant-req"] == 0, delta

        _r1_filter(r1, drop=False)
        replies, delta = _ping_counted(DVNI_HOST)
        assert replies == PINGS, delta
        assert delta["hub-out"] == PINGS, delta
        assert delta["t2-vxlan"] == 0, delta
        assert delta["tenant-req"] == PINGS, delta
        assert delta["hub-in"] == PINGS, delta
    finally:
        r1.cmd("ip route del %s dev hub vrf t2" % host)
        r1.cmd("nft delete table inet f")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
