#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
EVPN routes leaked between two tenant VRFs, an ordinary one and a
downstream VNI one, and the forwarding path their traffic takes, as
evpn-route-next-hop sets it.

    h1 --- r1-eth1 [r1] r1-eth0 --- r2-eth0 [r2]
                       r1-eth2 --- r2-eth1

r1 and r2 are VTEPs with one VXLAN device each (vxlan48, VLAN to VNI
mapping on the bridge br_default). r2 has the vrf entry hub (L3VNI 1000,
SVI vlan100, 203.0.113.0/24 and 2001:db8:113::/64 on a dummy) and tenant
(L3VNI 3002, SVI vlan300, 203.0.120.0/24 and 2001:db8:120::/64 on a
dummy, it imports 65000:1000 too). r1 has hub (L3VNI 1000, SVI vlan100,
it imports 65000:1000 and 65000:3002), t2 (no L3VNI, h1's subnets
192.168.2.0/24 and 2001:db8:2::/64 on r1-eth1) and t3 (L3VNI 4000, SVI
vlan400, no host). hub and t2 import from each other, t3 imports from
hub (import-from-instance), in both families, and advertises what it has
as EVPN IP prefix routes. The kernel routes "default dev hub" in t2 send
everything else of t2 through hub.

In hub on r1, 203.0.113.0/24 is an ordinary EVPN route (VNI 1000, hub's
own) and 203.0.120.0/24 a downstream VNI route (VNI 3002), the same for
the IPv6 prefixes. All are leaked into t2 and t3. An nftables rule on r1
that drops what t2 sends out of hub's interfaces (vlan100, the VRF device
hub) stands in for a filter of hub.

The setting, of t2's family and of its entry for hub, decides how both
leaked routes forward: source-instance (the default) as "dev hub", so
their traffic passes hub's VRF device and is looked up again in hub;
direct with the route's own EVPN forwarding, the ordinary route to r2's
VTEP on hub's SVI vlan100, the downstream VNI route with VNI 3002 on
vxlan48, past hub's filter. The tests run in order and change the setting
at run time.

The second link carries a second EVPN session between r1 and r2 when a test
adds it: hub then has two paths of each route, both through r2's VTEP, and
leaks both. A copy through hub's VRF device has one next hop whatever paths
hub has, and so does a direct copy, whose paths both go to r2's VTEP.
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
from lib.mgmt_edit import (
    edits_ok,
    vrf_edits,
    vrf_xpath,
)
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib import bgp_copies

pytestmark = [pytest.mark.bgpd]

R1_VTEP = "10.0.0.1"
R2_VTEP = "10.0.0.2"
# the second session's addresses, on the second link
R1_SECOND = "10.0.1.1"
R2_SECOND = "10.0.1.2"
HUB_L3VNI = 1000
# read as an MPLS label this one has the bit of a valid label, HUB_L3VNI does not
TENANT_L3VNI = 3002
T3_L3VNI = 4000
# hub's own EVPN route and the downstream VNI route of each family, as r2
# originates them in hub and in tenant, and the address r2 answers on in
# each; h1 and its subnet.
FAMILIES = {
    "ipv4": {
        "ordinary": "203.0.113.0/24",
        "ordinary_host": "203.0.113.1",
        "dvni": "203.0.120.0/24",
        "dvni_host": "203.0.120.1",
        "h1": "192.168.2.2",
        "h1_subnet": "192.168.2.0/24",
        "any": "0.0.0.0",
    },
    "ipv6": {
        "ordinary": "2001:db8:113::/64",
        "ordinary_host": "2001:db8:113::1",
        "dvni": "2001:db8:120::/64",
        "dvni_host": "2001:db8:120::1",
        "h1": "2001:db8:2::2",
        "h1_subnet": "2001:db8:2::/64",
        "any": "::",
    },
}
PINGS = 3
LEAF = "evpn-route-next-hop"


def build_topo(tgen):
    "r1 and r2 on one underlay link, h1 behind r1 in t2."
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth0", "r2-eth0")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth2", "r2-eth1")
    tgen.add_host("h1", "192.168.2.2/24", "via 192.168.2.1")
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
        "sysctl -w net.ipv6.conf.all.forwarding=1",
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
    "Build the VTEPs, t2 and its routes through hub, t3, start FRR."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    h1 = tgen.gears["h1"]

    _plumb_svd(r1, R1_VTEP, {100: (HUB_L3VNI, "hub"), 400: (T3_L3VNI, "t3")})
    _run(
        r1,
        [
            "ip link add t2 type vrf table 1010",
            "ip link set dev t2 up",
            "ip link set dev r1-eth1 master t2",
            "ip link set dev r1-eth1 up",
            "ip route add default dev hub vrf t2",
            "ip -6 route add default dev hub vrf t2",
        ],
    )
    _run(
        h1,
        [
            "ip -6 address add 2001:db8:2::2/64 dev h1-eth0 nodad",
            "ip -6 route add default via 2001:db8:2::1",
        ],
    )

    _plumb_svd(r2, R2_VTEP, {100: (HUB_L3VNI, "hub"), 300: (TENANT_L3VNI, "tenant")})
    commands = []
    for name, vrf, number in (("lo113", "hub", 113), ("lo120", "tenant", 120)):
        commands += [
            "ip link add %s type dummy" % name,
            "ip link set dev %s master %s" % (name, vrf),
            "ip address add 203.0.%d.1/24 dev %s" % (number, name),
            "ip -6 address add 2001:db8:%d::1/64 dev %s nodad" % (number, name),
            "ip link set dev %s up" % name,
        ]
    _run(r2, commands)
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


def _host(address):
    """An address as the tests compare it: a VTEP in an IPv4-mapped IPv6
    next hop as the IPv4 address."""
    if address and address.startswith("::ffff:") and "." in address:
        return address[len("::ffff:") :]
    return address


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


def _gateway(entry):
    "The gateway of a kernel nexthop, also one of the other family (via)."
    via = entry.get("via")
    if isinstance(via, dict):
        return _host(via.get("host"))
    return _host(entry.get("gateway"))


def _kernel_nexthops(router, vrf, prefix):
    """The leaf nexthops of the kernel route prefix in vrf: dev, gateway,
    onlink and the VXLAN encap id (None without one). [] without the
    route."""
    family = "-6" if ":" in prefix else "-4"
    routes = json.loads(
        router.cmd_raises("ip %s -j route show vrf %s %s" % (family, vrf, prefix))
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
                "gateway": _gateway(entry),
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
    family = "ipv6" if ":" in prefix else "ip"
    output = router.vtysh_cmd(
        "show %s route vrf %s %s json" % (family, vrf, prefix), isjson=True
    )
    for route in output.get(prefix, []):
        if not route.get("installed"):
            continue
        logger.info("%s: zebra route %s in %s: %s", router.name, prefix, vrf, route)
        return [
            {
                "ip": _host(nh.get("ip")),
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


def _bgp_best_path(router, vrf, prefix):
    "bgpd's best path of prefix in vrf as JSON, None without one."
    family = "ipv6" if ":" in prefix else "ipv4"
    output = router.vtysh_cmd(
        "show bgp vrf %s %s unicast %s json" % (vrf, family, prefix), isjson=True
    )
    for path in output.get("paths", []):
        if path.get("bestpath", {}).get("overall"):
            logger.info(
                "%s: bgp best path %s in %s: %s", router.name, prefix, vrf, path
            )
            return path
    return None


def _bgp_best(router, vrf, prefix):
    """bgpd's best path of prefix in vrf: its global next hops and their
    interfaces, the VRF of the next hop, and what it shows of a VNI or a
    label. None without a best path."""
    path = _bgp_best_path(router, vrf, prefix)
    if path is None:
        return None
    nexthops = [
        nh for nh in path.get("nexthops", []) if nh.get("scope", "global") == "global"
    ]
    return {
        "nexthops": [_host(nh.get("ip")) for nh in nexthops],
        "interfaces": [nh.get("interface") for nh in nexthops],
        "nhVrfName": path.get("nhVrfName"),
        "vni": path.get("vni"),
        "remoteLabels": path.get("remoteLabels"),
    }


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


# The forms of a leaked route in the three views


def _kernel_form(form):
    "The kernel nexthops of a route leaked from hub of form."
    return {
        "source-instance": [
            {"dev": "hub", "gateway": None, "onlink": False, "encap": None}
        ],
        "direct": [
            {
                "dev": "vxlan48",
                "gateway": R2_VTEP,
                "onlink": True,
                "encap": TENANT_L3VNI,
            }
        ],
        "ordinary": [
            {"dev": "vlan100", "gateway": R2_VTEP, "onlink": True, "encap": None}
        ],
    }[form]


def _zebra_form(form):
    "zebra's nexthops of a route leaked from hub of form."
    return {
        "source-instance": [
            {
                "ip": None,
                "interfaceName": "hub",
                "vrf": "hub",
                "labels": [],
                "onLink": False,
            }
        ],
        "direct": [
            {
                "ip": R2_VTEP,
                "interfaceName": "vxlan48",
                "vrf": "default",
                "labels": [TENANT_L3VNI],
                "onLink": True,
            }
        ],
        "ordinary": [
            {
                "ip": R2_VTEP,
                "interfaceName": "vlan100",
                "vrf": "hub",
                "labels": [],
                "onLink": True,
            }
        ],
    }[form]


def _bgp_form(form, family):
    "bgpd's best path of a route leaked from hub of form."
    if form == "source-instance":
        return {
            "nexthops": [FAMILIES[family]["any"]],
            "interfaces": ["hub"],
            "nhVrfName": "hub",
            "vni": None,
            "remoteLabels": None,
        }
    return {
        "nexthops": [R2_VTEP],
        "interfaces": [None],
        "nhVrfName": "hub",
        "vni": str(TENANT_L3VNI) if form == "direct" else None,
        "remoteLabels": None,
    }


def _kind_form(kind, form):
    """The form of hub's route of kind ("dvni" or "ordinary") leaked as the
    setting form says: direct is the route's own forwarding, which differs
    by kind; source-instance is "dev hub" for both."""
    if form == "direct" and kind == "ordinary":
        return "ordinary"
    return form


def _expect_leaked(vrf, form, families=("ipv4", "ipv6")):
    """The downstream VNI route and the ordinary EVPN route of each family
    leaked into vrf on r1 have form in the kernel, in zebra and in bgpd."""
    r1 = get_topogen().gears["r1"]
    for family in families:
        prefixes = FAMILIES[family]
        for kind in ("dvni", "ordinary"):
            leaked = _kind_form(kind, form)
            _expect_kernel(r1, vrf, prefixes[kind], _kernel_form(leaked))
            _expect_zebra(r1, vrf, prefixes[kind], _zebra_form(leaked))
            _expect_bgp(r1, vrf, prefixes[kind], _bgp_form(leaked, family))


def _expect_route_leak(vrf, value):
    "show bgp vrf VRF FAMILY unicast route-leak: hub's value is value."
    r1 = get_topogen().gears["r1"]
    for family in FAMILIES:

        def leak():
            output = r1.vtysh_cmd(
                "show bgp vrf %s %s unicast route-leak json" % (vrf, family),
                isjson=True,
            )
            return output.get("evpnRouteNextHop")

        _, result = topotest.run_and_expect(leak, {"hub": value}, count=30, wait=1)
        assert result == {"hub": value}, "%s %s: %s" % (vrf, family, result)


# The setting


def _family_xpath(vrf, family):
    return vrf_xpath(vrf, "/frr-bgp:bgp/address-family/%s-unicast" % family)


def _family_leaf(vrf, family):
    return _family_xpath(vrf, family) + "/vpn-leaking/" + LEAF


def _entry_leaf(vrf, family, source="hub"):
    return _family_xpath(
        vrf, family
    ) + "/vpn-leaking/import-from-instance[instance='%s']/%s" % (source, LEAF)


def _merge_leaf(vrf, family, value, entry):
    leaking = {LEAF: value}
    if entry:
        leaking = {"import-from-instance": [{"instance": "hub", LEAF: value}]}
    content = {
        "name": vrf,
        "frr-bgp:bgp": {
            "address-family": {"%s-unicast" % family: {"vpn-leaking": leaking}}
        },
    }
    return ("merge", vrf_xpath(vrf), {"frr-vrf:vrf": [content]})


def _set(vrf="t2", family_value=None, entry_value=None):
    """Write the setting of vrf in both families in one commit: the
    family's and the entry's for hub, each removed where None."""
    edits = []
    for family in FAMILIES:
        for value, entry, xpath in (
            (family_value, False, _family_leaf(vrf, family)),
            (entry_value, True, _entry_leaf(vrf, family)),
        ):
            if value is None:
                edits.append(("remove", xpath, None))
            else:
                edits.append(_merge_leaf(vrf, family, value, entry))
    edits_ok(get_topogen().gears["r1"], edits)


# Filters and pings


def _nft_counters_r2(r2):
    """Counters on r2 of the echo requests that arrive for each address on
    the SVI of its own VNI: vlan100 is VNI 1000 (hub), vlan300 VNI 3002
    (tenant). Prerouting sees the SVI before the VRF device."""
    commands = [
        "nft add table inet m",
        "nft 'add chain inet m pre { type filter hook prerouting priority -300 ; }'",
    ]
    for family, (ip, icmp) in (
        ("ipv4", ("ip", "icmp")),
        ("ipv6", ("ip6", "icmpv6")),
    ):
        prefixes = FAMILIES[family]
        commands += [
            "nft add rule inet m pre iifname vlan100 %s daddr %s %s type "
            'echo-request counter comment \\"hub-req-%s\\"'
            % (ip, prefixes["ordinary_host"], icmp, family),
            "nft add rule inet m pre iifname vlan300 %s daddr %s %s type "
            'echo-request counter comment \\"tenant-req-%s\\"'
            % (ip, prefixes["dvni_host"], icmp, family),
        ]
    _run(r2, commands)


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


# The filter of hub on r1, each rule with a counter:
# - hub-dev: t2's traffic into hub's VRF device (dropped if drop),
# - hub-svi: t2's traffic straight out of hub's SVI (dropped if drop),
# - hub-in: traffic from hub into t2 (dropped if drop_replies),
# - t2-vxlan: t2's traffic straight out of vxlan48 (never dropped).
# ICMPv6 neighbor discovery passes, it is no traffic of h1.
def _r1_filter(r1, drop=True, drop_replies=False):
    r1.cmd("nft delete table inet f")
    _run(
        r1,
        [
            "nft add table inet f",
            "nft 'add chain inet f c { type filter hook forward priority 0 ; }'",
            "nft add rule inet f c iifname t2 oifname hub counter %s "
            'comment \\"hub-dev\\"' % ("drop" if drop else "accept"),
            "nft add rule inet f c iifname t2 oifname vlan100 counter %s "
            'comment \\"hub-svi\\"' % ("drop" if drop else "accept"),
            "nft add rule inet f c iifname hub oifname '{ r1-eth1, t2 }' counter %s "
            'comment \\"hub-in\\"' % ("drop" if drop_replies else "accept"),
            "nft add rule inet f c iifname t2 oifname vxlan48 counter "
            'comment \\"t2-vxlan\\"',
        ],
    )


def _ping(destination):
    "Echo replies h1 gets for PINGS requests to destination."
    family = "-6" if ":" in destination else "-4"
    output = (
        get_topogen()
        .gears["h1"]
        .run("ping %s -c %d -i 0.2 -W 1 %s" % (family, PINGS, destination))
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


def _expect_pings(form):
    """h1 pings r2's address behind each leaked route of each family.
    source-instance: the requests go into hub's VRF device, hub's filter
    drops them all, and without the filter they reach r2 through hub's own
    route. direct: the ordinary route's requests leave t2 straight out of
    hub's SVI, where hub's filter drops them as well, the downstream VNI
    route's out of vxlan48, past hub's filter, and reach tenant with VNI
    3002."""
    r1 = get_topogen().gears["r1"]
    for family, prefixes in FAMILIES.items():
        for kind, host, counter in (
            ("dvni", prefixes["dvni_host"], "tenant-req-%s" % family),
            ("ordinary", prefixes["ordinary_host"], "hub-req-%s" % family),
        ):
            _expect_pings_of(_kind_form(kind, form), host, counter)
    r1.cmd("nft delete table inet f")


def _expect_pings_of(leaked, host, counter):
    """h1 pings host through t2's leaked route of the form leaked, first
    against hub's filter, then without it. counter counts the requests that
    reach r2."""
    r1 = get_topogen().gears["r1"]
    # the counters of t2's requests, by the way they leave t2
    way = {
        "source-instance": "hub-dev",
        "ordinary": "hub-svi",
        "direct": "t2-vxlan",
    }[leaked]
    _wait_reachable(host)
    _r1_filter(r1)
    replies, delta = _ping_counted(host)
    for name in ("hub-dev", "hub-svi", "t2-vxlan"):
        assert delta[name] == (PINGS if name == way else 0), (host, delta)
    if leaked == "direct":
        assert delta[counter] == PINGS, (host, delta)
        assert replies == PINGS, (host, delta)
    else:
        assert replies == 0, (host, delta)
        assert delta[counter] == 0, (host, delta)

    _r1_filter(r1, drop=False)
    replies, delta = _ping_counted(host)
    assert replies == PINGS, (host, delta)
    assert delta[counter] == PINGS, (host, delta)
    assert delta["hub-in"] == PINGS, (host, delta)
    for name in ("hub-dev", "hub-svi", "t2-vxlan"):
        assert delta[name] == (PINGS if name == way else 0), (host, delta)


def _t3_updates():
    """The version of t3's downstream VNI routes in bgpd: it grows each time
    bgpd processes the route again, also for an import of the same path."""
    r1 = get_topogen().gears["r1"]
    updates = {}
    for family, prefixes in FAMILIES.items():
        output = r1.vtysh_cmd(
            "show bgp vrf t3 %s unicast %s json" % (family, prefixes["dvni"]),
            isjson=True,
        )
        assert "version" in output, "r1: no route %s in t3" % prefixes["dvni"]
        updates[family] = output["version"]
    return updates


def _t3_type5():
    """r2's EVPN IP prefix routes that r1 advertises from t3 (route target
    of VNI 4000), by prefix: the next hops of their paths."""
    output = (
        get_topogen()
        .gears["r2"]
        .vtysh_cmd("show bgp l2vpn evpn route type 5 json", isjson=True)
    )
    found = {}
    for entry in output.values():
        if not isinstance(entry, dict):
            continue
        for route in entry.values():
            if not isinstance(route, dict):
                continue
            for paths in route.get("paths", []):
                for path in paths if isinstance(paths, list) else [paths]:
                    ecom = path.get("extendedCommunity", {}).get("string", "")
                    if "RT:65000:%d" % T3_L3VNI not in ecom.split():
                        continue
                    prefix = "%s/%s" % (path.get("ip"), path.get("ipLen"))
                    found.setdefault(prefix, set()).update(
                        _host(nh.get("ip")) for nh in path.get("nexthops", [])
                    )
    return {prefix: sorted(nexthops) for prefix, nexthops in found.items()}


def _expect_t3_type5():
    """t3 advertises its copies of both routes of each family as EVPN IP
    prefix routes with r1's VTEP as next hop, whatever form the copies
    have: a copy through hub's VRF device is announced as every other."""
    expected = {
        prefixes[kind]: [R1_VTEP]
        for prefixes in FAMILIES.values()
        for kind in ("dvni", "ordinary")
    }

    def test_func():
        found = _t3_type5()
        return {prefix: found.get(prefix) for prefix in expected}

    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "r2: type-5 routes of t3: %s, expected %s" % (
        result,
        expected,
    )


def _expect_state(form, t3_before):
    """t2's leaked routes have form in every view and its pings follow it;
    t3, which imports from hub as well, keeps the default form and was not
    imported again."""
    _expect_route_leak("t2", form)
    _expect_leaked("t2", form)
    _expect_pings(form)
    _expect_leaked("t3", "source-instance")
    assert _t3_updates() == t3_before, "t3 was imported again"


# Tests


def test_routes_converged():
    """hub, t2 and t3 on r1 have both routes of each family installed, r2's
    hub and tenant have h1's subnets."""
    tgen = _skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for prefixes in FAMILIES.values():
        for vrf in ("hub", "t2", "t3"):
            for prefix in (prefixes["ordinary"], prefixes["dvni"]):
                test_func = partial(_zebra_nexthops, r1, vrf, prefix)
                _, result = topotest.run_and_expect(
                    lambda f=test_func: bool(f()), True, count=120, wait=1
                )
                if not result:
                    _dump_state()
                assert result, "r1: %s not installed in %s" % (prefix, vrf)
        for router, vrf in ((r1, "hub"), (r2, "hub"), (r2, "tenant")):
            test_func = partial(_zebra_nexthops, router, vrf, prefixes["h1_subnet"])
            _, result = topotest.run_and_expect(
                lambda f=test_func: bool(f()), True, count=120, wait=1
            )
            if not result:
                _dump_state()
            assert result, "%s: %s not installed in %s" % (
                router.name,
                prefixes["h1_subnet"],
                vrf,
            )
    bgp_copies.check("test_routes_converged")


def _dump_state():
    "Log the BGP and EVPN state of both VTEPs for a failure."
    tgen = get_topogen()
    commands = (
        "show bgp vrf all ipv4 unicast",
        "show bgp vrf all ipv6 unicast",
        "show bgp ipv4 vpn",
        "show bgp ipv6 vpn",
        "show bgp l2vpn evpn route type 5",
        "show evpn vni",
        "show ip route vrf all",
        "show ipv6 route vrf all",
    )
    for name in ("r1", "r2"):
        for command in commands:
            logger.info(
                "%s: %s:\n%s", name, command, tgen.gears[name].vtysh_cmd(command)
            )


def test_hub_kernel_routes():
    """In hub, the ordinary EVPN route goes out hub's SVI vlan100 without an
    encap, the downstream VNI route out vxlan48 with encap id 3002: the
    source of every leak below."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    for prefixes in FAMILIES.values():
        _expect_kernel(r1, "hub", prefixes["ordinary"], _kernel_form("ordinary"))
        _expect_kernel(r1, "hub", prefixes["dvni"], _kernel_form("direct"))
    bgp_copies.check("test_hub_kernel_routes")


def test_hub_bgp_routes():
    """bgpd's view in hub: the downstream VNI path shows VNI 3002, the
    ordinary one VNI 1000, neither has a label of an L3VPN."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    for prefixes in FAMILIES.values():
        for prefix, vni in (
            (prefixes["ordinary"], HUB_L3VNI),
            (prefixes["dvni"], TENANT_L3VNI),
        ):
            _expect_bgp(
                r1,
                "hub",
                prefix,
                {
                    "nexthops": [R2_VTEP],
                    "interfaces": [None],
                    "nhVrfName": None,
                    "vni": str(vni),
                    "remoteLabels": None,
                },
            )
    bgp_copies.check("test_hub_bgp_routes")


def test_default_source_instance():
    """Neither layer set: both leaked routes go "dev hub" without a next hop
    address, a VNI and a router MAC, in t2 (no L3VNI) and in t3 (an L3VNI of
    its own), in both families."""
    _skip_on_failure()
    _expect_route_leak("t2", "source-instance")
    _expect_route_leak("t3", "source-instance")
    _expect_leaked("t2", "source-instance")
    _expect_leaked("t3", "source-instance")
    _expect_t3_type5()
    bgp_copies.check("test_default_source_instance")


def test_ping_default_source_instance():
    """With the default the requests of both leaked routes pass hub's
    filter in both directions."""
    _skip_on_failure()
    _expect_pings("source-instance")
    bgp_copies.check("test_ping_default_source_instance")


def test_family_direct():
    """direct at the family layer, the entry unset: t2's copies take the
    routes' own forwarding, the downstream VNI one keeps VNI 3002 on
    vxlan48 and its traffic bypasses hub's filter, the ordinary one goes
    to r2's VTEP on hub's SVI. t3 does not change."""
    _skip_on_failure()
    before = _t3_updates()
    _set(family_value="direct")
    _expect_state("direct", before)
    bgp_copies.check("test_family_direct")


def test_family_direct_entry_source_instance():
    "The family direct, the entry source-instance: the entry's value holds."
    _skip_on_failure()
    before = _t3_updates()
    _set(family_value="direct", entry_value="source-instance")
    _expect_state("source-instance", before)
    bgp_copies.check("test_family_direct_entry_source_instance")


def test_family_source_instance_entry_direct():
    "The family source-instance written, the entry direct: the entry's holds."
    _skip_on_failure()
    before = _t3_updates()
    _set(family_value="source-instance", entry_value="direct")
    _expect_state("direct", before)
    bgp_copies.check("test_family_source_instance_entry_direct")


def test_entry_direct_family_unset():
    "direct at the entry layer, the family unset (the default): direct."
    _skip_on_failure()
    before = _t3_updates()
    _set(entry_value="direct")
    _expect_state("direct", before)
    bgp_copies.check("test_entry_direct_family_unset")


def test_entry_unset_back_to_default():
    """Both layers unset again: the copy goes back to "dev hub" at run
    time."""
    _skip_on_failure()
    before = _t3_updates()
    _set()
    _expect_state("source-instance", before)
    bgp_copies.check("test_entry_unset_back_to_default")


def _withdraw_announce(form):
    """r2 withdraws the downstream VNI routes and the ordinary ones (lo120
    and lo113 down) and announces them again (up): t2's copies go and come
    back in form."""
    tgen = get_topogen()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for device in ("lo120", "lo113"):
        r2.cmd_raises("ip link set dev %s down" % device)
    for prefixes in FAMILIES.values():
        for kind in ("dvni", "ordinary"):
            _expect_kernel(r1, "t2", prefixes[kind], [])
            _expect_zebra(r1, "t2", prefixes[kind], None)
            _expect_bgp(r1, "t2", prefixes[kind], None)
    for device in ("lo120", "lo113"):
        r2.cmd_raises("ip link set dev %s up" % device)
    _expect_leaked("t2", form)
    _expect_pings(form)


def test_withdraw_announce_source_instance():
    "The source route withdrawn and announced again with the default."
    _skip_on_failure()
    _withdraw_announce("source-instance")
    bgp_copies.check("test_withdraw_announce_source_instance")


def test_withdraw_announce_direct():
    "The source route withdrawn and announced again with direct."
    _skip_on_failure()
    _set(family_value="direct")
    _expect_leaked("t2", "direct")
    _withdraw_announce("direct")
    _set()
    _expect_leaked("t2", "source-instance")
    bgp_copies.check("test_withdraw_announce_direct")


# t3 advertising every path with its next hop as gateway IP


def _t3_type5_gateways():
    """The gateway IPs of r2's EVPN IP prefix routes that r1 advertises
    from t3, by prefix: a sorted list, None for a route without one. The
    detail show is the one that gives the gateway IP."""
    output = (
        get_topogen()
        .gears["r2"]
        .vtysh_cmd("show bgp l2vpn evpn route detail type prefix json", isjson=True)
    )
    found = {}
    for entry in output.values():
        if not isinstance(entry, dict):
            continue
        for key, route in entry.items():
            if not isinstance(route, dict):
                continue
            # "[5]:[0]:[24]:[203.0.120.0]"
            fields = key.strip("[]").split("]:[")
            if len(fields) != 4:
                continue
            prefix = "%s/%s" % (fields[3], fields[2])
            for paths in route.get("paths", []):
                for path in paths if isinstance(paths, list) else [paths]:
                    ecom = path.get("extendedCommunity", {}).get("string", "")
                    if "RT:65000:%d" % T3_L3VNI not in ecom.split():
                        continue
                    gateway = _host(path.get("gatewayIP"))
                    if gateway in ("0.0.0.0", "::"):
                        gateway = None
                    found.setdefault(prefix, set()).add(gateway)
    return {prefix: sorted(gws, key=str) for prefix, gws in found.items()}


def _expect_t3_gateways(gateway, kinds=("dvni",)):
    """t3's IP prefix routes of the routes of kinds of each family carry
    gateway as gateway IP (None: none), one route per prefix; gateway None
    for a prefix t3 does not advertise when gateway is False."""
    expected = {
        prefixes[kind]: None if gateway is False else [gateway]
        for prefixes in FAMILIES.values()
        for kind in kinds
    }

    def test_func():
        found = _t3_type5_gateways()
        return {prefix: found.get(prefix) for prefix in expected}

    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "r2: gateway IPs of t3's routes: %s, expected %s" % (
        result,
        expected,
    )


def _t3_gateway_ip(enable):
    "t3 advertises its routes of both families with gateway-ip (or without)."
    edits = []
    for family in FAMILIES:
        routes = "/frr-services:l3vpn/domain[name='dc']/evpn/ip-prefix-routes/" + family
        if enable:
            evpn = {"ip-prefix-routes": {family: {"gateway-ip": "enable"}}}
            entry = {
                "name": "t3",
                "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": evpn}]},
            }
            edits.append(("merge", vrf_xpath("t3"), {"frr-vrf:vrf": [entry]}))
        else:
            edits.append(("remove", vrf_xpath("t3", routes + "/gateway-ip"), None))
    edits_ok(get_topogen().gears["r1"], edits)


def test_gateway_ip_follows_the_form():
    """t3 with gateway-ip: a copy through hub's VRF device has no next hop
    address and is advertised without a gateway IP, a direct copy with
    r2's VTEP as gateway IP. A change of the setting at run time changes
    the advertised routes in both directions."""
    _skip_on_failure()
    _t3_gateway_ip(True)
    _expect_t3_gateways(None)
    _set("t3", entry_value="direct")
    _expect_leaked("t3", "direct")
    _expect_t3_gateways(R2_VTEP)
    _set("t3")
    _expect_leaked("t3", "source-instance")
    _expect_t3_gateways(None)
    _t3_gateway_ip(False)
    _expect_t3_gateways(None)
    bgp_copies.check("test_gateway_ip_follows_the_form")


def test_destination_with_l3vni_direct():
    """t3, with an L3VNI of its own, set direct at its entry: its copies
    take the routes' own forwarding as in t2, and t2, the other importer,
    keeps the default."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    _set("t3", entry_value="direct")
    _expect_route_leak("t3", "direct")
    _expect_leaked("t3", "direct")
    _expect_t3_type5()
    _expect_route_leak("t2", "source-instance")
    _expect_leaked("t2", "source-instance")
    _set("t3")
    _expect_leaked("t3", "source-instance")
    for prefixes in FAMILIES.values():
        # what the L3VNI of t3 changes nothing of: hub's own route
        _expect_kernel(r1, "hub", prefixes["dvni"], _kernel_form("direct"))
    bgp_copies.check("test_destination_with_l3vni_direct")


# A second path of each of hub's routes


def _second_session(add):
    """Add (or remove) the second EVPN session between r1 and r2, over the
    second link."""
    tgen = get_topogen()
    for name, peer in (("r1", R2_SECOND), ("r2", R1_SECOND)):
        xpath = (
            "/frr-vrf:vrf"
            + "[name='default']/frr-bgp:bgp/neighbor[address='%s']" % (peer)
        )
        if not add:
            edits_ok(tgen.gears[name], [("remove", xpath, None)])
            continue
        neighbor = {
            "address": peer,
            "remote-as": 65000,
            "address-family": {"l2vpn-evpn": {"admin-state": "enable"}},
        }
        content = {
            "frr-vrf:vrf": [
                {"name": "default", "frr-bgp:bgp": {"neighbor": [neighbor]}}
            ]
        }
        edits_ok(tgen.gears[name], vrf_edits("merge", content))


def _bgp_paths(router, vrf, prefix):
    "The number of paths of prefix in vrf and of its multipaths in bgpd."
    family = "ipv6" if ":" in prefix else "ipv4"
    output = router.vtysh_cmd(
        "show bgp vrf %s %s unicast %s json" % (vrf, family, prefix), isjson=True
    )
    paths = output.get("paths", [])
    return {
        "paths": len(paths),
        "multipath": len([path for path in paths if path.get("multipath")]),
    }


def _expect_bgp_paths(router, vrf, prefix, count, multipath=None):
    """prefix in vrf has count paths in bgpd, all multipaths where more than one, or
    as many as multipath says."""
    expected = {"paths": count, "multipath": count if multipath is None else multipath}
    if count == 1:

        def test_func():
            return dict(_bgp_paths(router, vrf, prefix), multipath=1)

    else:
        test_func = partial(_bgp_paths, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "%s: bgp paths of %s in %s: %s, expected %s" % (
        router.name,
        prefix,
        vrf,
        result,
        expected,
    )


def _zebra_install(router, vrf, prefix):
    """Whether zebra's route prefix in vrf is installed or failed, and how
    many next hops it has, a duplicate one included. None without it."""
    family = "ipv6" if ":" in prefix else "ip"
    output = router.vtysh_cmd(
        "show %s route vrf %s %s json" % (family, vrf, prefix), isjson=True
    )
    for route in output.get(prefix, []):
        if route.get("protocol") != "bgp":
            continue
        return {
            "installed": route.get("installed", False),
            "failed": route.get("failed", False),
            "nexthops": len(route.get("nexthops", [])),
        }
    return None


def _expect_one_nexthop(vrf, prefix):
    """r1's route prefix in vrf is installed, not failed, with one next
    hop."""
    r1 = get_topogen().gears["r1"]
    expected = {"installed": True, "failed": False, "nexthops": 1}
    test_func = partial(_zebra_install, r1, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "r1: zebra route %s in %s: %s, expected %s" % (
        prefix,
        vrf,
        result,
        expected,
    )


def _expect_two_paths(form):
    """hub and t2 have two paths of each route, and t2's copies have form
    in the kernel, in zebra and in bgpd, installed with one next hop."""
    r1 = get_topogen().gears["r1"]
    for prefixes in FAMILIES.values():
        for prefix in (prefixes["dvni"], prefixes["ordinary"]):
            _expect_bgp_paths(r1, "hub", prefix, 2)
            _expect_bgp_paths(r1, "t2", prefix, 2)
            _expect_one_nexthop("hub", prefix)
            _expect_one_nexthop("t2", prefix)
        _expect_kernel(r1, "hub", prefixes["dvni"], _kernel_form("direct"))
    _expect_leaked("t2", form)


def test_two_paths_source_instance():
    """A second session gives hub two paths of each route: t2's copies
    through hub's VRF device have one next hop, "dev hub", in both
    families, and their traffic still passes hub."""
    _skip_on_failure()
    _second_session(True)
    _expect_two_paths("source-instance")
    _expect_pings("source-instance")
    bgp_copies.check("test_two_paths_source_instance")


def test_two_paths_direct():
    """direct with two paths: one next hop, VNI 3002 to r2's VTEP on
    vxlan48, in both families."""
    _skip_on_failure()
    _set(family_value="direct")
    _expect_two_paths("direct")
    _expect_pings("direct")
    bgp_copies.check("test_two_paths_direct")


def test_two_paths_back_to_default():
    """Back to the default with both paths, then the second session goes:
    one path again, "dev hub"."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    _set()
    _expect_two_paths("source-instance")
    _second_session(False)
    for prefixes in FAMILIES.values():
        _expect_bgp_paths(r1, "hub", prefixes["dvni"], 1)
        _expect_bgp_paths(r1, "t2", prefixes["dvni"], 1)
    _expect_leaked("t2", "source-instance")
    bgp_copies.check("test_two_paths_back_to_default")


def _t3_imports_tenant(add):
    """t3 imports r2's tenant routes (route target 65000:3002) from EVPN
    as well, or no more."""
    xpath = (
        "/frr-vrf:vrf[name='t3']/frr-services:l3vpn/domain[name='dc']/evpn/route-target"
    )
    if not add:
        edits_ok(get_topogen().gears["r1"], [("remove", xpath, None)])
        return
    content = {
        "frr-vrf:vrf": [
            {
                "name": "t3",
                "type": "tenant",
                "frr-services:l3vpn": {
                    "domain": [
                        {
                            "name": "dc",
                            "evpn": {
                                "route-target": {
                                    "import": {
                                        "as2": [
                                            {
                                                "global-admin": 65000,
                                                "local-admin": TENANT_L3VNI,
                                            }
                                        ],
                                        "auto-route-target": "always",
                                    }
                                }
                            },
                        }
                    ]
                },
            }
        ]
    }
    edits_ok(get_topogen().gears["r1"], vrf_edits("merge", content))


def _without_vrf(nexthops):
    """zebra's nexthops sorted by interface, without the VRF of each: the
    VRF of the next hop of t3's own EVPN path and of the direct copy from
    hub are no part of what this compares."""
    return sorted(
        ({k: v for k, v in nh.items() if k != "vrf"} for nh in nexthops),
        key=lambda nh: str(nh["interfaceName"]),
    )


def _sorted_nexthops(router, vrf, prefix):
    nexthops = _zebra_nexthops(router, vrf, prefix)
    if nexthops is None:
        return None
    return _without_vrf(nexthops)


def test_own_path_beside_a_copy_through_the_source_vrf():
    """t3 imports the downstream VNI route of each family from EVPN as well:
    its own path (VNI 3002 on vxlan48) is the best one and carries the traffic
    alone, beside the equal copy from hub through hub's VRF device. Without
    the own path the copy carries it."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    _t3_imports_tenant(True)
    for prefixes in FAMILIES.values():
        prefix = prefixes["dvni"]
        _expect_bgp_paths(r1, "t3", prefix, 2, multipath=0)
        expected = _without_vrf(_zebra_form("direct"))
        test_func = partial(_sorted_nexthops, r1, "t3", prefix)
        _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
        assert result == expected, "r1: zebra route %s in t3: %s, expected %s" % (
            prefix,
            result,
            expected,
        )
    _t3_imports_tenant(False)
    for prefixes in FAMILIES.values():
        _expect_bgp_paths(r1, "t3", prefixes["dvni"], 1)
    _expect_leaked("t3", "source-instance")
    bgp_copies.check("test_own_path_beside_a_copy_through_the_source_vrf")


def test_gateway_ip_withdraw_announce():
    """t3 with gateway-ip: r2 withdraws the source routes (lo120 and lo113
    down), t3's copies go and so do their IP prefix routes; announced
    again, the new copies are advertised again."""
    tgen = _skip_on_failure()
    r2 = tgen.gears["r2"]
    kinds = ("dvni", "ordinary")
    _t3_gateway_ip(True)
    _expect_t3_gateways(None, kinds)
    for device in ("lo120", "lo113"):
        r2.cmd_raises("ip link set dev %s down" % device)
    _expect_t3_gateways(False, kinds)
    for device in ("lo120", "lo113"):
        r2.cmd_raises("ip link set dev %s up" % device)
    _expect_leaked("t3", "source-instance")
    _expect_t3_gateways(None, kinds)
    _t3_gateway_ip(False)
    _expect_t3_type5()
    bgp_copies.check("test_gateway_ip_withdraw_announce")


def _labeled_neighbor(add):
    """r1's default instance imports hub and forwards by EVPN as hub does, and r2 is a
    neighbor of it for labeled unicast over the second link. Or no more."""
    tgen = get_topogen()
    families = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
    neighbor = families + "/neighbor[address='%s']"
    leaking = families + "/address-family/ipv4-unicast/vpn-leaking"
    if not add:
        edits_ok(
            tgen.gears["r1"],
            [
                ("remove", neighbor % R2_SECOND, None),
                ("remove", leaking, None),
            ],
        )
        edits_ok(tgen.gears["r2"], [("remove", neighbor % R1_SECOND, None)])
        return
    for name, peer in (("r1", R2_SECOND), ("r2", R1_SECOND)):
        bgp = {
            "neighbor": [
                {
                    "address": peer,
                    "remote-as": 65000,
                    "address-family": {
                        "ipv4-labeled-unicast": {"admin-state": "enable"}
                    },
                }
            ]
        }
        if name == "r1":
            bgp["address-family"] = {
                "ipv4-unicast": {
                    "vpn-leaking": {
                        "import-from-instance": [{"instance": "hub", LEAF: "direct"}],
                    },
                }
            }
        content = {"frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": bgp}]}
        edits_ok(tgen.gears[name], vrf_edits("merge", content))


def test_labeled_neighbor_hears_no_vni():
    """The default instance has the EVPN routes of hub, which forward by EVPN: the
    label of the downstream one is a VNI. A neighbor for labeled unicast hears them
    with r1 as the next hop and r1's own labels. Where the next hop is to stay there is
    no label to send, and so no route. A VNI in its place is a label without the bottom
    of the stack, for which r2 ends the session each time."""
    tgen = _skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    show = "show bgp ipv4 labeled-unicast %s json"
    prefixes = [FAMILIES["ipv4"][kind] for kind in ("ordinary", "dvni")]

    def heard():
        "{prefix: its labels} of what r2 has from r1"
        out = r2.vtysh_cmd(
            "show bgp ipv4 labeled-unicast neighbors %s routes json" % R1_SECOND,
            isjson=True,
        )
        found = {}
        for prefix in out.get("routes", {}):
            for path in r2.vtysh_cmd(show % prefix, isjson=True).get("paths", []):
                found.setdefault(prefix, []).extend(path.get("remoteLabels", []))
        return found

    def own_labels():
        "The same with the labels that r1 has for the prefixes"
        return {
            prefix: [r1.vtysh_cmd(show % prefix, isjson=True).get("localLabel")]
            for prefix in prefixes
        }

    def check():
        found = {p: labels for p, labels in heard().items() if p in prefixes}
        due = own_labels()
        return None if found == due else "r2 has %s, not %s" % (found, due)

    def sent():
        "The prefixes that r1 has sent to r2"
        out = r1.vtysh_cmd(
            "show bgp ipv4 labeled-unicast neighbors %s advertised-routes json"
            % R2_SECOND,
            isjson=True,
        )
        return set(prefixes) & set(out.get("advertisedRoutes", {}))

    _labeled_neighbor(True)
    for prefix in prefixes:
        _expect_bgp_paths(r1, "default", prefix, 1)
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, result
    assert sent() == set(prefixes)

    unchanged = {
        "address": R2_SECOND,
        "remote-as": 65000,
        "address-family": {
            "ipv4-labeled-unicast": {"send-unchanged": {"next-hop": True}}
        },
    }
    content = {
        "frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": {"neighbor": [unchanged]}}]
    }
    # r2 would refuse them, the next hop is its own address: what r1 sends counts

    def nothing_sent():
        found = sent()
        return "r1 sends %s, and has no label for them" % found if found else None

    def session():
        "How often the session has ended, and r1's word for the last time"
        out = r1.vtysh_cmd("show bgp neighbors %s json" % R2_SECOND, isjson=True)
        return [
            out[R2_SECOND].get(key)
            for key in ("connectionsDropped", "lastNotificationReason")
        ]

    before = session()
    edits_ok(r1, vrf_edits("merge", content))
    _, result = topotest.run_and_expect(nothing_sent, None, count=60, wait=1)
    assert result is None, result
    assert session() == before, "r2 has refused what r1 sends"

    _labeled_neighbor(False)
    for prefix in prefixes:
        _expect_bgp_paths(r1, "default", prefix, 0)
    bgp_copies.check("test_labeled_neighbor_hears_no_vni")


def test_tags_name_the_vni():
    "The show of the tags has the routes of r2 with their VNIs. No JSON there."
    tgen = _skip_on_failure()
    out = tgen.gears["r1"].vtysh_cmd("show bgp l2vpn evpn all tags")
    for vni in (HUB_L3VNI, TENANT_L3VNI):
        assert " vni/%d\n" % vni in out.replace("\r", ""), out
    assert "notag/" not in out, out


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
