#!/usr/bin/env python
# SPDX-License-Identifier: GPL-2.0-or-later

# Copyright (c) 2025 Tuetuopay <tuetuopay@me.com>

"""
Test if route-map set for EVPN fields works.
"""

import os
import sys
import json
import pytest
import functools

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok
from lib.topogen import TopoRouter, Topogen, get_topogen
from lib.topolog import logger

# L2VNIs on r1: VNI -> (subnet prefix, host MAC). Each has one host,
# advertised as RT-2 MAC+IP route, and its subnet is advertised as RT-5.
L2VNIS = {
    20: ("192.168.20", "02:00:00:00:20:05"),
    30: ("192.168.30", "02:00:00:00:30:05"),
}
RT5_PREFIXES = ["10.10.10.10/32"] + ["{}.0/24".format(n) for n, _ in L2VNIS.values()]


def host_ip(vni):
    return "{}.5".format(L2VNIS[vni][0])


def rt2_macip(vni):
    return "[2]:[0]:[48]:[{}]:[32]:[{}]".format(L2VNIS[vni][1], host_ip(vni))


def rt2_mac_only(vni):
    return "[2]:[0]:[48]:[{}]".format(L2VNIS[vni][1])


def rt5(prefix):
    addr, plen = prefix.split("/")
    return "[5]:[0]:[{}]:[{}]".format(plen, addr)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    topodef = {"s1": ("c1", "r1"), "s2": ("r1", "r2")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    tgen.net["r1"].cmd(
        """
ip link add br10 up type bridge
ip link add vxlan10 up master br10 type vxlan id 10 dstport 4789 local 10.0.0.2 nolearning
        """
    )
    # brN is the SVI of L2VNI N. Its address puts the host on a connected
    # subnet, so the static neighbor turns into an RT-2 MAC+IP route, and
    # r1/frr.conf redistributes the subnet as RT-5 route. These addresses
    # are also why r1/frr.conf pins the router-id.
    for vni, (net, mac) in L2VNIS.items():
        tgen.net["r1"].cmd(
            """
ip link add br{vni} up type bridge
ip link add vxlan{vni} up master br{vni} type vxlan id {vni} dstport 4789 local 10.0.0.2 nolearning
ip addr add {net}.1/24 dev br{vni}
ip link add host{vni} up master br{vni} type dummy
bridge fdb add {mac} dev host{vni} master static
ip neigh add {ip} lladdr {mac} dev br{vni}
            """.format(
                vni=vni, net=net, mac=mac, ip=host_ip(vni)
            )
        )
    tgen.net["r2"].cmd(
        """
ip link add br10 up type bridge
ip link add vxlan10 up master br10 type vxlan id 10 dstport 4789 local 10.0.0.3 nolearning
        """
    )
    # r2 has the L2VNIs too, without an address: it knows r1's hosts from
    # their RT-2 routes and routes to them through the L3VNI.
    for vni in L2VNIS:
        tgen.net["r2"].cmd(
            """
ip link add br{vni} up type bridge
ip link add vxlan{vni} up master br{vni} type vxlan id {vni} dstport 4789 local 10.0.0.3 nolearning
            """.format(
                vni=vni
            )
        )

    for name, router in tgen.routers().items():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])

    tgen.start_router()

    # The nexthop tests rewrite the next hop of r1's routes to addresses in
    # 10.20.0.0/24. Make them resolvable on r2, so the routes stay valid.
    # Added after start_router(), which flushes the link addresses and with
    # them any route via r2-eth0.
    tgen.net["r2"].cmd_raises("ip route add 10.20.0.0/24 via 10.0.0.2")


def teardown_module(mod):
    get_topogen().stop_topology()


def test_bgp_evpn_route_map_set_gateway_ip():
    tgen: Topogen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2: TopoRouter = tgen.gears["r2"]

    def _bgp_converge():
        output = json.loads(r2.vtysh_cmd("show bgp l2vpn evpn all overlay json"))
        expected = {
            "10.0.0.2:1": {
                "[5]:[0]:[32]:[10.10.10.10]": {
                    "paths": [
                        {
                            "valid": True,
                            "overlay": {
                                "gw": "10.10.10.10",
                            },
                        },
                    ],
                },
            },
            "numPrefix": 11,
        }
        return topotest.json_cmp(output, expected)

    logger.info("Check route type-5 gateway-ip")
    test_func = functools.partial(_bgp_converge)
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "EVPN Route with gateway-ip should be advertised"


# The l2vpn-evpn family of r1's session with r2, and of r2's with r1
SESSION = (
    "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='{}']"
    "/address-family/l2vpn-evpn"
)
R1_R2_EVPN = SESSION.format("10.0.0.3")
R2_R1_EVPN = SESSION.format("10.0.0.2")

ROUTE_MAPS = "frr-route-map:lib"
PREFIX_LISTS = "frr-filter:lib"


def _binding(session, leaf, name):
    "The edit that puts route-map name into leaf of session, None for no route-map."
    if name is None:
        return ("delete", session + "/" + leaf, None)
    return ("merge", session, {"frr-bgp:l2vpn-evpn": {leaf: name}})


def _r1_export_route_map(name):
    "Send to r2 with route-map name, None for no route-map."
    edits_ok(
        get_topogen().gears["r1"], [_binding(R1_R2_EVPN, "export-route-map", name)]
    )


def _route_map(name, entries):
    "The edit that adds route-map name with entries."
    return (
        "merge",
        "/" + ROUTE_MAPS,
        {ROUTE_MAPS: {"route-map": [{"name": name, "entry": entries}]}},
    )


def _no_route_map(name):
    "The edit that deletes route-map name."
    return ("delete", "/{}/route-map[name='{}']".format(ROUTE_MAPS, name), None)


def _entry(sequence, matches=(), rmac=None, nexthop=None):
    """A permit entry of a route-map: matches are (condition, leaf, value),
    rmac and nexthop the set actions, None for none."""
    entry = {"sequence": sequence, "action": "permit"}
    conditions = [
        {"condition": condition, "rmap-match-condition": {leaf: value}}
        for condition, leaf, value in matches
    ]
    actions = []
    if rmac:
        actions.append(
            {
                "action": "frr-bgp-route-map:set-extcommunity-evpn-rmac",
                "rmap-set-action": {"frr-bgp-route-map:extcommunity-evpn-rmac": rmac},
            }
        )
    if nexthop:
        actions.append(
            {
                "action": "frr-route-map:ipv4-next-hop",
                "rmap-set-action": {"ipv4-address": nexthop},
            }
        )
    if conditions:
        entry["match-condition"] = conditions
    if actions:
        entry["set-action"] = actions
    return entry


def _match_route_type(route_type):
    leaf = "frr-bgp-route-map:evpn-route-type"
    return (leaf, leaf, route_type)


def _match_vni(vni):
    leaf = "frr-bgp-route-map:evpn-vni"
    return (leaf, leaf, vni)


def _match_prefix_list(name):
    return ("frr-route-map:ipv4-prefix-list", "list-name", name)


def _set_gateway(name, gateway):
    "The edit that adds route-map name, which sets gateway as gateway IP."
    return _route_map(
        name,
        [
            {
                "sequence": 10,
                "action": "permit",
                "set-action": [
                    {
                        "action": "frr-bgp-route-map:set-evpn-gateway-ip-ipv4",
                        "rmap-set-action": {
                            "frr-bgp-route-map:evpn-gateway-ip-ipv4": gateway
                        },
                    }
                ],
            }
        ],
    )


def _r2_rt5_nexthops():
    """Installed next hops of r1's RT-5 route 10.10.10.10/32 on r2."""
    r2 = get_topogen().gears["r2"]
    out = r2.vtysh_cmd("show ip route 10.10.10.10/32 json", isjson=True)
    return sorted(
        nh.get("ip")
        for route in out.get("10.10.10.10/32", [])
        if route.get("installed")
        for nh in route.get("nexthops", [])
    )


def test_bgp_evpn_route_map_set_gateway_ip_removed():
    """
    r2 imports r1's RT-5 route with gateway IP 10.10.10.10, which does not
    resolve on r2, so the route is not installed. Once r1 stops setting the
    gateway IP, r2 must install the route via r1. Once r1 sets it again,
    r2 must remove it again.
    """
    tgen: Topogen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Check the RT-5 route with gateway-ip is not installed")
    _, result = topotest.run_and_expect(_r2_rt5_nexthops, [], count=30, wait=1)
    assert result == [], "r2 installed the RT-5 route via {}".format(result)

    logger.info("Remove set-gw-ip on r1")
    _r1_export_route_map(None)
    _, result = topotest.run_and_expect(
        _r2_rt5_nexthops, ["10.0.0.2"], count=30, wait=1
    )
    assert result == ["10.0.0.2"], "r2 RT-5 route next hops: {}".format(result)

    logger.info("Put set-gw-ip back on r1")
    _r1_export_route_map("set-gw-ip")
    _, result = topotest.run_and_expect(_r2_rt5_nexthops, [], count=30, wait=1)
    assert result == [], "r2 still installs the RT-5 route via {}".format(result)


def _evpn_paths(router, rd):
    """Map EVPN prefix -> list of (next hop, Router MACs) of valid paths in one RD."""
    out = router.vtysh_cmd("show bgp l2vpn evpn all overlay json", isjson=True)
    result = {}
    for prefix, route in out.get(rd, {}).items():
        if not isinstance(route, dict):
            continue
        for path in route.get("paths", []):
            if not path.get("valid"):
                continue
            rmac = path.get("overlay", {}).get("rmac")
            result.setdefault(prefix, []).append(
                (path.get("nexthop", {}).get("ip"), [rmac] if rmac else [])
            )
    return result


def _expect_paths(router, rd, expected):
    def check():
        paths = _evpn_paths(router, rd)
        return {p: paths.get(p) for p in expected}

    _, result = topotest.run_and_expect(check, expected, count=60, wait=1)
    assert result == expected, "{} RD {}: expected {}, got {}".format(
        router.name, rd, expected, result
    )


# These tests only check the rewrite as BGP sees it. A receiver cannot
# honor different RMACs behind one next hop: Linux resolves the next hop
# through a single neighbor entry (VTEP IP -> one MAC on the L3 SVI), and
# zebra keeps one RMAC per VTEP. On each update zebra replaces the RMAC,
# removes the previous RMAC and its FDB entry, and logs
# EC_ZEBRA_EVPN_RMAC_CONFLICT, so the last route processed wins for all
# routes via that VTEP. Distinct RMACs need distinct next hops.
def _check_route_map_set(
    router,
    session,
    leaf,
    before,
    rmac_rt2=None,
    nh_rt2=None,
    rmac_rt5=None,
    nh_rt5=None,
):
    """
    Configure route-map set-evpn on router in leaf of session, with a set
    action for each given value. Check that r2 sees the given values on
    all RT-2 and RT-5 routes and the original values everywhere else.
    Then put route-map before back there, None for none, and check that the
    original values are back. MAC-only RT-2 routes carry no RMAC unless the route-map sets one.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1: TopoRouter = tgen.gears["r1"]
    r2: TopoRouter = tgen.gears["r2"]
    rd_rt5 = "10.0.0.2:1"
    rd_rt2 = {
        vni: r1.vtysh_cmd("show bgp l2vpn evpn vni {} json".format(vni), isjson=True)[
            "rd"
        ]
        for vni in L2VNIS
    }
    r1_rmac = r1.vtysh_cmd("show evpn vni 10 json", isjson=True)["routerMac"]
    r1_nh = "10.0.0.2"

    def expect(rmac2, nh2, mac_only_rmac, rmac5, nh5):
        for vni, rd in rd_rt2.items():
            _expect_paths(
                r2,
                rd,
                {
                    rt2_macip(vni): [(nh2, [rmac2])],
                    rt2_mac_only(vni): [
                        (nh2, [mac_only_rmac] if mac_only_rmac else [])
                    ],
                },
            )
        _expect_paths(r2, rd_rt5, {rt5(p): [(nh5, [rmac5])] for p in RT5_PREFIXES})

    logger.info("Check the original next hop and RMAC")
    expect(r1_rmac, r1_nh, None, r1_rmac, r1_nh)

    logger.info("Apply route-map set-evpn on %s as %s", router.name, leaf)
    edits_ok(
        router,
        [
            _route_map(
                "set-evpn",
                [
                    _entry(10, [_match_route_type("macip")], rmac_rt2, nh_rt2),
                    _entry(20, [_match_route_type("prefix")], rmac_rt5, nh_rt5),
                    _entry(30),
                ],
            ),
            _binding(session, leaf, "set-evpn"),
        ],
    )
    expect(
        rmac_rt2 or r1_rmac,
        nh_rt2 or r1_nh,
        rmac_rt2,
        rmac_rt5 or r1_rmac,
        nh_rt5 or r1_nh,
    )

    logger.info("Remove route-map set-evpn on %s", router.name)
    edits_ok(router, [_binding(session, leaf, before), _no_route_map("set-evpn")])
    expect(r1_rmac, r1_nh, None, r1_rmac, r1_nh)


# r1 already sends to r2 with route-map set-gw-ip. The outbound tests swap
# it for set-evpn and put set-gw-ip back afterwards.
OUT_ON_R1 = {"session": R1_R2_EVPN, "leaf": "export-route-map", "before": "set-gw-ip"}
IN_ON_R2 = {"session": R2_R1_EVPN, "leaf": "import-route-map", "before": None}


def test_bgp_evpn_route_map_set_rmac_out():
    """Override the RMAC of all RT-2 and RT-5 routes, outbound on r1."""
    _check_route_map_set(
        get_topogen().gears["r1"],
        rmac_rt2="02:22:00:00:00:01",
        rmac_rt5="02:55:00:00:00:01",
        **OUT_ON_R1
    )


def test_bgp_evpn_route_map_set_rmac_in():
    """Override the RMAC of all RT-2 and RT-5 routes, inbound on r2."""
    _check_route_map_set(
        get_topogen().gears["r2"],
        rmac_rt2="02:22:00:00:00:02",
        rmac_rt5="02:55:00:00:00:02",
        **IN_ON_R2
    )


def test_bgp_evpn_route_map_set_nexthop_out():
    """Override the next hop of all RT-2 and RT-5 routes, outbound on r1."""
    _check_route_map_set(
        get_topogen().gears["r1"], nh_rt2="10.20.0.21", nh_rt5="10.20.0.51", **OUT_ON_R1
    )


def test_bgp_evpn_route_map_set_nexthop_in():
    """Override the next hop of all RT-2 and RT-5 routes, inbound on r2."""
    _check_route_map_set(
        get_topogen().gears["r2"], nh_rt2="10.20.0.22", nh_rt5="10.20.0.52", **IN_ON_R2
    )


def _r2_installed():
    """r2's zebra and kernel state for routes from r1 in L3VNI 10."""
    r2 = get_topogen().gears["r2"]
    rmacs = r2.vtysh_cmd("show evpn rmac vni 10 json", isjson=True)
    nhs = r2.vtysh_cmd("show evpn next-hops vni 10 json", isjson=True)
    neigh = json.loads(r2.cmd("ip -j neigh show dev br10") or "[]")
    fdb = json.loads(r2.cmd("bridge -j fdb show dev vxlan10") or "[]")
    routes = {}
    for prefix in ["{}/32".format(host_ip(v)) for v in L2VNIS] + RT5_PREFIXES:
        out = r2.vtysh_cmd("show ip route {} json".format(prefix), isjson=True)
        routes[prefix] = sorted(
            nh.get("ip")
            for route in out.get(prefix, [])
            if route.get("installed")
            for nh in route.get("nexthops", [])
        )
    return {
        "zebra rmac": {
            m: e.get("vtepIp") for m, e in rmacs.items() if isinstance(e, dict)
        },
        "zebra next-hops": {
            ip: e.get("routerMac") for ip, e in nhs.items() if isinstance(e, dict)
        },
        "kernel neigh": {n["dst"]: n.get("lladdr") for n in neigh},
        "kernel fdb": {f["mac"]: f["dst"] for f in fdb if "dst" in f},
        "routes": routes,
    }


def _expect_installed(what, expected):
    _, result = topotest.run_and_expect(_r2_installed, expected, count=30, wait=1)
    assert result == expected, "r2 {}: expected {}, got {}".format(
        what, expected, result
    )


def test_bgp_evpn_route_map_set_rmac_nexthop_install():
    """
    Give the routes of each L2VNI, its RT-2 host route and the RT-5 route
    of its subnet, their own RMAC and next hop, outbound on r1. 10.10.10.10
    keeps r1's own values. All routes are in the same L3VNI, so r2 gets
    several next hops with different RMACs behind one L3VNI. That is the
    normal case of several remote VTEPs in one L3VNI, here produced by a
    route-map. r2 must install one RMAC per next hop in zebra and in the
    kernel, and route each prefix via its own next hop.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1: TopoRouter = tgen.gears["r1"]
    r1_rmac = r1.vtysh_cmd("show evpn vni 10 json", isjson=True)["routerMac"]
    r1_nh = "10.0.0.2"
    # VNI -> (RMAC, next hop) for its RT-2 and RT-5 routes
    pairs = {
        20: ("02:20:00:00:00:01", "10.20.0.20"),
        30: ("02:30:00:00:00:01", "10.20.0.30"),
    }

    def state(pairs, rt5_installed=True):
        all_pairs = dict(pairs.values())
        all_pairs[r1_rmac] = r1_nh
        routes = {"10.10.10.10/32": [r1_nh] if rt5_installed else []}
        for vni, (net, _) in L2VNIS.items():
            nh = pairs.get(vni, (r1_rmac, r1_nh))[1]
            routes["{}/32".format(host_ip(vni))] = [nh]
            routes["{}.0/24".format(net)] = [nh] if rt5_installed else []
        return {
            "zebra rmac": all_pairs,
            "zebra next-hops": {nh: m for m, nh in all_pairs.items()},
            "kernel neigh": {nh: m for m, nh in all_pairs.items()},
            "kernel fdb": all_pairs,
            "routes": routes,
        }

    logger.info("Remove set-gw-ip on r1, so r2 installs the RT-5 routes")
    _r1_export_route_map(None)
    _expect_installed("install with r1's own values", state({}))

    logger.info("Apply route-map set-evpn-vni on r1")
    prefix_lists = []
    entries = []
    for vni, (rmac, nh) in pairs.items():
        name = "vni{}-subnet".format(vni)
        prefix = "{}.0/24".format(L2VNIS[vni][0])
        prefix_lists.append(
            {
                "type": "ipv4",
                "name": name,
                "entry": [{"sequence": 5, "action": "permit", "ipv4-prefix": prefix}],
            }
        )
        entries += [
            _entry(vni, [_match_route_type("macip"), _match_vni(vni)], rmac, nh),
            _entry(
                vni + 1,
                [_match_route_type("prefix"), _match_prefix_list(name)],
                rmac,
                nh,
            ),
        ]
    edits_ok(
        r1,
        [
            (
                "merge",
                "/" + PREFIX_LISTS,
                {PREFIX_LISTS: {"prefix-list": prefix_lists}},
            ),
            _route_map("set-evpn-vni", entries + [_entry(100)]),
            _binding(R1_R2_EVPN, "export-route-map", "set-evpn-vni"),
        ],
    )
    _expect_installed("install with a pair per L2VNI", state(pairs))

    logger.info("Remove route-map set-evpn-vni on r1")
    edits_ok(
        r1,
        [
            _binding(R1_R2_EVPN, "export-route-map", None),
            _no_route_map("set-evpn-vni"),
        ]
        + [
            (
                "delete",
                "/{}/prefix-list[type='ipv4'][name='{}']".format(
                    PREFIX_LISTS, prefix_list["name"]
                ),
                None,
            )
            for prefix_list in prefix_lists
        ],
    )
    _expect_installed("install with r1's own values", state({}))

    logger.info("Put set-gw-ip back on r1, its RT-5 routes do not resolve on r2")
    _r1_export_route_map("set-gw-ip")
    _expect_installed("install with set-gw-ip", state({}, rt5_installed=False))


# The gateways of the moves below: two of r1's hosts, which r2 knows from
# their RT-2 routes, and an address no RT-2 route has.
GATEWAY_A = host_ip(20)
GATEWAY_B = host_ip(30)
GATEWAY_UNKNOWN = "192.168.40.5"
GATEWAYS = {
    GATEWAY_A: "gw-a",
    GATEWAY_B: "gw-b",
    GATEWAY_UNKNOWN: "gw-unknown",
}
VTEP = "10.0.0.2"


def _r2_rt5_path():
    """r2's one path to 10.10.10.10/32 in the VRF, the gateways that bgpd and
    zebra track for it, and the next hops zebra installed. bgpd keys a gateway
    IP apart from an ordinary next hop of the same address."""
    r2 = get_topogen().gears["r2"]
    prefix = "10.10.10.10/32"
    paths = r2.vtysh_cmd(
        "show bgp ipv4 unicast {} json".format(prefix), isjson=True
    ).get("paths", [])
    tracked = r2.vtysh_cmd("show bgp nexthop json", isjson=True).get("ipv4", {})
    registered = r2.vtysh_cmd("show ip nht json", isjson=True)
    registered = registered.get("default", {}).get("ipv4", {})
    routes = r2.vtysh_cmd("show ip route {} json".format(prefix), isjson=True)
    return {
        "paths": [
            {
                "nexthop": [nh.get("ip") for nh in path.get("nexthops", [])],
                "valid": path.get("valid", False),
                "announced as self": path.get("announceNexthopSelf", False),
            }
            for path in paths
        ],
        "bgpd tracks": sorted(
            gw for gw in GATEWAYS if gw + " evpn-gateway-ip" in tracked
        ),
        "zebra tracks": sorted(gw for gw in GATEWAYS if gw in registered),
        "installed": sorted(
            nh.get("ip")
            for route in routes.get(prefix, [])
            if route.get("installed")
            for nh in route.get("nexthops", [])
            if not nh.get("resolver")
        ),
    }


def _r2_rt5_path_through(gateway, resolved):
    "What _r2_rt5_path() is for a route with gateway, None for no gateway IP."
    valid = gateway is None or resolved
    return {
        "paths": [
            {
                "nexthop": [gateway or VTEP],
                "valid": valid,
                "announced as self": gateway is None,
            }
        ],
        "bgpd tracks": [gateway] if gateway else [],
        "zebra tracks": [gateway] if gateway else [],
        "installed": [gateway or VTEP] if valid else [],
    }


@pytest.mark.parametrize("resolve", ["enable", "disable", None])
def test_bgp_evpn_gateway_ip_moves(resolve):
    """
    r1 changes the gateway IP of its RT-5 route: none, one host, another
    host, an address that is no known host, in every order of two. r2's
    path follows each change in place. Without a gateway IP it is valid,
    goes to the VTEP and is announced with r2 as next hop. With one it goes
    to the gateway, which stays the next hop when announced, and is valid
    only where resolve-gateway-ip is enabled and the gateway is a known
    host. Only the gateway in use is tracked.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1: TopoRouter = tgen.gears["r1"]
    r2: TopoRouter = tgen.gears["r2"]
    leaf = "/frr-services:services/domain[name='dc']/evpn/resolve-gateway-ip"

    edits_ok(r1, [_set_gateway(name, gateway) for gateway, name in GATEWAYS.items()])
    if resolve:
        edits_ok(
            r2,
            [
                (
                    "merge",
                    "/frr-services:services",
                    {
                        "frr-services:services": {
                            "domain": [
                                {"name": "dc", "evpn": {"resolve-gateway-ip": resolve}}
                            ]
                        }
                    },
                )
            ],
        )

    # each ordered pair of two of the four once
    for gateway in [
        None,
        GATEWAY_A,
        GATEWAY_B,
        None,
        GATEWAY_B,
        GATEWAY_A,
        None,
        GATEWAY_UNKNOWN,
        GATEWAY_A,
        GATEWAY_UNKNOWN,
        GATEWAY_B,
        GATEWAY_UNKNOWN,
        None,
    ]:
        logger.info("resolve-gateway-ip %s, gateway IP %s", resolve, gateway)
        _r1_export_route_map(GATEWAYS.get(gateway))
        expected = _r2_rt5_path_through(
            gateway, resolve == "enable" and gateway != GATEWAY_UNKNOWN
        )
        _, result = topotest.run_and_expect(_r2_rt5_path, expected, count=30, wait=1)
        assert (
            result == expected
        ), "resolve-gateway-ip {}, gateway IP {}: expected {}, got {}".format(
            resolve, gateway, expected, result
        )

    _r1_export_route_map("set-gw-ip")
    edits_ok(r1, [_no_route_map(name) for name in GATEWAYS.values()])
    if resolve:
        edits_ok(r2, [("delete", leaf, None)])


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
