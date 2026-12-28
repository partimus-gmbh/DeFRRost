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
from lib import policy_model
from lib.mgmt_edit import edits_ok, edits_refused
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

    topodef = {"s1": ("c1", "r1"), "s2": ("r1", "r2"), "s3": ("r1", "r3")}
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
    topotest.add_kernel_route(tgen.gears["r2"], "10.20.0.0/24 via 10.0.0.2")
    # r1's VTEP address is on its link to r2: without a route to it r3 has r1's
    # routes and takes none for valid.
    topotest.add_kernel_route(tgen.gears["r3"], "10.0.0.2/32 via 10.0.0.4")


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

ROUTE_MAPS = policy_model.ROUTE_MAP
PREFIX_LISTS = policy_model.FILTER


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
        policy_model.route_maps(policy_model.route_map(name, *entries)),
    )


def _no_route_map(name):
    "The edit that deletes route-map name."
    return ("delete", "/{}/route-map[name='{}']".format(ROUTE_MAPS, name), None)


def _entry(sequence, matches=(), rmac=None, nexthop=None, gateway=None):
    """A permit entry of a route-map: matches are (condition, leaf, value),
    rmac, nexthop and gateway the set actions, None for none."""
    entry = {"sequence": sequence, "action": "permit"}
    conditions = [
        policy_model.condition(condition, {leaf: value})
        for condition, leaf, value in matches
    ]
    actions = []
    if rmac:
        actions.append(policy_model.action("set-extcommunity-evpn-rmac", rmac))
    if nexthop:
        actions.append(policy_model.action("ipv4-next-hop", nexthop))
    if gateway:
        actions.append(policy_model.action("set-evpn-gateway-ip-ipv4", gateway))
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
            policy_model.entry(
                10,
                "permit",
                actions=[policy_model.action("set-evpn-gateway-ip-ipv4", gateway)],
            )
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
    original values are back. MAC-only RT-2 routes carry no RMAC unless the route-map sets one,
    and neither do the RT-5 routes while r1 sends them with route-map set-gw-ip: they have a
    gateway IP (RFC 9136 Table 1).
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
        rmacs5 = [rmac5] if rmac5 else []
        _expect_paths(r2, rd_rt5, {rt5(p): [(nh5, rmacs5)] for p in RT5_PREFIXES})

    logger.info("Check the original next hop and RMAC")
    expect(r1_rmac, r1_nh, None, None, r1_nh)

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
        rmac_rt5 or (r1_rmac if before == "set-gw-ip" else None),
        nh_rt5 or r1_nh,
    )

    logger.info("Remove route-map set-evpn on %s", router.name)
    edits_ok(router, [_binding(session, leaf, before), _no_route_map("set-evpn")])
    expect(r1_rmac, r1_nh, None, None, r1_nh)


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


def _r2_rt5_overlay():
    "{prefix: (gateway IP, Router's MAC)} of r1's RT-5 routes on r2, None for none."
    r2 = get_topogen().gears["r2"]
    out = r2.vtysh_cmd("show bgp l2vpn evpn all overlay json", isjson=True)
    routes = out.get("10.0.0.2:1", {})
    overlays = {
        prefix: [
            path.get("overlay", {})
            for path in routes.get(rt5(prefix), {}).get("paths", [])
        ]
        for prefix in RT5_PREFIXES
    }
    return {
        prefix: [(overlay.get("gw"), overlay.get("rmac")) for overlay in found]
        for prefix, found in overlays.items()
    }


@pytest.mark.parametrize("first", ["both", "gateway", "rmac"])
def test_bgp_evpn_route_map_set_gateway_ip_and_rmac(first):
    """One entry of r1's outbound route-map sets a gateway IP and an RMAC. The gateway IP
    takes r1's own RMAC from a route, the RMAC that the entry names goes with it,
    whichever of the two was configured first."""
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1: TopoRouter = tgen.gears["r1"]
    r1_rmac = r1.vtysh_cmd("show evpn vni 10 json", isjson=True)["routerMac"]
    gateway, rmac = "192.168.40.7", "02:66:00:00:00:01"
    values = {"gateway": gateway, "rmac": rmac}

    def expect(want):
        want = {prefix: [want] for prefix in RT5_PREFIXES}
        _, result = topotest.run_and_expect(_r2_rt5_overlay, want, count=60, wait=1)
        assert result == want, "r2 has the overlay indexes {}, not {}".format(
            result, want
        )

    if first != "both":
        edits_ok(
            r1,
            [
                _route_map("gw-and-rmac", [_entry(10, **{first: values[first]})]),
                _binding(R1_R2_EVPN, "export-route-map", "gw-and-rmac"),
            ],
        )
        expect((gateway, None) if first == "gateway" else ("0.0.0.0", rmac))
    edits_ok(
        r1,
        [
            _route_map("gw-and-rmac", [_entry(10, **values)]),
            _binding(R1_R2_EVPN, "export-route-map", "gw-and-rmac"),
        ],
    )
    expect((gateway, rmac))

    _r1_export_route_map(None)
    expect(("0.0.0.0", r1_rmac))
    _r1_export_route_map("set-gw-ip")
    edits_ok(r1, [_no_route_map("gw-and-rmac")])
    expect(("10.10.10.10", None))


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
            policy_model.prefix_list(
                "ipv4", name, policy_model.prefix(5, "permit", prefix)
            )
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
                policy_model.filters(prefix_lists=prefix_lists),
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


@pytest.mark.parametrize("mode", ["strict", "extended", "disabled", None])
def test_bgp_evpn_gateway_ip_moves(mode):
    """
    r1 changes the gateway IP of its RT-5 route: none, one host, another
    host, an address that is no known host, in every order of two. r2's
    path follows each change in place. Without a gateway IP it is valid,
    goes to the VTEP and is announced with r2 as next hop. With one it goes
    to the gateway, which stays the next hop when announced, and is valid
    only where the gateway is a known host and gateway-ip-resolution is not
    disabled, which it is not when unset. Only the gateway in use is tracked.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1: TopoRouter = tgen.gears["r1"]
    r2: TopoRouter = tgen.gears["r2"]
    leaf = "/frr-services:services/domain[name='dc']/evpn/gateway-ip-resolution/mode"

    edits_ok(r1, [_set_gateway(name, gateway) for gateway, name in GATEWAYS.items()])
    if mode:
        edits_ok(
            r2,
            [
                (
                    "merge",
                    "/frr-services:services",
                    {
                        "frr-services:services": {
                            "domain": [
                                {
                                    "name": "dc",
                                    "evpn": {"gateway-ip-resolution": {"mode": mode}},
                                }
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
        logger.info("mode %s, gateway IP %s", mode, gateway)
        _r1_export_route_map(GATEWAYS.get(gateway))
        expected = _r2_rt5_path_through(
            gateway, mode != "disabled" and gateway != GATEWAY_UNKNOWN
        )
        _, result = topotest.run_and_expect(_r2_rt5_path, expected, count=30, wait=1)
        assert result == expected, "mode {}, gateway IP {}: expected {}, got {}".format(
            mode, gateway, expected, result
        )

    _r1_export_route_map("set-gw-ip")
    edits_ok(r1, [_no_route_map(name) for name in GATEWAYS.values()])
    if mode:
        edits_ok(r2, [("delete", leaf, None)])


def _r1_rds():
    """RD of r1's RT-5 routes and of the RT-2 routes of each L2VNI."""
    r1 = get_topogen().gears["r1"]
    rds = {
        vni: r1.vtysh_cmd("show bgp l2vpn evpn vni {} json".format(vni), isjson=True)[
            "rd"
        ]
        for vni in L2VNIS
    }
    return "10.0.0.2:1", rds


def _flatten_paths(paths):
    for path in paths:
        if isinstance(path, list):
            yield from _flatten_paths(path)
        else:
            yield path


def _labels(name):
    """
    Labels of r1's RT-2 and RT-5 routes on router name, as
    "label1[/label2]" of the valid path, by prefix.
    """
    router = get_topogen().gears[name]
    rd_rt5, rd_rt2 = _r1_rds()
    labels = {}
    for rd, prefixes in [(rd_rt5, [rt5(p) for p in RT5_PREFIXES])] + [
        (rd, [rt2_macip(vni), rt2_mac_only(vni)]) for vni, rd in rd_rt2.items()
    ]:
        out = router.vtysh_cmd(
            "show bgp l2vpn evpn route rd {} json".format(rd), isjson=True
        ).get(rd, {})
        for prefix in prefixes:
            route = out.get(prefix, {})
            labels[prefix] = [
                path.get("vni")
                for path in _flatten_paths(route.get("paths", []))
                if path.get("valid")
            ]
    return labels


def _expected_labels(macip, mac_only, rt5_label):
    """
    macip and mac_only map VNI -> "label1[/label2]" of its RT-2 routes,
    rt5_label is the label of all RT-5 routes.
    """
    labels = {rt5(p): [rt5_label] for p in RT5_PREFIXES}
    for vni in L2VNIS:
        labels[rt2_macip(vni)] = [macip[vni]]
        labels[rt2_mac_only(vni)] = [mac_only[vni]]
    return labels


def _every_label(rt2_labels, rt5_label):
    "The same labels on every RT-2 route, rt5_label on every RT-5 route."
    rt2_labels = {vni: rt2_labels for vni in L2VNIS}
    return _expected_labels(rt2_labels, rt2_labels, rt5_label)


# r1's own labels: RT-2 carry the L2VNI and, with an IP, L3VNI 10. RT-5
# carry L3VNI 10.
R1_LABELS = _expected_labels({20: "20/10", 30: "30/10"}, {20: "20", 30: "30"}, "10")


def _expect_labels(what, expected, name="r2"):
    _, result = topotest.run_and_expect(
        functools.partial(_labels, name), expected, count=60, wait=1
    )
    assert result == expected, "{} labels {}: expected {}, got {}".format(
        name, what, expected, result
    )


def _label_leaves(labels):
    "The clauses of labels, {field: value}, as (identity, leaf, value)."
    return [
        ("evpn-" + field, "frr-bgp-route-map:evpn-" + field, value)
        for field, value in labels.items()
    ]


def _label_entry(sequence, match=None, sets=None, following=False):
    """A permit entry of a route-map that matches on the label fields match and
    sets the label fields sets, both {field: value}. following: the next entry
    is evaluated after it."""
    entry = {"sequence": sequence, "action": "permit"}
    if match:
        entry["match-condition"] = [
            policy_model.condition("frr-bgp-route-map:" + name, {leaf: value})
            for name, leaf, value in _label_leaves(match)
        ]
    if sets:
        entry["set-action"] = [
            policy_model.change("frr-bgp-route-map:set-" + name, {leaf: value})
            for name, leaf, value in _label_leaves(sets)
        ]
    if following:
        entry["exit-policy"] = "next"
    return entry


def _check_route_map_set_labels(router, session, leaf, before, sets, expected):
    """
    Put route-map set-evpn-label, which sets the label fields sets, on router
    in leaf of session. Check that r2 sees the expected labels. Then put
    route-map before back there, None for none, and check that r1's own labels
    are back. r1's own routes keep their labels all along.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    logger.info("Check r1's own labels")
    _expect_labels("before", R1_LABELS)

    logger.info("Apply route-map set-evpn-label on %s: %s", router.name, sets)
    edits_ok(
        router,
        [
            _route_map("set-evpn-label", [_label_entry(10, sets=sets)]),
            _binding(session, leaf, "set-evpn-label"),
        ],
    )
    _expect_labels("with {}".format(sets), expected)
    _expect_labels("with {} on {}".format(sets, router.name), R1_LABELS, "r1")

    logger.info("Revert route-map set-evpn-label on %s", router.name)
    edits_ok(router, [_binding(session, leaf, before), _no_route_map("set-evpn-label")])
    _expect_labels("after revert", R1_LABELS)


# Set the L2VNI and L3VNI of all routes. MAC-only RT-2 routes get an L3VNI.
SET_VNI = {
    "sets": {"l2vni": 120, "l3vni": 110},
    "expected": _every_label("120/110", "110"),
}

# Set all three MPLS Label fields. MAC-only RT-2 routes get a Label2.
SET_MPLS_LABEL = {
    "sets": {"rt2-mpls-label1": 121, "rt2-mpls-label2": 111, "rt5-mpls-label": 112},
    "expected": _every_label("121/111", "112"),
}

# 0 is a value like any other, the RT-2 routes keep a Label2 of 0.
SET_LABEL2_ZERO = {
    "sets": {"rt2-mpls-label2": 0},
    "expected": _expected_labels(
        {20: "20/0", 30: "30/0"}, {20: "20/0", 30: "30/0"}, "10"
    ),
}

# none omits the Label2 of the RT-2 routes.
SET_LABEL2_NONE = {
    "sets": {"rt2-mpls-label2": "none"},
    "expected": _expected_labels({20: "20", 30: "30"}, {20: "20", 30: "30"}, "10"),
}


def test_bgp_evpn_route_map_set_vni_out():
    """Override the L2VNI and L3VNI of all RT-2 and RT-5 routes, outbound on r1."""
    _check_route_map_set_labels(get_topogen().gears["r1"], **OUT_ON_R1, **SET_VNI)


def test_bgp_evpn_route_map_set_vni_in():
    """Override the L2VNI and L3VNI of all RT-2 and RT-5 routes, inbound on r2."""
    _check_route_map_set_labels(get_topogen().gears["r2"], **IN_ON_R2, **SET_VNI)


def test_bgp_evpn_route_map_set_mpls_label_out():
    """Override the MPLS Labels of all RT-2 and RT-5 routes, outbound on r1."""
    _check_route_map_set_labels(
        get_topogen().gears["r1"], **OUT_ON_R1, **SET_MPLS_LABEL
    )


def test_bgp_evpn_route_map_set_mpls_label_in():
    """Override the MPLS Labels of all RT-2 and RT-5 routes, inbound on r2."""
    _check_route_map_set_labels(get_topogen().gears["r2"], **IN_ON_R2, **SET_MPLS_LABEL)


def test_bgp_evpn_route_map_set_mpls_label2_zero_out():
    """Set the MPLS Label2 of all RT-2 routes to 0, outbound on r1."""
    _check_route_map_set_labels(
        get_topogen().gears["r1"], **OUT_ON_R1, **SET_LABEL2_ZERO
    )


def test_bgp_evpn_route_map_set_mpls_label2_zero_in():
    """Set the MPLS Label2 of all RT-2 routes to 0, inbound on r2."""
    _check_route_map_set_labels(
        get_topogen().gears["r2"], **IN_ON_R2, **SET_LABEL2_ZERO
    )


def test_bgp_evpn_route_map_set_mpls_label2_none_out():
    """Omit the MPLS Label2 of all RT-2 routes, outbound on r1."""
    _check_route_map_set_labels(
        get_topogen().gears["r1"], **OUT_ON_R1, **SET_LABEL2_NONE
    )


def test_bgp_evpn_route_map_set_mpls_label2_none_in():
    """Omit the MPLS Label2 of all RT-2 routes, inbound on r2."""
    _check_route_map_set_labels(
        get_topogen().gears["r2"], **IN_ON_R2, **SET_LABEL2_NONE
    )


# Two set clauses that write one label field of one route, and the field.
LABEL_PAIRS = [
    (
        {"l2vni": 120, "rt2-mpls-label1": 121},
        "the MPLS Label1 of EVPN type-2 routes",
    ),
    (
        {"l3vni": 110, "rt2-mpls-label2": 111},
        "the MPLS Label2 of EVPN type-2 routes",
    ),
    (
        {"l3vni": 110, "rt2-mpls-label2": "none"},
        "the MPLS Label2 of EVPN type-2 routes",
    ),
    (
        {"l3vni": 110, "rt5-mpls-label": 112},
        "the MPLS Label of EVPN type-5 routes",
    ),
]


def test_bgp_evpn_route_map_set_label_pairs():
    """
    Two set clauses that write the same label field are refused in one entry,
    together and when the second joins an entry that has the first. Each
    clause alone and the clauses of different fields are taken.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    name = "label-pair"

    for sets, field in LABEL_PAIRS:
        logger.info("Refuse the set clauses %s in one entry", sets)
        message = "route-map {} sequence 10: {} both set {}".format(
            name,
            " and ".join("frr-bgp-route-map:set-evpn-" + label for label in sets),
            field,
        )
        both = _route_map(name, [_label_entry(10, sets=sets)])
        edits_refused(r1, [both], message, ["/" + ROUTE_MAPS])

        for label, value in sets.items():
            alone = _route_map(name, [_label_entry(10, sets={label: value})])
            edits_ok(r1, [alone])
            edits_refused(r1, [both], message, ["/" + ROUTE_MAPS])
            edits_ok(r1, [_no_route_map(name)])

    for sets in (
        {"rt2-mpls-label2": 111, "rt5-mpls-label": 112},
        {"l2vni": 120, "l3vni": 110},
    ):
        logger.info("Take the set clauses %s in one entry", sets)
        edits_ok(r1, [_route_map(name, [_label_entry(10, sets=sets)])])
        edits_ok(r1, [_no_route_map(name)])


def _vni_texts(node):
    "Every VNI text of the paths in the JSON node."
    if isinstance(node, list):
        return {text for item in node for text in _vni_texts(item)}
    if isinstance(node, dict):
        found = {node["vni"]} if isinstance(node.get("vni"), str) else set()
        return found | _vni_texts(list(node.values()))
    return set()


def _r2_copies():
    """
    Labels of the copies r2 imported of r1's routes: of the RT-2 MAC+IP route
    in each L2VNI and in the VRF, and of the RT-5 route in the VRF.
    """
    r2 = get_topogen().gears["r2"]
    copies = {}
    for vni, (_, mac) in L2VNIS.items():
        copies["L2VNI {}".format(vni)] = _vni_texts(
            r2.vtysh_cmd(
                "show bgp l2vpn evpn route vni {} mac {} ip {} json".format(
                    vni, mac, host_ip(vni)
                ),
                isjson=True,
            )
        )
        copies["host {}".format(vni)] = _vni_texts(
            r2.vtysh_cmd(
                "show bgp ipv4 unicast {}/32 json".format(host_ip(vni)), isjson=True
            )
        )
    copies["prefix"] = _vni_texts(
        r2.vtysh_cmd("show bgp ipv4 unicast 10.10.10.10/32 json", isjson=True)
    )
    return copies


def _expect_received(what, labels, macip, rt5_label):
    """r2 has r1's routes with labels, and the copies it imported of them with
    the same: macip maps VNI -> labels of the RT-2 routes, rt5_label is the
    one of the RT-5 route."""
    _expect_labels(what, labels)
    expected = {"prefix": {rt5_label}}
    for vni in L2VNIS:
        expected["L2VNI {}".format(vni)] = {macip[vni]}
        expected["host {}".format(vni)] = {macip[vni]}
    _, result = topotest.run_and_expect(_r2_copies, expected, count=30, wait=1)
    assert result == expected, "r2 copies {}: expected {}, got {}".format(
        what, expected, result
    )


@pytest.mark.parametrize("keep", [True, False])
def test_bgp_evpn_route_map_labels_follow_the_map(keep):
    """
    The labels of an inbound route-map on r2, alone, change in place, go and
    come back: r1's routes and the copies r2 imported of them have the labels
    of the map as it stands, and the received ones when it sets none or is
    gone. r2 keeps the routes as received (keep), or asks r1 for them again.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]
    received = (R1_LABELS, {20: "20/10", 30: "30/10"}, "10")

    def all_with(l2vni, l3vni):
        rt2 = "{}/{}".format(l2vni, l3vni)
        return (_every_label(rt2, str(l3vni)), {20: rt2, 30: rt2}, str(l3vni))

    def set_vnis(l2vni, l3vni):
        sets = {"l2vni": l2vni, "l3vni": l3vni}
        return _route_map("set-evpn-label", [_label_entry(10, sets=sets)])

    edits_ok(
        r2,
        [
            (
                "merge",
                R2_R1_EVPN,
                {"frr-bgp:l2vpn-evpn": {"keep-pre-policy-routes": keep}},
            )
        ],
    )
    _expect_received("as received", *received)

    edits_ok(
        r2,
        [
            set_vnis(120, 110),
            _binding(R2_R1_EVPN, "import-route-map", "set-evpn-label"),
        ],
    )
    _expect_received("with the map", *all_with(120, 110))

    edits_ok(r2, [set_vnis(130, 113)])
    _expect_received("with other values", *all_with(130, 113))

    entry = "/{}/route-map[name='set-evpn-label']/entry[sequence='10']".format(
        ROUTE_MAPS
    )
    edits_ok(
        r2,
        [
            (
                "delete",
                "{}/set-action[action='frr-bgp-route-map:set-evpn-{}']".format(
                    entry, field
                ),
                None,
            )
            for field in ("l2vni", "l3vni")
        ],
    )
    _expect_received("without the sets", *received)

    edits_ok(r2, [set_vnis(130, 113)])
    _expect_received("with the sets again", *all_with(130, 113))

    edits_ok(r2, [_binding(R2_R1_EVPN, "import-route-map", None)])
    _expect_received("without the map", *received)

    edits_ok(
        r2,
        [
            _no_route_map("set-evpn-label"),
            ("delete", R2_R1_EVPN + "/keep-pre-policy-routes", None),
        ],
    )


def _r2_updates_received():
    "Number of UPDATE messages r2 received from r1."
    r2 = get_topogen().gears["r2"]
    out = r2.vtysh_cmd("show bgp neighbors 10.0.0.2 json", isjson=True)
    return out["10.0.0.2"]["messageStats"]["updatesRecv"]


@pytest.mark.parametrize("keep", [True, False])
def test_bgp_evpn_route_map_labels_change_below_the_map(keep):
    """
    r1 changes nothing but the labels it sends, below an inbound route-map on
    r2 that sets labels: r2 follows in a field the map leaves alone, keeps the
    label of the map in a field it sets, and has what r1 sends now once the map
    is gone. r2 keeps the routes as received (keep), or asks r1 for them again.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    def r1_sends(l2vni, l3vni):
        sets = {"l2vni": l2vni, "l3vni": l3vni}
        received = _r2_updates_received()
        edits_ok(r1, [_route_map("r1-labels", [_label_entry(10, sets=sets)])])

        def _more_updates():
            return _r2_updates_received() > received

        _, result = topotest.run_and_expect(_more_updates, True, count=60, wait=1)
        assert result is True, "r2 has no UPDATE with r1's labels {}".format(sets)

    def r2_sets(**sets):
        edits_ok(r2, [_route_map("r2-labels", [_label_entry(10, sets=sets)])])

    def expect(what, l2vni, l3vni):
        rt2 = "{}/{}".format(l2vni, l3vni)
        _expect_received(
            what, _every_label(rt2, str(l3vni)), {20: rt2, 30: rt2}, str(l3vni)
        )

    edits_ok(
        r1,
        [
            _route_map(
                "r1-labels", [_label_entry(10, sets={"l2vni": 130, "l3vni": 113})]
            ),
            _binding(R1_R2_EVPN, "export-route-map", "r1-labels"),
        ],
    )
    edits_ok(
        r2,
        [
            (
                "merge",
                R2_R1_EVPN,
                {"frr-bgp:l2vpn-evpn": {"keep-pre-policy-routes": keep}},
            )
        ],
    )
    expect("as r1 sends them", 130, 113)

    r2_sets(l2vni=120)
    edits_ok(r2, [_binding(R2_R1_EVPN, "import-route-map", "r2-labels")])
    expect("with the L2VNI of r2", 120, 113)

    r1_sends(130, 114)
    expect("with the L2VNI of r2 and a new L3VNI of r1", 120, 114)

    r2_sets(l3vni=110)
    expect("with both labels of r2", 120, 110)

    r1_sends(140, 115)
    expect("with both labels of r2 and new ones of r1", 120, 110)

    edits_ok(r2, [_binding(R2_R1_EVPN, "import-route-map", None)])
    expect("without the map of r2", 140, 115)

    edits_ok(
        r2,
        [
            _no_route_map("r2-labels"),
            ("delete", R2_R1_EVPN + "/keep-pre-policy-routes", None),
        ],
    )
    edits_ok(
        r1,
        [
            _binding(R1_R2_EVPN, "export-route-map", "set-gw-ip"),
            _no_route_map("r1-labels"),
        ],
    )
    _expect_labels("after revert", R1_LABELS)


def test_bgp_evpn_route_map_labels_per_peer():
    """
    r1 sends the labels of its outbound route-map to the peers of that map
    only: r2 and r3 get those of two maps, then those of one map in one
    update group, which change in place, then r3 gets r1's own.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r1_r3 = SESSION.format("10.0.0.5")

    def set_vnis(name, l2vni, l3vni):
        sets = {"l2vni": l2vni, "l3vni": l3vni}
        return _route_map(name, [_label_entry(10, sets=sets)])

    _expect_labels("before", R1_LABELS)
    _expect_labels("before", R1_LABELS, "r3")

    edits_ok(
        r1,
        [
            set_vnis("labels-a", 120, 110),
            set_vnis("labels-b", 130, 113),
            _binding(R1_R2_EVPN, "export-route-map", "labels-a"),
            _binding(r1_r3, "export-route-map", "labels-b"),
        ],
    )
    _expect_labels("of its map", _every_label("120/110", "110"))
    _expect_labels("of its map", _every_label("130/113", "113"), "r3")

    edits_ok(r1, [_binding(r1_r3, "export-route-map", "labels-a")])
    _expect_labels("of the shared map", _every_label("120/110", "110"))
    _expect_labels("of the shared map", _every_label("120/110", "110"), "r3")

    edits_ok(r1, [set_vnis("labels-a", 140, 114)])
    _expect_labels("of the changed map", _every_label("140/114", "114"))
    _expect_labels("of the changed map", _every_label("140/114", "114"), "r3")

    edits_ok(r1, [_binding(r1_r3, "export-route-map", None)])
    _expect_labels("without a map", R1_LABELS, "r3")
    _expect_labels("of the map r3 left", _every_label("140/114", "114"))
    _expect_labels("in its own table", R1_LABELS, "r1")

    edits_ok(
        r1,
        [
            _binding(R1_R2_EVPN, "export-route-map", "set-gw-ip"),
            _no_route_map("labels-a"),
            _no_route_map("labels-b"),
        ],
    )
    _expect_labels("after revert", R1_LABELS)


def _r2_received():
    """r1's RT-2, RT-3 and RT-5 routes with a valid path on r2."""
    r2 = get_topogen().gears["r2"]
    rd_rt5, rd_rt2 = _r1_rds()
    received = []
    for rd in [rd_rt5] + list(rd_rt2.values()):
        out = r2.vtysh_cmd(
            "show bgp l2vpn evpn route rd {} json".format(rd), isjson=True
        ).get(rd, {})
        for prefix, route in out.items():
            if isinstance(route, dict) and any(
                p.get("valid") for p in _flatten_paths(route.get("paths", []))
            ):
                received.append(prefix)
    return sorted(received)


# match condition -> r1's routes it matches. The RT-3 routes match none.
MATCH_LABEL = [
    ({"l2vni": 20}, [rt2_macip(20), rt2_mac_only(20)]),
    (
        {"l3vni": 10},
        [rt2_macip(20), rt2_macip(30)] + [rt5(p) for p in RT5_PREFIXES],
    ),
    ({"rt2-mpls-label1": 30}, [rt2_macip(30), rt2_mac_only(30)]),
    ({"rt2-mpls-label2": 10}, [rt2_macip(20), rt2_macip(30)]),
    ({"rt5-mpls-label": 10}, [rt5(p) for p in RT5_PREFIXES]),
]


def _check_route_map_match_labels(router, session, leaf, before):
    """
    For each label match condition, let a route-map on router
    only permit the routes that match it, and check that r2 has exactly
    those of r1's routes. Routes without the label field do not match, so
    the implicit deny drops them.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    everything = _r2_received()
    assert len(everything) == 9, "r2 has r1's routes {}".format(everything)

    for match, prefixes in MATCH_LABEL:
        logger.info("Apply route-map match-evpn-label on %s: %s", router.name, match)
        name = "match-evpn-label-{}".format(next(iter(match)))
        edits_ok(
            router,
            [
                _route_map(name, [_label_entry(10, match=match)]),
                _binding(session, leaf, name),
            ],
        )
        expected = sorted(prefixes)
        _, result = topotest.run_and_expect(_r2_received, expected, count=60, wait=1)
        assert result == expected, "{}: expected {}, got {}".format(
            match, expected, result
        )

    logger.info("Revert route-map match-evpn-label on %s", router.name)
    edits_ok(
        router,
        [_binding(session, leaf, before)]
        + [
            _no_route_map("match-evpn-label-{}".format(field))
            for match, _ in MATCH_LABEL
            for field in match
        ],
    )
    _, result = topotest.run_and_expect(_r2_received, everything, count=60, wait=1)
    assert result == everything, "after revert: expected {}, got {}".format(
        everything, result
    )


def test_bgp_evpn_route_map_match_label_out():
    """Match each label field of r1's routes, outbound on r1."""
    _check_route_map_match_labels(get_topogen().gears["r1"], **OUT_ON_R1)


def test_bgp_evpn_route_map_match_label_in():
    """Match each label field of r1's routes, inbound on r2."""
    _check_route_map_match_labels(get_topogen().gears["r2"], **IN_ON_R2)


# Entries of route-map match-after-set. Each later entry matches on a label
# that an earlier one set or removed:
# - 10 sets the L2VNI of all RT-2 to 120 and removes their Label2.
# - 20 must see L2VNI 120 and sets MPLS Label1 121.
# - 30 must not see the removed Label2 10, or it would set Label1 999.
# - 40 must see VNI 121 with evpn-vni and adds Label2 7.
# The RT-5 routes only match 10 and 50 and keep their label.
MATCH_AFTER_SET = [
    _label_entry(10, sets={"l2vni": 120, "rt2-mpls-label2": "none"}, following=True),
    _label_entry(
        20, match={"l2vni": 120}, sets={"rt2-mpls-label1": 121}, following=True
    ),
    _label_entry(30, match={"rt2-mpls-label2": 10}, sets={"rt2-mpls-label1": 999}),
    _label_entry(40, match={"vni": 121}, sets={"rt2-mpls-label2": 7}),
    _label_entry(50),
]


def _check_route_map_match_after_set(router, session, leaf, before):
    """
    Apply route-map match-after-set on router and check that the label
    matches of later entries see the labels earlier entries set.
    """
    tgen: Topogen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    _expect_labels("before", R1_LABELS)

    logger.info("Apply route-map match-after-set on %s", router.name)
    edits_ok(
        router,
        [
            _route_map("match-after-set", MATCH_AFTER_SET),
            _binding(session, leaf, "match-after-set"),
        ],
    )
    _expect_labels("with match-after-set", _every_label("121/7", "10"))

    logger.info("Revert route-map match-after-set on %s", router.name)
    edits_ok(
        router, [_binding(session, leaf, before), _no_route_map("match-after-set")]
    )
    _expect_labels("after revert", R1_LABELS)


def test_bgp_evpn_route_map_match_after_set_out():
    """Match on labels set earlier in the route-map, outbound on r1."""
    _check_route_map_match_after_set(get_topogen().gears["r1"], **OUT_ON_R1)


def test_bgp_evpn_route_map_match_after_set_in():
    """Match on labels set earlier in the route-map, inbound on r2."""
    _check_route_map_match_after_set(get_topogen().gears["r2"], **IN_ON_R2)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
