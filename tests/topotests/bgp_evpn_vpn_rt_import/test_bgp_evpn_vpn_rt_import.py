#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A tenant that imports by route target the VPN copy of an EVPN route of the
default instance.

    [r1] r1-eth0 --- r2-eth0 [r2]

r1 and r2 are VTEPs with one VXLAN device each (vxlan48, VLAN to VNI
mapping on the bridge br_default). r2 has the l3vpn hub (L3VNI 1000, SVI
vlan100, 203.0.113.0/24 and 2001:db8:113::/64 on a dummy), which it
advertises as EVPN IP prefix routes. r1's default instance has L3VNI 1000
(SVI vlan100) and so imports them, and exports its routes to the VPN with
a label of its own (export-to-vpn, route target 65000:77, no export next
hop). r1's tenant t4 (a VRF without interfaces) imports 65000:77 from the
VPN.

t4's copy of each route has r2's VTEP as next hop and r1's VPN label: it
forwards as a VPN path does, by that label to the VTEP. r2 has no LSP and
does not know r1's label, and the VTEP is reachable over the underlay
alone, so the copy cannot forward: it is invalid and not installed.
"""

import os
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
L3VNI = 1000
PREFIXES = ("203.0.113.0/24", "2001:db8:113::/64")


def build_topo(tgen):
    "r1 and r2 on one underlay link."
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth0", "r2-eth0")


def _run(router, commands):
    for command in commands:
        router.cmd_raises(command)


def _plumb_svd(router, local_vtep, vrf):
    """One VLAN aware bridge and one VXLAN device, VLAN 100 mapped to the
    L3VNI, its SVI vlan100 in vrf (None: the default VRF)."""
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
        "bridge vlan add vid 100 dev br_default self",
        "bridge vlan add dev vxlan48 vid 100",
        "bridge vlan add dev vxlan48 vid 100 tunnel_info id %d" % L3VNI,
        "ip link set dev br_default up",
        "ip link set dev vxlan48 up",
        "ip link add link br_default name vlan100 type vlan id 100",
    ]
    if vrf:
        commands += [
            "ip link add %s type vrf table 1001" % vrf,
            "ip link set dev %s up" % vrf,
            "ip link set dev vlan100 master %s" % vrf,
        ]
    commands.append("ip link set dev vlan100 up")
    _run(router, commands)


def setup_module(mod):
    "Build the VTEPs, r2's hub, r1's t4, start FRR."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _plumb_svd(r1, R1_VTEP, None)
    _run(r1, ["ip link add t4 type vrf table 1004", "ip link set dev t4 up"])

    _plumb_svd(r2, R2_VTEP, "hub")
    _run(
        r2,
        [
            "ip link add lo113 type dummy",
            "ip link set dev lo113 master hub",
            "ip address add 203.0.113.1/24 dev lo113",
            "ip -6 address add 2001:db8:113::1/64 dev lo113 nodad",
            "ip link set dev lo113 up",
        ],
    )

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


def _family(prefix):
    return "ipv6" if ":" in prefix else "ipv4"


def _bgp_paths(router, vrf, prefix):
    """bgpd's paths of prefix in vrf (None: the default instance): their
    global next hops, whether they are valid and whether they carry a
    remote label."""
    where = "vrf %s " % vrf if vrf else ""
    output = router.vtysh_cmd(
        "show bgp %s%s unicast %s json" % (where, _family(prefix), prefix),
        isjson=True,
    )
    paths = []
    for path in output.get("paths", []):
        logger.info("%s: bgp path %s in %s: %s", router.name, prefix, vrf, path)
        paths.append(
            {
                "nexthops": [
                    _host(nh.get("ip"))
                    for nh in path.get("nexthops", [])
                    if nh.get("scope", "global") == "global"
                ],
                "valid": path.get("valid", False),
                "labelled": bool(path.get("remoteLabels")),
            }
        )
    return paths


def _expect_bgp_paths(router, vrf, prefix, expected):
    test_func = partial(_bgp_paths, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "%s: bgp paths of %s in %s: %s, expected %s" % (
        router.name,
        prefix,
        vrf,
        result,
        expected,
    )


def _zebra_route(router, vrf, prefix):
    """zebra's BGP route prefix in vrf (None: the default VRF): whether it
    is installed, its nexthops with their labels. None without one."""
    family = "ipv6" if ":" in prefix else "ip"
    where = " vrf %s" % vrf if vrf else ""
    output = router.vtysh_cmd(
        "show %s route%s %s json" % (family, where, prefix), isjson=True
    )
    for route in output.get(prefix, []):
        if route.get("protocol") != "bgp":
            continue
        logger.info("%s: zebra route %s in %s: %s", router.name, prefix, vrf, route)
        return {
            "installed": route.get("installed", False),
            "nexthops": [
                {
                    "ip": _host(nh.get("ip")),
                    "interfaceName": nh.get("interfaceName"),
                    "labels": nh.get("labels", []),
                }
                for nh in route.get("nexthops", [])
            ],
        }
    return None


def _expect_zebra(router, vrf, prefix, expected):
    test_func = partial(_zebra_route, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "%s: zebra route %s in %s: %s, expected %s" % (
        router.name,
        prefix,
        vrf,
        result,
        expected,
    )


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


def test_default_instance_evpn_routes():
    """r1's default instance has both of hub's routes from EVPN, installed
    on-link to r2's VTEP on its L3VNI SVI vlan100."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    for prefix in PREFIXES:
        expected = {
            "installed": True,
            "nexthops": [{"ip": R2_VTEP, "interfaceName": "vlan100", "labels": []}],
        }
        test_func = partial(_zebra_route, r1, None, prefix)
        _, result = topotest.run_and_expect(test_func, expected, count=120, wait=1)
        if result != expected:
            _dump_state()
        assert result == expected, "r1: zebra route %s: %s, expected %s" % (
            prefix,
            result,
            expected,
        )


def _paths_of(output):
    "Every path of a JSON show, at whatever depth (a VPN show nests by RD)."
    if isinstance(output, dict):
        if isinstance(output.get("paths"), list):
            return list(output["paths"])
        return [path for value in output.values() for path in _paths_of(value)]
    return []


def test_vpn_copy():
    """The VPN copy of each route keeps r2's VTEP as next hop and carries
    r1's VPN label."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    for prefix in PREFIXES:

        def vpn_copy(prefix=prefix):
            output = r1.vtysh_cmd(
                "show bgp %s vpn %s json" % (_family(prefix), prefix), isjson=True
            )
            return [
                {
                    "nexthops": [
                        _host(nh.get("ip")) for nh in path.get("nexthops", [])
                    ][:1],
                    "labelled": bool(path.get("remoteLabels")),
                }
                for path in _paths_of(output)
            ]

        expected = [{"nexthops": [R2_VTEP], "labelled": True}]
        _, result = topotest.run_and_expect(vpn_copy, expected, count=60, wait=1)
        assert result == expected, "r1: VPN copy of %s: %s, expected %s" % (
            prefix,
            result,
            expected,
        )


def test_tenant_copy_invalid():
    """t4's copy of each route, to r2's VTEP with r1's VPN label, has no
    labelled path to the VTEP: bgpd holds it invalid and zebra has no
    route of it in t4."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    for prefix in PREFIXES:
        _expect_bgp_paths(
            r1,
            "t4",
            prefix,
            [{"nexthops": [R2_VTEP], "valid": False, "labelled": True}],
        )
        _expect_zebra(r1, "t4", prefix, None)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
