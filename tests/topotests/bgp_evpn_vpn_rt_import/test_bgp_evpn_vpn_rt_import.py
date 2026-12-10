#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A tenant that imports by route target the VPN copies of EVPN routes that
this router exported itself, from its default instance and from a VRF.

    [r1] r1-eth0 --- r2-eth0 [r2]

r1 and r2 are VTEPs with one VXLAN device each (vxlan48, VLAN to VNI
mapping on the bridge br_default). r2 has the l3vpn hub (L3VNI 1000, SVI
vlan100, 203.0.113.0/24 and 2001:db8:113::/64 on a dummy) and the l3vpn
blue (L3VNI 2000, SVI vlan200, 203.0.114.0/24 and 2001:db8:114::/64),
which it advertises as EVPN IP prefix routes. r1's default instance has
L3VNI 1000 (SVI vlan100), r1's blue has L3VNI 2000 (SVI vlan200), so each
imports the routes of its VNI. Both export their routes to the VPN with a
label of r1's own (export-to-vpn, route target 65000:77, no export next
hop). r1's tenant t4 (a VRF without interfaces) imports 65000:77 from the
VPN.

The VPN copy of each route keeps r2's VTEP as next hop and carries r1's
label. That label is r1's own: r2 does not know it, so t4 never sends it
towards the VTEP. t4's copy is a leak between r1's instances and forwards
as the source instance does: the copy from the default instance on-link to
the VTEP on vlan100, the copy from blue through blue's VRF device, both
without a label. This holds without a labelled path to the VTEP and with
one (a static LSP: a labelled route to 10.0.0.2/32 on r1, which r2 pops).
"""

import json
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

pytestmark = [pytest.mark.bgpd, pytest.mark.staticd]

R1_VTEP = "10.0.0.1"
R2_VTEP = "10.0.0.2"
LSP_LABEL = 16
# the l3vpns of r2 with their L3VNI, VLAN and prefixes
HUB = {"vni": 1000, "vid": 100, "prefixes": ("203.0.113.0/24", "2001:db8:113::/64")}
BLUE = {"vni": 2000, "vid": 200, "prefixes": ("203.0.114.0/24", "2001:db8:114::/64")}
PREFIXES = HUB["prefixes"] + BLUE["prefixes"]


def build_topo(tgen):
    "r1 and r2 on one underlay link."
    tgen.add_router("r1")
    tgen.add_router("r2")
    tgen.add_link(tgen.gears["r1"], tgen.gears["r2"], "r1-eth0", "r2-eth0")


def _run(router, commands):
    for command in commands:
        router.cmd_raises(command)


def _plumb_svd(router, local_vtep, vrfs):
    """One VLAN aware bridge and one VXLAN device, for each L3VNI of vrfs
    (the VRF's name, None for the default VRF, and its table) its VLAN
    mapped to it and its SVI in the VRF."""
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
        "ip link set dev br_default up",
        "ip link set dev vxlan48 up",
    ]
    for l3vpn, vrf, table in vrfs:
        vid = l3vpn["vid"]
        commands += [
            "bridge vlan add vid %d dev br_default self" % vid,
            "bridge vlan add dev vxlan48 vid %d" % vid,
            "bridge vlan add dev vxlan48 vid %d tunnel_info id %d"
            % (vid, l3vpn["vni"]),
            "ip link add link br_default name vlan%d type vlan id %d" % (vid, vid),
        ]
        if vrf:
            commands += [
                "ip link add %s type vrf table %d" % (vrf, table),
                "ip link set dev %s up" % vrf,
                "ip link set dev vlan%d master %s" % (vid, vrf),
            ]
        commands.append("ip link set dev vlan%d up" % vid)
    _run(router, commands)


def _enable_mpls(router):
    "The kernel's MPLS forwarding, for the LSP to r2's VTEP."
    router.run("modprobe mpls_router")
    router.run("modprobe mpls_iptunnel")
    _run(
        router,
        [
            "sysctl -w net.mpls.platform_labels=100000",
            "sysctl -w net.mpls.conf.%s-eth0.input=1" % router.name,
        ],
    )


def setup_module(mod):
    "Build the VTEPs, r2's hub and blue, r1's blue and t4, start FRR."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _plumb_svd(r1, R1_VTEP, ((HUB, None, 0), (BLUE, "blue", 1002)))
    _run(r1, ["ip link add t4 type vrf table 1004", "ip link set dev t4 up"])

    _plumb_svd(r2, R2_VTEP, ((HUB, "hub", 1001), (BLUE, "blue", 1002)))
    for number, vrf in ((113, "hub"), (114, "blue")):
        _run(
            r2,
            [
                "ip link add lo%d type dummy" % number,
                "ip link set dev lo%d master %s" % (number, vrf),
                "ip address add 203.0.%d.1/24 dev lo%d" % (number, number),
                "ip -6 address add 2001:db8:%d::1/64 dev lo%d nodad" % (number, number),
                "ip link set dev lo%d up" % number,
            ],
        )

    for router in (r1, r2):
        _enable_mpls(router)
    # r2 is the end of the LSP: it pops the label and delivers the packet
    _run(r2, ["ip -f mpls route add %d dev lo" % LSP_LABEL])

    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"), extra_daemons=["staticd"])
    r2.load_frr_config(os.path.join(CWD, "r2/frr.conf"))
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


def _any(prefix):
    "The unspecified address of the family of prefix."
    return "::" if ":" in prefix else "0.0.0.0"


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


def _zebra_route(router, vrf, prefix, protocol="bgp"):
    """zebra's route of protocol for prefix in vrf (None: the default VRF):
    whether it is installed, its nexthops with their labels and their VRF
    (None where it is the route's). None without one."""
    family = "ipv6" if ":" in prefix else "ip"
    where = " vrf %s" % vrf if vrf else ""
    output = router.vtysh_cmd(
        "show %s route%s %s json" % (family, where, prefix), isjson=True
    )
    for route in output.get(prefix, []):
        if route.get("protocol") != protocol:
            continue
        logger.info("%s: zebra route %s in %s: %s", router.name, prefix, vrf, route)
        return {
            "installed": route.get("installed", False),
            "nexthops": [
                {
                    "ip": _host(nh.get("ip")),
                    "interfaceName": nh.get("interfaceName"),
                    "vrf": nh.get("vrf"),
                    "labels": nh.get("labels", []),
                }
                for nh in route.get("nexthops", [])
            ],
        }
    return None


def _expect_zebra(router, vrf, prefix, expected, protocol="bgp"):
    test_func = partial(_zebra_route, router, vrf, prefix, protocol)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "%s: zebra route %s in %s: %s, expected %s" % (
        router.name,
        prefix,
        vrf,
        result,
        expected,
    )


def _encap(encap):
    "A kernel nexthop's encapsulation as its kind and label: 'mpls 16'."
    if not encap:
        return None
    return "%s %s" % (encap.get("encap_type"), encap.get("dst"))


def _kernel_route(router, vrf, prefix):
    """The kernel's route of prefix in vrf (None: the default VRF): its
    device, gateway and label encapsulation, per nexthop. [] without the
    route."""
    family = "-6" if ":" in prefix else "-4"
    where = "vrf %s " % vrf if vrf else ""
    output = router.cmd_raises("ip %s -j route show %s%s" % (family, where, prefix))
    routes = json.loads(output) if output.strip() else []
    if not routes:
        return []
    route = routes[0]
    logger.info("%s: kernel route %s in %s: %s", router.name, prefix, vrf, route)
    return [
        {
            "dev": nh.get("dev"),
            "gateway": _host(nh.get("gateway")),
            "encap": _encap(nh.get("encap")),
        }
        for nh in route.get("nexthops", [route])
    ]


def _expect_kernel(router, vrf, prefix, expected):
    test_func = partial(_kernel_route, router, vrf, prefix)
    _, result = topotest.run_and_expect(test_func, expected, count=60, wait=1)
    assert result == expected, "%s: kernel route %s in %s: %s, expected %s" % (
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


def test_source_instance_evpn_routes():
    """r1's default instance has hub's routes from EVPN, installed on-link
    to r2's VTEP on its L3VNI SVI vlan100, r1's blue has blue's routes on
    vlan200."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]

    for vrf, l3vpn in ((None, HUB), ("blue", BLUE)):
        for prefix in l3vpn["prefixes"]:
            expected = {
                "installed": True,
                "nexthops": [
                    {
                        "ip": R2_VTEP,
                        "interfaceName": "vlan%d" % l3vpn["vid"],
                        "vrf": None,
                        "labels": [],
                    }
                ],
            }
            test_func = partial(_zebra_route, r1, vrf, prefix)
            _, result = topotest.run_and_expect(test_func, expected, count=120, wait=1)
            if result != expected:
                _dump_state()
            assert result == expected, "r1: zebra route %s in %s: %s, expected %s" % (
                prefix,
                vrf,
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


def _expect_tenant_copies():
    """t4's copy of each route forwards as its source instance does and
    carries no label: hub's routes (from the default instance) on-link to
    r2's VTEP on vlan100, blue's through blue's VRF device. bgpd, zebra and
    the kernel agree, and no label of r1 goes towards the VTEP."""
    r1 = get_topogen().gears["r1"]

    for prefix in HUB["prefixes"]:
        _expect_bgp_paths(
            r1,
            "t4",
            prefix,
            [{"nexthops": [R2_VTEP], "valid": True, "labelled": False}],
        )
        _expect_zebra(
            r1,
            "t4",
            prefix,
            {
                "installed": True,
                "nexthops": [
                    {
                        "ip": R2_VTEP,
                        "interfaceName": "vlan100",
                        "vrf": "default",
                        "labels": [],
                    }
                ],
            },
        )
        _expect_kernel(
            r1, "t4", prefix, [{"dev": "vlan100", "gateway": R2_VTEP, "encap": None}]
        )

    for prefix in BLUE["prefixes"]:
        _expect_bgp_paths(
            r1,
            "t4",
            prefix,
            [{"nexthops": [_any(prefix)], "valid": True, "labelled": False}],
        )
        _expect_zebra(
            r1,
            "t4",
            prefix,
            {
                "installed": True,
                "nexthops": [
                    {"ip": None, "interfaceName": "blue", "vrf": "blue", "labels": []}
                ],
            },
        )
        _expect_kernel(
            r1, "t4", prefix, [{"dev": "blue", "gateway": None, "encap": None}]
        )


def test_tenant_copies_without_lsp():
    """Without a labelled path to r2's VTEP t4's copies forward as their
    source instances do, without r1's label."""
    _skip_on_failure()
    _expect_tenant_copies()


def test_lsp_to_vtep():
    """A static LSP to r2's VTEP: r1 reaches 10.0.0.2 with label 16, which
    r2 pops. The next hop is on-link: the host route is not resolved
    through the connected subnet of the link."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]

    r1.vtysh_cmd(
        "configure terminal\nip route %s/32 %s r1-eth0 onlink label %d"
        % (R2_VTEP, R2_VTEP, LSP_LABEL)
    )
    _expect_zebra(
        r1,
        None,
        "%s/32" % R2_VTEP,
        {
            "installed": True,
            "nexthops": [
                {
                    "ip": R2_VTEP,
                    "interfaceName": "r1-eth0",
                    "vrf": None,
                    "labels": [LSP_LABEL],
                }
            ],
        },
        protocol="static",
    )
    _expect_kernel(
        r1,
        None,
        "%s/32" % R2_VTEP,
        [{"dev": "r1-eth0", "gateway": R2_VTEP, "encap": "mpls %d" % LSP_LABEL}],
    )
    output = r1.cmd("ping -c 3 -w 10 %s" % R2_VTEP)
    assert " 0% packet loss" in output, "r1: ping over the LSP: %s" % output


def test_tenant_copies_with_lsp():
    """With a labelled path to r2's VTEP t4's copies still forward as their
    source instances do: the VPN label is r1's own, a valid labelled path
    to the VTEP does not make it one that r2 knows."""
    _skip_on_failure()
    _expect_tenant_copies()


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
