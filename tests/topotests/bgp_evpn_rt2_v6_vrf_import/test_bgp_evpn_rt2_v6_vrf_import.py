#!/usr/bin/env python
# SPDX-License-Identifier: ISC

"""
Test IPv4 EVPN RT-2 routes learned over an IPv6 VTEP, leaked again with
BGP import vrf: by default through the VRF device of the source, with
evpn-route-next-hop direct with their IPv6 nexthop.

pe1 and pe2 run bgpd --model: BGP and EVPN are the YANG section of their
frr.conf. Each has the tenant vrf10 with the L3VNI 10 and the bridge domain
bd100 (VNI 100); pe1's base instance imports vrf10's IPv4 unicast routes.
"""

import functools
import os
import platform
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import step, shutdown_bringup_interface_in_kernel
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import config_loads_ok, edits_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]


def build_topo(tgen):
    tgen.add_router("pe1")
    tgen.add_router("pe2")
    tgen.add_host("h2", "192.168.0.2/24", "via 192.168.0.254")

    switch = tgen.add_switch("s-pe1-pe2")
    switch.add_link(tgen.gears["pe1"], nodeif="eth-pe2")
    switch.add_link(tgen.gears["pe2"], nodeif="eth-pe1")

    switch = tgen.add_switch("s-h2-pe2")
    switch.add_link(tgen.gears["h2"], nodeif="eth-pe2")
    switch.add_link(tgen.gears["pe2"], nodeif="eth-h2")


def _run_cmds(node, commands):
    for command in commands:
        if isinstance(command, tuple):
            shutdown_bringup_interface_in_kernel(
                node.tgen, node.name, command[1], command[0] == "up"
            )
            continue
        node.cmd_raises(command)


def _setup_pe(router, idx):
    vtep = f"2001:db8:12::{idx}"
    peer_if = "eth-pe2" if idx == 1 else "eth-pe1"

    commands = [
        "ip link add up vrf10 type vrf table 10",
        "ip link add up br10 type bridge",
        "ip link set br10 master vrf10",
        (
            f"ip link add up vni10 type vxlan id 10 local {vtep} "
            f"dev {peer_if} nolearning dstport 4789"
        ),
        "ip link set vni10 master br10",
        "bridge link set dev vni10 learning off",
        "ip link add up br100 type bridge",
        "ip link set br100 master vrf10",
        (
            f"ip link add up vni100 type vxlan id 100 local {vtep} "
            f"dev {peer_if} nolearning dstport 4789"
        ),
        "ip link set vni100 master br100",
        "bridge link set dev vni100 learning off",
        "ip address add 192.168.0.254/24 dev br100",
    ]

    if idx == 2:
        commands.extend(
            [
                "ip link set eth-h2 master br100",
                "bridge link set dev eth-h2 learning off",
                "bridge fdb replace 02:00:00:00:00:02 dev eth-h2 master static sticky",
                "ip neigh add 192.168.0.2 lladdr 02:00:00:00:00:02 dev br100",
            ]
        )

    _run_cmds(router, commands)


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    krel = platform.release()
    if topotest.version_cmp(krel, "4.18") < 0:
        pytest.skip(f'Skipping EVPN IPv6 VTEP test, kernel "{krel}" is too old')

    _run_cmds(
        tgen.gears["h2"],
        [
            ("down", "eth-pe2"),
            "ip link set eth-pe2 address 02:00:00:00:00:02",
            ("up", "eth-pe2"),
        ],
    )

    for idx in (1, 2):
        _setup_pe(tgen.gears[f"pe{idx}"], idx)

    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_the_configuration_loads():
    "frr.conf, its YANG section with the BGP and EVPN tree included, loaded without a refusal."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for router in tgen.routers().values():
        config_loads_ok(router)


def _leaked(pe1):
    """The leaked route in pe1's default VRF: the next hop addresses and
    interfaces of bgpd's best path and of zebra's selected route."""
    bgp = pe1.vtysh_cmd("show bgp ipv4 unicast 192.168.0.2/32 json", isjson=True)
    rib = pe1.vtysh_cmd("show ip route 192.168.0.2/32 json", isjson=True)
    bgp_nhs = [
        nh
        for path in bgp.get("paths", [])
        if path.get("valid") and path.get("bestpath", {}).get("overall")
        for nh in path.get("nexthops", [])
        if nh.get("scope", "global") == "global"
    ]
    zebra_nhs = [
        nh
        for route in rib.get("192.168.0.2/32", [])
        if route.get("protocol") == "bgp" and route.get("selected")
        for nh in route.get("nexthops", [])
    ]
    return {
        "bgp": [nh.get("ip") for nh in bgp_nhs],
        "bgp interfaces": [nh.get("interface") for nh in bgp_nhs],
        "zebra": [nh.get("ip") for nh in zebra_nhs],
        "zebra interfaces": [nh.get("interfaceName") for nh in zebra_nhs],
    }


def _expect_leaked(pe1, expected, what):
    "The parts of _leaked() that expected names are as it says."

    def test_func():
        leaked = _leaked(pe1)
        return {key: leaked[key] for key in expected}

    _, result = topotest.run_and_expect(test_func, expected, count=30, wait=1)
    assert result == expected, "%s: %s, expected %s" % (what, result, expected)


def _evpn_route_next_hop(value):
    "evpn-route-next-hop of the default VRF's IPv4 import, removed for None."
    xpath = (
        "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
        "/address-family/ipv4-unicast/vpn-leaking/evpn-route-next-hop"
    )
    if value is None:
        return [("remove", xpath, None)]
    content = {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {
                        "address-family": {
                            "ipv4-unicast": {
                                "vpn-leaking": {"evpn-route-next-hop": value}
                            }
                        }
                    },
                }
            ]
        }
    }
    return [("merge", "/frr-services:services", content)]


def test_rt2_import_vrf_preserves_ipv6_nexthop():
    """
    pe1 imports pe2's RT-2 host route into vrf10, then leaks vrf10 into the
    default VRF. By default the leaked route goes through vrf10's VRF
    device without a next hop address; with evpn-route-next-hop direct it
    keeps pe2's IPv6 VTEP nexthop, and back to the default at run time.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    pe1 = tgen.gears["pe1"]

    step("Wait for pe2's RT-2 host route in pe1 vrf10")
    expected_vrf = {
        "192.168.0.2/32": [
            {
                "protocol": "bgp",
                "selected": True,
                "nexthops": [{"ip": "2001:db8:12::2", "afi": "ipv6"}],
            }
        ]
    }
    test_func = functools.partial(
        topotest.router_json_cmp,
        pe1,
        "show ip route vrf vrf10 192.168.0.2/32 json",
        expected_vrf,
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert result is None, "pe1 vrf10 did not install the RT-2 route with IPv6 nexthop"

    source_instance = {
        "bgp": ["::"],
        "bgp interfaces": ["vrf10"],
        "zebra": [None],
        "zebra interfaces": ["vrf10"],
    }
    # the VTEP on vrf10's L3VNI interface
    direct = {"bgp": ["2001:db8:12::2"], "zebra": ["2001:db8:12::2"]}

    step("The leaked route in the default VRF goes through vrf10's VRF device")
    _expect_leaked(pe1, source_instance, "default: leaked route")

    step("With evpn-route-next-hop direct it keeps the IPv6 VTEP nexthop")
    edits_ok(pe1, _evpn_route_next_hop("direct"))
    _expect_leaked(pe1, direct, "direct: leaked route")

    step("Back to the default at run time")
    edits_ok(pe1, _evpn_route_next_hop(None))
    _expect_leaked(pe1, source_instance, "default again: leaked route")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
