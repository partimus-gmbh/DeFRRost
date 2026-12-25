#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2024 by
# Donatas Abraitis <donatas@opensourcerouting.org>
#

import os
import sys
import json
import pytest
import functools

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import shutdown_bringup_interface_in_kernel
from lib.mgmt_edit import config_loads_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# r1 and r2 run bgpd --model: BGP and EVPN are the YANG section of their
# frr.conf. r1 advertises the routes of the default VRF as EVPN prefix
# routes from the IP-VRF of l3vpn default (L3VNI 10), r2 limits the EVPN
# routes it takes from r1.
MODEL = ("r1", "r2")


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    topodef = {"s1": ("c1", "r1"), "s2": ("r1", "r2"), "s3": ("r2", "c2")}
    tgen = Topogen(topodef, mod.__name__)
    tgen.start_topology()

    tgen.net["r1"].cmd(
        """

ip link add vxlan10 type vxlan id 10 dstport 4789 local 10.10.10.1 nolearning
ip link add name br10 type bridge
ip link set dev vxlan10 master br10
ip link set dev r1-eth0 master br10
    """
    )
    shutdown_bringup_interface_in_kernel(tgen, "r1", "br10", True)
    shutdown_bringup_interface_in_kernel(tgen, "r1", "vxlan10", True)

    tgen.net["r2"].cmd(
        """

ip link add vxlan10 type vxlan id 10 dstport 4789 local 10.10.10.2 nolearning
ip link add name br10 type bridge
ip link set dev vxlan10 master br10
ip link set dev r2-eth1 master br10
    """
    )
    shutdown_bringup_interface_in_kernel(tgen, "r2", "br10", True)
    shutdown_bringup_interface_in_kernel(tgen, "r2", "vxlan10", True)

    router_list = tgen.routers()

    for name, router in router_list.items():
        if name in MODEL:
            router.load_frr_config(extra_daemons=[("bgpd", "--model")])
        else:
            router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def test_the_configuration_loads():
    "frr.conf, its YANG section with the BGP and EVPN tree included, loaded without a refusal."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    for name in MODEL:
        config_loads_ok(tgen.gears[name])


def test_r1_runs_the_l3vni_of_the_default_vrf():
    "r1's zebra and bgpd run VNI 10 as the L3VNI of l3vpn default, the routes' source."
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _l3vni():
        zebra = r1.vtysh_cmd("show evpn vni 10 json", isjson=True)
        bgp = r1.vtysh_cmd("show bgp l2vpn evpn vni 10 json", isjson=True)
        want_zebra = {"vni": 10, "type": "L3", "tenantVrf": "default", "state": "Up"}
        want_bgp = {
            "vni": "10",
            "type": "L3",
            "inKernel": "True",
            "modelL3vpn": "default",
            "modelReason": "none",
        }
        return topotest.json_cmp(zebra, want_zebra) or topotest.json_cmp(bgp, want_bgp)

    _, result = topotest.run_and_expect(_l3vni, None, count=60, wait=1)
    assert result is None, "r1 runs no L3VNI 10 in the default VRF: %s" % result


def test_bgp_evpn_maximum_prefix():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    def _bgp_converge():
        output = json.loads(r2.vtysh_cmd("show bgp l2vpn evpn summary failed json"))
        expected = {
            "peers": {
                "192.168.1.1": {
                    "lastResetDueTo": "Reached received prefix count",
                }
            },
        }
        return topotest.json_cmp(output, expected)

    test_func = functools.partial(
        _bgp_converge,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "Can't limit maximum-prefixes for EVPN routes"


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
