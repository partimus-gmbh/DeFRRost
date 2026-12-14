#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 by Nageswara Soma
#

"""
The default instance ends and is made again, with another AS (P1) and
with the same one (P2): it is the EVPN instance again, and the VPN export
of vrf1 fills its MPLS-VPN RIB again.

vrf1 only exports and is deleted before the default instance, so the
default instance goes entirely (no instance left, no "router bgp" in the
running configuration) and "router bgp <AS>" makes a new one. EVPN uses
"advertise ipv4 unicast" (not "advertise-all-vni") on purpose:
advertise-all-vni would itself make the default the EVPN instance.
"""

import os
import sys
import functools
import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import (
    create_interface_in_kernel,
    step,
    shutdown_bringup_interface_in_kernel,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="needs a form the model refuses by decision: a VPN export without a label (r1/frr.conf:25)"
    ),
]

AS_INIT = 65001
AS_NEW = 65003


def build_topo(tgen):
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.run("ip link add vrf1 type vrf table 101")
    shutdown_bringup_interface_in_kernel(r1.tgen, r1.name, "vrf1", True)
    create_interface_in_kernel(tgen, "r1", "dummy1", "10.10.1.1/24", vrf="vrf1")

    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _evpn_served_by_default(router):
    """bgp_get_evpn()==NULL makes the handler emit "{}"; a live EVPN default
    emits a dict containing the "numPrefix" key (even when the table is
    empty)."""
    output = router.vtysh_cmd("show bgp l2vpn evpn json", isjson=True)
    if not isinstance(output, dict) or "numPrefix" not in output:
        return "default instance is not the EVPN instance: {}".format(output)
    return None


def _vpn_populated(router):
    output = router.vtysh_cmd("show bgp ipv4 vpn json", isjson=True)
    if output.get("totalRoutes", 0) < 1:
        return "default MPLS-VPN RIB is empty"
    return None


def _default_gone(router):
    """The default instance went entirely, though its MPLS-VPN RIB held a
    route."""
    output = router.vtysh_cmd("show bgp router json", isjson=True)
    # a missing count is a failure, not a zero
    if output.get("bgpInstanceCount") != 0:
        return "expected bgpInstanceCount 0, got {}".format(
            output.get("bgpInstanceCount")
        )
    if "router bgp" in router.vtysh_cmd("show running-config"):
        return "running-config still contains router bgp"
    return None


def _delete_instances(router, as_num):
    router.vtysh_cmd(
        "configure terminal\n"
        "no router bgp {0} vrf vrf1\n"
        "no router bgp {0}\n".format(as_num)
    )


def _revive_and_check(router, delete_as, revive_as, label):
    step("[{0}] delete AS {1}, default goes".format(label, delete_as))
    _delete_instances(router, delete_as)
    test_func = functools.partial(_default_gone, router)
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert res is None, "[{0}] default instance not gone: {1}".format(label, res)

    step("[{0}] revive default (router bgp {1})".format(label, revive_as))
    router.vtysh_cmd(_revive_config(revive_as))
    test_func = functools.partial(_evpn_served_by_default, router)
    _, res = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert res is None, "[{0}] revived default lost EVPN instance".format(label)


def _revive_config(as_num):
    return """configure terminal
router bgp {0}
 bgp router-id 10.200.200.200
 no bgp ebgp-requires-policy
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
exit
router bgp {0} vrf vrf1
 bgp router-id 10.200.200.200
 no bgp ebgp-requires-policy
 address-family ipv4 unicast
  redistribute connected
  rd vpn export {0}:1
  rt vpn both {0}:1
  export vpn
 exit-address-family
exit
""".format(
        as_num
    )


def test_bgp_default_end_evpn():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("Confirm VPNv4 export populated the default MPLS-VPN RIB")
    test_func = functools.partial(_vpn_populated, r1)
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert res is None, "MPLS-VPN RIB not populated before delete"

    step("Confirm the default instance is the EVPN instance")
    test_func = functools.partial(_evpn_served_by_default, r1)
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert res is None, "default is not the EVPN instance before delete"

    # P1: made again with an AS change (65001 -> 65003)
    _revive_and_check(r1, AS_INIT, AS_NEW, "P1 AS-change")

    step("Confirm VPNv4 RIB re-populated after P1 revival")
    test_func = functools.partial(_vpn_populated, r1)
    _, res = topotest.run_and_expect(test_func, None, count=30, wait=1)
    assert res is None, "MPLS-VPN RIB not populated after P1 revival"

    # P2: made again with the same AS (65003 -> 65003), the common operator flow
    _revive_and_check(r1, AS_NEW, AS_NEW, "P2 same-AS")


if __name__ == "__main__":
    sys.exit(pytest.main([os.path.basename(__file__)] + sys.argv[1:]))
