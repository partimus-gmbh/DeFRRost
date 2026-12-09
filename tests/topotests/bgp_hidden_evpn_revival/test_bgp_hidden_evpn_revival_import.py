#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The hidden revival of the default instance, reached.

The fork hides a deleted default instance only while an instance of a VRF
imports through its VPN tables (bgp_vpn_tables_imported() in
bgpd.c). test_bgp_hidden_evpn_revival.py deletes its only VRF first, so
the default goes entirely and its "router bgp" makes a fresh one: the
hidden path is not reached there. Here VRF vrf2 imports from the default
(`import vrf default`) and stays: "no router bgp" hides the default, bgpd
still counts it, the running configuration does not write it, and EVPN is
not served. "router bgp <AS>" revives it, with the AS changed (P1) and the
same (P2), and it is the EVPN instance again without an advertise-all-vni
command in between (the revival re-designates it in bgp_create()).

vrf2's routes are leaked from the default's VPN table: when the default
goes (hidden, P1 and P2) or vrf2 goes first and the default right behind
it (P3), a withdrawn route of vrf2 can still wait in the meta queue or for
zebra while the default's VPN tables are finished. Its reference to the
parent route holds the parent's table and instance until it lets go
(bgp_path_info_leak_parent_set(), bgp_route.c); without it bgpd would end with a
use after free in bgp_path_info_extra_free(). The topotest framework
fails the module on a sanitizer report or a daemon that ended.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import shutdown_bringup_interface_in_kernel, step
from lib.topogen import Topogen, get_topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN of import/r1/frr.conf and the run-time text"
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
    r1.run("ip link add vrf2 type vrf table 102")
    shutdown_bringup_interface_in_kernel(r1.tgen, r1.name, "vrf2", True)

    r1.load_frr_config(os.path.join(CWD, "import/r1/frr.conf"))

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _evpn_served_by_default(router):
    """A live EVPN default answers with a dict holding "numPrefix" (also for
    an empty table); without an EVPN instance the answer is "{}"."""
    output = router.vtysh_json("show bgp l2vpn evpn json")
    if output is None or "numPrefix" not in output:
        return "default instance is not the EVPN instance: {}".format(output)
    return None


def _evpn_not_served(router):
    """No EVPN instance: the hidden default is not one. bgpd answers "{}"
    (TopoRouter.vtysh_json()); a show that failed is no such answer."""
    output = router.vtysh_json("show bgp l2vpn evpn json")
    if output is None:
        return "bgpd did not answer about EVPN"
    if output != {}:
        return "EVPN is served while the default is hidden: {}".format(output)
    return None


def _bgp_lines(router):
    "The lines of r1's running configuration that start an instance."
    return [
        line.strip()
        for line in router.vtysh_cmd("show running-config").splitlines()
        if line.startswith("router bgp")
    ]


def _instances(router, count, default_as):
    """bgpd counts count instances (a hidden one too), and the running
    configuration has the default instance of default_as (None: none
    written) and vrf2 of AS_INIT. A missing count is a failure."""
    output = router.vtysh_cmd("show bgp router json", isjson=True)
    got = output.get("bgpInstanceCount")
    if got != count:
        return "bgpInstanceCount {}, expected {}".format(got, count)
    want = ["router bgp {} vrf vrf2".format(AS_INIT)]
    if default_as:
        want.insert(0, "router bgp {}".format(default_as))
    lines = _bgp_lines(router)
    if sorted(lines) != sorted(want):
        return "running-config instances {}, expected {}".format(lines, want)
    return None


def _no_instances(router):
    "bgpd counts no instance, the running configuration has none."
    output = router.vtysh_cmd("show bgp router json", isjson=True)
    got = output.get("bgpInstanceCount")
    if got != 0:
        return "bgpInstanceCount {}, expected 0".format(got)
    lines = _bgp_lines(router)
    if lines:
        return "running-config instances {}, expected none".format(lines)
    return None


def _expect(func, *args):
    _, res = topotest.run_and_expect(
        functools.partial(func, *args), None, count=30, wait=1
    )
    return res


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
""".format(
        as_num
    )


def _hide_and_revive(router, delete_as, revive_as, label):
    step(
        "[{0}] delete AS {1}: vrf2 imports, the default is hidden".format(
            label, delete_as
        )
    )
    out = router.vtysh_cmd("configure terminal\nno router bgp {}\n".format(delete_as))
    assert "%" not in out, "[{0}] no router bgp refused: {1}".format(label, out)
    res = _expect(_instances, router, 2, None)
    assert res is None, "[{0}] default not hidden: {1}".format(label, res)
    res = _expect(_evpn_not_served, router)
    assert res is None, "[{0}] {1}".format(label, res)

    step("[{0}] revive the default (router bgp {1})".format(label, revive_as))
    router.vtysh_cmd(_revive_config(revive_as))
    res = _expect(_evpn_served_by_default, router)
    assert res is None, "[{0}] revived default lost EVPN instance: {1}".format(
        label, res
    )
    res = _expect(_instances, router, 2, revive_as)
    assert res is None, "[{0}] after the revival: {1}".format(label, res)


def test_bgp_hidden_evpn_revival_import():
    tgen = get_topogen()

    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    step("The default instance and vrf2, the default is the EVPN instance")
    res = _expect(_instances, r1, 2, AS_INIT)
    assert res is None, res
    res = _expect(_evpn_served_by_default, r1)
    assert res is None, res

    # P1: an AS change (65001 -> 65003)
    _hide_and_revive(r1, AS_INIT, AS_NEW, "P1 AS-change")
    # P2: the same AS (65003 -> 65003)
    _hide_and_revive(r1, AS_NEW, AS_NEW, "P2 same-AS")

    # P3: the other order, vrf2 first and the default right behind it
    step("[P3] delete vrf2, then the default in the same call")
    out = r1.vtysh_cmd(
        "configure terminal\nno router bgp {0} vrf vrf2\nno router bgp {1}\n".format(
            AS_INIT, AS_NEW
        )
    )
    assert "%" not in out, "[P3] no router bgp refused: {}".format(out)
    res = _expect(_no_instances, r1)
    assert res is None, "[P3] {}".format(res)


if __name__ == "__main__":
    sys.exit(pytest.main([os.path.basename(__file__)] + sys.argv[1:]))
