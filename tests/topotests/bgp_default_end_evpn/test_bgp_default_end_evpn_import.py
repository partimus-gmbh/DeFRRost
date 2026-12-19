#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The default instance ending and coming back while an instance of a VRF
imports from it, on a model bgpd.

VRF vrf2 imports from the default (import-from-instance default) and the
default is the EVPN instance. The model refuses to end the default's BGP
while vrf2 still imports from it: the default ends in the same commit as
vrf2's import, vrf2
stays, and EVPN is not served. The default comes back with the import,
with the AS changed (P1) and the same (P2), and it is the EVPN instance
again. vrf2's routes are leaked from the default's VPN table: when the
default goes (P1 and P2) or vrf2 goes with it (P3), a withdrawn route of
vrf2 can still wait in the meta queue or for zebra while the default's
VPN tables are finished. Its reference to the parent route holds the
parent's table and instance until it lets go
(bgp_path_info_leak_parent_set(), bgp_route.c); without it bgpd would end
with a use after free in bgp_path_info_extra_free(). The topotest
framework fails the module on a sanitizer report or a daemon that ended.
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
from lib.mgmt_edit import (
    datastore,
    edit_refused,
    edits_ok,
    typed_on,
    vrf_edits,
)
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

AS_INIT = 65001
AS_NEW = 65003

VRF = "/frr-vrf:vrf"
L3VPN = "/frr-vrf:vrf[name='{}']"
# The default instance is the BGP of vrf default; the entry itself stays,
# domain dc names it as its underlay-vrf.
DEFAULT_BGP = L3VPN.format("default") + "/frr-bgp:bgp"
VRF2_IMPORT = (
    L3VPN.format("vrf2")
    + "/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking"
    + "/import-from-instance[instance='default']"
)
LEAK_NEEDS_DEFAULT = (
    "VPN leaking goes through the VPN table of vrf default: write its BGP"
)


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
    """No EVPN instance: bgpd answers "{}" (TopoRouter.vtysh_json()); a show
    that failed is no such answer."""
    output = router.vtysh_json("show bgp l2vpn evpn json")
    if output is None:
        return "bgpd did not answer about EVPN"
    if output != {}:
        return "EVPN is served without the default instance: {}".format(output)
    return None


def _running_instances(router):
    """The instances of mgmtd's running configuration: {vrf name: AS} of
    every vrf entry with BGP."""
    try:
        out = datastore(router, "running", VRF)
    except ValueError:
        return None
    return {
        entry["name"]: entry["frr-bgp:bgp"].get("autonomous-system")
        for entry in out.get("frr-vrf:vrf", [])
        if "frr-bgp:bgp" in entry
    }


def _instances(router, count, default_as):
    """bgpd counts count instances, and the running configuration has the
    default instance of default_as (None: none) and vrf2 of AS_INIT. A
    missing count is a failure."""
    output = router.vtysh_cmd("show bgp router json", isjson=True)
    got = output.get("bgpInstanceCount")
    if got != count:
        return "bgpInstanceCount {}, expected {}".format(got, count)
    want = {"vrf2": AS_INIT}
    if default_as:
        want["default"] = default_as
    running = _running_instances(router)
    if running != want:
        return "running instances {}, expected {}".format(running, want)
    return None


def _no_instances(router):
    "bgpd counts no instance, the running configuration has none."
    output = router.vtysh_cmd("show bgp router json", isjson=True)
    got = output.get("bgpInstanceCount")
    if got != 0:
        return "bgpInstanceCount {}, expected 0".format(got)
    running = _running_instances(router)
    if running != {}:
        return "running instances {}, expected none".format(running)
    return None


def _expect(func, *args):
    _, res = topotest.run_and_expect(
        functools.partial(func, *args), None, count=30, wait=1
    )
    return res


def _default_entry(as_num):
    "vrf default as the start configuration has it, with the AS as_num."
    return {
        "name": "default",
        "frr-bgp:bgp": {
            "autonomous-system": as_num,
            "router-id": "10.200.200.200",
            "ebgp-requires-policy": False,
            "address-family": {
                "ipv4-unicast": {
                    "redistribute": [{"protocol": "connected"}],
                    "vpn-leaking": {
                        "export-route-distinguisher": {
                            "ipv4": {
                                "administrator": "10.200.200.200",
                                "assigned-number": 1,
                            }
                        }
                    },
                }
            },
        },
    }


def _revive_edit(router, as_num):
    """The default instance of as_num and vrf2's import from it, in one
    merge, typed joined to the types the entries have on router (vrf
    default stays shared for domain dc)."""
    vrf2 = {
        "name": "vrf2",
        "frr-bgp:bgp": {
            "address-family": {
                "ipv4-unicast": {
                    "vpn-leaking": {"import-from-instance": [{"instance": "default"}]}
                }
            }
        },
    }
    doc = {"frr-vrf:vrf": [_default_entry(as_num), vrf2]}
    return vrf_edits("merge", typed_on(router, doc))


def _end_and_revive(router, delete_as, revive_as, label):
    step("[{0}] AS {1} cannot end while vrf2 imports from it".format(label, delete_as))
    edit_refused(router, "delete", DEFAULT_BGP, None, LEAK_NEEDS_DEFAULT, VRF)
    res = _expect(_instances, router, 2, delete_as)
    assert res is None, "[{0}] after the refusal: {1}".format(label, res)

    step("[{0}] end AS {1} with vrf2's import, vrf2 stays".format(label, delete_as))
    edits_ok(
        router,
        [
            ("delete", VRF2_IMPORT, None),
            ("delete", DEFAULT_BGP, None),
        ],
    )
    res = _expect(_instances, router, 1, None)
    assert res is None, "[{0}] default did not end: {1}".format(label, res)
    res = _expect(_evpn_not_served, router)
    assert res is None, "[{0}] {1}".format(label, res)

    step(
        "[{0}] the default comes back (AS {1}) with the import".format(label, revive_as)
    )
    edits_ok(router, _revive_edit(router, revive_as))
    res = _expect(_evpn_served_by_default, router)
    assert res is None, "[{0}] the default is not the EVPN instance: {1}".format(
        label, res
    )
    res = _expect(_instances, router, 2, revive_as)
    assert res is None, "[{0}] after the return: {1}".format(label, res)


def test_bgp_default_end_evpn_import():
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
    _end_and_revive(r1, AS_INIT, AS_NEW, "P1 AS-change")
    # P2: the same AS (65003 -> 65003)
    _end_and_revive(r1, AS_NEW, AS_NEW, "P2 same-AS")

    # P3: vrf2 and the default in one commit
    step("[P3] delete vrf2 and the default instance in one commit")
    edits_ok(
        r1,
        [
            ("delete", L3VPN.format("vrf2"), None),
            ("delete", DEFAULT_BGP, None),
        ],
    )
    res = _expect(_no_instances, r1)
    assert res is None, "[P3] {}".format(res)


if __name__ == "__main__":
    sys.exit(pytest.main([os.path.basename(__file__)] + sys.argv[1:]))
