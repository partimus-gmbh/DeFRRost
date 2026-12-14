#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The default instance ends after an instance of a VRF stopped importing
from it, on a model bgpd, where that import had an import route-map.

vrf2 imports from the default instance (import-from-instance default)
with import-route-map rm-import. Its whole vpn-leaking goes, then the BGP
of l3vpn default goes: in one commit, and in two. vrf2 stays. Nothing
imports through the VPN tables of the default instance any more, so it
must end whole: bgpd runs vrf2 alone (bgpInstanceCount 1) and its log
never says that it keeps the default instance hidden.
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
from lib.mgmt_edit import datastore, edits_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

AS_NUM = 65001
HIDDEN_LOG = "Marking the deleting default bgp instance as hidden"

SERVICES = "/frr-services:services"
L3VPN = SERVICES + "/l3vpn[name='{}']"
VRF2_LEAKING = (
    L3VPN.format("vrf2") + "/frr-bgp:bgp/address-family/ipv4-unicast/vpn-leaking"
)


def build_topo(tgen):
    tgen.add_router("r1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.run("ip link add vrf2 type vrf table 102")
    shutdown_bringup_interface_in_kernel(r1.tgen, r1.name, "vrf2", True)
    r1.load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _hidden_logged(tgen):
    "How often bgpd's log says that it keeps the default instance hidden."
    with open(os.path.join(tgen.logdir, "r1", "bgpd.log")) as logfile:
        return logfile.read().count(HIDDEN_LOG)


def _running_instances(router):
    "{l3vpn name: AS} of every l3vpn with BGP in mgmtd's running configuration."
    try:
        out = datastore(router, "running", SERVICES)
    except ValueError:
        return None
    services = out.get("frr-services:services", out.get("services", {}))
    return {
        l3vpn["name"]: l3vpn["frr-bgp:bgp"].get("autonomous-system")
        for l3vpn in services.get("l3vpn", [])
        if "frr-bgp:bgp" in l3vpn
    }


def _instances(router, count, want):
    "bgpd counts count instances and the running configuration has want."
    output = router.vtysh_cmd("show bgp router json", isjson=True)
    got = output.get("bgpInstanceCount")
    if got != count:
        return "bgpInstanceCount {}, expected {}".format(got, count)
    running = _running_instances(router)
    if running != want:
        return "running instances {}, expected {}".format(running, want)
    return None


def _expect(func, *args):
    _, res = topotest.run_and_expect(
        functools.partial(func, *args), None, count=30, wait=1
    )
    return res


def _start_edit():
    "l3vpn default and vrf2's import from it with its route-map, in one merge."
    data = {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "default",
                    "frr-bgp:bgp": {
                        "autonomous-system": AS_NUM,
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
                },
                {
                    "name": "vrf2",
                    "frr-bgp:bgp": {
                        "address-family": {
                            "ipv4-unicast": {
                                "vpn-leaking": {
                                    "import-from-instance": [{"instance": "default"}],
                                    "import-route-map": "rm-import",
                                }
                            }
                        }
                    },
                },
            ]
        }
    }
    return ("merge", SERVICES, data)


def _both_run(router):
    res = _expect(_instances, router, 2, {"default": AS_NUM, "vrf2": AS_NUM})
    assert res is None, "at the start: {}".format(res)


def _default_gone(tgen, router, label, hidden_before):
    res = _expect(_instances, router, 1, {"vrf2": AS_NUM})
    hidden = _hidden_logged(tgen) - hidden_before
    assert res is None, "[{}] the default instance did not end: {} ({} hidden)".format(
        label, res, hidden
    )
    assert hidden == 0, "[{}] bgpd kept the default instance hidden".format(label)


def test_default_ends_with_the_import():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    step("The default instance and vrf2, which imports from it with a route-map")
    _both_run(r1)

    step("vrf2's leaking and the default's BGP end in one commit")
    before = _hidden_logged(tgen)
    edits_ok(
        r1,
        [
            ("delete", VRF2_LEAKING, None),
            ("delete", L3VPN.format("default"), None),
        ],
    )
    _default_gone(tgen, r1, "one commit", before)


def test_default_ends_after_the_import():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    step("The default comes back with vrf2's import and its route-map")
    edits_ok(r1, [_start_edit()])
    _both_run(r1)

    step("vrf2's leaking ends, the default instance stays")
    edits_ok(r1, [("delete", VRF2_LEAKING, None)])
    res = _expect(_instances, r1, 2, {"default": AS_NUM, "vrf2": AS_NUM})
    assert res is None, "after vrf2's leaking: {}".format(res)

    step("The default's BGP ends in a commit of its own")
    before = _hidden_logged(tgen)
    edits_ok(r1, [("delete", L3VPN.format("default"), None)])
    _default_gone(tgen, r1, "two commits", before)


if __name__ == "__main__":
    sys.exit(pytest.main([os.path.basename(__file__)] + sys.argv[1:]))
