#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
no vrf GREEN and the removal of the router of l3vpn GREEN (its static
routes stay) while GREEN's kernel device stays remove zebra's settings of
GREEN, not only their
configuration: zebra no longer applies GREEN's L3VNI record (vrf GREEN's
vni) and the router of the l3vpn GREEN: its router-id, its install filter
of static routes, its mpls-fec-nexthop-resolution and its IPv4
resolve-via-default false (the traditional profile of the topotests
resolves over the default route unless told not to). All of them set
again apply again.

r1 has the kernel VRF GREEN with the VXLAN device of VNI 4005 in br4005,
a static route 10.99.0.0/24 in GREEN that the route-map DENY filters, and a
model bgpd with a declared domain. zebra keeps GREEN's L3VNI record of its
own configuration and reports it as one the model ignores
(legacyL3vniIgnored of show evpn json): the record is observed there.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config, edit_ok
from lib.router_model import SERVICES, install_filter, l3vpn_router_merge
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import add_vni, check_evpn_on, expect

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.staticd,
]

VRF = "GREEN"
ROUTER_ID = "10.9.9.9"
PREFIX = "10.99.0.0/24"
L3VNI = 4005
VNI = "configure terminal\nvrf %s\n vni %d\nexit-vrf\n" % (VRF, L3VNI)
ROUTER = dict(
    install_filter("static", "DENY"),
    **{
        "router-id": ROUTER_ID,
        "mpls-fec-nexthop-resolution": True,
        "next-hop-tracking": {"ipv4-resolve-via-default": False},
    }
)
FEC_LOG = "VRF %s: FEC nexthop resolution %%s, reevaluate FECs" % VRF


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add %s type vrf table 30" % VRF)
    r1.cmd_raises("ip link set %s up" % VRF)
    add_vni(r1, L3VNI, VRF)
    r1.load_frr_config(
        os.path.join(CWD, "no_vrf/r1/frr.conf"),
        extra_daemons=["staticd", ("bgpd", "--model")],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check_router_id(router, rid):
    """zebra's router-id of GREEN is rid, none with rid None. show ip
    router-id has no JSON form."""
    out = router.vtysh_cmd("show ip router-id vrf %s" % VRF)
    if rid is None:
        return None if "router-id" not in out else "router-id set: %s" % out
    want = "router-id %s vrf %s" % (rid, VRF)
    return None if want in out else "no %r: %s" % (want, out)


def check_filtered(router, filtered):
    """zebra has GREEN's static route PREFIX, not selected while the
    route-map filter applies, selected and installed otherwise."""
    out = router.vtysh_cmd("show ip route vrf %s %s json" % (VRF, PREFIX), isjson=True)
    if filtered:
        want = {"protocol": "static", "selected": None, "installed": None}
    else:
        want = {"protocol": "static", "selected": True, "installed": True}
    return topotest.json_cmp(out, {PREFIX: [want]})


def check_nht(router, on):
    "zebra resolves GREEN's IPv4 next hops over the default route (on) or not."
    try:
        out = json.loads(router.vtysh_cmd("show ip nht vrf %s json" % VRF))
    except ValueError:
        return "no JSON answer"
    return topotest.json_cmp(out, {VRF: {"ipv4": {"resolveViaDefault": on}}})


def log_length(router):
    return len(router.run("cat %s/zebra.log" % router.gearlogdir))


def check_fec_logged(router, state, at):
    """zebra logged GREEN's FEC nexthop resolution changing to state after
    the log length at. The setting has no show: debug zebra mpls logs it.
    It reaches no label forwarding entry of GREEN: FEC registrations and
    static label bindings are of the default VRF, so this sees the setting
    alone, its effect on forwarding is checked in the default VRF by
    zebra_fec_nexthop_resolution/test_zebra_fec_direct_nexthop.py."""
    log = router.run("cat %s/zebra.log" % router.gearlogdir)[at:]
    text = FEC_LOG % state
    return None if text in log else "no %r" % text


def check_l3vni_record(router, present):
    """zebra has GREEN's L3VNI record of its configuration, or not: the
    record the model ignores, as show evpn json reports it."""
    out = router.vtysh_cmd("show evpn json", isjson=True)
    if out == {}:
        return "EVPN off"
    records = out.get("legacyL3vniIgnored", [])
    if ({"vrf": VRF, "vni": L3VNI} in records) == present:
        return None
    return "L3VNI records %s, GREEN's expected: %s" % (records, present)


def check_applied(router, at):
    expect(check_router_id, router, ROUTER_ID)
    expect(check_filtered, router, True)
    expect(check_l3vni_record, router, True)
    expect(check_nht, router, False)
    expect(check_fec_logged, router, "on", at)


def test_settings_applied(tgen):
    """GREEN's L3VNI record and the router of the l3vpn GREEN set: zebra
    applies all of it."""
    r1 = tgen.gears["r1"]
    expect(check_evpn_on, r1, evpnMode="model", declaredDomain=True)
    expect(check_l3vni_record, r1, False)
    expect(check_filtered, r1, False)
    expect(check_nht, r1, True)
    at = log_length(r1)
    set_settings(r1)
    check_applied(r1, at)


def set_settings(router):
    config(router, VNI)
    l3vpn_router_merge(router, VRF, ROUTER)


def test_no_vrf_removes_the_settings(tgen):
    """no vrf GREEN and the router of l3vpn GREEN removed, its static
    routes kept, while GREEN's kernel device stays: zebra has no router-id of GREEN, selects its static route, has
    no L3VNI record of GREEN, resolves GREEN's next hops over the default
    route again, as the profile does, and has turned FEC nexthop resolution
    of GREEN off."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    config(r1, "configure terminal\nno vrf %s\n" % VRF)
    edit_ok(r1, "delete", "%s/l3vpn[name='%s']/frr-router:router" % (SERVICES, VRF))
    expect(check_router_id, r1, None)
    expect(check_filtered, r1, False)
    expect(check_l3vni_record, r1, False)
    expect(check_nht, r1, True)
    expect(check_fec_logged, r1, "off", at)


def test_settings_set_again(tgen):
    "All set again: zebra applies them again."
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    set_settings(r1)
    check_applied(r1, at)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
