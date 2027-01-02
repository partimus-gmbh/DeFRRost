#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What becomes of an L3VNI that zebra stops realizing, and of the record that
owns it. r1 runs a model bgpd.

- RED's service L3VNI 4002 stays, down, while the transport is disabled or
  its VRF is gone, and is up again after.
- RED's service L3VNI 4002 retired while EVPN goes off (the whole domain
  removed) leaves no instance of its VNI, and zebra announces none.
- GREEN's service L3VNI 4003 that becomes GREEN's bridge domain in one
  commit while EVPN is on is an L2VNI with its device's multicast group and
  the group's (S,G) and (*,G) entries. It becomes the L3VNI again in one
  commit while its device is down, and is up once the device is.
- zebra ends with an L3VNI that is up and one whose VRF is gone.

r1 has VRF RED with the device of 4002, VRF GREEN with the device of 4003 and the multicast group 239.1.1.43, and the
device of VNI 100. r2 is a VTEP.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.evpn import evpn_zebra_replay_barrier
from lib.mgmt_edit import (
    edit_ok,
    edits_ok,
    vrf_edits,
    vrf_xpath,
)
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    merge_default_bgp,
    MODULE,
    ROOT,
    add_vni,
    bridge_domain,
    check_evpn_off,
    check_evpn_on,
    check_vni_type,
    evpn_counters,
    expect,
    log_count,
    log_length,
    services_beside_bgp,
    zebra_allocations,
    zebra_vni,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]

SG = "zebra VxLAN multicast group"
MODEL_BGP = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}
SERVICES = {
    "frr-vrf:vrf": [
        {"name": "default", "type": "underlay"},
        {
            "name": "RED",
            "type": "tenant",
            "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"l3vni": 4002}}]},
        },
    ],
    MODULE: {
        "domain": [
            {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
        ],
        "vpls": [dict(bridge_domain("bd100", 100), vrf="RED")],
    },
}
GREEN_L3VNI = {
    "frr-vrf:vrf": [
        {
            "name": "GREEN",
            "type": "tenant",
            "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"l3vni": 4003}}]},
        }
    ]
}


def add_vrf(router, vrf, table):
    router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
    router.cmd_raises("ip link set %s up" % vrf)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        add_vni(router, 100)
    r1 = tgen.gears["r1"]
    add_vrf(r1, "RED", 10)
    add_vrf(r1, "GREEN", 30)
    add_vni(r1, 4002, "RED")
    r1.cmd_raises("ip link add br4003 type bridge")
    r1.cmd_raises("ip link set br4003 master GREEN")
    r1.cmd_raises(
        "ip link add vxlan4003 type vxlan id 4003 dstport 4789 local 10.0.0.1"
        " group 239.1.1.43 dev r1-eth0 nolearning"
    )
    r1.cmd_raises("ip link set vxlan4003 master br4003 addrgenmode none")
    r1.cmd_raises("ip link set br4003 up")
    r1.cmd_raises("ip link set vxlan4003 up")
    r1.load_frr_config(
        os.path.join(CWD, "zebra_es/r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "zebra_es/r2/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def check_log(router, text, count, at):
    got = log_count(router, text, at)
    return None if got == count else "%d times %r, not %d" % (got, text, count)


def vni_adds(router):
    "The VNI adds zebra sent the asynchronous BGP client, None without one."
    counters = evpn_counters(router)
    return counters["vni"] if counters else None


def settled(router):
    """zebra has handled what bgpd sent it so far: a VNI add it would send
    on one of those messages is counted. The barrier asks for the scope of the add that
    must not come, the L2VNI 4002."""
    result = evpn_zebra_replay_barrier(router, vni=4002)
    assert result is None, result


def check_l3_up(router, vni):
    "zebra has vni as an L3VNI that is up."
    return topotest.json_cmp(
        zebra_vni(router, vni), {"vni": vni, "type": "L3", "state": "Up"}
    )


def check_l3_down(router, vni):
    "zebra lists vni as an L3VNI that is down."
    return topotest.json_cmp(
        zebra_vni(router, vni), {"vni": vni, "type": "L3", "state": "Down"}
    )


def set_transport(router, state):
    edit_ok(
        router,
        "merge",
        ROOT,
        {
            MODULE: {
                "domain": [
                    {"name": "dc", "transport": {"vxlan": {"admin-state": state}}}
                ]
            }
        },
    )


def test_l3vni_outlives_its_transport_and_vrf(tgen):
    """RED's L3VNI 4002 is up. The domain's transport disabled, then its VRF
    deleted: it is listed as down, and up again after each."""
    r1 = tgen.gears["r1"]
    expect(check_backend, r1)
    merge_default_bgp(r1, MODEL_BGP)
    edits_ok(r1, vrf_edits("merge", SERVICES))
    expect(check_l3_up, r1, 4002)
    set_transport(r1, "disable")
    expect(check_l3_down, r1, 4002)
    set_transport(r1, "enable")
    expect(check_l3_up, r1, 4002)

    r1.cmd_raises("ip link del RED")
    expect(check_l3_down, r1, 4002)
    add_vrf(r1, "RED", 10)
    r1.cmd_raises("ip link set br4002 master RED")
    expect(check_l3_up, r1, 4002)


def test_domain_removal_retires_l3vni_unannounced(tgen):
    """RED's L3VNI 4002 is up. The services removed but for the BGP of vrf
    default: EVPN is off, no instance of 4002 is left, of either kind, and
    no VNI add reaches bgpd."""
    r1 = tgen.gears["r1"]
    expect(check_l3_up, r1, 4002)
    before = vni_adds(r1)
    assert before is not None, "show zebra client json has no BGP client"
    services_beside_bgp(r1, "remove", None, MODEL_BGP)
    expect(check_evpn_off, r1)
    expect(check_vni_type, r1, 4002, None)
    settled(r1)
    after = vni_adds(r1)
    assert after is not None, "show zebra client json has no BGP client"
    assert after == before, (after, before)


def test_l3_to_l2_takes_the_mcast_group(tgen):
    """EVPN on, GREEN's service L3VNI 4003 on a device with the group
    239.1.1.43, then its bridge domain: 4003 is an L2VNI with the group,
    and zebra creates the group's entries, (S,G) and (*,G). The suite runs
    no pimd: zebra's own entries are what is checked."""
    r1 = tgen.gears["r1"]
    edits_ok(r1, vrf_edits("merge", SERVICES))
    edit_ok(r1, "merge", vrf_xpath("GREEN"), GREEN_L3VNI)
    expect(check_evpn_on, r1, evpnMode="model")
    expect(check_vni_type, r1, 4003, "L3")
    at = log_length(r1)
    entries = zebra_allocations(r1, SG)
    # the same VNI declared as GREEN's bridge domain in the commit that
    # removes its l3vni: a model bgpd realizes declared VNIs only
    green_l2 = dict(bridge_domain("bd4003", 4003), vrf="GREEN")
    data = {
        "frr-vrf:vrf": SERVICES["frr-vrf:vrf"] + [{"name": "GREEN", "type": "tenant"}],
        MODULE: dict(SERVICES[MODULE], vpls=SERVICES[MODULE]["vpls"] + [green_l2]),
    }
    services_beside_bgp(r1, "replace", data, MODEL_BGP)
    expect(
        lambda: topotest.json_cmp(
            zebra_vni(r1, 4003), {"type": "L2", "mcastGroup": "239.1.1.43"}
        )
    )
    expect(check_log, r1, "vxlan SG (10.0.0.1,239.1.1.43) created", 1, at)
    assert zebra_allocations(r1, SG) == entries + 2, (
        zebra_allocations(r1, SG),
        entries,
    )


def test_l2_to_l3_while_the_device_is_down(tgen):
    """4003's device down, one commit makes the bridge domain GREEN's L3VNI
    again: down, and up with the device."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link set vxlan4003 down")
    data = {
        "frr-vrf:vrf": SERVICES["frr-vrf:vrf"] + GREEN_L3VNI["frr-vrf:vrf"],
        MODULE: SERVICES[MODULE],
    }
    services_beside_bgp(r1, "replace", data, MODEL_BGP)
    expect(check_l3_down, r1, 4003)
    r1.cmd_raises("ip link set vxlan4003 up")
    expect(check_l3_up, r1, 4003)


def test_one_l3vni_held_at_the_end(tgen):
    "GREEN's VRF goes: 4003 is down, RED's 4002 up, as zebra's end finds them."
    r1 = tgen.gears["r1"]
    expect(check_l3_up, r1, 4002)
    r1.cmd_raises("ip link del GREEN")
    expect(check_l3_down, r1, 4003)
    expect(check_l3_up, r1, 4002)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
