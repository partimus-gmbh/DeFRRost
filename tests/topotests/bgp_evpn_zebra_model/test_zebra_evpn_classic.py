#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a classic bgpd shows:

- an L2VNI destroyed with the others (the
  classic flag cleared) sends its subnet prefix as deleted, as one
  destroyed alone does;
- the local address of a VXLAN device changed while EVPN is
  off (bgpd down, its flag cleared) is what the next full replay
  announces: r2 has r1's VNI 100 at the new address;
- classic EVPN in VRF CORE, bgpd down (the flag cleared, the
  local EVPN kept in CORE), then a model bgpd: zebra ends CORE's EVPN
  before the default VRF takes EVPN, one object per VNI.

r1 and r2 have a traditional VXLAN device for VNI 100, r1's bridge br100
has 10.100.0.1/24 (the subnet VNI 100 advertises). r1 has VRF CORE. r2 is
a classic VTEP with advertise-all-vni.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config, edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    ROOT,
    add_vni,
    check_evpn_off,
    check_evpn_on,
    check_l2_vnis,
    expect,
    prefix_counts,
    remote_vteps,
    services,
    zebra_allocations,
    zebra_vni,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic EVPN bgpd"),
]

# The instance of the default VRF: the BGP of l3vpn default.
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
NEW_LOCAL = "10.0.0.11"
VNI_HASH = "VNI hash"
CLASSIC_BGP = (
    "configure terminal\n"
    "router bgp 65000\n"
    " bgp router-id 10.0.0.1\n"
    " no bgp default ipv4-unicast\n"
    " neighbor 192.168.1.2 remote-as 65000\n"
    " neighbor 192.168.1.2 timers connect 1\n"
    " address-family l2vpn evpn\n"
    "  neighbor 192.168.1.2 activate\n"
    "  advertise-all-vni\n"
    " exit-address-family\n"
)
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
    r1.cmd_raises("ip addr add 10.100.0.1/24 dev br100")
    r1.cmd_raises("ip link add CORE type vrf table 30")
    r1.cmd_raises("ip link set CORE up")
    r1.load_frr_config(
        os.path.join(CWD, "zebra_es/r1/frr.conf"), extra_daemons=["bgpd"]
    )
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "zebra_es/r2/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check_session(tgen):
    "r2's session to r1 is Established."
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def restart_bgpd(r1, model):
    "Kill r1's bgpd (no graceful restart) and start it in model or classic mode."
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.daemons_options["bgpd"] = "--model" if model else ""
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", error
    if model:
        expect(check_backend, r1)


def check_prefixes(router, adds, deletes):
    "The subnet prefix adds and deletes zebra sent bgpd pass adds() and deletes()."
    got = prefix_counts(router)
    if got and adds(got[0]) and deletes(got[1]):
        return None
    return "prefix adds, deletes %s" % (got,)


def check_vni_hash(router, count):
    "zebra holds count EVPN objects (L2VNIs), in any EVPN table."
    got = zebra_allocations(router, VNI_HASH)
    return None if got == count else "%d EVPN objects, not %d" % (got, count)


def test_subnet_deleted_with_every_evpn(tgen):
    """VNI 100 advertises its SVI's subnet (classic advertise-subnet):
    zebra sends 10.100.0.0/24. advertise-all-vni removed: zebra
    destroys every L2VNI and sends the prefix as deleted, once. The
    bulk destructor does not free the subnets unsaid."""
    r1 = tgen.gears["r1"]
    config(r1, CLASSIC_BGP)
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    expect(check_l2_vnis, r1, [100])
    config(
        r1,
        "configure terminal\nrouter bgp 65000\n address-family l2vpn evpn\n"
        "  vni 100\n   advertise-subnet\n  exit-vni\n",
    )
    expect(check_prefixes, r1, lambda n: n >= 1, lambda n: n == 0)
    at = len(r1.run("cat %s/zebra.log" % r1.gearlogdir))
    config(
        r1,
        "configure terminal\nrouter bgp 65000\n address-family l2vpn evpn\n"
        "  no advertise-all-vni\n",
    )
    expect(check_evpn_off, r1)
    expect(check_prefixes, r1, lambda n: n >= 1, lambda n: n == 1)
    # the delete is of VNI 100's subnet in the default VRF (zebra's debug line)
    log = r1.run("cat %s/zebra.log" % r1.gearlogdir)[at:]
    deleted = [
        line
        for line in log.splitlines()
        if "Send ip prefix (default:0:" in line and ")10.100.0.0/24 DEL" in line
    ]
    assert len(deleted) == 1, log
    config(r1, CLASSIC_BGP)
    expect(check_l2_vnis, r1, [100])
    expect(check_session, tgen)
    expect(
        lambda: None if remote_vteps(tgen.gears["r2"], 100) == ["10.0.0.1"] else "no r1"
    )


def test_replay_announces_the_device_address(tgen):
    """bgpd stops (no graceful restart: the flag goes, VNI 100 kept). While
    EVPN is off, vxlan100's local address becomes 10.0.0.11. A classic
    bgpd again: zebra's replay announces 10.0.0.11, r2 has r1's VNI 100
    there and not at 10.0.0.1. The kept VNI does not go out with
    the address it had when it was made."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip addr add %s/32 dev lo" % NEW_LOCAL)
    r2.cmd_raises("ip route add %s/32 via 192.168.1.1" % NEW_LOCAL)
    restart_bgpd(r1, model=False)
    expect(check_evpn_off, r1)
    r1.cmd_raises("ip link set vxlan100 type vxlan local %s" % NEW_LOCAL)

    def device_has_new_local():
        out = r1.cmd("ip -d link show vxlan100")
        return None if ("local %s " % NEW_LOCAL) in out else out

    expect(device_has_new_local)
    config(r1, CLASSIC_BGP)
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    expect(lambda: topotest.json_cmp(zebra_vni(r1, 100), {"vtepIp": NEW_LOCAL}))
    expect(check_session, tgen)
    expect(
        lambda: None if remote_vteps(r2, 100) == [NEW_LOCAL] else remote_vteps(r2, 100)
    )


def test_classic_vrf_evpn_ends_before_model(tgen):
    """Classic EVPN moves to VRF CORE: VNI 100 is CORE's. bgpd stops (the
    flag goes, CORE keeps its local EVPN), a model bgpd with bd100
    declared: zebra ends CORE's EVPN first, then makes VNI 100 in the
    default VRF: one EVPN object (CORE's does not stay)."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", ROOT, services((100,)))
    edit_ok(r1, "merge", BGP, MODEL_BGP)
    config(
        r1,
        "configure terminal\nrouter bgp 65000\n address-family l2vpn evpn\n"
        "  no advertise-all-vni\n exit-address-family\nexit\n"
        "router bgp 65000 vrf CORE\n address-family l2vpn evpn\n"
        "  advertise-all-vni\n exit-address-family\n",
    )
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True, evpnVrf="CORE")
    expect(check_l2_vnis, r1, [100])
    expect(check_vni_hash, r1, 1)
    restart_bgpd(r1, model=True)
    expect(check_evpn_on, r1, evpnMode="model", declaredDomain=True, evpnVrf="default")
    expect(check_l2_vnis, r1, [100])
    expect(check_vni_hash, r1, 1)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
