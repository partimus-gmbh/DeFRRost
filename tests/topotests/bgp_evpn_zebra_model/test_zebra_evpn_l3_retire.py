#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What becomes of an L3VNI that zebra stops realizing, and of the record that
owns it.

- RED's service L3VNI 4002 retired while EVPN goes off (the whole domain
  removed in model mode, a classic bgpd without advertise-all-vni taking
  over) becomes a local L2VNI that zebra does not announce to bgpd.
- show evpn json reports the owner the mode ignores also while EVPN is off.
- show evpn vni shows an L3VNI while EVPN is off, down for evpn-disabled.
- A legacy L3VNI removed with classic EVPN on becomes an L2VNI with its
  device's multicast group and the group's (S,G) and (*,G) entries.
- no vrf BLUE, while BLUE's kernel device stays, erases BLUE's legacy
  l3vni-id: with a classic bgpd at once, and also when the record was
  suspended by a model bgpd at the time.

r1 has VRF RED with the device of 4002, VRF BLUE with the device of 4001,
VRF GREEN with the device of 4003 and the multicast group 239.1.1.43, and the
device of VNI 100. r2 is a classic VTEP.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.evpn import evpn_zebra_replay_barrier
from lib.mgmt_edit import config, edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    MODULE,
    ROOT,
    add_vni,
    bridge_domain,
    check_evpn_off,
    check_evpn_on,
    check_vni_type,
    evpn_counters,
    evpn_show,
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
    pytest.mark.skip(
        reason="its subject is a classic bgpd: the takeover by a classic bgpd"
    ),
]

# The instance of the default VRF: the BGP of l3vpn default.
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
SG = "zebra VxLAN multicast group"
RETIRED_4002 = "Adding L2-VNI 4002 - transition from L3-VNI"
LEGACY_BLUE = "configure terminal\nvrf BLUE\nvni 4001\nexit-vrf\n"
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
SERVICES = {
    MODULE: {
        "domain": [{"name": "dc", "transport": {"vxlan": {}}}],
        "l3vpn": [
            {
                "name": "RED",
                "domain": [{"name": "dc", "evpn": {"l3vni": 4002}}],
                "vpls": [bridge_domain("bd100", 100)],
            }
        ],
    }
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
    add_vrf(r1, "BLUE", 20)
    add_vrf(r1, "GREEN", 30)
    add_vni(r1, 4002, "RED")
    add_vni(r1, 4001, "BLUE")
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
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "zebra_es/r2/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def restart_bgpd(r1, model):
    "Kill r1's bgpd and start it in model or classic mode."
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.daemons_options["bgpd"] = "--model" if model else ""
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", error
    if model:
        expect(check_backend, r1)


def check_log(router, text, count, at):
    got = log_count(router, text, at)
    return None if got == count else "%d times %r, not %d" % (got, text, count)


def vni_adds(router):
    "The VNI adds zebra sent the asynchronous BGP client, None without one."
    counters = evpn_counters(router)
    return counters["vni"] if counters else None


def settled(router):
    """zebra has handled what bgpd sent it so far: a VNI add it would send
    on one of those messages is counted. The retirement's log line orders
    only the add of the retirement's own handler, not one zebra would send
    on a request of bgpd. The barrier asks for the scope of the add that
    must not come, the L2VNI 4002."""
    result = evpn_zebra_replay_barrier(router, vni=4002)
    assert result is None, result


def check_l3_up(router, vni):
    "zebra has vni as an L3VNI that is up."
    return topotest.json_cmp(
        zebra_vni(router, vni), {"vni": vni, "type": "L3", "state": "Up"}
    )


def test_domain_removal_retires_l3vni_unannounced(tgen):
    """RED's L3VNI 4002 is realized. The services removed but for the BGP
    of l3vpn default: EVPN is off, 4002 goes to a local L2VNI and no VNI
    add reaches bgpd."""
    r1 = tgen.gears["r1"]
    expect(check_backend, r1)
    edit_ok(r1, "merge", BGP, MODEL_BGP)
    edit_ok(r1, "merge", ROOT, SERVICES)
    expect(check_l3_up, r1, 4002)
    at = log_length(r1)
    before = vni_adds(r1)
    assert before is not None, "show zebra client json has no BGP client"
    services_beside_bgp(r1, "remove", None, MODEL_BGP)
    expect(check_evpn_off, r1)
    expect(check_log, r1, RETIRED_4002, 1, at)
    expect(check_vni_type, r1, 4002, "L2")
    settled(r1)
    after = vni_adds(r1)
    assert after is not None, "show zebra client json has no BGP client"
    assert after == before, (after, before)


def test_ignored_legacy_reported_while_off(tgen):
    """A model bgpd without a domain (EVPN off) and BLUE's legacy l3vni-id:
    show evpn json says the record is ignored and nothing else."""
    r1 = tgen.gears["r1"]
    config(r1, LEGACY_BLUE)
    expect(
        lambda: topotest.json_cmp(
            evpn_show(r1),
            {"legacyL3vniIgnored": [{"vrf": "BLUE", "vni": 4001}]},
            exact=True,
        )
    )


def test_classic_takeover_flag_off_retires_unannounced(tgen):
    """RED's L3VNI 4002 realized again. A classic bgpd without
    advertise-all-vni takes over: 4002 goes to a local L2VNI, the new
    session gets no VNI add, show evpn json says the services EVPN is
    ignored."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", ROOT, SERVICES)
    expect(check_l3_up, r1, 4002)
    at = log_length(r1)
    restart_bgpd(r1, model=False)
    expect(check_log, r1, RETIRED_4002, 1, at)
    expect(check_vni_type, r1, 4002, "L2")
    expect(lambda: None if vni_adds(r1) is not None else "no BGP client")
    settled(r1)
    assert vni_adds(r1) == 0, vni_adds(r1)
    expect(check_evpn_off, r1)
    out = evpn_show(r1)
    assert "servicesEvpnIgnored" in out, out


def test_l3vni_shown_while_evpn_off(tgen):
    """EVPN off (a classic bgpd without advertise-all-vni), GREEN's legacy
    L3VNI 4003 is realized: show evpn vni 4003 json has it, down for
    evpn-disabled."""
    r1 = tgen.gears["r1"]
    expect(check_evpn_off, r1)
    config(r1, "configure terminal\nvrf GREEN\nvni 4003\nexit-vrf\n")
    expect(
        lambda: topotest.json_cmp(
            zebra_vni(r1, 4003),
            {"vni": 4003, "type": "L3", "state": "Down", "downReason": "evpn-disabled"},
        )
    )


def test_classic_l3_to_l2_takes_the_mcast_group(tgen):
    """Classic EVPN on, GREEN's legacy L3VNI 4003 on a device with the
    group 239.1.1.43, then its l3vni-id removed: 4003 is an L2VNI with the
    group, and zebra creates the group's entries, (S,G) and (*,G). The
    suite runs no pimd: zebra's own entries are what is checked."""
    r1 = tgen.gears["r1"]
    config(r1, CLASSIC_BGP)
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    config(r1, "configure terminal\nvrf GREEN\nvni 4003\nexit-vrf\n")
    expect(check_vni_type, r1, 4003, "L3")
    at = log_length(r1)
    entries = zebra_allocations(r1, SG)
    config(r1, "configure terminal\nvrf GREEN\nno vni 4003\nexit-vrf\n")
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


def test_no_vrf_erases_the_legacy_record(tgen):
    """Classic EVPN on, BLUE's legacy L3VNI 4001 realized. no vrf BLUE
    while its kernel device stays: the record goes, 4001 is an L2VNI."""
    r1 = tgen.gears["r1"]
    expect(check_vni_type, r1, 4001, "L3")
    config(r1, "configure terminal\nno vrf BLUE\n")
    expect(check_vni_type, r1, 4001, "L2")


def test_no_vrf_erases_a_suspended_record(tgen):
    """BLUE's l3vni-id again, a model bgpd suspends it. no vrf BLUE: the
    record goes (no longer reported ignored). A classic bgpd again: 4001
    is an L2VNI, not BLUE's L3VNI."""
    r1 = tgen.gears["r1"]
    config(r1, LEGACY_BLUE)
    expect(check_vni_type, r1, 4001, "L3")
    restart_bgpd(r1, model=True)
    expect(
        check_evpn_on,
        r1,
        evpnMode="model",
        legacyL3vniIgnored=[{"vrf": "BLUE", "vni": 4001}],
    )
    config(r1, "configure terminal\nno vrf BLUE\n")
    expect(
        lambda: None
        if "legacyL3vniIgnored" not in evpn_show(r1)
        else "still ignored: %s" % evpn_show(r1)
    )
    restart_bgpd(r1, model=False)
    config(r1, CLASSIC_BGP)
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    expect(check_vni_type, r1, 4001, "L2")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
