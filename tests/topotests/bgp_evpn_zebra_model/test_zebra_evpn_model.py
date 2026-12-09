#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
With a model bgpd: zebra has EVPN
on for a declared domain, admits only the VNIs of the bridge domains while
the domain's transport/vxlan/admin-state is enable, and replays its state per object
on bgpd's request (ZEBRA_EVPN_REPLAY).

r1 runs bgpd --model with only l3vpn default's BGP and a neighbor (r2, the
l2vpn-evpn family on). A model bgpd has the objects of
the declared bridge domains. r2, a classic VTEP with advertise-all-vni and
every VNI, has r1 in 300 alone: 200 is not declared, and bd100's SVI br100 is
in the default VRF, not the tenant's RED (wrong VRF, unpublished). So r2 never
has r1 in 200, which shows that the classic messages are not what turned EVPN
on. zebra's state is observed at r1 (show evpn json, show evpn vni json,
the client counters of show zebra client json, the debug log).

r1 has VXLAN devices for the VNIs 100, 200 and 300 (br300 in VRF RED),
r2 for 100, 200 and 300. h1 sits behind r1's br100 on the bond hostbond1,
an Ethernet segment (es-id 1). The tenant RED declares bd100, bd300 and
bd500 (VNI 500 without a device). VNI 200 is never declared.

The tests run in order and each starts from the state the one before left.
"""

import os
import re
import sys

import pytest
from lib import topotest
from lib.evpn import evpn_zebra_replay_ask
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
    check_r1_at_r2,
    check_vni_type,
    del_vni,
    evpn_counters,
    expect,
    log_count,
    log_length,
    services,
    services_beside_bgp,
    zebra_log,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: r2, the classic VTEP of zebra_es/r2/frr.conf"
    ),
]

H1 = "10.10.100.11"
H1_MAC = "00:00:5e:00:53:11"
L3VPN = ROOT + "/l3vpn[name='RED']"
DOMAIN = ROOT + "/domain[name='dc']"
VRF_RED = "configure terminal\nvrf RED\n"
# The instance of the default VRF: the BGP of l3vpn default.
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# r1's BGP of l3vpn default and its one neighbor, r2 on the link (iBGP)
BASE = {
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
DECLARED = (100, 300, 500)
DONE_ALL = "Send EVPN_REPLAY_DONE scope all"
DONE_VNI = "Send EVPN_REPLAY_DONE scope l2vni VNI %d"


def build_topo(tgen):
    "r1 and r2 on s1, h1 behind r1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])
    tgen.add_host("h1", "%s/24" % H1, "via 10.10.100.1")
    switch = tgen.add_switch("s-h1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.cmd_raises("ip link add RED type vrf table 10")
        router.cmd_raises("ip link set RED up")
        for vni in (100, 200, 300):
            add_vni(router, vni, "RED" if (name, vni) == ("r1", 300) else None)
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    r1.cmd_raises("ip link set r1-eth1 down")
    r1.cmd_raises("ip link set r1-eth1 master hostbond1")
    r1.cmd_raises("ip link set hostbond1 master br100")
    r1.cmd_raises("ip link set hostbond1 up")
    r1.cmd_raises("ip link set r1-eth1 up")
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


def check_session(tgen):
    "r2's session to r1 is Established."
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_r1_at_r2_published(tgen):
    """r2 has r1 in VNI 300 alone, the one declared bridge domain whose SVI
    is in its tenant's VRF: not in 200 (no bridge domain) and not in 100
    (br100 is in the default VRF, the tenant's is RED: unpublished)."""
    for vni, present in ((100, False), (200, False), (300, True)):
        result = check_r1_at_r2(tgen, vni, present)
        if result:
            return result
    return None


def full_dones(router, at):
    """zebra's DONEs of scope all since the log length at: the ids of the
    ready ones, and whether one came "not ready" (EVPN off, the request
    kept)."""
    ids, not_ready = [], False
    for line in zebra_log(router)[at:].splitlines():
        if DONE_ALL not in line:
            continue
        if "(not ready)" in line:
            not_ready = True
            continue
        found = re.search(r" id (\d+) to ", line)
        ids.append(int(found.group(1)) if found else None)
    return ids, not_ready


def check_full_replays_as_evpn_went_on(router, at):
    """bgpd asked once as its EVPN went on: one
    ready DONE with its id. Which daemon applied the commit first decides
    the rest: bgpd first, its request came "not ready" and kept, and the
    read zebra starts as EVPN goes on is its answer (no other); zebra
    first, that read is zebra's own (id 0, its objects dropped by a bgpd
    that had none yet), and bgpd's request follows."""
    ids, not_ready = full_dones(router, at)
    asked = [i for i in ids if i]
    own = len(ids) - len(asked)
    if len(asked) == 1 and own == (0 if not_ready else 1):
        return None
    return "ready full DONEs with ids %s, one not ready: %s" % (ids, not_ready)


def check_log(router, text, count, at=0):
    "zebra logged text count times since the length at."
    got = log_count(router, text, at)
    return None if got == count else "%d times %r, not %d" % (got, text, count)


def local_macs(router, vni):
    "The local MACs zebra has in vni."
    out = router.vtysh_cmd("show evpn mac vni %d json" % vni, isjson=True)
    return sorted(
        mac
        for mac, entry in out.get("macs", {}).items()
        if entry.get("type") == "local"
    )


def test_model_bgpd_evpn_off_without_domain(tgen):
    """Without a domain zebra has EVPN off for a model bgpd: no VNI, though
    r2's VNIs are there. (The mode message of the first connect may come
    before zebra reads its debug settings; the restart below counts it.)"""
    r1 = tgen.gears["r1"]
    expect(check_backend, r1)
    edit_ok(r1, "merge", BGP, BASE)
    expect(check_session, tgen)
    expect(check_vni_type, tgen.gears["r2"], 100, "L2")
    expect(check_evpn_off, r1)
    expect(check_l2_vnis, r1, [])


def test_domain_declared_only_declared_vnis(tgen):
    """The domain declared: EVPN on in model mode, the declared VNIs with
    a device (100, 300) and nothing else (200 has a device and no bridge
    domain, 500 a bridge domain and no device). zebra replays once on
    bgpd's request, as EVPN went on (and once on its own
    where it applied first). r2 has r1 in 300 alone."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    edit_ok(r1, "merge", ROOT, services(DECLARED))
    expect(
        check_evpn_on,
        r1,
        evpnMode="model",
        advertiseAllVni=False,
        declaredDomain=True,
        declaredVxlanEnabled=True,
    )
    expect(check_l2_vnis, r1, [100, 300])
    expect(check_full_replays_as_evpn_went_on, r1, at)
    expect(check_session, tgen)
    expect(check_r1_at_r2_published, tgen)


def test_undeclared_device_no_zevpn(tgen):
    """A device that appears for an undeclared VNI (600) gets no EVPN; the
    declared 500 gets it with its device and loses it with it, the
    declaration stays."""
    r1 = tgen.gears["r1"]
    add_vni(r1, 600)

    def zebra_has_device():
        out = r1.vtysh_cmd("show interface vxlan600 json", isjson=True)
        return None if "vxlan600" in out else out

    expect(zebra_has_device)
    expect(check_vni_type, r1, 600, None)
    del_vni(r1, 600)
    for _ in range(2):
        add_vni(r1, 500)
        expect(check_vni_type, r1, 500, "L2")
        del_vni(r1, 500)
        expect(check_vni_type, r1, 500, None)
    expect(check_l2_vnis, r1, [100, 300])


def test_admin_state_disable_retires_enable_admits(tgen):
    """transport/vxlan/admin-state disable admits no VNI and EVPN stays on; enable
    admits the declared ones again."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", ROOT, services(DECLARED, admin_state="disable"))
    expect(check_evpn_on, r1, evpnMode="model", declaredVxlanEnabled=False)
    expect(check_l2_vnis, r1, [])
    edit_ok(r1, "merge", ROOT, services(DECLARED, admin_state="enable"))
    expect(check_evpn_on, r1, evpnMode="model", declaredVxlanEnabled=True)
    expect(check_l2_vnis, r1, [100, 300])


def test_replay_one_vni(tgen):
    """h1's MAC is in r1's bridge as a static entry, no traffic. bgpd asks
    zebra to replay VNI 100: zebra sends the VNI once more and each local
    MAC of it, then the DONE of VNI 100 (client counters, debug log)."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("bridge fdb add %s dev hostbond1 master static" % H1_MAC)

    def has_mac():
        return None if H1_MAC in local_macs(r1, 100) else local_macs(r1, 100)

    expect(has_mac)
    macs = local_macs(r1, 100)
    before = evpn_counters(r1)
    at = log_length(r1)
    evpn_zebra_replay_ask(r1, "vni 100")
    expect(check_log, r1, DONE_VNI % 100, 1, at)
    after = evpn_counters(r1)
    # h1's own MACs are learned too (no traffic is sent, but h1's kernel
    # sends its first IPv6 packets): the count holds if none came or went
    assert local_macs(r1, 100) == macs, (macs, local_macs(r1, 100))
    assert after["vni"] == before["vni"] + 1, (before, after)
    assert after["macIp"] == before["macIp"] + len(macs), (before, after, macs)


def test_replay_one_vni_es_evi(tgen):
    """The Ethernet segment of hostbond1 has an ES-EVI in VNI 100: the
    replay of VNI 100 sends it again (its READY flag does not change)."""
    r1 = tgen.gears["r1"]

    def has_es_evi():
        out = r1.vtysh_cmd("show evpn es-evi vni 100 json", isjson=True)
        return None if out else "no ES-EVI in VNI 100"

    expect(has_es_evi)
    before = evpn_counters(r1)
    at = log_length(r1)
    evpn_zebra_replay_ask(r1, "vni 100")
    expect(check_log, r1, DONE_VNI % 100, 1, at)
    after = evpn_counters(r1)
    assert after["esEvi"] == before["esEvi"] + 1, (before, after)


def test_replay_undeclared_vni_done_alone(tgen):
    """A replay of VNI 200, which is not admitted: the DONE alone, no VNI
    and no MAC sent."""
    r1 = tgen.gears["r1"]
    before = evpn_counters(r1)
    at = log_length(r1)
    evpn_zebra_replay_ask(r1, "vni 200")
    expect(check_log, r1, DONE_VNI % 200, 1, at)
    assert evpn_counters(r1) == before, (before, evpn_counters(r1))


def test_vni_moved_from_bridge_domain_to_l3vni(tgen):
    """bd300 goes, then VRF RED takes VNI 300 as its legacy l3vni-id: two
    commits (frr-vrf is not model-driven). Undeclared, the L2
    object of 300 is retired. A model bgpd's zebra does not realize the
    legacy l3vni-id: no VNI 300 at
    all, RED's said ignored (check_no_l2 accepts the absent
    VNI as the L3 phase; the L3 to L2 way back is
    test_zebra_evpn_svd's). Back: the l3vni-id goes, bd300 declares
    300 again (L2 once more)."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "remove", L3VPN + "/vpls[name='bd300']")
    expect(check_vni_type, r1, 300, None)
    config(r1, VRF_RED + "vni 300\nexit-vrf\n")
    expect(
        check_evpn_on,
        r1,
        evpnMode="model",
        legacyL3vniIgnored=[{"vrf": "RED", "vni": 300}],
    )
    assert check_vni_type(r1, 300, None) is None, check_vni_type(r1, 300, None)
    expect(check_vni_type, r1, 100, "L2")
    config(r1, VRF_RED + "no vni 300\nexit-vrf\n")
    expect(check_vni_type, r1, 300, None)
    edit_ok(r1, "merge", ROOT, services((300,)))
    expect(check_vni_type, r1, 300, "L2")
    expect(check_l2_vnis, r1, [100, 300])


def test_model_bgpd_restart_one_full_replay(tgen):
    """bgpd restarts in model mode (model to model): zebra keeps its
    state and replays it once, on bgpd's request (asked
    once its base with the declared domain is applied, not at connect). A
    replay of VNI 100 asked after that is the barrier: by its DONE the full
    replay is there, and only one."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    r1.net.killRouterDaemons(["bgpd"])
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", error
    expect(check_backend, r1)
    expect(check_log, r1, "Recv EVPN_MODE model", 1, at)
    expect(check_log, r1, DONE_ALL, 1, at)
    evpn_zebra_replay_ask(r1, "vni 100")
    expect(check_log, r1, DONE_VNI % 100, 1, at)
    assert check_log(r1, DONE_ALL, 1, at) is None, check_log(r1, DONE_ALL, 1, at)
    expect(check_evpn_on, r1, evpnMode="model", declaredDomain=True)
    expect(check_l2_vnis, r1, [100, 300])
    expect(check_session, tgen)
    expect(check_r1_at_r2_published, tgen)


def test_domain_removed_evpn_off(tgen):
    "The services removed but for the BGP of l3vpn default: EVPN off, no VNI."
    r1 = tgen.gears["r1"]
    services_beside_bgp(r1, "remove", None, BASE)
    expect(check_evpn_off, r1)
    expect(check_l2_vnis, r1, [])


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
