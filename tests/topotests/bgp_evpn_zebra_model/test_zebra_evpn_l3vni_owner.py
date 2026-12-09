#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Who owns zebra's L3VNIs and EVPN state.

- The legacy L3VNI of VRF BLUE (frr-zebra's vrf l3vni-id 4001 with
  prefix-routes-only) is a record kept apart from its realization: with a
  classic bgpd it is realized, with a model bgpd it is not (no L3VNI in
  zebra at all, said once per VRF in the log and in show evpn json), and
  back with a classic bgpd it is realized again with its prefix-only,
  although neither leaf was edited and BLUE's device was deleted and made
  again meanwhile (the disjoint-owner mode switch; its service
  half, RED's L3VNI of frr-services realized in model mode, needs an
  l3vni row and is covered by the unit program
  test_zebra_services_rules).
- zebra's EVPN state belongs to bgpd's asynchronous session, which shares
  fate with its synchronous (label manager) session: the end of the
  latter ends both, and once bgpd is back zebra has the flag, the VNIs
  and r2's VTEP at r1 again, and r1 is in r2's flood list again.
- With every daemon but mgmtd stopped, mgmtd refuses a bridge domain's
  VNI that is a legacy l3vni-id, a legacy l3vni-id that is a bridge
  domain's VNI, and an l3vpn's L3VNI in a VRF with a legacy l3vni-id; the
  handover in two commits (remove, then declare) passes both ways.

r1 and r2 have a VXLAN device for VNI 100, r1 one for 4001 in a bridge of
VRF BLUE. r1's frr-services declares the domain dc with bd100 throughout.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import config, datastore, edit_ok, edit_refused, vtysh_lines
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    MODULE,
    ROOT,
    add_vni,
    check_evpn_on,
    check_l2_vnis,
    check_r1_at_r2,
    evpn_counters,
    expect,
    log_count,
    log_length,
    remote_vteps,
    services,
    services_beside_bgp,
    zebra_log,
    zebra_vni,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: a classic bgpd as the L3VNI's owner"
    ),
]

# The instance of the default VRF: the BGP of l3vpn default.
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
VRF_LIB = "/frr-vrf:lib"
LEGACY_BLUE = "configure terminal\nvrf BLUE\nvni 4001 prefix-routes-only\nexit-vrf\n"
IGNORED = "VRF BLUE: its l3vni-id 4001 is ignored, EVPN mode model"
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


def add_blue(router):
    "VRF BLUE with the VXLAN device of 4001 in its bridge br4001."
    router.cmd_raises("ip link add BLUE type vrf table 20")
    router.cmd_raises("ip link set BLUE up")
    add_vni(router, 4001, "BLUE")


def del_blue(router):
    router.cmd_raises("ip link del vxlan4001")
    router.cmd_raises("ip link del br4001")
    router.cmd_raises("ip link del BLUE")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        add_vni(router, 100)
    add_blue(tgen.gears["r1"])
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "zebra_es/r1/frr.conf"), extra_daemons=["bgpd"]
    )
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "zebra_es/r2/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check_backend(router, present):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    if ("bgpd" in out) == present:
        return None
    return "bgpd %s a backend of mgmtd: %s" % ("is not" if present else "is", out)


def check_session(tgen):
    "r2's session to r1 is Established."
    out = tgen.gears["r2"].vtysh_cmd("show bgp neighbors 192.168.1.1 json", isjson=True)
    state = out.get("192.168.1.1", {}).get("bgpState")
    return None if state == "Established" else "r2 to r1: %s" % state


def check_blue_l3(router):
    "zebra has BLUE's legacy L3VNI 4001 with prefix-routes-only."
    return topotest.json_cmp(
        zebra_vni(router, 4001),
        {"vni": 4001, "type": "L3", "vniFilter": "prefix-routes-only"},
    )


def check_no_4001(router):
    "zebra has no VNI 4001 at all: no L3VNI, no L2VNI."
    out = zebra_vni(router, 4001)
    return None if out == {} else "VNI 4001: %s" % out


def check_none_ignored(router):
    out = router.vtysh_cmd("show evpn json", isjson=True)
    return None if "legacyL3vniIgnored" not in out else "ignored: %s" % out


def check_log(router, text, count, at=0):
    got = log_count(router, text, at)
    return None if got == count else "%d times %r, not %d" % (got, text, count)


def bgp_clients(router):
    "zebra's BGP clients: (asynchronous ones, synchronous ones)."
    out = router.vtysh_cmd("show zebra client json", isjson=True)
    clients = out.get("bgp", [])
    sync = sum(1 for client in clients if not client.get("asynchronous"))
    return len(clients) - sync, sync


def restart_bgpd(r1, model):
    "Kill r1's bgpd and start it in model or classic mode."
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.daemons_options["bgpd"] = "--model" if model else ""
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", error
    if model:
        expect(check_backend, r1, True)


def test_classic_legacy_l3vni(tgen):
    """A classic bgpd: BLUE's legacy L3VNI is realized with its
    prefix-only, VNI 100 an L2VNI, r2 has r1 in it."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", ROOT, services((100,)))
    # for the model bgpd later; a classic bgpd ignores it
    edit_ok(r1, "merge", BGP, MODEL_BGP)
    config(r1, CLASSIC_BGP)
    config(r1, LEGACY_BLUE)
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    expect(check_blue_l3, r1)
    expect(check_l2_vnis, r1, [100])
    expect(check_none_ignored, r1)
    expect(check_session, tgen)
    expect(check_r1_at_r2, tgen, 100, True)


def test_sync_session_end_ends_both(tgen):
    """bgpd's label manager session ends: zebra ends bgpd's ordinary session
    with it (the two share fate), whose close runs the cleanup of a GR-less
    BGP client once, and bgpd connects both again: zebra has EVPN on, the
    VNIs and r2's VTEP again, and r2 has r1 in VNI 100 again."""
    r1 = tgen.gears["r1"]
    expect(lambda: None if remote_vteps(r1, 100) == ["10.0.0.2"] else "no VTEP")
    assert bgp_clients(r1) == (1, 1), bgp_clients(r1)
    at = log_length(r1)
    r1.vtysh_cmd("test bgp zebra session-end label-manager")
    # zebra read the end of the label manager session, and closed the other
    expect(check_log, r1, "connection closed socket", 1, at)
    expect(check_log, r1, "client bgp has GR disabled. Cleaning up", 1, at)
    expect(lambda: None if bgp_clients(r1) == (1, 1) else bgp_clients(r1))
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    expect(
        lambda: None
        if remote_vteps(r1, 100) == ["10.0.0.2"]
        else "VTEPs %s" % remote_vteps(r1, 100)
    )
    expect(check_blue_l3, r1)
    expect(check_r1_at_r2, tgen, 100, True)


def test_to_model_legacy_suspended(tgen):
    """A model bgpd: zebra takes BLUE's legacy L3VNI back (no L3VNI 4001 in
    its table), says so once for BLUE and in show evpn json."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    restart_bgpd(r1, model=True)
    expect(check_evpn_on, r1, evpnMode="model", advertiseAllVni=False)
    expect(check_no_4001, r1)
    expect(
        check_evpn_on,
        r1,
        evpnMode="model",
        legacyL3vniIgnored=[{"vrf": "BLUE", "vni": 4001}],
    )
    expect(check_log, r1, IGNORED, 1, at)
    expect(check_l2_vnis, r1, [100])


def test_blue_device_recreated_in_model(tgen):
    """BLUE's device deleted and made again under the model bgpd: the
    legacy record stays suspended (no VNI 4001), no second log line."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    del_blue(r1)
    add_blue(r1)

    def blue_cycled():
        "zebra saw BLUE go inactive and active again (zebra_vrf.c's debug lines)."
        lines = zebra_log(r1)[at:].splitlines()
        off = [
            i
            for i, line in enumerate(lines)
            if "VRF BLUE id" in line and "is now inactive" in line
        ]
        on = [
            i
            for i, line in enumerate(lines)
            if "VRF BLUE id" in line and "is now active" in line
        ]
        return None if off and on and on[-1] > off[0] else "BLUE not cycled yet"

    expect(blue_cycled)
    expect(check_no_4001, r1)
    assert check_log(r1, IGNORED, 0, at) is None, check_log(r1, IGNORED, 0, at)


def test_vni_new_owner_retired_and_admitted(tgen):
    """bd100 moves from tenant RED to tenant BLUE in one commit, its VNI and
    device unchanged (the owner moves): zebra retires VNI 100 (the
    delete to bgpd) and admits it again for the new owner (one more add).
    The model bgpd retires its object of bd100 too and
    makes the new owner's, which asks zebra for a replay of VNI 100 (with
    zebra applying first, its add reached the old object, which
    ended): one more add, whichever daemon applies first. bgpd takes the
    delete, not dropped for a missing object, before the first add."""
    r1 = tgen.gears["r1"]
    # bgpd's receipt of each VNI message, accepted or dropped
    r1.vtysh_cmd("debug bgp zebra")
    for l3vpn in ("BLUE", "RED"):
        at = log_length(r1)
        bgpd_at = len(bgpd_log(r1))
        before = evpn_counters(r1)
        assert before is not None, "show zebra client json has no BGP client"
        services_beside_bgp(r1, "replace", services((100,), l3vpn=l3vpn), MODEL_BGP)
        expect(check_log, r1, "L2-VNI 100 has a new owner, retired", 1, at)
        expect(check_log, r1, "Send EVPN_REPLAY_DONE scope l2vni VNI 100", 1, at)
        expect(
            lambda: (
                None
                if evpn_counters(r1)["vni"] == before["vni"] + 2
                else "VNI adds %s, %s before" % (evpn_counters(r1), before)
            )
        )
        expect(check_l2_vnis, r1, [100])
        # one delete reaches bgpd, before any add of the new owner
        lines = zebra_log(r1)[at:].splitlines()
        dels = [i for i, line in enumerate(lines) if "Send EVPN_DEL 100 to" in line]
        adds = [i for i, line in enumerate(lines) if "Send EVPN_ADD 100 " in line]
        assert len(dels) == 1 and adds and dels[0] < adds[0], (dels, adds)
        # bgpd took that delete, not dropped, before the new owner's add
        expect(bgpd_took_delete_first, r1, bgpd_at)
        expect(check_bgpd_owner, r1, 100, l3vpn)


def bgpd_log(router):
    return router.cmd_raises("cat %s/bgpd.log" % router.gearlogdir)


def bgpd_took_delete_first(router, at):
    """bgpd's log from the length at: one VNI delete of VNI 100 received and
    not dropped, before the first add of VNI 100 (debug bgp zebra)."""
    lines = bgpd_log(router)[at:].splitlines()
    rx = " VNI 100 tenant-vrf "
    dels = [i for i, line in enumerate(lines) if "Rx VNI del " in line and rx in line]
    adds = [i for i, line in enumerate(lines) if "Rx VNI add " in line and rx in line]
    dropped = [line for line in lines if "Rx VNI DEL of VNI 100 dropped" in line]
    if dropped:
        return "bgpd dropped the delete: %s" % dropped
    if len(dels) == 1 and adds and dels[0] < adds[0]:
        return None
    return "bgpd received deletes at %s, adds at %s" % (dels, adds)


def check_bgpd_owner(router, vni, l3vpn):
    """bgpd's VNI vni belongs to l3vpn and checks its binding against
    l3vpn's VRF. The device's bridge, its SVI, is in the default VRF in this
    fixture, so bgpd holds the object back for wrong VRF and names the new
    owner's VRF."""
    try:
        out = json.loads(router.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni))
    except ValueError:
        return "bgpd gave no JSON answer"
    want = {
        "modelL3vpn": l3vpn,
        "modelReason": "wrong VRF",
        "modelReasonDetail": "its SVI is in VRF default, the tenant's VRF is %s"
        % l3vpn,
    }
    return topotest.json_cmp(out, want)


def test_back_to_classic_legacy_restored(tgen):
    """A classic bgpd again, no leaf edited: BLUE's legacy L3VNI is
    realized again with its prefix-only on the new device."""
    r1 = tgen.gears["r1"]
    restart_bgpd(r1, model=False)
    config(r1, CLASSIC_BGP)
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    expect(check_blue_l3, r1)
    expect(check_none_ignored, r1)
    expect(check_session, tgen)
    expect(check_r1_at_r2, tgen, 100, True)


def legacy_l3vni(router, vrf):
    "The l3vni-id of vrf in mgmtd's running configuration, None if none."
    tree = datastore(router, "running", VRF_LIB)
    for entry in tree.get("frr-vrf:lib", {}).get("vrf", []):
        if entry.get("name") == vrf:
            return entry.get("frr-zebra:zebra", {}).get("l3vni-id")
    return None


def legacy_refused(router, vrf, vni, message):
    "The legacy CLI's vrf vni is refused by mgmtd with message, nothing taken."
    status, out = vtysh_lines(
        router, ["configure terminal", "vrf %s" % vrf, "vni %d" % vni]
    )
    assert message in out, (status, out)
    assert legacy_l3vni(router, vrf) is None, legacy_l3vni(router, vrf)


def test_vni_overlap_refused_with_every_daemon_stopped(tgen):
    """A bridge domain's VNI against a legacy l3vni-id, refused in mgmtd
    alone in both directions, then the handover in two commits each way."""
    r1 = tgen.gears["r1"]
    daemons = [name for name, _ in r1.net.listDaemons() if name != "mgmtd"]
    r1.net.killRouterDaemons(daemons)

    # frr-services against frr-zebra: BLUE has 4001
    edit_refused(
        r1,
        "merge",
        ROOT,
        services((100, 4001)),
        "VNI 4001 of l3vpn RED vpls bd4001 is the l3vni-id of VRF BLUE",
        ROOT,
    )
    edit_refused(
        r1,
        "merge",
        ROOT,
        {
            MODULE: {
                "l3vpn": [
                    {
                        "name": "BLUE",
                        "domain": [{"name": "dc", "evpn": {"l3vni": 4005}}],
                    }
                ]
            }
        },
        "VRF BLUE has the l3vni-id 4001 and the L3VNI 4005 of l3vpn BLUE",
        ROOT,
    )

    # frr-zebra against frr-services: bd4002 has 4002
    edit_ok(r1, "merge", ROOT, services((100, 4002)))
    legacy_refused(
        r1,
        "GREEN",
        4002,
        "VNI 4002 of l3vpn RED vpls bd4002 is the l3vni-id of VRF GREEN",
    )

    # the handovers: remove, then declare
    config(r1, "configure terminal\nvrf BLUE\nno vni 4001\nexit-vrf\n")
    edit_ok(r1, "merge", ROOT, services((100, 4001, 4002)))
    edit_ok(r1, "remove", ROOT + "/l3vpn[name='RED']/vpls[name='bd4002']")
    config(r1, "configure terminal\nvrf GREEN\nvni 4002\nexit-vrf\n")
    assert legacy_l3vni(r1, "GREEN") == 4002, legacy_l3vni(r1, "GREEN")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
