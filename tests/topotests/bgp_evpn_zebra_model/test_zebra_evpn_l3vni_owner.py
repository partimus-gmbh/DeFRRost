#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Who owns zebra's L3VNIs and EVPN state.

- zebra's EVPN state belongs to bgpd's asynchronous session, which shares
  fate with its synchronous (label manager) session: the end of the
  latter ends both, and once bgpd is back zebra has the flag, the VNIs
  and r2's VTEP at r1 again, and r1 is in r2's flood list again.
- A bridge domain that moves to another tenant is retired and admitted
  again, in zebra and in bgpd.

r1 and r2 run a model bgpd and have a VXLAN device for VNI 100, r1 one for
4001 in a bridge of VRF BLUE, which no bridge domain and no L3VNI declares.
r1's frr-services declares the domain dc with bd100 throughout, at the start
in vrf default: br100 is in the default VRF, so bd100 of vrf default is
published.

The tests run in order and each starts from the state the one before left.
"""

import json
import os
import sys

import pytest
from lib import topotest
from lib.mgmt_edit import (
    edits_ok,
    vrf_edits,
)
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import (
    merge_default_bgp,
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
]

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
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "zebra_es/%s/frr.conf" % name),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()
    r1 = tgen.gears["r1"]
    expect(check_backend, r1, True)
    edits_ok(r1, vrf_edits("merge", services((100,), vrf="default")))
    merge_default_bgp(r1, MODEL_BGP)
    expect(check_evpn_on, r1)
    expect(check_l2_vnis, r1, [100])
    expect(check_session, tgen)
    expect(check_r1_at_r2, tgen, 100, True)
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


def check_no_4001(router):
    "zebra has no VNI 4001 at all: no L3VNI, no L2VNI."
    out = zebra_vni(router, 4001)
    return None if out == {} else "VNI 4001: %s" % out


def check_log(router, text, count, at=0):
    got = log_count(router, text, at)
    return None if got == count else "%d times %r, not %d" % (got, text, count)


def bgp_clients(router):
    "zebra's BGP clients: (asynchronous ones, synchronous ones)."
    out = router.vtysh_cmd("show zebra client json", isjson=True)
    clients = out.get("bgp", [])
    sync = sum(1 for client in clients if not client.get("asynchronous"))
    return len(clients) - sync, sync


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
    expect(
        check_log, r1, "client bgp has GR disabled in the EVPN VRF. Cleaning up", 1, at
    )
    expect(lambda: None if bgp_clients(r1) == (1, 1) else bgp_clients(r1))
    expect(check_evpn_on, r1)
    expect(
        lambda: None
        if remote_vteps(r1, 100) == ["10.0.0.2"]
        else "VTEPs %s" % remote_vteps(r1, 100)
    )
    expect(check_no_4001, r1)
    expect(check_l2_vnis, r1, [100])
    expect(check_r1_at_r2, tgen, 100, True)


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
    for vrf in ("BLUE", "RED"):
        at = log_length(r1)
        bgpd_at = len(bgpd_log(r1))
        before = evpn_counters(r1)
        assert before is not None, "show zebra client json has no BGP client"
        services_beside_bgp(r1, "replace", services((100,), vrf=vrf), MODEL_BGP)
        expect(check_log, r1, "L2-VNI 100 of dc/bd100 ends", 1, at)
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
        expect(check_bgpd_owner, r1, 100, vrf)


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


def check_bgpd_owner(router, vni, vrf):
    """bgpd's VNI vni belongs to the tenant vrf and checks its binding
    against vrf's VRF. The device's bridge, its SVI, is in the default VRF in this
    fixture. r1 has the VRF BLUE: bgpd holds the object back for wrong VRF and
    names the new owner's VRF. It has no VRF RED: bgpd publishes the object
    without its tenant."""
    try:
        out = json.loads(router.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni))
    except ValueError:
        return "bgpd gave no JSON answer"
    want = {
        "modelL3vpn": vrf,
        "modelReason": "wrong VRF",
        "modelReasonDetail": "its SVI is in VRF default, the tenant's VRF is %s" % vrf,
    }
    if vrf == "RED":
        want["modelReason"] = "no tenant VRF"
        want["modelReasonDetail"] = "the tenant's VRF RED is missing"
    return topotest.json_cmp(out, want)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
