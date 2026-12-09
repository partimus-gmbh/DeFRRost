#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The EVPN mode of bgpd changed across a restart of bgpd with graceful restart off
and on: classic to model and back.

- classic: the flag (advertise-all-vni) turns EVPN on with every VNI, the
  undeclared 200 too; r2 has r1 in each VNI.
- model: zebra drops the classic flag and has the declared VNIs (100, 300)
  only; r2 loses r1 in
  each VNI once the new session is up (its End-of-RIB ends the stale
  routes graceful restart kept).
- back to classic: zebra's model state goes, the flag turns EVPN on again
  with every VNI, r2 has r1 in each.

Last, a classic bgpd restarted with graceful restart on
finds the flag kept (the close of bgpd's synchronous client does not
clean up the EVPN state of the asynchronous one), and its
advertise-all-vni, equal to the kept flag, still gets a full replay.

r1 and r2 have VXLAN devices for the VNIs 100, 200 and 300. r1's
frr-services declares the domain dc with bd100 and bd300 throughout. The
model bgpd's frr-bgp tree is written while the classic bgpd runs (a
classic bgpd is no backend of mgmtd and ignores it).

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
    check_evpn_on,
    check_l2_vnis,
    check_r1_at_r2,
    evpn_counters,
    expect,
    log_count,
    log_length,
    remote_vteps,
    services,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="its subject is a classic bgpd: zebra's EVPN moving between a classic and a model bgpd"
    ),
]

# The instance of the default VRF: the BGP of l3vpn default.
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
ALL = (100, 200, 300)
DECLARED = (100, 300)
# r2 keeps the routes of a restarting r1 up to its restart time (120 s)
GR_WAIT = 150


def classic_bgp(gr):
    "r1's classic configuration, from 'configure terminal' on."
    return (
        "configure terminal\n"
        "router bgp 65000\n"
        " bgp router-id 10.0.0.1\n"
        " no bgp default ipv4-unicast\n"
        "%s"
        " neighbor 192.168.1.2 remote-as 65000\n"
        " neighbor 192.168.1.2 timers connect 1\n"
        " address-family l2vpn evpn\n"
        "  neighbor 192.168.1.2 activate\n"
        "  advertise-all-vni\n"
        " exit-address-family\n" % (" bgp graceful-restart\n" if gr else "")
    )


def model_bgp(gr):
    "r1's BGP of l3vpn default with r2 on the link."
    base = {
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
    if gr:
        base["graceful-restart"] = {"mode": "restarter"}
    return {"frr-bgp:bgp": base}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        for vni in ALL:
            add_vni(router, vni)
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


def check_r1_at_r2_all(tgen, present):
    for vni in ALL:
        result = check_r1_at_r2(tgen, vni, present)
        if result:
            return result
    return None


def flood_entry(router, vni, vtep):
    """The kernel floods vni's BUM traffic to vtep: the all-zero MAC with
    dst vtep in the bridge FDB of vxlan<vni> (zebra's remote VTEP, seen
    where it forwards)."""
    out = router.cmd("bridge fdb show dev vxlan%d" % vni)
    return any(
        line.startswith("00:00:00:00:00:00") and ("dst %s " % vtep) in line + " "
        for line in out.splitlines()
    )


def restart_bgpd(r1, model):
    """Kill r1's bgpd (no goodbye: graceful restart applies as configured)
    and start it in model or classic mode. A model bgpd takes mgmtd's
    running; a classic one gets no configuration here."""
    r1.net.killRouterDaemons(["bgpd"])
    r1.net.daemons_options["bgpd"] = "--model" if model else ""
    error = r1.net.startRouterDaemons(["bgpd"], replay_config=False)
    assert error == "", error
    if model:
        expect(check_backend, r1, True)


def to_classic(tgen, gr):
    "r1 back to a classic bgpd: zebra's model state goes, the flag is on."
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    restart_bgpd(r1, model=False)
    expect(
        lambda: None if log_count(r1, "Recv EVPN_MODE classic", at) == 1 else "no mode"
    )
    config(r1, classic_bgp(gr))
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    expect(check_l2_vnis, r1, list(ALL))
    expect(check_session, tgen)
    expect(check_r1_at_r2_all, tgen, True)


def to_model(tgen, gr):
    "r1 to a model bgpd: the declared VNIs only, nothing of r1 at r2."
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    restart_bgpd(r1, model=True)
    expect(
        lambda: None if log_count(r1, "Recv EVPN_MODE model", at) == 1 else "no mode"
    )
    expect(
        check_evpn_on,
        r1,
        evpnMode="model",
        advertiseAllVni=False,
        declaredDomain=True,
    )
    expect(check_l2_vnis, r1, list(DECLARED))
    expect(check_session, tgen)
    expect(check_r1_at_r2_all, tgen, False, count=GR_WAIT if gr else 60)


def test_classic_flag_every_vni(tgen):
    """A classic bgpd with advertise-all-vni and the domain declared: every
    VNI, as upstream; r2 has r1 in each."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", ROOT, services(DECLARED))
    edit_ok(r1, "merge", BGP, model_bgp(False))
    config(r1, classic_bgp(False))
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    expect(check_l2_vnis, r1, list(ALL))
    expect(check_session, tgen)
    expect(check_r1_at_r2_all, tgen, True)


def test_classic_to_model_gr_off(tgen):
    """Without graceful restart zebra cleared the flag at the disconnect;
    the model bgpd turns EVPN on by the domain (unset flag, went on)."""
    to_model(tgen, gr=False)


def test_model_to_classic_gr_off(tgen):
    to_classic(tgen, gr=False)


def test_classic_to_model_gr_on(tgen):
    """With graceful restart the flag outlives the classic bgpd: the model
    bgpd's mode clears it and keeps EVPN on by the domain, the undeclared
    200 retired with its kept remote state."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, model_bgp(True))
    config(r1, classic_bgp(True))
    expect(check_session, tgen)
    expect(check_r1_at_r2_all, tgen, True)
    to_model(tgen, gr=True)


def test_model_to_classic_gr_on(tgen):
    "zebra kept EVPN on for the domain over the restart; classic ends it."
    to_classic(tgen, gr=True)


def test_classic_restart_with_gr_record(tgen):
    """bgpd has two ZAPI clients: the asynchronous one, with graceful
    restart, and the synchronous label-manager one (session 1), which states
    no graceful restart. The cleanup follows the session that owns the
    state, not the close of the synchronous one: over the kill zebra keeps
    the flag and r2's VTEP in r1's flood lists (GR), and the new bgpd's
    advertise-all-vni, equal to the kept flag, gets the full replay of a new
    session (no early return): every VNI, r2 has r1 in each."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    restart_bgpd(r1, model=False)
    # the new bgpd has no configuration yet: GR kept the flag and the VTEPs
    expect(check_evpn_on, r1, evpnMode="classic", advertiseAllVni=True)
    for vni in ALL:
        assert remote_vteps(r1, vni) == ["10.0.0.2"], (vni, remote_vteps(r1, vni))
        # and in the kernel, not only in zebra's table
        assert flood_entry(r1, vni, "10.0.0.2"), r1.cmd(
            "bridge fdb show dev vxlan%d" % vni
        )
    config(r1, classic_bgp(True))
    expect(
        lambda: (
            None
            if log_count(r1, "EVPN flag kept from an earlier session, replay", at) == 1
            else "no replay of the kept flag"
        )
    )
    assert log_count(r1, "VNI Adv enabled, currently disabled", at) == 0
    assert log_count(r1, "VNI Adv enabled, currently enabled", at) == 1
    # the new client's counters start at 0: one full replay, every VNI
    expect(
        lambda: (
            None
            if evpn_counters(r1)["vni"] == len(ALL)
            else "VNI adds %s" % evpn_counters(r1)
        )
    )
    expect(check_session, tgen)
    expect(check_r1_at_r2_all, tgen, True)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
