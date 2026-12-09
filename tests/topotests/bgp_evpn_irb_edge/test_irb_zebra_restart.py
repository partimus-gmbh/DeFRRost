#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A zebra restart under a standing IRB configuration. mgmtd replays the
frr-services configuration to the new zebra, which must rebuild the IRB
entries from configuration and kernel and advertise them to bgpd again,
static with sequence 0. What went away while zebra was down (a VNI, a
local MAC) leaves bgpd too, and bgpd gives the new zebra its EVPN
settings again.

Standard layout of irb_edge_common.py: VNI 100 mode 2 (vlan100 unique,
macvlan gw100 anycast), VNI 200 mode 1 (anycast on vlan200).
"""

import json
import os
import signal
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.topogen import get_topogen

from irb_edge_common import (
    config,
    LEAF_LO,
    LEAVES,
    ROOT,
    VMAC4,
    access_port,
    check_set_state,
    check_std,
    check_type2,
    check_vteps,
    check_zebra_std,
    edit_ok,
    expect,
    std_dataplane,
    std_services,
    start,
    unique_ip,
    unique_mac,
    vni_map,
    vni_rd,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]


# runs on a classic bgpd, with the files under classic/
CLASSIC_BGPD = True


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, std_dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_baseline():
    "Both leaves take the configuration and send exactly their IRB routes."
    tgen = _tgen()
    for leaf in LEAVES:
        edit_ok(tgen.gears[leaf], "merge", ROOT, std_services(leaf))
    for leaf in LEAVES:
        expect(check_std, tgen, leaf)
        expect(check_zebra_std, tgen.gears[leaf])


def test_zebra_restart_config_replayed():
    """After leaf1's zebra restarts, mgmtd has replayed the frr-services
    configuration: every set reads advertised again."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    start_router_daemons(tgen, "leaf1", ["zebra"])
    for vni, kind in ((100, "unique"), (100, "anycast"), (200, "anycast")):
        expect(check_set_state, leaf1, vni, "advertised", kind, count=60)


def test_zebra_restart_irb_entries():
    "The new zebra has the IRB entries of every set as local entries."
    tgen = _tgen()
    expect(check_zebra_std, tgen.gears["leaf1"], count=60)


def test_zebra_restart_routes_back():
    """The new zebra advertised the IRB entries: the spine has exactly
    leaf1's IRB routes again, static with sequence 0."""
    tgen = _tgen()
    expect(check_std, tgen, "leaf1", count=60)
    expect(check_std, tgen, "leaf2")


def bgpd_log(leaf):
    "leaf's bgpd log so far."
    return leaf.run("cat %s/bgpd.log" % leaf.gearlogdir)


def running_lo(leaf):
    "mgmtd's running configuration of leaf's lo."
    return leaf.vtysh_cmd(
        "show mgmt datastore-contents running"
        " xpath /frr-interface:lib/interface[name='lo'] json"
    )


def mgmtd_log(leaf):
    "leaf's mgmtd log so far."
    return leaf.run("cat %s/mgmtd.log" % leaf.gearlogdir)


def start_zebra(leaf):
    """Start leaf's zebra as the harness does, without waiting for mgmtd
    (the harness does). The daemon must not keep the command's output
    open."""
    leaf.cmd_raises(
        "cd %s && /usr/lib/frr/zebra --command-log-always --log file:zebra.log"
        " --log-level debug -d </dev/null >/dev/null 2>&1" % leaf.gearlogdir
    )


def swept_irb(leaf, since):
    "The lines of leaf's bgpd log since offset since that swept an IRB route."
    irb_macs = (unique_mac(leaf.name, 100), VMAC4)
    return [
        line
        for line in bgpd_log(leaf)[since:].splitlines()
        if "gone with the old zebra" in line and any(m in line for m in irb_macs)
    ]


def test_zebra_restart_config_delayed():
    """mgmtd sends the restarted zebra its configuration late (stopped
    until bgpd had the replay). zebra replays its kernel state and bgpd's
    policy exchange completes meanwhile, but bgpd's sweep waits for zebra's
    IRB pass on the configuration: the IRB routes bgpd has from the old
    zebra stay, none is swept and none is withdrawn, and the new zebra
    confirms them once mgmtd runs again."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    expect(check_std, tgen, "leaf1", count=60)
    before = len(bgpd_log(leaf1))

    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    mgmtd = leaf1.claim_locked_pidfile("/var/run/frr/mgmtd.pid")
    assert mgmtd is not None, "mgmtd does not run on leaf1"
    assert mgmtd.signal(signal.SIGSTOP), "mgmtd on leaf1 exited"
    try:
        start_zebra(leaf1)

        def replay_done():
            if "Rx EVPN_REPLAY_DONE" in bgpd_log(leaf1)[before:]:
                return None
            return "no EVPN_REPLAY_DONE yet"

        expect(replay_done, count=60)
        # a zebra that echoes before its configuration does it right away
        topotest.run_and_expect(
            lambda: "Rx EVPN_REPLAY_SYNC" in bgpd_log(leaf1)[before:],
            True,
            count=5,
            wait=1,
        )
    finally:
        continued = mgmtd.signal(signal.SIGCONT)
        mgmtd.close()
    assert continued, "mgmtd on leaf1 exited while it was stopped"
    expect(check_std, tgen, "leaf1", count=60)
    swept = swept_irb(leaf1, before)
    assert not swept, "IRB routes swept before the configuration: %s" % swept


# a multicast address: zebra refuses it, mgmtd does not check it
BAD_ADDR = "239.1.2.3/32"


def test_zebra_restart_config_rejected():
    """While leaf1's zebra is down, its configuration gets an address zebra
    refuses: mgmtd takes it, no backend checks it. The new zebra rejects its
    initial configuration and has none, so the IRB routes bgpd has from the
    old zebra stay, none is swept. Once the address is removed, zebra's next
    try takes the configuration and confirms them."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    expect(check_std, tgen, "leaf1", count=60)
    before = len(bgpd_log(leaf1))
    mgmtd_before = len(mgmtd_log(leaf1))

    kill_router_daemons(tgen, "leaf1", ["zebra"], save_config=False)
    config(leaf1, "configure terminal\ninterface lo\n ip address " + BAD_ADDR)
    assert BAD_ADDR.split("/")[0] in running_lo(leaf1), "mgmtd refused the address"
    try:
        start_zebra(leaf1)

        def rejected():
            if "invalid address " + BAD_ADDR in mgmtd_log(leaf1)[mgmtd_before:]:
                return None
            return "zebra did not reject its initial configuration yet"

        expect(rejected, count=60)
        # a zebra told its rejected configuration is complete echoes now
        topotest.run_and_expect(
            lambda: "Rx EVPN_REPLAY_SYNC" in bgpd_log(leaf1)[before:],
            True,
            count=10,
            wait=1,
        )
    finally:

        def removed():
            config(
                leaf1, "configure terminal\ninterface lo\n no ip address " + BAD_ADDR
            )
            if BAD_ADDR.split("/")[0] not in running_lo(leaf1):
                return None
            return "the address is still configured"

        # mgmtd refuses edits while it gives zebra its configuration
        expect(removed, count=30)
    expect(check_std, tgen, "leaf1", count=60)
    expect(check_zebra_std, leaf1, count=60)
    swept = swept_irb(leaf1, before)
    assert not swept, "IRB routes swept after a rejected configuration: %s" % swept


def test_zebra_restart_remote_vteps():
    """bgpd gives the new zebra the remote VTEPs again, so BUM traffic
    reaches leaf2 (not an IRB matter, but the fabric needs it)."""
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def check_remote_macip(leaf, vni, mac, ip, vtep):
    "zebra on leaf has mac and ip as remote entries towards vtep."
    macs = json.loads(leaf.vtysh_cmd("show evpn mac vni %d json" % vni) or "{}")
    m = macs.get("macs", {}).get(mac)
    if not m or m.get("type") != "remote" or m.get("remoteVtep") != vtep:
        return "vni %d mac %s: %s" % (vni, mac, m)
    neighs = json.loads(leaf.vtysh_cmd("show evpn arp-cache vni %d json" % vni) or "{}")
    n = neighs.get(ip)
    if not n or n.get("type") != "remote" or n.get("remoteVtep") != vtep:
        return "vni %d neigh %s: %s" % (vni, ip, n)
    return None


def test_zebra_restart_remote_macip():
    """bgpd gives the new zebra leaf2's MAC/IP routes again: leaf1's zebra
    has leaf2's unique MAC and IP as remote entries towards leaf2."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    expect(
        check_remote_macip,
        leaf1,
        100,
        unique_mac("leaf2", 100),
        unique_ip("leaf2", 100),
        "10.30.30.30",
        count=60,
    )


def restart_zebra(tgen, name, while_down):
    "Restart zebra on name, running while_down() between stop and start."
    kill_router_daemons(tgen, name, ["zebra"], save_config=False)
    while_down()
    start_router_daemons(tgen, name, ["zebra"])


def check_vtep(leaf, vni, vtep, present):
    out = json.loads(leaf.vtysh_cmd("show evpn vni %d json" % vni) or "{}")
    vteps = [v.get("ip") for v in out.get("remoteVteps", [])]
    if (vtep in vteps) == present:
        return None
    return "%s VNI %d remote VTEPs %s, %s %s" % (
        leaf.name,
        vni,
        vteps,
        "expected" if present else "unexpected",
        vtep,
    )


def test_zebra_restart_vni_removed_while_down():
    """VNI 200 loses its mapping while leaf1's zebra is down. The new zebra
    does not announce it, and once it has replayed everything else bgpd
    drops what it had from the old zebra: leaf1's IRB routes and its
    VTEP of VNI 200 leave the fabric, VNI 100 stays. The mapping back
    restores VNI 200."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    rd = vni_rd(leaf1, 200)
    restart_zebra(tgen, "leaf1", lambda: vni_map(leaf1, 200, add=False))
    expect(check_type2, spine, leaf1, 200, (), exact=True, rd=rd, count=60)
    expect(check_vtep, leaf2, 200, LEAF_LO["leaf1"], False)
    expect(check_std, tgen, "leaf1", (100,))
    vni_map(leaf1, 200)
    expect(check_std, tgen, "leaf1", count=60)
    expect(check_vtep, leaf2, 200, LEAF_LO["leaf1"], True)


HOST_MAC = "02:11:22:33:44:55"


def test_zebra_restart_local_mac_removed_while_down():
    """A local MAC of VNI 100 (a static FDB entry on an access port) goes
    away while leaf1's zebra is down. The new zebra does not have it, so
    bgpd withdraws leaf1's route for it, the IRB routes stay."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    access_port(leaf1, "leaf1-eth1", 100)
    fdb = "bridge fdb %%s %s dev leaf1-eth1 master static vlan 100" % HOST_MAC
    leaf1.cmd_raises(fdb % "add")
    expect(check_type2, spine, leaf1, 100, [(HOST_MAC, None)], static=False)
    restart_zebra(tgen, "leaf1", lambda: leaf1.cmd_raises(fdb % "del"))
    expect(check_type2, spine, leaf1, 100, (), absent=[(HOST_MAC, None)], count=60)
    expect(check_std, tgen, "leaf1", only_irb=True)


def zebra_dad(leaf):
    out = json.loads(leaf.vtysh_cmd("show evpn json") or "{}")
    return out.get("maxMoves"), out.get("detectionTime")


def test_zebra_restart_dad_settings_replayed():
    """Duplicate address detection settings other than the defaults
    survive a zebra restart: bgpd gives them to the new zebra."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    bgp = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
    config(leaf1, bgp + "dup-addr-detection max-moves 7 time 77\n")

    def dad(want):
        got = zebra_dad(leaf1)
        return None if got == want else "zebra DAD %s, expected %s" % (got, want)

    expect(dad, (7, 77))
    restart_zebra(tgen, "leaf1", lambda: None)
    expect(dad, (7, 77), count=60)
    config(leaf1, bgp + "no dup-addr-detection max-moves 7 time 77\n")
    expect(dad, (5, 180))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
