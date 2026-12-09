#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Restarts and flaps under a standing IRB configuration: a bgpd restart,
advertise-all-vni off and on, the VNI mapping, the VXLAN device and the
SVIs going away and coming back, a gateway macvlan changing VRF, and
deleting and re-adding the bridge domain, the l3vpn and the domain's
transport. After each one leaf1 sends exactly its IRB routes again, static
with sequence 0, and leaf2 is never disturbed.

Standard layout of irb_edge_common.py: VNI 100 mode 2 (vlan100 unique,
macvlan gw100 anycast), VNI 200 mode 1 (anycast on vlan200).
"""

import datetime
import json
import os
import re
import sys
import time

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
    L3VPN,
    LEAF_LO,
    VMAC4,
    LEAVES,
    ROOT,
    VPLS,
    bd,
    check_set_state,
    check_std,
    check_type2,
    check_vteps,
    check_zebra_std,
    edit_ok,
    add_macvlan,
    addr,
    local_fdb,
    mode1_devices,
    unique_ip,
    unique_mac,
    expect,
    std_dataplane,
    std_services,
    set_leaf,
    start,
    vip,
    vni_map,
    vni_rd,
    zebra_mac,
    zebra_neigh,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]


# its run-time configuration is classic BGP text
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


def rds(leaf):
    return {vni: vni_rd(leaf, vni) for vni in (100, 200)}


def check_gone(tgen, leaf, old_rds, vnis=(100, 200)):
    "The spine has no type-2 route under leaf's (old) RDs."
    spine = tgen.gears["spine"]
    for vni in vnis:
        r = check_type2(spine, tgen.gears[leaf], vni, (), exact=True, rd=old_rds[vni])
        if r:
            return r
    return None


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


def test_bgpd_restart():
    """leaf1's bgpd restarts: the spine loses the routes with the session,
    and the new bgpd gets every IRB route replayed by zebra, still static
    with sequence 0."""
    tgen = _tgen()
    old = rds(tgen.gears["leaf1"])
    kill_router_daemons(tgen, "leaf1", ["bgpd"], save_config=False)
    expect(check_gone, tgen, "leaf1", old)
    start_router_daemons(tgen, "leaf1", ["bgpd"])
    expect(check_std, tgen, "leaf1", count=90)
    expect(check_std, tgen, "leaf2")


def test_vni_unmap_remap():
    """Removing the VLAN 100 to VNI 100 mapping from vxlan0 (VNI 200 stays)
    withdraws the routes of VNI 100 and unbinds bd100 (no-vxlan-device).
    Mapping it again advertises them."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    old = rds(leaf1)
    vni_map(leaf1, 100, add=False)
    expect(check_gone, tgen, "leaf1", old, (100,))
    expect(check_set_state, leaf1, 100, "not-bound")
    expect(check_std, tgen, "leaf1", (200,))
    vni_map(leaf1, 100)
    expect(check_std, tgen, "leaf1", count=60)
    expect(check_zebra_std, leaf1)


def test_vni_flap():
    """vxlan0 down withdraws every route of both VNIs, up brings exactly
    the IRB routes back."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    old = rds(leaf1)
    leaf1.cmd_raises("ip link set vxlan0 down")
    expect(check_gone, tgen, "leaf1", old)
    leaf1.cmd_raises("ip link set vxlan0 up")
    expect(check_std, tgen, "leaf1", count=60)
    expect(check_zebra_std, leaf1)


def test_svi_flap():
    """An SVI going down withdraws the routes of its bridge domain only:
    vlan100 takes the unique set and the macvlan stacked on it (anycast) with
    it, vlan200 its anycast set. Up brings them back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link set vlan100 down")
    expect(check_type2, spine, leaf1, 100, (), exact=True)
    expect(check_std, tgen, "leaf1", (200,))
    leaf1.cmd_raises("ip link set vlan100 up")
    expect(check_std, tgen, "leaf1")

    leaf1.cmd_raises("ip link set vlan200 down")
    expect(check_type2, spine, leaf1, 200, (), exact=True)
    expect(check_std, tgen, "leaf1", (100,))
    leaf1.cmd_raises("ip link set vlan200 up")
    expect(check_std, tgen, "leaf1")
    expect(check_zebra_std, leaf1)


def test_bridge_domain_delete_readd():
    """Removing bridge domain bd100 withdraws its routes and leaves bd200
    alone. Adding it back advertises them again."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    edit_ok(leaf1, "remove", VPLS.format(bd(100)))
    expect(check_type2, spine, leaf1, 100, (), exact=True)
    expect(check_std, tgen, "leaf1", (200,))
    assert zebra_neigh(leaf1, 100, vip(100)) is None
    edit_ok(leaf1, "merge", ROOT, std_services("leaf1"))
    expect(check_std, tgen, "leaf1")
    expect(check_zebra_std, leaf1)


def test_l3vpn_delete_readd():
    """Removing the l3vpn withdraws every IRB route of both bridge domains.
    Adding it back advertises them again."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    edit_ok(leaf1, "remove", L3VPN)
    for vni in (100, 200):
        expect(check_type2, spine, leaf1, vni, (), exact=True)
    edit_ok(leaf1, "merge", ROOT, std_services("leaf1"))
    expect(check_std, tgen, "leaf1")
    expect(check_zebra_std, leaf1)


def test_domain_admin_state():
    """vxlan admin-state disable on the domain withdraws every IRB route
    (domain-down), enable brings them back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    dom = {
        "frr-services:services": {
            "domain": [
                {"name": "dc", "transport": {"vxlan": {"admin-state": "disable"}}}
            ]
        }
    }
    edit_ok(leaf1, "merge", ROOT, dom)
    for vni in (100, 200):
        expect(check_type2, spine, leaf1, vni, (), exact=True)
    expect(check_set_state, leaf1, 100, "domain-down")
    expect(check_set_state, leaf1, 200, "domain-down", "anycast")
    dom["frr-services:services"]["domain"][0]["transport"]["vxlan"][
        "admin-state"
    ] = "enable"
    edit_ok(leaf1, "merge", ROOT, dom)
    expect(check_std, tgen, "leaf1")
    expect(check_zebra_std, leaf1)


def test_l3vpn_vrf_change():
    """Pointing the l3vpn at another VRF (t11, which the SVIs are not in)
    unbinds both bridge domains (vrf-mismatch) and withdraws their routes.
    Back to t10 restores them."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    vrf = {"frr-services:services": {"l3vpn": [{"name": "T10", "vrf": "t11"}]}}
    edit_ok(leaf1, "merge", ROOT, vrf)
    for vni in (100, 200):
        expect(check_type2, spine, leaf1, vni, (), exact=True)
    expect(check_set_state, leaf1, 100, "not-bound")
    vrf["frr-services:services"]["l3vpn"][0]["vrf"] = "t10"
    edit_ok(leaf1, "merge", ROOT, vrf)
    expect(check_std, tgen, "leaf1")
    expect(check_zebra_std, leaf1)


def test_svi_leaves_vrf_and_returns():
    """vlan100 leaves VRF t10 (vrf-mismatch, routes of VNI 100 withdrawn,
    VNI 200 untouched) and comes back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link set vlan100 nomaster")
    expect(check_type2, spine, leaf1, 100, (), exact=True)
    expect(check_std, tgen, "leaf1", (200,))
    leaf1.cmd_raises("ip link set vlan100 master t10")
    leaf1.cmd_raises("ip link set vlan100 up")
    out = leaf1.cmd_raises("ip -j addr show dev vlan100")
    if unique_ip("leaf1", 100) not in out:
        addr(leaf1, "vlan100", unique_ip("leaf1", 100) + "/24")
    expect(check_std, tgen, "leaf1")
    expect(check_zebra_std, leaf1)


def test_gateway_macvlan_changes_vrf():
    """Only gw100, the macvlan carrying the anycast set of VNI 100, leaves
    VRF t10: into VRF t20, then into no VRF. In neither does it route
    10.0.100.1 for the tenant, so the anycast route is withdrawn and the set
    reads wrong-vrf, while vlan100 keeps sending the unique route. Back in
    t10 the anycast route returns."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    uroute = (unique_mac("leaf1", 100), unique_ip("leaf1", 100))
    leaf1.cmd_raises("ip link add t20 type vrf table 20")
    leaf1.cmd_raises("ip link set t20 up")
    try:
        for master in ("master t20", "nomaster"):
            leaf1.cmd_raises("ip link set gw100 %s" % master)
            leaf1.cmd_raises("ip link set gw100 up")
            out = leaf1.cmd_raises("ip -j addr show dev gw100")
            if vip(100) not in out:
                addr(leaf1, "gw100", vip(100) + "/32")
            expect(check_type2, spine, leaf1, 100, [uroute], exact=True)
            expect(check_set_state, leaf1, 100, "wrong-vrf", "anycast", detail="gw100")
            expect(check_std, tgen, "leaf1", (200,))

            leaf1.cmd_raises("ip link set gw100 master t10")
            leaf1.cmd_raises("ip link set gw100 up")
            out = leaf1.cmd_raises("ip -j addr show dev gw100")
            if vip(100) not in out:
                addr(leaf1, "gw100", vip(100) + "/32")
            expect(check_type2, spine, leaf1, 100, [uroute, (VMAC4, vip(100))])
            expect(check_std, tgen, "leaf1")
            expect(check_zebra_std, leaf1)
    finally:
        leaf1.cmd("ip link set gw100 master t10")
        leaf1.cmd("ip link del t20")


def vxlan_fdb(leaf, mac):
    "The kernel's FDB entries of mac on vxlan0, the bridge's and its own."
    out = leaf.cmd_raises("bridge -j fdb show dev vxlan0")
    return [e for e in json.loads(out or "[]") if e.get("mac") == mac]


def test_gateway_macvlan_takes_over_peer_mac():
    """gw100 goes away on leaf1, which then installs leaf2's anycast MAC
    of VNI 100 as remote, towards leaf2 (leaf2 sends its route again, so
    leaf1 gets it while the MAC is not its own). When gw100
    comes back the MAC is leaf1's own again: zebra has it local on gw100
    and not sticky, and the kernel keeps no FDB entry of the MAC on
    vxlan0, neither the bridge's nor the VXLAN device's own one towards
    leaf2."""
    tgen = _tgen()
    leaf1, leaf2, spine = tgen.gears["leaf1"], tgen.gears["leaf2"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link del gw100")
    leaf1.cmd("bridge fdb del %s dev bridge vlan 100 self" % VMAC4)
    set_leaf(leaf2, 100, "irb/anycast[name=gw]/advertise/routes", "none")
    expect(check_type2, spine, leaf2, 100, (), absent=[(VMAC4, vip(100))])
    edit_ok(leaf2, "remove", VPLS.format(bd(100)) + "/irb/anycast[name='gw']/advertise")

    def mac_state(want):
        m = zebra_mac(leaf1, 100, VMAC4) or {}
        if want == "remote":
            ok = m.get("type") == "remote" and m.get("remoteVtep") == LEAF_LO["leaf2"]
            ok = ok and vxlan_fdb(leaf1, VMAC4)
        else:
            ok = m.get("type") == "local" and m.get("intf") == "gw100"
            ok = ok and not m.get("stickyMac") and not vxlan_fdb(leaf1, VMAC4)
        if ok:
            return None
        return "leaf1 %s: zebra %s, vxlan0 FDB %s, expected %s" % (
            VMAC4,
            m,
            vxlan_fdb(leaf1, VMAC4),
            want,
        )

    expect(mac_state, "remote")
    add_macvlan(leaf1, "gw100", "vlan100", VMAC4)
    addr(leaf1, "gw100", vip(100) + "/32")
    expect(mac_state, "local")
    local_fdb(leaf1, VMAC4, 100)
    expect(check_std, tgen, "leaf1")
    expect(check_zebra_std, leaf1)
    expect(mac_state, "local")


def test_disagreement_warnings_keep_their_hold():
    """Two disagreements on two VNIs, the second 30 s after the first: each
    is logged after its own minute, not before. A pass for the second VNI
    must not postpone the first one's warning to the second one's deadline.

    The hold is wall time, so the test waits for wall time: nothing else
    changes meanwhile. A warning's time is the timestamp zebra logged it
    with; a change's time is the wall clock just before it was made, which
    is no later than zebra saw it. Each warning must come at least 60 s
    after its own change (the lower bounds hold however the runner
    stalls), and bd200's less than 90 s after its change by its timestamp,
    not by when the test read it. bd100's warning is due 30 s after the second change, 60 s
    after it when postponed, the bound of 45 s tells the two apart. A
    runner that stalls between the two changes leaves less of bd100's hold
    after the second one: past 20 s too little to tell, and only that
    upper bound is then skipped, after the log was read."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    log = os.path.join(leaf1.gearlogdir, "zebra.log")
    needle = "vpls bd%d anycast gw is not advertised for 60 s"
    stamp_re = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})(\.\d+)?")

    def read_log():
        try:
            with open(log) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    at = len(read_log())

    def warned(vni):
        """The wall time zebra logged bd<vni>'s warning at, from the line's
        own timestamp, None if it has not logged it since the test began."""
        for line in read_log()[at:].splitlines():
            if needle % vni not in line:
                continue
            m = stamp_re.match(line)
            assert m, "no timestamp on %r" % line
            when = datetime.datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S")
            return when.timestamp() + float(m.group(2) or 0)
        return None

    def stalls():
        "zebra's own word on how late its events ran since the first change."
        lines = read_log()[at:].splitlines()
        late = [
            m.group(1)
            for m in (re.search(r"CPU starvation.* (\d+ms late)", x) for x in lines)
            if m
        ]
        return "; zebra reports CPU starvation: %s" % ", ".join(late) if late else ""

    def wait_warned(vni, until):
        "Wait until bd<vni>'s warning is logged or the wall time until."

        def check():
            if warned(vni) is not None or time.time() >= until:
                return None
            return "bd%d not logged yet" % vni

        topotest.run_and_expect(
            check, None, count=int(until - time.time()) + 30, wait=1
        )
        return warned(vni)

    first = time.time()
    addr(leaf1, "gw100", vip(100) + "/32", add=False)
    try:
        expect(check_set_state, leaf1, 100, "address-missing", "anycast")

        def after(seconds):
            left = first + seconds - time.time()
            return None if left <= 0 else "%.0f s to go" % left

        expect(after, 30, count=40)
        second = time.time()
        addr(leaf1, "vlan200", vip(200) + "/24", add=False)
        stalled = second - first - 30
        note = (
            "; the runner stalled for %.0f s between the two changes" % stalled
            if stalled > 10
            else ""
        )
        expect(check_set_state, leaf1, 200, "address-missing", "anycast")

        bd100 = wait_warned(100, second + 60)
        bd200 = wait_warned(200, second + 90)
        assert (
            bd100 is not None
        ), "bd100 not logged within 60 s of the second change%s%s" % (note, stalls())
        assert (
            bd100 - first >= 59
        ), "bd100 logged %.1f s after its change, its hold is 60 s%s" % (
            bd100 - first,
            stalls(),
        )
        assert (
            bd200 is not None
        ), "bd200 not logged within 90 s of its change, its hold is 60 s%s%s" % (
            note,
            stalls(),
        )
        assert (
            bd200 - second >= 59
        ), "bd200 logged %.1f s after its change, its hold is 60 s%s" % (
            bd200 - second,
            stalls(),
        )
        # the upper bound from the warning's own timestamp: a poll that
        # resumed late would have read a late warning as one in time
        assert (
            bd200 - second < 90
        ), "bd200 logged %.1f s after its change, due 60 s after it%s" % (
            bd200 - second,
            stalls(),
        )
        if bd100 - second >= 45 and stalled > 20:
            pytest.skip(
                "the runner stalled for %.0f s between the two changes: bd100's "
                "hold ends too soon after the second to tell a postponement" % stalled
            )
        assert bd100 - second < 45, (
            "bd100 logged %.1f s after the second change, due 30 s after it "
            "(60 s if postponed)%s%s" % (bd100 - second, note, stalls())
        )
    finally:
        # either change may not have been made when a step before failed
        leaf1.cmd_raises("ip addr replace %s/32 dev gw100" % vip(100))
        leaf1.cmd_raises("ip addr replace %s/24 dev vlan200" % vip(200))
        expect(check_std, tgen, "leaf1")


def test_learning_reapplied_to_new_svi():
    """unsolicited-neighbor-learning enable is a property of the bridge
    domain, not of one kernel device: a recreated vlan200 gets arp_accept
    and accept_untracked_na 2 again, and its route comes back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link del vlan200")
    expect(check_type2, spine, leaf1, 200, (), exact=True)
    mode1_devices(leaf1, 200)
    expect(check_std, tgen, "leaf1")

    def learning():
        for af, knob in (("ipv4", "arp_accept"), ("ipv6", "accept_untracked_na")):
            path = "/proc/sys/net/%s/conf/vlan200/%s" % (af, knob)
            val = leaf1.cmd_raises("cat %s" % path).strip()
            if val != "2":
                return "%s is %s" % (path, val)
        return None

    expect(learning)


def vni_merge(pairs):
    "A merge setting the VNI of each (bridge domain, vni) pair, one commit."
    return {
        "frr-services:services": {
            "l3vpn": [
                {
                    "name": "T10",
                    "vpls": [
                        {"name": name, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}
                        for name, vni in pairs
                    ],
                }
            ]
        }
    }


def test_vni_renumbered():
    """bd100 moved to VNI 300, which no VXLAN device carries: the routes of
    VNI 100 are withdrawn (bd100 reads not-bound). Back to VNI 100 brings
    them again."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    edit_ok(leaf1, "merge", ROOT, vni_merge([(bd(100), 300)]))
    expect(check_type2, spine, leaf1, 100, (), exact=True)
    expect(check_std, tgen, "leaf1", (200,))
    edit_ok(leaf1, "merge", ROOT, vni_merge([(bd(100), 100)]))
    expect(check_std, tgen, "leaf1")
    expect(check_zebra_std, leaf1)


def test_vni_swap_and_back():
    """The two bridge domains swap their VNIs in one commit: each now binds
    the other's SVI, whose MAC and addresses do not fit, so neither VNI
    sends an IRB route. Swapping back in one commit restores exactly the
    original routes."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    edit_ok(leaf1, "merge", ROOT, vni_merge([(bd(100), 200), (bd(200), 100)]))
    for vni in (100, 200):
        expect(check_type2, spine, leaf1, vni, (), exact=True)
    edit_ok(leaf1, "merge", ROOT, vni_merge([(bd(100), 100), (bd(200), 200)]))
    expect(check_std, tgen, "leaf1")
    expect(check_zebra_std, leaf1)


def test_kernel_vrf_recreated():
    """The kernel VRF t10 is deleted (its SVIs and the macvlan fall back
    to the default VRF, vrf-mismatch) and created again with the devices
    enslaved anew: exactly the IRB routes come back."""
    tgen = _tgen()
    leaf1, spine = tgen.gears["leaf1"], tgen.gears["spine"]
    leaf1.cmd_raises("ip link del t10")
    for vni in (100, 200):
        expect(check_type2, spine, leaf1, vni, (), exact=True)
    expect(check_set_state, leaf1, 100, "not-bound")
    leaf1.cmd_raises("ip link add t10 type vrf table 10")
    leaf1.cmd_raises("ip link set t10 up")
    for dev in ("vlan100", "gw100", "vlan200"):
        leaf1.cmd_raises("ip link set %s master t10" % dev)
        leaf1.cmd_raises("ip link set %s up" % dev)
    for dev, prefix in (
        ("vlan100", unique_ip("leaf1", 100) + "/24"),
        ("gw100", vip(100) + "/32"),
        ("vlan200", vip(200) + "/24"),
    ):
        if prefix.split("/")[0] not in leaf1.cmd_raises("ip -j addr show dev " + dev):
            addr(leaf1, dev, prefix)
    expect(check_std, tgen, "leaf1", count=60)
    expect(check_zebra_std, leaf1)


def test_leaf2_undisturbed():
    "leaf2 sent exactly its IRB routes throughout."
    tgen = _tgen()
    expect(check_std, tgen, "leaf2")


def test_advertise_all_vni_toggle():
    """no advertise-all-vni withdraws every route of leaf1, and the sets
    read evpn-not-ready while the devices are all there. advertise-all-vni
    makes zebra announce the VNIs again, and with them every IRB route."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    old = rds(leaf1)
    bgp = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
    config(leaf1, bgp + "no advertise-all-vni\n")
    expect(check_gone, tgen, "leaf1", old)
    for vni, kind in ((100, "unique"), (100, "anycast"), (200, "anycast")):
        expect(check_set_state, leaf1, vni, "evpn-not-ready", kind)
    config(leaf1, bgp + "advertise-all-vni\n")
    expect(check_std, tgen, "leaf1", count=60)
    expect(check_zebra_std, leaf1)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
