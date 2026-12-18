#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The options of a redundancy-mode vrrp set, vrrpd on both gateways, a dual
stack set, gw1 at priority 150 and gw2 at 100 unless a test says else.

Matrix of the options, each value on the wire or in the election:
- priority: swapped, the role follows (preempt true).
- preempt false: the higher priority comes back and stays backup; true:
  it takes over.
- advertisement-interval 20 and 300: the master down interval and the
  failover time with the advertisements lost follow.
- version 2 on both: one master per family, IPv4 speaks 2, IPv6 3.
  version 2 against 3 for IPv4: both IPv4 master.
- the version per family, both gateways alike, in the four cells: set
  version 2 (IPv4 2, IPv6 3), ipv4/version 2 under version 3 (the same),
  ipv4/version 3 under version 2 (both 3), all unset (both 3), with
  ipv4-version reading what the wire carries.
- inheritance at run time: version 3 to 2 with ipv4/version unset
  restarts the IPv4 instance only, the same with ipv4/version 3 restarts
  nothing, removing ipv4/version falls back to the set's version.
- a classic virtual router on vlan200 keeps one version for both
  families: version 2 refuses an IPv6 address, version 3 takes it.
- checksum-ipv4-pseudo-header false on both: one master, the checksum on
  the wire leaves the pseudo-header out. false against true: both IPv4
  master.
- admin-state disable on the master: priority 0 on the wire, the backup
  is master within the skew time; enable again: the master takes over.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import config
from lib.topogen import get_topogen

from vrrp_common import (
    FAMILIES,
    GATEWAYS,
    GROUP_ID,
    ROOT,
    ROUTED_VNI,
    SVI,
    VNI,
    VPLS,
    VrrpCapture,
    bd,
    capture_adverts,
    check_master,
    check_role,
    check_vteps,
    edit_ok,
    expect,
    gateway_dataplane,
    gateway_services,
    holds,
    ipv4_checksums,
    link_local,
    node_dataplane,
    senders,
    set_leaf,
    start,
    unique_ip,
    vrrp_oper,
    vrrp_set,
    vrrpd_instance,
    vrrpd_router,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIORITY = {"gw1": 150, "gw2": 100}
SET = "irb/anycast[name=gw]/vrrp/"
SET_XPATH = VPLS.format(bd(VNI)) + "/irb/anycast[name='gw']/vrrp/"

# the VRRP advertisements a gateway receives over VXLAN
DROP_V4 = "protocol ip pref 8 u32 match ip protocol 112 0xff action drop"
DROP_V6 = "protocol ipv6 pref 9 u32 match ip6 protocol 112 0xff action drop"


def dataplane(node):
    if node.name in GATEWAYS:
        gateway_dataplane(node)
    else:
        node_dataplane(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane, vrrpd=GATEWAYS)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def set_vrrp(tgen, leaf, values):
    "Set leaf of the vrrp container to values[gw] on each gateway."
    for gw in GATEWAYS:
        set_leaf(tgen.gears[gw], VNI, SET + leaf, values[gw])


def both(value):
    return {gw: value for gw in GATEWAYS}


def remove_vrrp(tgen, leaf, gws=GATEWAYS):
    "Remove leaf of the vrrp container on gws."
    for gw in gws:
        edit_ok(tgen.gears[gw], "remove", SET_XPATH + leaf)


def drop_adverts(node, families=FAMILIES, add=True):
    "Drop (add) or pass the advertisements of families node receives over VXLAN."
    if add:
        node.cmd_raises("tc qdisc add dev vxlan0 clsact")
        for fam in families:
            node.cmd_raises(
                "tc filter add dev vxlan0 ingress %s"
                % (DROP_V4 if fam == "ipv4" else DROP_V6)
            )
    else:
        node.cmd_raises("tc qdisc del dev vxlan0 clsact")


def adver_tx_of(node, family):
    return vrrpd_instance(node, family).get("stats", {}).get("adverTx", 0)


def transitions(node, family):
    return vrrpd_instance(node, family).get("stats", {}).get("transitions")


def check_versions(tgen, v4):
    """ipv4-version and show vrrp json read v4 on both gateways, IPv6
    speaks 3; on the wire IPv4 carries v4 and IPv6 3."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        oper = vrrp_oper(node)
        if oper.get("ipv4-version") != v4:
            return "%s: ipv4-version %s, expected %d" % (gw, oper, v4)
        got = (
            vrrpd_instance(node, "ipv4").get("version"),
            vrrpd_instance(node, "ipv6").get("version"),
        )
        if got != (v4, 3):
            return "%s: vrrpd versions %s, expected %s" % (gw, got, (v4, 3))
    return None


def check_wire_versions(tgen, v4):
    adverts = capture_adverts(tgen)
    for fam, want in (("ipv4", v4), ("ipv6", 3)):
        got = {a["version"] for a in adverts if a["family"] == fam}
        assert got == {want}, "%s versions on the wire %s, expected %d" % (
            fam,
            got,
            want,
        )
    return adverts


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


def test_config():
    "Both gateways take the set, gw1 is master of both families."
    tgen = _tgen()
    for gw in GATEWAYS:
        edit_ok(
            tgen.gears[gw],
            "merge",
            ROOT,
            gateway_services(gw, sets=[vrrp_set({"priority": PRIORITY[gw]})]),
        )
    expect(check_master, tgen, "gw1", count=60)


#
# priority and preempt
#


def test_priority_swap():
    "The priorities swapped, gw2 is master; swapped back, gw1."
    tgen = _tgen()
    set_vrrp(tgen, "priority", {"gw1": 100, "gw2": 150})
    expect(check_master, tgen, "gw2")
    set_vrrp(tgen, "priority", PRIORITY)
    expect(check_master, tgen, "gw1")


def test_preempt():
    """preempt false on both: gw1 disabled and enabled again stays backup
    behind gw2 although its priority is higher. preempt true on gw1: it
    takes over."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    set_vrrp(tgen, "preempt", both(False))
    set_leaf(gw1, VNI, SET + "admin-state", "disable")
    expect(check_role, tgen.gears["gw2"], "master")
    set_leaf(gw1, VNI, SET + "admin-state", "enable")
    expect(check_role, gw1, "backup")
    # three master down intervals at the default interval
    holds(check_master, tgen, "gw2", seconds=12)
    set_leaf(gw1, VNI, SET + "preempt", True)
    expect(check_master, tgen, "gw1")
    set_leaf(tgen.gears["gw2"], VNI, SET + "preempt", True)


#
# advertisement-interval
#


def master_down_ms(interval, priority):
    "RFC 5798 section 6.1: 3 intervals and the skew time, in milliseconds."
    skew = ((256 - priority) * interval) // 256
    return (3 * interval + skew) * 10


def failover_seconds(tgen):
    """The advertisements lost both ways: the seconds until gw2 is IPv4
    master, then both pass again and gw1 takes over."""
    for gw in GATEWAYS:
        drop_adverts(tgen.gears[gw])
    t0 = time.monotonic()
    try:
        expect(check_role, tgen.gears["gw2"], "master", ("ipv4",), count=200, wait=0.1)
        took = time.monotonic() - t0
    finally:
        for gw in GATEWAYS:
            drop_adverts(tgen.gears[gw], add=False)
    expect(check_master, tgen, "gw1", count=60)
    return took


@pytest.mark.parametrize("interval,low,high", [(20, 0.0, 3.0), (300, 7.5, 16.0)])
def test_advertisement_interval(interval, low, high):
    """advertisement-interval on both: show vrrp json carries it, gw2
    learns the master's and its master down interval follows, and with
    the advertisements lost gw2 takes over after about that time. gw2's
    timer runs from the last advertisement it received, up to one
    interval before the loss begins: the lower bound is the master down
    interval (10.8 s at 3 s) less one interval."""
    tgen = _tgen()
    set_vrrp(tgen, "advertisement-interval", both(interval))

    def check():
        for gw in GATEWAYS:
            vr = vrrpd_router(tgen.gears[gw]) or {}
            if vr.get("advertisementInterval") != interval * 10:
                return "%s: advertisementInterval %s" % (gw, vr)
        v4 = vrrpd_instance(tgen.gears["gw2"], "ipv4")
        want = master_down_ms(interval, PRIORITY["gw2"])
        if v4.get("masterDownInterval") != want:
            return "gw2: masterDownInterval %s, expected %d" % (v4, want)
        return check_master(tgen, "gw1")

    expect(check, count=60)
    adverts = capture_adverts(tgen, count=2)
    mine = senders(adverts, "ipv4").get(unique_ip("gw1", VNI), [])
    assert mine, adverts
    for a in mine:
        assert a["interval"] == interval, a
    took = failover_seconds(tgen)
    assert low <= took <= high, "failover after %.1f s, expected %.1f to %.1f" % (
        took,
        low,
        high,
    )
    remove_vrrp(tgen, "advertisement-interval")
    expect(check_master, tgen, "gw1")


#
# the version
#


def test_version_2_on_both():
    """version 2 on both: one master per family, IPv4 speaks 2 on the wire,
    IPv6 3, ipv4-version reads 2."""
    tgen = _tgen()
    set_vrrp(tgen, "version", both("2"))
    expect(check_versions, tgen, 2)
    expect(check_master, tgen, "gw1", count=60)
    check_wire_versions(tgen, 2)


def test_version_2_against_3():
    """gw2 at version 3, gw1 at 2: each drops the other's IPv4
    advertisements, both are IPv4 master; IPv6 has one master."""
    tgen = _tgen()
    set_leaf(tgen.gears["gw2"], VNI, SET + "version", "3")

    def check():
        for gw in GATEWAYS:
            r = check_role(tgen.gears[gw], "master", ("ipv4",))
            if r:
                return r
        return check_role(tgen.gears["gw1"], "master", ("ipv6",)) or check_role(
            tgen.gears["gw2"], "backup", ("ipv6",)
        )

    expect(check, count=60)
    remove_vrrp(tgen, "version")
    expect(check_master, tgen, "gw1", count=60)


@pytest.mark.parametrize(
    "version,ipv4_version,v4",
    [("2", None, 2), ("3", "2", 2), ("2", "3", 3), (None, None, 3)],
    ids=["set-2", "ipv4-2-under-3", "ipv4-3-under-2", "unset"],
)
def test_version_per_family(version, ipv4_version, v4):
    """The cell on both gateways: one master per family, IPv4 speaks v4
    and IPv6 3 on the wire, ipv4-version reads v4."""
    tgen = _tgen()
    for leaf, value in (("version", version), ("ipv4/version", ipv4_version)):
        if value is None:
            remove_vrrp(tgen, leaf)
        else:
            set_vrrp(tgen, leaf, both(value))
    expect(check_versions, tgen, v4)
    expect(check_master, tgen, "gw1", count=60)
    check_wire_versions(tgen, v4)


def test_inheritance_at_run_time():
    """version 3 to 2 with ipv4/version unset restarts the IPv4 instance
    only: the IPv6 master stays. The same change with ipv4/version 3
    restarts nothing. ipv4/version removed, IPv4 falls back to the set's
    version 2."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    remove_vrrp(tgen, "ipv4/version")
    set_vrrp(tgen, "version", both("3"))
    expect(check_versions, tgen, 3)
    expect(check_master, tgen, "gw1", count=60)

    before = {fam: transitions(gw1, fam) for fam in FAMILIES}
    set_vrrp(tgen, "version", both("2"))
    expect(check_versions, tgen, 2)
    expect(check_master, tgen, "gw1", count=60)
    assert transitions(gw1, "ipv4") > before["ipv4"], vrrpd_router(gw1)
    assert transitions(gw1, "ipv6") == before["ipv6"], vrrpd_router(gw1)

    set_vrrp(tgen, "version", both("3"))
    set_vrrp(tgen, "ipv4/version", both("3"))
    expect(check_versions, tgen, 3)
    expect(check_master, tgen, "gw1", count=60)
    before = {fam: transitions(gw1, fam) for fam in FAMILIES}
    set_vrrp(tgen, "version", both("2"))
    holds(check_versions, tgen, 3, seconds=3)
    assert {fam: transitions(gw1, fam) for fam in FAMILIES} == before

    remove_vrrp(tgen, "ipv4/version")
    expect(check_versions, tgen, 2)
    expect(check_master, tgen, "gw1", count=60)
    remove_vrrp(tgen, "version")
    expect(check_versions, tgen, 3)


def test_classic_version():
    """A classic virtual router on vlan200 keeps one version for both
    families: at version 2 it refuses an IPv6 address, at version 3 it
    takes one; show vrrp json has no version per family for it."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    ifname = "vlan%d" % ROUTED_VNI
    config(gw1, "configure terminal\ninterface %s\n vrrp 7 version 2\n" % ifname)
    out = gw1.vtysh_cmd(
        "configure terminal\ninterface %s\n vrrp 7 ipv6 2001:db8:200::7" % ifname
    )
    assert "%" in out, "IPv6 address taken at version 2: %s" % out
    vr = vrrpd_router(gw1, 7, ifname)
    assert vr and vr["version"] == 2 and not vr["v6"]["addresses"], vr
    assert "version" not in vr["v4"] and "version" not in vr["v6"], vr
    config(
        gw1,
        "configure terminal\ninterface %s\n vrrp 7 version 3\n"
        " vrrp 7 ipv6 2001:db8:200::7\n" % ifname,
    )
    vr = vrrpd_router(gw1, 7, ifname)
    assert vr["version"] == 3 and vr["v6"]["addresses"] == ["2001:db8:200::7"], vr
    config(gw1, "configure terminal\ninterface %s\n no vrrp 7\n" % ifname)
    assert vrrpd_router(gw1, 7, ifname) is None
    expect(check_master, tgen, "gw1")


def test_show_vrrp_marks_the_set():
    """show vrrp names the set a virtual router runs for, in JSON and in
    text; a classic virtual router carries no such mark."""
    tgen = _tgen()
    gw1 = tgen.gears["gw1"]
    want = {"l3vpn": "T10", "vpls": bd(VNI), "anycast": "gw"}
    vr = vrrpd_router(gw1)
    assert vr and vr.get("servicesSet") == want, vr
    text = gw1.vtysh_cmd("show vrrp interface %s %d" % (SVI, GROUP_ID))
    line = "l3vpn T10 vpls %s anycast gw" % bd(VNI)
    assert any("Services Set" in ln and line in ln for ln in text.splitlines()), text

    ifname = "vlan%d" % ROUTED_VNI
    config(gw1, "configure terminal\ninterface %s\n vrrp 7\n" % ifname)
    try:
        vr = vrrpd_router(gw1, 7, ifname)
        assert vr and "servicesSet" not in vr, vr
        text = gw1.vtysh_cmd("show vrrp interface %s 7" % ifname)
        assert "Services Set" not in text, text
    finally:
        config(gw1, "configure terminal\ninterface %s\n no vrrp 7\n" % ifname)


#
# checksum-ipv4-pseudo-header
#


def test_checksum_without_pseudo_header():
    """false on both: gw1 is master, its IPv4 advertisements carry the
    checksum without the pseudo-header. false against true: both IPv4
    master. true again: gw1 alone."""
    tgen = _tgen()
    set_vrrp(tgen, "checksum-ipv4-pseudo-header", both(False))
    expect(
        lambda: None
        if not (vrrpd_router(tgen.gears["gw2"]) or {}).get(
            "checksumWithIpv4Pseudoheader", True
        )
        else "gw2 still checksums the pseudo-header"
    )
    expect(check_master, tgen, "gw1", count=60)
    adverts = capture_adverts(tgen, families=("ipv4",))
    mine = senders(adverts, "ipv4").get(unique_ip("gw1", VNI), [])
    assert mine, adverts
    for a in mine:
        without, with_ph = ipv4_checksums(a)
        assert a["checksum"] == without != with_ph, a

    set_leaf(tgen.gears["gw2"], VNI, SET + "checksum-ipv4-pseudo-header", True)

    def check():
        for gw in GATEWAYS:
            r = check_role(tgen.gears[gw], "master", ("ipv4",))
            if r:
                return r
        return None

    expect(check, count=60)
    remove_vrrp(tgen, "checksum-ipv4-pseudo-header")
    expect(check_master, tgen, "gw1", count=60)
    adverts = capture_adverts(tgen, families=("ipv4",))
    for a in senders(adverts, "ipv4").get(unique_ip("gw1", VNI), []):
        without, with_ph = ipv4_checksums(a)
        assert a["checksum"] == with_ph, a


#
# admin-state
#


def test_admin_state_disable_on_the_master():
    """admin-state disable on gw1: its last advertisement of each family
    has priority 0, gw2 sends its first advertisement as master within
    its skew time of it (on the wire, well under the master down
    interval), gw1 reads initialize with the reason. Enabled again, gw1
    takes over."""
    tgen = _tgen()
    gw1, gw2 = tgen.gears["gw1"], tgen.gears["gw2"]
    before = {fam: transitions(gw2, fam) for fam in FAMILIES}
    timers = {fam: vrrpd_instance(gw2, fam) for fam in FAMILIES}
    cap = VrrpCapture(tgen.gears["h1"], "h1-eth0")
    try:
        set_leaf(gw1, VNI, SET + "admin-state", "disable")
        expect(check_role, gw2, "master", count=60)
        sent_at_master = {fam: adver_tx_of(gw2, fam) for fam in FAMILIES}

        def one_more():
            for fam in FAMILIES:
                if adver_tx_of(gw2, fam) <= sent_at_master[fam]:
                    return "gw2: no %s advertisement since it is master" % fam
            return None

        # the first advertisement as master has passed h1 by then
        expect(one_more)
    finally:
        adverts = cap.stop()
    assert all(transitions(gw2, f) > before[f] for f in FAMILIES)
    mine = {"ipv4": unique_ip("gw1", VNI), "ipv6": link_local(gw1)[0]}
    theirs = {"ipv4": unique_ip("gw2", VNI), "ipv6": link_local(gw2)[0]}
    for fam in FAMILIES:
        sent = senders(adverts, fam).get(mine[fam], [])
        assert sent and sent[-1]["priority"] == 0, "%s: %s" % (fam, sent)
        last = sent[-1]["time"]
        after = [
            a for a in senders(adverts, fam).get(theirs[fam], []) if a["time"] > last
        ]
        assert after, "%s: gw2 sent nothing after gw1's priority 0: %s" % (
            fam,
            adverts,
        )
        took = after[0]["time"] - last
        skew = timers[fam]["skewTime"] / 1000.0
        down = timers[fam]["masterDownInterval"] / 1000.0
        assert (
            took < skew + 0.5 < down
        ), "%s: gw2 master %.2f s after priority 0, skew %.2f s" % (
            fam,
            took,
            skew,
        )

    def check():
        oper = vrrp_oper(gw1)
        for fam in FAMILIES:
            if oper.get("%s-state" % fam) != "initialize":
                return "gw1: %s" % oper
        if oper.get("state-detail") != "admin-state disable":
            return "gw1: state-detail %s" % oper
        return None

    expect(check)
    set_leaf(gw1, VNI, SET + "admin-state", "enable")
    expect(check_master, tgen, "gw1", count=60)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
