#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
vrrpd against keepalived: gw1 runs vrrpd with the redundancy-mode vrrp set
gw (group-id 2, its macvlans vr100 with 00:00:5e:00:01:02 and vr100v6 with
00:00:5e:00:02:02), gw2 runs keepalived on its SVI with VRID 2 and the
set gw as redundancy-mode external-vrrp with the same MACs. One VRRP
election spans both: the master's set serves, the other stands by.

keepalived starts at priority 200, the vrrp set at 100, so gw2 is master
first. The cases:
- IPv4 at version 3 on both, with use_vmac on keepalived: a failover each
  way, from gw2 by a SIGTERM stop of keepalived and by a priority change on
  keepalived, from gw1 by admin-state disable and by a priority change on
  the vrrp set. After each: one holder, its routes at the spine, the other
  node's filter and the holder's route there, hosts behind both gateways
  and leaf3 routed by the holder only. preempt of the vrrp set true and
  false.
- the SIGKILL of keepalived as master: no priority 0 on the wire, gw1
  becomes master, gw2's vmac keeps the address and its set still serves.
  Two holders, recorded, not healed.
- IPv4 at version 2 on both (the set's version 2, keepalived's version 2).
- an IPv6 instance: one master, the link-local first in the addresses of
  both sides' advertisements.
- the IPv4 address over the IPv6 instance in form V: the vrrp set with
  ipv4/advertisement-family ipv6 and no IPv6 address (vr100 with the
  address, vr100v6 the carrier of the advertisements), keepalived with
  use_vmac on the instance and on the address (vrrp.2 with
  00:00:5e:00:01:02). One master, both nodes hold the address with
  00:00:5e:00:01:02, the address and its routes follow the master each way
  by the same causes as above. Each side as backup receives the other's
  advertisements: keepalived's counters, vrrpd's.
- the same against form P, keepalived as its users write it: one master,
  the address moves. Hosts resolve it to 00:00:5e:00:01:02 while gw1 is
  master and to gw2's SVI MAC while gw2 is. Only gw1's set ever serves.
- a custom MAC on both sides, vrrp/ipv4/mac or vrrp/ipv6/mac of the set and
  the MAC of keepalived's use_vmac: IPv4 at version 3 and 2, IPv6, and the
  IPv4 address over IPv6. In form V mac of the set is that MAC: keepalived
  puts the excluded address on the instance's vmac, so each side has one
  device, and hosts keep the MAC through a failover. In form P it is the MAC
  the vrrp set advertises from.
- a mismatch: the vrrp set with advertisement-family ipv4 against the
  scenario on gw2. The IPv4 and the IPv6 instance never hear each other:
  both are master.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.keepalived import Keepalived, device, stop_all
from lib.topogen import get_topogen
from lib.topolog import logger

from vrrp_common import (
    device_addrs,
    HOSTS,
    ROUTED_HOST,
    ROUTED_VNI,
    VLL,
    VMAC4_200,
    VNI,
    VRRP_DEV4,
    VRRP_DEV6,
    access_port,
    add_svi,
    addr,
    check_delivery,
    check_protodown,
    check_remote_mac,
    check_routes,
    check_set_state,
    check_type2,
    check_vteps,
    expect,
    holds,
    local_fdb,
    node_dataplane,
    routed_devices,
    set_leaf,
    set_state,
    start,
    unique_ip,
    unique_ip6,
    unique_mac,
    vip,
    vip6,
    vrrp_oper,
    vrrp_devices,
    vrrpd_instance,
)
from keepalived_common import (
    CASES,
    SCENARIO,
    USERS,
    VMAC_EXCLUDED,
    VRID,
    VRRP_MAC4,
    VRRP_MAC6,
    Case,
    VrrpCapture,
    check_hosts,
    check_received,
    check_routed_by,
    check_vmac,
    dev_addresses,
    forget_neighbors,
    host_setup,
    link_local_of,
    route_via,
    wire,
)
from irb_edge_common import ROOT, edit_ok, keep_bgp, services, vpls
from vrrp_mac_common import (
    check_mac_delivery,
    check_routed_macs,
    device_mac,
    set_device_mac,
    vrrp_range,
)
from vrrp_common import irb_routed, irb_vrrp

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

KA_PRIO, VRRPD_PRIO = 200, 100
LOW, HIGH = 50, 250
ADMIN_PATH = "irb/anycast[name=gw]/vrrp/admin-state"
PRIORITY_PATH = "irb/anycast[name=gw]/vrrp/priority"
PREEMPT_PATH = "irb/anycast[name=gw]/vrrp/preempt"

ka = {}


class Pair:
    """gw1's vrrp set and gw2's keepalived of one case.

    case: the keepalived side (keepalived_common.Case); af: the vrrp set's
    ipv4/advertisement-family (None: unset); version: the vrrp set's
    version (None: unset); elects: the vrrpd instance that elects for the
    set, "ipv4" or "ipv6"."""

    def __init__(self, cid, case, af=None, version=None):
        self.id = cid
        self.case = case
        self.af = af
        self.version = version

    def __repr__(self):
        return self.id

    @property
    def elects(self):
        if self.af == "ipv6" or not self.case.v4:
            return "ipv6"
        return "ipv4"

    def families(self):
        "The vrrp set's families, as its oper state names them."
        out = []
        if self.case.v4:
            out.append("ipv4")
        if self.case.v6:
            out.append("ipv6")
        return out

    @property
    def one_device(self):
        "One MAC and so one macvlan for both families, the IPv6 one."
        return self.af == "ipv6" and self.case.mac4 == self.case.mac6

    def vrrp_set(self, priority=VRRPD_PRIO, preempt=True):
        opts = {"group-id": VRID, "priority": priority, "preempt": preempt}
        ipv4 = {"advertisement-family": self.af} if self.af else {}
        if self.case.mac4 != VRRP_MAC4 and not self.one_device:
            ipv4["mac"] = self.case.mac4
        if ipv4:
            opts["ipv4"] = ipv4
        if self.case.mac6 != VRRP_MAC6 and not self.one_device:
            opts["ipv6"] = {"mac": self.case.mac6}
        if self.version:
            # an enumeration: JSON takes its name
            opts["version"] = str(self.version)
        s = {"name": "gw", "redundancy-mode": "vrrp", "vrrp": opts}
        if self.one_device:
            s["mac"] = self.case.mac6
        if self.case.v4:
            s["ipv4"] = [self.case.v4]
        if self.case.v6:
            s["ipv6"] = {"link-local": VLL, "address": [vip6(VNI)]}
        return s

    def devices(self):
        "gw1's devices of the set: {device: MAC}."
        out = {}
        if self.case.v4 and not self.one_device:
            out[VRRP_DEV4] = self.case.mac4
        if self.case.v6 or self.af == "ipv6":
            out[VRRP_DEV6] = self.case.mac6
        return out

    def keepalived_version(self):
        return 2 if self.version == 2 else 3


def v2_case(name="ipv4"):
    base = CASES[name]
    kw = dict(base.instances["ka4"], version=2)
    return Case(name + "-v2", {"ka4": kw}, v4=base.v4, devs=base.devs, mac4=base.mac4)


PAIRS = {
    p.id: p
    for p in (
        Pair("ipv4", CASES["ipv4"]),
        Pair("ipv4-v2", v2_case(), version=2),
        Pair("ipv6", CASES["ipv6"]),
        Pair("form-v", CASES["form-v"], af="ipv6"),
        Pair("form-p", CASES["form-p"], af="ipv6"),
        Pair("ipv4-mac", CASES["ipv4-mac"]),
        Pair("ipv4-mac-v2", v2_case("ipv4-mac"), version=2),
        Pair("ipv6-mac", CASES["ipv6-mac"]),
        Pair("form-v-mac", CASES["form-v-mac"], af="ipv6"),
        Pair("form-p-mac", CASES["form-p-mac"], af="ipv6"),
        Pair("mismatch", CASES["form-v"], af="ipv4"),
    )
}


def dataplane(node):
    node_dataplane(node)
    if node.name == "leaf3":
        access_port(node, "leaf3-eth2", ROUTED_VNI)
    elif node.name == "gw1":
        vrrp_devices(node)
        routed_devices(node)
    elif node.name == "gw2":
        svi = add_svi(node, VNI, unique_mac("gw2", VNI))
        addr(node, svi, unique_ip("gw2", VNI) + "/24")
        addr(node, svi, unique_ip6("gw2", VNI) + "/64")
        local_fdb(node, unique_mac("gw2", VNI), VNI)
        routed_devices(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, vrrpd=("gw1",), hosts=dict(HOSTS, **ROUTED_HOST))
    host_setup(tgen)
    ka["gw2"] = Keepalived(tgen.gears["gw2"])


def teardown_module(_mod):
    stop_all(*ka.values())
    get_topogen().stop_topology()


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def test_evpn_convergence():
    "Every node sees the other two as remote VTEPs on both VNIs."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)


#
# configuration
#

# the addresses of the sets of all pairs
SET_ADDRS = (SCENARIO, vip(VNI), VLL, vip6(VNI))


def gw1_addresses(pair):
    """What gw1's macvlans hold for the vrrp set of pair, {device: prefixes}:
    the IPv4 address on vr100 (the scenario's with its subnet's prefix), or
    on vr100v6 when that is the one device, the IPv6 ones on vr100v6, none
    there without IPv6 addresses in the set."""
    want = {VRRP_DEV4: [], VRRP_DEV6: []}
    dev4 = VRRP_DEV6 if pair.one_device else VRRP_DEV4
    if pair.case.v4 == SCENARIO:
        want[dev4] += [SCENARIO + "/24"]
    elif pair.case.v4:
        want[dev4] += [pair.case.v4 + "/32"]
    if pair.case.v6:
        want[VRRP_DEV6] += [VLL + "/64", vip6(VNI) + "/128"]
    return want


def add_addresses(node, pair):
    "The addresses of pair's set on gw1's macvlans, before the commit."
    for dev, prefixes in gw1_addresses(pair).items():
        have = device_addrs(node, dev)
        for p in prefixes:
            if p.split("/")[0] not in have:
                addr(node, dev, p)


def drop_former_addresses(node, pair):
    """The addresses of the pair before go, after the commit: until then zebra
    puts them back while gw1 is master, from then on it leaves them on a
    device that is not theirs any more."""
    left = []
    for dev, prefixes in gw1_addresses(pair).items():
        want = [p.split("/")[0] for p in prefixes]
        for a, length in device_addrs(node, dev).items():
            if a in SET_ADDRS and a not in want:
                left.append("%s %s/%d" % (dev, a, length))
                addr(node, dev, "%s/%d" % (a, length), False)
    return "gw1: had %s" % left if left else None


def configure(tgen, pair, priority=VRRPD_PRIO, preempt=True):
    """gw1's devices with the MACs of pair, gw1 with the vrrp set of pair, gw2
    with the external-vrrp set of its case, each in one commit."""
    macs = dict({VRRP_DEV4: VRRP_MAC4, VRRP_DEV6: VRRP_MAC6}, **pair.devices())
    for dev, mac in macs.items():
        if device_mac(tgen.gears["gw1"], dev) != mac:
            set_device_mac(tgen.gears["gw1"], dev, mac)
    for gw, s in (
        ("gw1", pair.vrrp_set(priority, preempt)),
        ("gw2", pair.case.anycast()),
    ):
        node = tgen.gears[gw]
        edit_ok(
            node,
            "replace",
            ROOT,
            keep_bgp(
                node,
                services(
                    vpls(VNI, irb_vrrp(gw, sets=[s])),
                    vpls(ROUTED_VNI, irb_routed(gw)),
                ),
            ),
        )


def start_pair(tgen, pair, preempt=True):
    gw1 = tgen.gears["gw1"]
    add_addresses(gw1, pair)
    configure(tgen, pair, preempt=preempt)
    expect(drop_former_addresses, gw1, pair)
    insts, groups = pair.case.keepalived(KA_PRIO)
    for i in insts:
        i.version = pair.keepalived_version()
    ka["gw2"].start(insts, groups)


def gw1_set(tgen, path, value):
    set_leaf(tgen.gears["gw1"], VNI, path, value)


#
# checks
#


def check_gw1(tgen, pair, role, holder):
    """gw1's vrrp set in role (master, backup, initialize): zebra's oper
    state of each family reads it, vrrpd's electing instance too; its
    devices protodown unless master; the delivery of each MAC follows;
    as backup gw1 has the holder's route for each MAC the holder
    advertises."""
    node = tgen.gears["gw1"]
    oper = vrrp_oper(node)
    for fam in pair.families():
        if oper.get("%s-state" % fam) != role:
            return "gw1: %s-state %s, expected %s (%s)" % (
                fam,
                oper.get("%s-state" % fam),
                role,
                oper,
            )
    if role != "initialize":
        status = vrrpd_instance(node, pair.elects).get("status")
        if status != role.capitalize():
            return "gw1: vrrpd %s %s, expected %s" % (pair.elects, status, role)
    for dev, mac in pair.devices().items():
        r = check_protodown(node, dev, role != "master")
        if r:
            return r
    for mac in pair.case.macs():
        r = check_mac_delivery(node, mac, role == "master")
        if r:
            return r
        if role != "master" and holder == "gw2" and pair.case.vmac:
            r = check_remote_mac(node, mac, "gw2")
            if r:
                return r
    return None


def check_gw2(tgen, pair, holder, runs=True):
    """gw2's external-vrrp set: serving while holder is gw2, standby with
    zebra's filter and gw1's route otherwise; stopped (runs False), no
    device of the MACs, no filter. Without use_vmac it never serves."""
    node = tgen.gears["gw2"]
    case = pair.case
    addrs = case.addresses()
    serving = holder == "gw2"
    if not case.vmac:
        r = check_set_state(node, VNI, "no-device", "anycast", "gw")
        if r or holder != "gw1":
            return r
        for mac in case.macs():
            r = check_remote_mac(node, mac, "gw1")
            if r:
                return r
        return None
    if not runs:
        r = check_set_state(node, VNI, "no-device", "anycast", "gw")
        if r:
            return r
        for mac in case.macs():
            r = check_remote_mac(node, mac, "gw1")
            if r:
                return r
        return None
    r = check_set_state(
        node, VNI, "advertised" if serving else "standby", "anycast", "gw"
    )
    if r:
        return r
    for mac in case.macs():
        r = check_mac_delivery(node, mac, serving)
        if r:
            return r
        if not serving:
            r = check_remote_mac(node, mac, "gw1")
            if r:
                return r
        r = check_vmac(node, case.devs[mac], serving, addrs[mac])
        if r:
            return r
    return None


def check_one_holder(tgen, pair, holder, gw1_role=None, gw2_runs=True):
    """holder is the only node that serves the set: gw1's and gw2's state,
    and exactly the holder's routes of the set's MACs at the spine."""
    role = gw1_role or ("master" if holder == "gw1" else "backup")
    r = check_gw1(tgen, pair, role, holder)
    if r:
        return r
    r = check_gw2(tgen, pair, holder, gw2_runs)
    if r:
        return r
    spine = tgen.gears["spine"]
    for gw in ("gw1", "gw2"):
        advertises = gw == holder and (gw == "gw1" or pair.case.vmac)
        macs = pair.case.macs() if advertises else []
        r = check_routes(
            spine,
            tgen.gears[gw],
            {VNI: vrrp_range(macs), ROUTED_VNI: [VMAC4_200]},
        )
        r = r or check_routed_macs(spine, tgen.gears[gw], macs)
        if r:
            return r
    if holder == "gw2" and not pair.case.vmac:
        return None
    present = [
        (mac, a) for mac, al in pair.case.addresses().items() for a in al if a != VLL
    ]
    return check_type2(spine, tgen.gears[holder], VNI, present=present, static=True)


def settle(tgen, pair, holder, gw1_role=None, gw2_runs=True):
    """keepalived and vrrpd agree on holder, one holder serves, the hosts
    resolve the set's addresses to the holder's MAC and are routed by the
    holder only."""
    if gw2_runs:
        want = "MASTER" if holder == "gw2" else "BACKUP"
        for name in pair.case.instances:
            ka["gw2"].wait_state(name, want, timeout=60)
    expect(check_one_holder, tgen, pair, holder, gw1_role, gw2_runs, count=60)
    forget_neighbors(tgen)
    vmac = pair.case.vmac or holder == "gw1"
    expect(check_hosts, tgen, pair.case, holder, vmac=vmac, count=60)
    expect(check_routed_by, tgen, pair.case, holder)


def check_backups_hear(tgen, pair, holder):
    """The backup receives the master's advertisements: keepalived's
    counters on gw2 (and it stays BACKUP), vrrpd's adverRx of its electing
    instance on gw1."""
    if holder == "gw1":
        k = ka["gw2"]
        expect(check_received, k, k.stats(), count=3)
        return
    node = tgen.gears["gw1"]
    rx = lambda: vrrpd_instance(node, pair.elects).get("stats", {}).get("adverRx", 0)
    before = rx()

    def heard():
        if rx() < before + 3:
            return "gw1: vrrpd %s received %d since" % (pair.elects, rx() - before)
        return None

    expect(heard)


def gw1_sent(tgen, pair):
    return (
        vrrpd_instance(tgen.gears["gw1"], pair.elects)
        .get("stats", {})
        .get("adverTx", 0)
    )


def capture(tgen, pair, holder, count=3):
    """The advertisements h1 sees while the holder sends count more."""
    if holder == "gw2":
        return wire(tgen, ka["gw2"], count)
    before = gw1_sent(tgen, pair)
    cap = VrrpCapture(tgen.gears["h1"], "h1-eth0")

    def sent():
        n = gw1_sent(tgen, pair) - before
        return None if n >= count else "gw1 sent %d" % n

    try:
        expect(sent, count=count * 5 + 10)
    finally:
        adverts = cap.stop()
    return adverts


def check_wire(tgen, pair, holder):
    """Only the holder sends, version and family as the pair says, from
    the holder's SVI (IPv4 address or link-local), its addresses in the
    packet: the link-local first for IPv6, none over IPv6 for the IPv4
    address. Returns the holder's advertisements."""
    # the capture starts while the holder already sends: 5 for 3 seen
    adverts = capture(tgen, pair, holder, count=5)
    logger.info("%s, %s master: VRRP seen by h1: %s", pair, holder, adverts)
    node = tgen.gears[holder]
    if holder == "gw1":
        fam = pair.elects
    else:
        fam = "ipv6" if pair.case.scenario or pair.case.v6 else "ipv4"
    mine = [a for a in adverts if a["family"] == fam]
    assert len(mine) >= 3, (pair, holder, adverts)
    others = [a for a in adverts if a not in mine]
    assert not others, ("other advertisements", pair, holder, others)
    for a in mine:
        assert a["vrid"] == VRID, a
        assert a["version"] == (2 if pair.version == 2 else 3), a
        if fam == "ipv4":
            assert a["src"] == unique_ip(holder, VNI), a
        else:
            assert a["src"] in link_local_of(node), a
        if holder == "gw1":
            want_mac = pair.case.mac6 if fam == "ipv6" else pair.case.mac4
        elif pair.case.instances[list(pair.case.instances)[0]].get("use_vmac"):
            want_mac = pair.case.mac6 if fam == "ipv6" else pair.case.mac4
        else:
            want_mac = unique_mac("gw2", VNI)
        assert a["mac"] == want_mac, (a, want_mac)
        if fam == "ipv6" and pair.case.v6:
            assert a["addrs"] == [VLL, vip6(VNI)], a
        elif fam == "ipv6":
            assert a["addrs"] == [], a
        else:
            assert a["addrs"] == [pair.case.v4], a
    return mine


def run_pair(tgen, pair):
    """gw2 master first. From gw2: a SIGTERM stop of keepalived and its
    start (it preempts), its priority below and above gw1's. From gw1:
    its priority above gw2's and back, admin-state disable and enable."""
    k = ka["gw2"]
    route_via(tgen, pair.case)
    try:
        start_pair(tgen, pair)
        settle(tgen, pair, "gw2")
        check_wire(tgen, pair, "gw2")
        check_backups_hear(tgen, pair, "gw2")

        # from gw2: SIGTERM stop, start again (preempts)
        k.stop()
        settle(tgen, pair, "gw1", gw2_runs=False)
        k.start()
        settle(tgen, pair, "gw2")

        # from gw2: its priority below gw1's and back
        k.set_priority(None, LOW)
        settle(tgen, pair, "gw1")
        check_wire(tgen, pair, "gw1")
        check_backups_hear(tgen, pair, "gw1")
        k.set_priority(None, KA_PRIO)
        settle(tgen, pair, "gw2")

        # from gw1: its priority above gw2's (preempts) and back below
        gw1_set(tgen, PRIORITY_PATH, HIGH)
        settle(tgen, pair, "gw1")
        gw1_set(tgen, PRIORITY_PATH, VRRPD_PRIO)
        settle(tgen, pair, "gw2")

        # from gw1 as master: admin-state disable, enable
        gw1_set(tgen, PRIORITY_PATH, HIGH)
        settle(tgen, pair, "gw1")
        gw1_set(tgen, ADMIN_PATH, "disable")
        settle(tgen, pair, "gw2", gw1_role="initialize")
        gw1_set(tgen, ADMIN_PATH, "enable")
        settle(tgen, pair, "gw1")
    finally:
        k.stop()
        route_via(tgen, pair.case, add=False)
        logger.info("%s: gw2 %s", pair, k.history)


@pytest.mark.parametrize("pid", [p for p in PAIRS if p != "mismatch"])
def test_pair(pid):
    """One master across vrrpd and keepalived through the failovers of
    run_pair(), one holder after each, the wire as each side sends it."""
    tgen = _tgen()
    run_pair(tgen, PAIRS[pid])


@pytest.mark.parametrize("preempt", [True, False])
def test_vrrpd_preempt(preempt):
    """gw1 master at the higher priority, disabled and enabled again while
    gw2 holds the set: with preempt it takes the set back, without it
    stays backup and gw2 keeps the set until preempt is true again."""
    tgen = _tgen()
    pair = PAIRS["ipv4"]
    k = ka["gw2"]
    try:
        start_pair(tgen, pair, preempt=preempt)
        settle(tgen, pair, "gw2")
        k.stop()
        settle(tgen, pair, "gw1", gw2_runs=False)
        gw1_set(tgen, PRIORITY_PATH, HIGH)
        k.start()
        settle(tgen, pair, "gw1")
        gw1_set(tgen, ADMIN_PATH, "disable")
        settle(tgen, pair, "gw2", gw1_role="initialize")
        gw1_set(tgen, ADMIN_PATH, "enable")
        if preempt:
            settle(tgen, pair, "gw1")
            return
        settle(tgen, pair, "gw2")
        holds(check_one_holder, tgen, pair, "gw2", seconds=5)
        gw1_set(tgen, PREEMPT_PATH, True)
        settle(tgen, pair, "gw1")
    finally:
        k.stop()


def check_two_holders(tgen, pair):
    "Both gateways serve the set: advertised on both, the bridge's entry on both."
    for gw in ("gw1", "gw2"):
        node = tgen.gears[gw]
        r = check_set_state(node, VNI, "advertised", "anycast", "gw")
        if r:
            return r
        r = check_delivery(node, VRRP_MAC4, True)
        if r:
            return r
    return None


def two_holders_record(tgen, pair):
    rec = {
        gw: {
            "set": set_state(tgen.gears[gw], VNI, "anycast", "gw"),
            "devices": {
                d: device(tgen.gears[gw], d)
                for d in (
                    list(pair.devices())
                    if gw == "gw1"
                    else list(pair.case.devs.values())
                )
            },
        }
        for gw in ("gw1", "gw2")
    }
    rec["gw1"]["vrrpd"] = vrrpd_instance(tgen.gears["gw1"], pair.elects).get("status")
    rec["gw2"]["keepalived"] = ka["gw2"].history
    logger.info(
        "%s: two holders: %s", pair, json.dumps(rec, sort_keys=True, default=str)
    )
    return rec


def test_kill_keepalived_leaves_two_holders():
    """keepalived on gw2 as master killed (SIGKILL): no priority 0 on the
    wire, gw1 becomes master after its master down interval. gw2's vmac
    keeps the address and its set still serves: two holders, recorded and
    not healed. keepalived started again takes its vmac back."""
    tgen = _tgen()
    pair = PAIRS["ipv4"]
    k = ka["gw2"]
    try:
        start_pair(tgen, pair)
        settle(tgen, pair, "gw2")
        cap = VrrpCapture(tgen.gears["h1"], "h1-eth0")
        try:
            k.kill()
            expect(check_gw1, tgen, pair, "master", "gw1", count=60)
        finally:
            adverts = cap.stop()
        zero = [a for a in adverts if a["priority"] == 0]
        assert not zero, ("priority 0 after a kill", zero)
        dev = device(tgen.gears["gw2"], "ka4")
        assert dev and dev["up"] and pair.case.v4 in dev_addresses(dev), dev
        expect(check_two_holders, tgen, pair, count=60)
        two_holders_record(tgen, pair)

        k.start()
        settle(tgen, pair, "gw2")
    finally:
        k.stop()


def test_mismatch_both_master():
    """The vrrp set with advertisement-family ipv4 (an IPv4 instance) against
    the scenario on gw2 (an IPv6 instance): neither hears the other, both
    are master and both serve the address. Recorded as two holders."""
    tgen = _tgen()
    pair = PAIRS["mismatch"]
    k = ka["gw2"]
    route_via(tgen, pair.case)
    try:
        start_pair(tgen, pair)
        k.wait_state("ka6", "MASTER", timeout=60)
        expect(check_gw1, tgen, pair, "master", "gw1", count=60)
        holds(check_gw1, tgen, pair, "master", "gw1", seconds=5)
        assert k.state("ka6") == "MASTER"
        expect(check_two_holders, tgen, pair, count=60)
        two_holders_record(tgen, pair)
    finally:
        k.stop()
        route_via(tgen, pair.case, add=False)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
