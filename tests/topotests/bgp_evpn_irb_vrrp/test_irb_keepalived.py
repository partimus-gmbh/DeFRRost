#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
keepalived in place of vrrpd: both gateways run keepalived on the SVI
vlan100 (gw1 at priority 200, gw2 at 100, VRID 2), the set gw is
redundancy-mode external-vrrp with the MACs of the VRID (auto-mac-id 2).
zebra serves the set on the node whose keepalived device has the MAC and
the addresses; no vrrpd runs.

The cases (keepalived_common.CASES): an IPv4 instance, an IPv6 instance,
both families (one sync group, so that they move together), the IPv4
address over the IPv6 instance in form V (use_vmac on the instance and on
the address) with use_vmac, and without use_vmac an IPv4 instance and the
scenario in form P, as keepalived users write it.

With use_vmac each case runs through a failover each way by a SIGTERM stop
of the holder's keepalived and by a priority change, and a stopped
keepalived started again, once preempting and once coming back as
backup. After each: the holder advertises the set's addresses and MACs,
the standby nothing; the standby has zebra's drop filter on its SVI and
the holder's route for each MAC, and keepalived on it still receives the
holder's advertisements on its vmac (its counters and a capture there);
hosts behind both gateways and behind leaf3 resolve the set's addresses to
the set's MACs and their requests to h4 are routed by the holder only. A
stopped keepalived removed its vmacs: that node has no device with the
set's MACs and no filter and installs the holder's routes. keepalived's
vmacs stay as keepalived made them: macvlans in mode private, never
protodown.

Without use_vmac no device of either node has the set's MAC: the set never
serves (no-device on both, nothing advertised, no filter). VRRP still
elects, the address moves between the SVIs and hosts resolve it to the
master's own MAC.

On the wire (a capture behind gw1) each case shows what keepalived sends:
the scenario sends IPv6 VRRP version 3 from the SVI's link-local with an
address count of 0 and no IPv4 VRRP.

A SIGKILL of the holder's keepalived leaves its vmac up with the address
and sends no priority 0: the other node takes over and both nodes serve
the set. Recorded as two holders, not healed.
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
    GATEWAYS,
    HOSTS,
    ROUTED_HOST,
    ROUTED_VNI,
    VNI,
    access_port,
    add_svi,
    addr,
    check_delivery,
    check_set_state,
    check_vteps,
    expect,
    holds,
    local_fdb,
    node_dataplane,
    routed_devices,
    set_state,
    start,
    unique_ip,
    unique_ip6,
    unique_mac,
)
from keepalived_common import (
    CASES,
    VRID,
    VRRP_MAC4,
    VRRP_MAC6,
    VrrpCapture,
    check_hosts,
    check_never_serves,
    check_received,
    check_routed_by,
    check_serving,
    check_stopped,
    configure_set,
    dev_addresses,
    forget_neighbors,
    host_setup,
    link_local_of,
    route_via,
    wire,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

PRIO = {"gw1": 200, "gw2": 100}
LOW = 50
OTHER = {"gw1": "gw2", "gw2": "gw1"}

VMAC_CASES = [c for c in CASES.values() if c.vmac]
PLAIN_CASES = [c for c in CASES.values() if not c.vmac]

speakers = {}


def svi_devices(node, vni=VNI):
    "The SVI with the node's unique MAC and addresses; keepalived adds the rest."
    name = node.name
    svi = add_svi(node, vni, unique_mac(name, vni))
    addr(node, svi, unique_ip(name, vni) + "/24")
    addr(node, svi, unique_ip6(name, vni) + "/64")
    local_fdb(node, unique_mac(name, vni), vni)


def dataplane(node):
    node_dataplane(node)
    if node.name == "leaf3":
        access_port(node, "leaf3-eth2", ROUTED_VNI)
    elif node.name in GATEWAYS:
        svi_devices(node)
        routed_devices(node)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = start(mod, dataplane, hosts=dict(HOSTS, **ROUTED_HOST))
    host_setup(tgen)
    for gw in GATEWAYS:
        speakers[gw] = Keepalived(tgen.gears[gw])


def teardown_module(_mod):
    stop_all(*speakers.values())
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
# the steps of a case
#


def start_speakers(tgen, case, preempt=True):
    "The set on both gateways, keepalived on both at their priorities."
    for gw in GATEWAYS:
        configure_set(tgen.gears[gw], [case.anycast()])
    for gw in GATEWAYS:
        insts, groups = case.keepalived(PRIO[gw], preempt=preempt)
        speakers[gw].start(insts, groups)


def wait_roles(case, master, backup=True):
    "master's instances MASTER, the other's BACKUP (backup) or not running."
    for name in case.instances:
        speakers[master].wait_state(name, "MASTER")
        if backup:
            speakers[OTHER[master]].wait_state(name, "BACKUP")


def check_hears(tgen, case, standby, holder):
    """keepalived on the standby receives the holder's advertisements:
    its counters rise and it stays BACKUP, and a capture on the vmac of
    each of its instances shows the holder's advertisements there."""
    k = speakers[standby]
    node = tgen.gears[standby]
    before = k.stats()
    caps = []
    for name in case.instances:
        vmac = k.vmac_name(name)
        assert vmac, "%s %s: no vmac" % (standby, name)
        caps.append((vmac, VrrpCapture(node, vmac)))
    try:
        expect(check_received, k, before, count=3)
        # the captures start late: the holder sends 3 more while they run
        h = speakers[holder]
        sent = h.stats()
        h.wait(
            lambda: all(
                h.stats()[n]["Sent Advertisements"]
                >= sent[n]["Sent Advertisements"] + 3
                for n in case.instances
            ),
            30,
            "3 advertisements",
        )
    finally:
        seen = {vmac: cap.stop() for vmac, cap in caps}
    for vmac, adverts in seen.items():
        logger.info("%s: VRRP on %s: %s", standby, vmac, adverts)
        mine = [
            a
            for a in adverts
            if a["priority"] == speakers[holder].instances[0].priority
        ]
        assert mine, "%s %s: no advertisement of %s seen: %s" % (
            standby,
            vmac,
            holder,
            adverts,
        )


def settle(tgen, case, holder, other_runs=True):
    """holder holds the set, the other gateway stands by (other_runs) or
    its keepalived is stopped: zebra, keepalived's devices, the routes, the
    hosts and the forwarding follow."""
    other = OTHER[holder]
    wait_roles(case, holder, other_runs)
    if case.vmac:
        expect(
            check_serving,
            tgen,
            case,
            holder,
            [other] if other_runs else [],
            count=60,
        )
        if not other_runs:
            expect(check_stopped, tgen.gears[other], case, holder, count=60)
    else:
        expect(check_never_serves, tgen, case, holder, count=60)
    forget_neighbors(tgen)
    expect(check_hosts, tgen, case, holder)
    expect(check_routed_by, tgen, case, holder)
    if case.vmac and other_runs:
        check_hears(tgen, case, other, holder)


def check_wire(tgen, case, holder):
    """What h1 sees of the holder's advertisements: only the holder sends,
    version 3 for the VRID, from the SVI's IPv4 address or its
    link-local, with the source MAC of keepalived's device (the vmac of the
    instance, else the SVI's), listing the instance's virtual addresses,
    the link-local first. The scenario: IPv6 only, a count of 0."""
    node = tgen.gears[holder]
    # the capture starts while the speaker already sends: 5 for 3 seen
    adverts = wire(tgen, speakers[holder], count=5)
    logger.info("%s: VRRP seen by h1: %s", case, adverts)
    lls = link_local_of(node)
    for name, kw in case.instances.items():
        fam = "ipv6" if kw.get("native_ipv6") or name == "ka6" else "ipv4"
        mine = [a for a in adverts if a["family"] == fam]
        assert len(mine) >= 3, "%s: %s advertisements: %s" % (case, fam, adverts)
        for a in mine:
            assert a["vrid"] == VRID and a["version"] == 3, a
            assert a["priority"] == PRIO[holder], a
            if fam == "ipv4":
                assert a["src"] == unique_ip(holder, VNI), a
            else:
                assert a["src"] in lls, (a, lls)
            if kw.get("use_vmac"):
                want_mac = VRRP_MAC4 if fam == "ipv4" else VRRP_MAC6
            else:
                want_mac = unique_mac(holder, VNI)
            assert a["mac"] == want_mac, (a, want_mac)
            want = [v.split("/")[0] for v in kw.get("vips", [])]
            assert a["addrs"] == want, (a, want)
    if case.scenario:
        assert not [a for a in adverts if a["family"] == "ipv4"], (
            "IPv4 VRRP from the IPv6 instance",
            adverts,
        )


def run_failovers(tgen, case):
    """The case through a failover each way by a SIGTERM stop and by a
    priority change, and keepalived started again, preempting and as
    backup."""
    gw1, gw2 = speakers["gw1"], speakers["gw2"]
    route_via(tgen, case)
    try:
        start_speakers(tgen, case)
        settle(tgen, case, "gw1")
        check_wire(tgen, case, "gw1")

        # SIGTERM stop of the holder gw1, then started again it preempts
        gw1.stop()
        settle(tgen, case, "gw2", other_runs=False)
        gw1.start()
        settle(tgen, case, "gw1")

        # the holder's priority below the standby's
        gw1.set_priority(None, LOW)
        settle(tgen, case, "gw2")

        # SIGTERM stop of the holder gw2, then started again it preempts
        gw2.stop()
        settle(tgen, case, "gw1", other_runs=False)
        gw2.start()
        settle(tgen, case, "gw2")

        # gw1's priority above gw2's again
        gw1.set_priority(None, PRIO["gw1"])
        settle(tgen, case, "gw1")

        # gw2 stopped and started again below gw1: it comes back as backup
        gw2.restart()
        settle(tgen, case, "gw1")
    finally:
        stop_all(gw1, gw2)
        route_via(tgen, case, add=False)
        for gw in GATEWAYS:
            for name in case.instances:
                logger.info(
                    "%s %s %s: %s", case, gw, name, speakers[gw].history.get(name)
                )


@pytest.mark.parametrize("case", VMAC_CASES, ids=[c.id for c in VMAC_CASES])
def test_external_vrrp_with_vmac(case):
    """keepalived's vmac carries the set's MAC: one holder through every
    failover, the standby drops what it would route and keepalived on it
    still hears the holder."""
    tgen = _tgen()
    run_failovers(tgen, case)


@pytest.mark.parametrize("case", PLAIN_CASES, ids=[c.id for c in PLAIN_CASES])
def test_external_vrrp_without_vmac(case):
    """No device has the set's MAC: the set never serves, the address moves
    between the SVIs through every failover, hosts resolve it to the
    master's own MAC."""
    tgen = _tgen()
    run_failovers(tgen, case)


@pytest.mark.parametrize("preempt", [True, False])
def test_started_again(preempt):
    """gw1 at the higher priority is stopped and started again while gw2
    holds the set: with preempt it takes the set back, with nopreempt it
    stays backup and gw2 keeps the set."""
    tgen = _tgen()
    case = CASES["ipv4"]
    gw1, gw2 = speakers["gw1"], speakers["gw2"]
    try:
        start_speakers(tgen, case, preempt=preempt)
        settle(tgen, case, "gw1")
        gw1.stop()
        settle(tgen, case, "gw2", other_runs=False)
        gw1.start()
        if preempt:
            settle(tgen, case, "gw1")
        else:
            gw1.wait_state("ka4", "BACKUP")
            holds(check_serving, tgen, case, "gw2", ["gw1"], seconds=5)
            settle(tgen, case, "gw2")
    finally:
        stop_all(gw1, gw2)


def check_two_holders(tgen, case):
    """Both gateways serve the set: advertised, the bridge's own entry, no
    filter, each keepalived device with the address."""
    for gw in GATEWAYS:
        node = tgen.gears[gw]
        r = check_set_state(node, VNI, "advertised", "anycast", "gw")
        if r:
            return r
        r = check_delivery(node, VRRP_MAC4, True)
        if r:
            return r
        dev = device(node, "ka4")
        if not dev or case.v4 not in dev_addresses(dev) or not dev["up"]:
            return "%s: ka4 is %s, expected up with %s" % (gw, dev, case.v4)
    return None


def test_kill_leaves_two_holders():
    """The holder gw1's keepalived killed (SIGKILL): no priority 0 reaches
    gw2, which becomes master after its master down interval. gw1's vmac
    stays up with the address, so both gateways serve the set: two
    holders, recorded and not healed. keepalived started again on gw1
    takes its vmac back and the set has one holder again."""
    tgen = _tgen()
    case = CASES["ipv4"]
    gw1, gw2 = speakers["gw1"], speakers["gw2"]
    try:
        start_speakers(tgen, case)
        settle(tgen, case, "gw1")
        before = gw2.stats()["ka4"]
        gw1.kill()
        gw2.wait_state("ka4", "MASTER")
        after = gw2.stats()["ka4"]
        assert after["Received Priority Zero"] == before["Received Priority Zero"], (
            before,
            after,
        )
        expect(check_two_holders, tgen, case, count=60)
        rec = {
            gw: {
                "set": set_state(tgen.gears[gw], VNI, "anycast", "gw"),
                "ka4": device(tgen.gears[gw], "ka4"),
                "keepalived": speakers[gw].history.get("ka4", [])[-1:],
            }
            for gw in GATEWAYS
        }
        logger.info("two holders after the kill: %s", json.dumps(rec, sort_keys=True))

        gw1.start()
        settle(tgen, case, "gw1")
    finally:
        stop_all(gw1, gw2)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
