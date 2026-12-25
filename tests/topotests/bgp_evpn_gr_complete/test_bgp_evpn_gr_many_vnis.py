#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A graceful restart of a router with many bridge domains.

After its restart bgpd learns the VNIs from zebra, and puts the EVPN routes that
it has already into some of the VNIs at a time. zebra hears that L2VPN EVPN is
complete behind the last of them, or it takes the hosts of the others out of the
kernel.
"""

import os
import sys

import pytest
from lib.mgmt_edit import edits_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    LO,
    RELAY,
    Heard,
    Log,
    Relay,
    Size,
    Watch,
    VNIS,
    backends,
    batch,
    expect,
    fdb_macs,
    gaps_told,
    host_lines,
    mac_of,
    r1_holds,
    r1_mode,
    r2_end_of_rib,
    received,
    session_up,
    session_without_r_bit,
    start,
    start_bgpd,
    topology,
    zapi_commands,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SIZE = Size(macs=1000, nets=10)
# the VNIs beside those of every test here, r2 has HOSTS hosts in each
MANY = range(1001, 1201)
HOSTS = range(2)
SERVICES = "/frr-services:services"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE)
    for name in LO:
        router = tgen.gears[name]
        lines = []
        for vni in MANY:
            lines += [
                "link add br%d type bridge" % vni,
                "link set br%d up" % vni,
                "link add vxlan%d type vxlan id %d dstport 4789 local %s nolearning"
                % (vni, vni, LO[name]),
                "link set vxlan%d master br%d addrgenmode none" % (vni, vni),
                "link set vxlan%d up" % vni,
            ]
            if name == "r2":
                lines += [
                    "link add hosts%d type dummy" % vni,
                    "link set hosts%d master br%d" % (vni, vni),
                    "link set hosts%d up" % vni,
                ]
        batch(router, "ip", lines)
    r2 = tgen.gears["r2"]
    batch(r2, "bridge", sum((host_lines("add", vni, HOSTS) for vni in MANY), []))
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def relay(tgen):
    "The relay at r1, with bgpd's connection to zebra through it from its restart on."
    r1 = tgen.gears["r1"]
    relay = Relay(r1)
    options = r1.net.daemons_options
    options["bgpd"] = "%s -z %s" % (options.get("bgpd", ""), RELAY)
    yield relay
    relay.close()


def many_hosts(r1):
    "A check: r1's kernel has r2's hosts of MANY."

    def check():
        want = {mac_of(vni, host) for vni in MANY for host in HOSTS}
        got = {mac for vni in MANY for mac in fdb_macs(r1, "vxlan%d" % vni)}
        return None if want <= got else "%d hosts missing" % len(want - got)

    return check


def test_start(tgen, relay):
    "r1's kernel has r2's hosts in every VNI, r1 is a restarter."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    start(tgen, SIZE)
    vpls = [
        {"name": "bd%d" % vni, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}
        for vni in MANY
    ]
    # a line of vtysh has room for some of them
    edits = [
        ("merge", SERVICES, {"frr-services:services": {"vpls": vpls[at : at + 25]}})
        for at in range(0, len(vpls), 25)
    ]
    for router in (r1, r2):
        edits_ok(router, edits)
    r1_mode(r1, "instances")
    expect(session_without_r_bit(r1), "the session as a restarter", count=60)
    expect(many_hosts(r1), "r2's hosts", count=120, wait=3)
    r1.net.killRouterDaemons(["bgpd"])
    start_bgpd(r1)
    expect(backends(r1), "bgpd is no backend", count=90)
    expect(session_up(tgen), "no session", count=90)
    expect(many_hosts(r1), "r2's hosts after a restart", count=120, wait=3)
    expect(r1_holds(r1, SIZE, gone=True), "r2's rows after a restart", count=60)


def test_complete_behind_the_last_vni(tgen, relay):
    """r2's routes and its End-of-RIB are there before zebra's replay, which brings
    all VNIs in one piece. zebra hears the end behind the hosts of the last one,
    and no host leaves the kernel."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r2_end_of_rib(r2, False)
    with Watch(tgen) as watch:
        r1.net.killRouterDaemons(["bgpd"])
        expect(session_up(tgen, False), "the session stays with bgpd stopped")
        log, heard = Log(r1, "bgpd"), Heard(r1)
        replay = zapi_commands("ZEBRA_VNI_ADD", "ZEBRA_EVPN_REPLAY_DONE")
        relay.do(" ".join(["hold"] + [str(number) for number in replay]))
        try:
            start_bgpd(r1)
            expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
            # an IMET route in each VNI, and RED's networks
            evpn = len(VNIS) * SIZE.macs + len(MANY) * len(HOSTS)
            expect(received(r1, evpn, SIZE.nets), "r2's routes at r1", count=60)
            r2_end_of_rib(r2, True)
            end = "rcvd End-of-RIB for L2VPN EVPN from 192.168.1.2"
            expect(log.has(end), "r2's End-of-RIB", count=30)
        finally:
            relay.do("pass")
        expect(heard.ended("default", "ipv4", "l2vpn"), "the wait", count=120)
        expect(many_hosts(r1), "at the end of the restart", count=60)
    rows = [("mac", vni, mac_of(vni, host)) for vni in MANY for host in HOSTS]
    rows += [
        ("mac", vni, mac_of(vni, host)) for vni in VNIS for host in range(SIZE.macs)
    ]
    heard.end_is_behind("default", "l2vpn", rows)
    hosts = {"vxlan%d %s" % row[1:] for row in rows}
    gaps = {row: gap for row, gap in watch.gaps().items() if row in hosts}
    assert not gaps, gaps_told(gaps, "bridge" in watch.lost)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
