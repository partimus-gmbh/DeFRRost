#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
bgpd restarts at a leaf that shares an Ethernet segment with its neighbor.

r1 and r2 have the tenants RED and GREEN, each with a host behind r2: the
bridge of the host is routed at r2, r1 reaches it through the L3VNI. Both
have a port of one Ethernet segment, away from the hosts. r2 runs for longer
than its restart time, so it does not say that it restarted itself: r1's
bgpd, a graceful restarter, defers what r2 sends until its End-of-RIB.

r1's bgpd stops, a second address of each host comes up, bgpd starts again. r2
sends its End-of-RIB when r1 knows of both ends of the segment, as a neighbor
with a large table does.
Then both addresses of the host are selected in each tenant and answer r1. The
same without the segment is the control.
"""

import os
import sys

import pytest
from lib.mgmt_edit import edit_ok, SERVICES, SERVICES_TOP, VRF_LIST

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
from gr_complete_lib import (
    add_bridge_vni,
    build_topo,
    DEFAULT_BGP,
    expect,
    Log,
    r1_mode,
    r2_end_of_rib,
    segment,
    segment_shared,
    selected,
    session_up,
    session_without_r_bit,
    Size,
    start,
    start_bgpd,
    told,
    topology,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SIZE = Size(macs=3, nets=0)


class Tenant:
    "A tenant with the bridge domain of its host at r2 and its network at r1."

    def __init__(self, name, l3vni, bridge, number):
        self.name = name
        self.l3vni = l3vni
        self.bridge = bridge
        self.host = "h%d" % number
        self.gateway = "10.2%d.0.1" % number
        self.old = "10.2%d.0.10" % number
        # comes up while bgpd is away, another one in each case
        self.new = {
            case: "10.2%d.0.%d" % (number, 11 + n) for n, case in enumerate(CASES)
        }
        # r1's address in the tenant
        self.r1_net = "10.3%d.7.0/24" % number
        self.r1_addr = "10.3%d.7.1" % number


CASES = ("no-segment", "shared-segment")
TENANTS = (Tenant("RED", 4001, "br200", 0), Tenant("GREEN", 4002, "br300", 1))


def build(tgen):
    "r1 and r2, and a host of each tenant at r2."
    build_topo(tgen)
    for tenant in TENANTS:
        tgen.add_host(tenant.host, tenant.old + "/24", "via " + tenant.gateway)
        switch = tgen.add_switch("s-" + tenant.host)
        switch.add_link(tgen.gears["r2"], nodeif=tenant.host)
        switch.add_link(tgen.gears[tenant.host], nodeif="eth0")


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = topology(request.module.__name__, SIZE, build)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    for router in (r1, r2):
        router.cmd_raises("ip link add GREEN type vrf table 11")
        router.cmd_raises("ip link set GREEN up")
        add_bridge_vni(router, 4002, vrf="GREEN")
    for tenant in TENANTS:
        r2.cmd_raises("ip link set %s master %s" % (tenant.host, tenant.bridge))
        lan = "lan%d" % tenant.l3vni
        r1.cmd_raises("ip link add %s type dummy" % lan)
        r1.cmd_raises("ip link set %s master %s" % (lan, tenant.name))
        r1.cmd_raises("ip addr add %s/24 dev %s" % (tenant.r1_addr, lan))
        r1.cmd_raises("ip link set %s up" % lan)
    yield tgen
    tgen.stop_topology()


def tenant_entry(tenant, router):
    "The vrf entry of tenant at router. r1 announces its network."
    evpn = {"l3vni": tenant.l3vni}
    bgp = {"router-id": "10.0.0.%s" % router.name[1:]}
    if router.name == "r1":
        evpn["ip-prefix-routes"] = {"ipv4": {"advertise": "enable"}}
        networks = {"network": [{"prefix": tenant.r1_net}]}
        bgp["address-family"] = {"ipv4-unicast": networks}
    return {
        "name": tenant.name,
        "type": "tenant",
        "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": evpn}]},
        "frr-bgp:bgp": bgp,
    }


def answers(r1, tenant, address):
    "A check: address of the tenant's host answers r1."

    def check():
        cmd = "ip vrf exec %s ping -c 1 -W 1 -I %s %s" % (
            tenant.name,
            tenant.r1_addr,
            address,
        )
        rc, out, _ = r1.net.cmd_status(cmd, warn=False)
        return None if rc == 0 else "%s: no answer of %s" % (tenant.name, address)

    return check


def speaks(tgen, tenant, address):
    "The host uses address: r2 learns it."
    host = tgen.gears[tenant.host]
    cmd = "ping -c 1 -W 1 -I %s %s" % (address, tenant.gateway)

    def check():
        rc, out, _ = host.net.cmd_status(cmd, warn=False)
        return None if rc == 0 else out

    expect(check, "%s to its gateway" % tenant.host, count=30)


def test_start(tgen):
    "r1 is a restarter and reaches the host of each tenant."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    start(tgen, SIZE)
    for router in (r1, r2):
        entries = [tenant_entry(tenant, router) for tenant in TENANTS]
        for entry in entries:
            path = "/frr-vrf:vrf[name='%s']" % entry["name"]
            edit_ok(router, "merge", path, {VRF_LIST: [entry]})
    domains = [
        {"name": "bd" + tenant.bridge[2:], "vrf": tenant.name} for tenant in TENANTS
    ]
    edit_ok(r2, "merge", SERVICES, {SERVICES_TOP: {"vpls": domains}})
    for tenant in TENANTS:
        r2.cmd_raises("ip link set %s master %s" % (tenant.bridge, tenant.name))
        r2.cmd_raises("ip addr add %s/24 dev %s" % (tenant.gateway, tenant.bridge))
    r1_mode(r1, "instances")
    expect(session_without_r_bit(r1), "the session as a restarter", count=60)
    for tenant in TENANTS:
        speaks(tgen, tenant, tenant.old)
        expect(selected(r1, tenant.old + "/32", tenant.name), "before", count=60)
        expect(answers(r1, tenant, tenant.old), "before", count=60)


@pytest.mark.parametrize("case", CASES)
def test_hosts_after_the_restart(tgen, case):
    "Every tenant has its hosts again, those that came meanwhile too."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    shared = case == "shared-segment"
    r2_end_of_rib(r2, False)
    if shared:
        for router in (r1, r2):
            segment(router, True)
        expect(segment_shared(r1), "before the restart", count=60)
    try:
        r1.net.killRouterDaemons(["bgpd"])
        expect(session_up(tgen, False), "the session stays with bgpd stopped")
        for tenant in TENANTS:
            new = tenant.new[case]
            tgen.gears[tenant.host].cmd_raises("ip addr add %s/24 dev eth0" % new)
            speaks(tgen, tenant, new)
        log = Log(r1, "zebra")
        start_bgpd(r1)
        expect(session_without_r_bit(r1), "r1 is to wait for r2", count=90)
        if shared:
            expect(segment_shared(r1), "after the restart", count=60)
        done = told(log, "default", "complete", "l2vpn")
        assert done() is not None, "the wait is over before"
        r2_end_of_rib(r2, True)
        for tenant in TENANTS:
            for address in (tenant.old, tenant.new[case]):
                check = selected(r1, address + "/32", tenant.name)
                expect(check, "%s after the restart" % tenant.name, count=30)
                expect(answers(r1, tenant, address), "after the restart", count=30)
        expect(done, "zebra hears of the end", count=30)
    finally:
        if shared:
            for router in (r1, r2):
                segment(router, False)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
