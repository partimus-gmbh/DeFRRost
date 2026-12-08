#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

r"""
A read of the L3VPN MIB's route table keeps no destination: once the
route it read is gone, bgpd holds as many BGP nodes and BGP tables as
before the route came.

    r1 --- s1

r1 has the VRF VRF-a, whose BGP redistributes its connected routes and
exports them to VPN, so the L3VPN MIB (RFC 4382) shows them. bgpd runs
with the SNMP module, snmpd as the AgentX master. Without snmpd or
without bgpd's SNMP module in the FRR build the module is skipped.

- A route of VRF-a (the address 10.9.9.9/32 on a dummy interface of the
  VRF) read through the MIB's route table by an exact get, then removed.
"""

import functools
import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.snmptest import SnmpTester, snmp_unavailable
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.snmp]

VRF_ADDR = "10.9.9.9"
VRF_PREFIX = VRF_ADDR + "/32"
MEMTYPES = ("BGP table", "BGP node")


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.add_router("r1"))


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    reason = snmp_unavailable("bgpd")
    if reason:
        pytest.skip(reason)

    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.run("ip link add VRF-a type vrf table 1001")
    r1.run("ip link set VRF-a up")
    r1.run("ip link add vrfa-dummy type dummy")
    r1.run("ip link set vrfa-dummy master VRF-a")
    r1.run("ip link set vrfa-dummy up")

    r1.load_config(TopoRouter.RD_ZEBRA, os.path.join(CWD, "r1/zebra.conf"))
    r1.load_config(
        TopoRouter.RD_BGP, os.path.join(CWD, "r1/bgpd.conf"), "-M snmp --model"
    )
    r1.load_config(
        TopoRouter.RD_SNMP,
        os.path.join(CWD, "r1/snmpd.conf"),
        "-Le -Ivacm_conf,usmConf,iquery -V -DAgentX",
    )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(check, what, count=60):
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def show_json(router, cmd):
    """The JSON object of a show at router; None where the reply is no JSON
    object (no output, "% bgpd unavailable"): no answer is no empty table."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def has_route(router, cmd, prefix):
    """Whether the unicast table that cmd shows at router holds prefix; None
    where bgpd did not answer with the table."""
    out = show_json(router, cmd)
    if out is None or not isinstance(out.get("routes"), dict):
        return None
    return prefix in out["routes"]


def check_route(router, cmd, prefix, present):
    "A check: the table that cmd shows at router holds prefix, or does not."
    got = has_route(router, cmd, prefix)
    if got is None:
        return "{} did not answer `{}`".format(router.name, cmd)
    if got == present:
        return None
    return "{} {} {}".format(router.name, "lacks" if present else "holds", prefix)


def memory_counts(router):
    """How many objects of the memory types "BGP table" and "BGP node"
    router's bgpd holds (show memory bgpd json: {"bgpd": {"bgpd": [...],
    "libfrr": [...]}}); None where bgpd did not answer with both."""
    memory = show_json(router, "show memory bgpd json")
    groups = (memory or {}).get("bgpd")
    memtypes = groups.get("bgpd") if isinstance(groups, dict) else None
    if not isinstance(memtypes, list):
        return None
    counts = {}
    for memtype in memtypes:
        if isinstance(memtype, dict) and memtype.get("name") in MEMTYPES:
            counts[memtype["name"]] = memtype.get("currentAllocations")
    if sorted(counts) != sorted(MEMTYPES) or not all(counts.values()):
        return None
    return counts


def settled_counts(router):
    """memory_counts() once three reads in a row, a second apart, agree:
    what a change made or freed is counted."""
    reads = []

    def check():
        reads.append(memory_counts(router))
        last = reads[-3:]
        if len(last) == 3 and last[0] == last[1] == last[2] and last[0] is not None:
            return None
        return "the counts move: {}".format(last)

    expect(check, "r1's tables and nodes do not settle")
    return reads[-1]


def counts_are(router, want):
    "A check: router's bgpd holds as many BGP tables and BGP nodes as want."

    def check():
        got = memory_counts(router)
        if got is None:
            return "{} did not answer with both counts".format(router.name)
        return None if got == want else "bgpd holds {}, not {}".format(got, want)

    return check


def snmp_rte_oid(column, vrf, dest, plen):
    """The OID of column of the L3VPN MIB's route table for the route
    vrf, dest/plen with policy 0 and no next hop (a connected route)."""
    vrf_oid = ".".join(str(ord(char)) for char in vrf)
    return "{}.{}.1.{}.{}.0.0.0".format(column, vrf_oid, dest, plen)


def test_mib_route_read_keeps_no_destination():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    show = "show bgp vrf VRF-a ipv4 unicast json"
    snmp = SnmpTester(r1, "localhost", "public", "2c")
    oid = snmp_rte_oid("mplsL3VpnVrfRteInetCidrPfxLen", "VRF-a", VRF_ADDR, 32)

    expect(functools.partial(check_route, r1, show, VRF_PREFIX, False), "VRF-a")
    before = settled_counts(r1)

    r1.run("ip addr add {} dev vrfa-dummy".format(VRF_PREFIX))
    expect(functools.partial(check_route, r1, show, VRF_PREFIX, True), "no route")

    def read():
        got = snmp.get(oid)
        return None if got == "32" else "{} reads {}".format(oid, got)

    expect(read, "the MIB does not show the route")
    for _ in range(4):
        assert read() is None, "a second read of the route failed"

    r1.run("ip addr del {} dev vrfa-dummy".format(VRF_PREFIX))
    expect(functools.partial(check_route, r1, show, VRF_PREFIX, False), "route stays")
    expect(counts_are(r1, before), "the tables and nodes after the route went")


def test_memory_leaks():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
