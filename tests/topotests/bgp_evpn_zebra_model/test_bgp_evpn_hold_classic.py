#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The outer hold of a transaction with a classic bgpd: each
EVPN command is one transaction (a vtysh file is as many transactions as
it has commands), its publications go
out at the end of the command from the sources it leaves. Seen per command
at r2.

r1 runs a classic bgpd with advertise-all-vni: L2VNI 100 (br100 in VRF
RED) with rd 65000:100, L3VNI 4001 of RED, RED's network 10.99.1.0/24 as a
type-5 route, the route-map RM-ALL that permits everything. r2 is a
classic VTEP without VNIs, the observer.

Transaction counts (one withdrawal and one announcement for a router-id
and RD change of one commit, a marked observer stream at r2) need a model
commit with EVPN objects; the unit program
tests/bgpd/test_bgp_commit_hold.c holds them.

The tests run in order and each starts from the state the one before left.
"""

import os
import sys

import pytest
from lib import topotest
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from evpn_mode_lib import add_vni, expect

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic EVPN bgpd"),
]

RT3 = "[3]:[0]:[32]:[10.0.0.1]"
RT5 = "[5]:[0]:[24]:[10.99.1.0]"
AGGREGATE = "[5]:[0]:[16]:[10.99.0.0]"
DEFAULT = "[5]:[0]:[0]:[0.0.0.0]"
EVPN = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
VNI = EVPN + "vni 100\n"
RED = "configure terminal\nrouter bgp 65000 vrf RED\n"
RED_IPV4 = RED + "address-family ipv4 unicast\n"
RED_EVPN = RED + "address-family l2vpn evpn\n"


def build_topo(tgen):
    "r1 and r2 on s1."
    switch = tgen.add_switch("s1")
    for name in ("r1", "r2"):
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen(build_topo, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add RED type vrf table 10")
    r1.cmd_raises("ip link set RED up")
    add_vni(r1, 100, "RED")
    r1.cmd_raises("ip addr add 10.10.100.1/24 dev br100")
    add_vni(r1, 4001, "RED")
    r1.cmd_raises("ip link add dum1 type dummy")
    r1.cmd_raises("ip link set dum1 master RED")
    r1.cmd_raises("ip addr add 10.99.1.1/24 dev dum1")
    r1.cmd_raises("ip link set dum1 up")
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "hold_classic/%s/frr.conf" % name))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# what the routers show
#


def rds_of(tgen, prefix):
    "The RDs under which r2's global EVPN table has prefix (r2 has no VNI)."
    out = tgen.gears["r2"].vtysh_cmd("show bgp l2vpn evpn route json", isjson=True)
    return sorted(
        rd
        for rd, entry in out.items()
        if isinstance(entry, dict)
        and isinstance(entry.get(prefix), dict)
        and "paths" in entry[prefix]
    )


def check_at(tgen, prefix, rds):
    "r2 has prefix under exactly the RDs rds."
    got = rds_of(tgen, prefix)
    return (
        None if got == sorted(rds) else "%s at r2 under %s, not %s" % (prefix, got, rds)
    )


def check_present(tgen, prefix):
    "r2 has prefix under some RD."
    return None if rds_of(tgen, prefix) else "%s not at r2" % prefix


def check_absent(tgen, prefix):
    "r2 has prefix under no RD."
    got = rds_of(tgen, prefix)
    return None if not got else "%s at r2 under %s" % (prefix, got)


def config(tgen, text):
    "text given to r1's vtysh: what it printed."
    return tgen.gears["r1"].vtysh_cmd(text)


def marker(tgen):
    """A route r1 announces after the command under test, seen at r2: what
    the command made r1 send went out before it. RED's default route, which
    needs no advertise of a family; taken back after."""
    config(tgen, RED_EVPN + "default-originate ipv4\n")
    expect(check_present, tgen, DEFAULT)
    config(tgen, RED_EVPN + "no default-originate ipv4\n")
    expect(check_absent, tgen, DEFAULT)


#
# the tests
#


def test_start(tgen):
    "r2 has r1's RT-3 of VNI 100 under 65000:100 and RED's type-5 route."
    expect(check_at, tgen, RT3, ["65000:100"])
    expect(check_present, tgen, RT5)


def test_advertise_off_and_on(tgen):
    """no advertise ipv4 unicast withdraws RED's type-5 route at once;
    advertise ipv4 unicast, its walk held, publishes it at the end of the
    command."""
    config(tgen, RED_EVPN + "no advertise ipv4 unicast\n")
    expect(check_absent, tgen, RT5)
    config(tgen, RED_EVPN + "advertise ipv4 unicast\n")
    expect(check_present, tgen, RT5)


def test_default_originate(tgen):
    """default-originate ipv4: the default route, a type-5 route without a
    source path, is published at the end of the command; its removal
    withdraws it."""
    config(tgen, RED_EVPN + "default-originate ipv4\n")
    expect(check_present, tgen, DEFAULT)
    config(tgen, RED_EVPN + "no default-originate ipv4\n")
    expect(check_absent, tgen, DEFAULT)


def test_aggregate_with_advertise_off(tgen):
    """Per command: the aggregate suppresses RED's network at r2; with
    advertise off neither is at r2, and the network unsuppressed by the
    aggregate's removal stays away; advertise on brings the network back
    without the aggregate."""
    config(tgen, RED_IPV4 + "aggregate-address 10.99.0.0/16 summary-only\n")
    expect(check_present, tgen, AGGREGATE)
    expect(check_absent, tgen, RT5)

    config(tgen, RED_EVPN + "no advertise ipv4 unicast\n")
    expect(check_absent, tgen, AGGREGATE)
    config(tgen, RED_IPV4 + "no aggregate-address 10.99.0.0/16 summary-only\n")
    marker(tgen)
    assert check_absent(tgen, RT5) is None, check_absent(tgen, RT5)
    assert check_absent(tgen, AGGREGATE) is None, check_absent(tgen, AGGREGATE)

    config(tgen, RED_EVPN + "advertise ipv4 unicast\n")
    expect(check_present, tgen, RT5)
    expect(check_absent, tgen, AGGREGATE)


def test_route_map_that_permits_keeps_the_route(tgen):
    """advertise ipv4 unicast route-map RM-ALL: the command withdraws every
    type-5 route at once and advertises again what the map permits. A route
    withdrawn and advertised again with the same attributes in one command
    is restored, not left marked for deletion: r2 keeps RED's route after
    the command (checked after a marker that r1 announced later)."""
    config(tgen, RED_EVPN + "advertise ipv4 unicast route-map RM-ALL\n")
    marker(tgen)
    result = check_present(tgen, RT5)
    assert result is None, result


def test_vni_rd_per_command(tgen):
    """rd of VNI 100 changed: the RT-3 under the old RD withdrawn at once,
    under the new RD published at the end of the command; and back."""
    config(tgen, VNI + "rd 65000:101\n")
    expect(check_at, tgen, RT3, ["65000:101"])
    config(tgen, VNI + "rd 65000:100\n")
    expect(check_at, tgen, RT3, ["65000:100"])


def test_flooding_per_command(tgen):
    """flooding disable withdraws the RT-3 at once; no flooding disable
    originates it at the end of the command (the RT-3 of the hold's
    release)."""
    config(tgen, EVPN + "flooding disable\n")
    expect(check_at, tgen, RT3, [])
    config(tgen, EVPN + "no flooding disable\n")
    expect(check_at, tgen, RT3, ["65000:100"])


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
