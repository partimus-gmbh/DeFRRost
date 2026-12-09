#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The classic faults of the EVPN policy commands, each seen
per command (a vtysh file is not one transaction): at r2 where the routes show
it, at r1 where they cannot.

r1 runs a classic bgpd with advertise-all-vni: L2VNI 100 (br100 in VRF
RED, 10.10.100.1/24) with rd 65000:100 and export RT 65000:100, L3VNI 4001
of RED, and RED's network 10.99.1.0/24 as a type-5 route. r2 is a classic
VTEP without VNIs, the observer: its global EVPN table holds what r1
announces.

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
from evpn_mode_lib import add_vni, check_evpn_on, expect

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(reason="its subject is a classic bgpd: a classic EVPN bgpd"),
]

RT3 = "[3]:[0]:[32]:[10.0.0.1]"
RT5 = "[5]:[0]:[24]:[10.99.1.0]"
SUBNET = "[5]:[0]:[24]:[10.10.100.0]"
MISMATCH = "% Value does not match with config"
BGP = "configure terminal\nrouter bgp 65000\n"
EVPN = BGP + "address-family l2vpn evpn\n"
VNI = EVPN + "vni 100\n"
RED_EVPN = "configure terminal\nrouter bgp 65000 vrf RED\naddress-family l2vpn evpn\n"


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
        router.load_frr_config(os.path.join(CWD, "policy_classic/%s/frr.conf" % name))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# what the routers show
#


def r2_table(tgen):
    """r2's global EVPN table: {rd: {prefix: [the extended communities of
    each path]}}. r2 has no VNI, every route is r1's."""
    out = tgen.gears["r2"].vtysh_json("show bgp l2vpn evpn route json")
    if out is None or "numPrefix" not in out:
        return None
    table = {}
    for rd, entry in out.items():
        if not isinstance(entry, dict):
            continue
        prefixes = {}
        for prefix, route in entry.items():
            if not isinstance(route, dict) or "paths" not in route:
                continue
            ecoms = []
            for path in route["paths"]:
                path = path[0] if isinstance(path, list) else path
                ecoms.append(path.get("extendedCommunity", {}).get("string", ""))
            prefixes[prefix] = ecoms
        table[rd] = prefixes
    return table


def rds_of(tgen, prefix):
    "The RDs under which r2 has prefix, None where r2 printed no EVPN table."
    table = r2_table(tgen)
    if table is None:
        return None
    return sorted(rd for rd, prefixes in table.items() if prefix in prefixes)


def check_at(tgen, prefix, rds):
    "r2 has prefix under exactly the RDs rds."
    got = rds_of(tgen, prefix)
    if got is None:
        return "r2 printed no EVPN table"
    return (
        None if got == sorted(rds) else "%s at r2 under %s, not %s" % (prefix, got, rds)
    )


def check_present(tgen, prefix):
    "r2 has prefix under some RD."
    return None if rds_of(tgen, prefix) else "%s not at r2" % prefix


def check_rts(tgen, prefix, rd, rts):
    """r2's route prefix under rd carries exactly the route targets of rts,
    on each of its paths (whole RT:ASN:NN words, no more, no fewer)."""
    table = r2_table(tgen)
    if table is None:
        return "r2 printed no EVPN table"
    ecoms = table.get(rd, {}).get(prefix)
    if not ecoms:
        return "%s not at r2 under %s" % (prefix, rd)
    want = sorted(rts)
    for ecom in ecoms:
        got = sorted(word[3:] for word in ecom.split() if word.startswith("RT:"))
        if got != want:
            return "%s under %s: the route targets %s, not %s" % (
                prefix,
                rd,
                got,
                want,
            )
    return None


def r1_vni(tgen, vni):
    "What r1's bgpd shows of VNI vni ({} without it)."
    return tgen.gears["r1"].vtysh_cmd(
        "show bgp l2vpn evpn vni %d json" % vni, isjson=True
    )


def check_r1_vni(tgen, vni, **fields):
    "r1's bgpd shows VNI vni with fields."
    return topotest.json_cmp(r1_vni(tgen, vni), fields)


def config(tgen, text):
    "text given to r1's vtysh: what it printed."
    return tgen.gears["r1"].vtysh_cmd(text)


def running(tgen):
    return tgen.gears["r1"].vtysh_cmd("show running-config bgpd")


#
# the tests
#


def test_start(tgen):
    "r2 has r1's RT-3 of VNI 100 under 65000:100 and RED's type-5 route."
    expect(check_at, tgen, RT3, ["65000:100"])
    expect(check_present, tgen, RT5)


def test_rt_list_one_change(tgen):
    """B-g: an RT list with one entry twice: the twice-named one is refused
    with its text, the others are applied, r2 sees them on the RT-3."""
    out = config(tgen, VNI + "route-target export 65000:11 65000:11 65000:12\n")
    assert "RT specified already configured for this VNI: 65000:11" in out, out
    expect(check_rts, tgen, RT3, "65000:100", ["65000:100", "65000:11", "65000:12"])
    config(tgen, VNI + "no route-target export 65000:11 65000:12\n")
    expect(check_rts, tgen, RT3, "65000:100", ["65000:100"])


def test_rd_equal_to_auto_is_configured(tgen):
    """B-a: rd equal to the auto RD in place is stored as configured, so a
    router-id change does not move it: r2 keeps the RT-3 under it."""
    config(tgen, VNI + "no rd\n")
    expect(
        lambda: None if r1_vni(tgen, 100).get("rd") not in (None, "65000:100") else "rd"
    )
    auto_rd = r1_vni(tgen, 100)["rd"]
    expect(check_at, tgen, RT3, [auto_rd])

    config(tgen, VNI + "rd %s\n" % auto_rd)
    assert "rd %s" % auto_rd in running(tgen), running(tgen)

    config(tgen, BGP + "bgp router-id 10.0.0.11\n")
    expect(check_r1_vni, tgen, 100, rd=auto_rd)
    expect(check_at, tgen, RT3, [auto_rd])

    config(tgen, BGP + "bgp router-id 10.0.0.1\n")
    config(tgen, VNI + "rd 65000:100\n")
    expect(check_at, tgen, RT3, ["65000:100"])


def test_no_vni_withdraws_subnet(tgen):
    """`no vni` on a live VNI takes every setting back, the subnet
    advertisement too: r2 loses the subnet route, the VNI stays live as a
    learnt one and its RT-3 moves to the auto RD."""
    config(tgen, VNI + "advertise-subnet\n")
    expect(check_present, tgen, SUBNET)

    config(tgen, EVPN + "no vni 100\n")
    expect(lambda: None if rds_of(tgen, SUBNET) == [] else "subnet at r2")
    auto_rd = r1_vni(tgen, 100).get("rd")
    assert auto_rd and auto_rd != "65000:100", r1_vni(tgen, 100)
    expect(check_at, tgen, RT3, [auto_rd])

    config(tgen, VNI + "rd 65000:100\nroute-target export 65000:100\n")
    expect(check_at, tgen, RT3, ["65000:100"])


def test_no_flooding_of_another_mode(tgen):
    """B-d: no flooding head-end-replication while disable is set changes
    nothing and says so: r1 keeps disable, r2 stays without the RT-3."""
    config(tgen, EVPN + "flooding disable\n")
    expect(check_at, tgen, RT3, [])

    out = config(tgen, EVPN + "no flooding head-end-replication\n")
    assert MISMATCH in out, out
    assert "flooding disable" in running(tgen), running(tgen)
    expect(check_at, tgen, RT3, [])

    config(tgen, EVPN + "no flooding disable\n")
    expect(check_at, tgen, RT3, ["65000:100"])


def test_no_advertise_all_vni_in_another_instance(tgen):
    """B-e: no advertise-all-vni in RED, where it is off, leaves EVPN on:
    zebra keeps advertise-all-vni, r2 keeps r1's routes."""
    config(tgen, RED_EVPN + "no advertise-all-vni\n")
    expect(check_evpn_on, tgen.gears["r1"], advertiseAllVni=True)
    expect(check_at, tgen, RT3, ["65000:100"])
    expect(check_present, tgen, RT5)


def test_pip_mac_alone(tgen):
    """The primary MAC changed with the same IP is applied, and the IP
    changed with the same MAC (r1's L3VNI view; the routes carry them only
    with an anycast router MAC, which this fixture does not have)."""
    config(tgen, RED_EVPN + "advertise-pip ip 10.0.0.1 mac 00:00:5e:00:01:01\n")
    expect(check_r1_vni, tgen, 4001, advertisePip="Enabled", sysMac="00:00:5e:00:01:01")
    config(tgen, RED_EVPN + "advertise-pip ip 10.0.0.1 mac 00:00:5e:00:01:02\n")
    expect(check_r1_vni, tgen, 4001, sysMac="00:00:5e:00:01:02")
    config(tgen, RED_EVPN + "advertise-pip ip 10.0.0.3 mac 00:00:5e:00:01:02\n")
    expect(check_r1_vni, tgen, 4001, sysIP="10.0.0.3", sysMac="00:00:5e:00:01:02")
    config(tgen, RED_EVPN + "no advertise-pip\n")
    expect(check_r1_vni, tgen, 4001, advertisePip="Disabled")


def test_late_l3vni_delete(tgen):
    """RED moves from L3VNI 4001 to 4002; a delete of 4001 that comes
    after 4002 is bound changes nothing: r1 keeps 4002 live, r2 keeps
    RED's type-5 route."""
    r1 = tgen.gears["r1"]
    config(tgen, "configure terminal\nvrf RED\nvni 4002\nexit-vrf\n")
    add_vni(r1, 4002, "RED")
    expect(check_r1_vni, tgen, 4002, type="L3", inKernel="True")
    expect(check_present, tgen, RT5)

    # bgpd prints nothing where it processed the delete
    out = r1.vtysh_cmd("test bgp evpn l3vni-delete 4001 vrf RED")
    assert out.strip() == "", out
    result = check_r1_vni(tgen, 4002, type="L3", inKernel="True")
    assert result is None, result
    expect(check_present, tgen, RT5)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
