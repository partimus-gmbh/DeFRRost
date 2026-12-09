#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Live cases of the EVPN command extraction that a recorded table cannot
hold:

- a flooding mode that resolves to PIM-SM after head-end replication takes
  the VNI's RT-3 away at r2, as a cold start in that configuration has none;
- the running configuration writes the advertise-pip line from what was
  configured (the static IP and MAC), not from the MAC in effect.

r1 runs a classic bgpd with advertise-all-vni: L2VNI 100 (br100 in VRF RED)
with rd 65000:100, L2VNI 200 on a VXLAN device with the multicast group
239.1.1.200 (its BUM mode resolves to PIM-SM) with rd 65000:200, and L3VNI
4001 of RED. r2 is a classic VTEP without VNIs, the observer: its global
EVPN table holds what r1 announces.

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
    pytest.mark.skip(
        reason="its subject is a classic bgpd: the running-config text of a classic r1"
    ),
]

RT3 = "[3]:[0]:[32]:[10.0.0.1]"
GROUP = "239.1.1.200"
MISMATCH = "does not match"
EVPN = "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
VNI200 = EVPN + "vni 200\n"
RED_EVPN = "configure terminal\nrouter bgp 65000 vrf RED\naddress-family l2vpn evpn\n"
MAC_M = "00:00:5e:00:01:01"
MAC_N = "00:00:5e:00:01:02"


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
    add_vni(r1, 4001, "RED")
    # VNI 200 with a multicast group: its BUM mode resolves to PIM-SM
    r1.cmd_raises("ip link add br200 type bridge")
    r1.cmd_raises(
        "ip link add vxlan200 type vxlan id 200 dstport 4789 local 10.0.0.1 "
        "group %s dev r1-eth0 nolearning" % GROUP
    )
    r1.cmd_raises("ip link set vxlan200 master br200 addrgenmode none")
    r1.cmd_raises("ip link set br200 up")
    r1.cmd_raises("ip link set vxlan200 up")
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "live_edits/%s/frr.conf" % name))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# what the routers show
#


def rds_of(tgen, prefix):
    """The RDs under which r2 has prefix (r2 has no VNI, every route is
    r1's), None where r2 printed no EVPN table."""
    out = tgen.gears["r2"].vtysh_json("show bgp l2vpn evpn route json")
    if out is None or "numPrefix" not in out:
        return None
    return sorted(
        rd
        for rd, entry in out.items()
        if isinstance(entry, dict) and isinstance(entry.get(prefix), dict)
    )


def check_rt3(tgen, rd, present):
    "r2 has r1's RT-3 under rd, or not."
    rds = rds_of(tgen, RT3)
    if rds is None:
        return "r2 printed no EVPN table"
    got = rd in rds
    if got == present:
        return None
    return "r2: RT-3 under %s is %s, expected %s" % (
        rd,
        "there" if got else "missing",
        "there" if present else "missing",
    )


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


def check_pip_line(tgen, line):
    """r1's running configuration has line as the advertise-pip line of RED,
    None for none."""
    lines = [
        text.strip()
        for text in running(tgen).splitlines()
        if text.strip().startswith("advertise-pip")
    ]
    want = [line] if line else []
    return None if lines == want else "advertise-pip lines %s, not %s" % (lines, want)


def check_zebra_mac(tgen):
    "RED's L3VNI 4001 is live at r1 with a system MAC zebra gave."
    mac = r1_vni(tgen, 4001).get("sysMac")
    if not mac or mac in ("00:00:00:00:00:00", MAC_M, MAC_N):
        return "VNI 4001 at r1: system MAC %s" % mac
    return None


#
# the tests
#


def test_start(tgen):
    """r2 has the RT-3 of VNI 100 (head-end replication) and none of VNI 200,
    whose multicast group makes it PIM-SM."""
    expect(check_r1_vni, tgen, 200, mcastGroup=GROUP)
    expect(check_rt3, tgen, "65000:100", True)
    expect(check_rt3, tgen, "65000:200", False)


def test_flooding_back_to_pim_sm(tgen):
    """flooding disable in the instance and head-end-replication in VNI 200:
    VNI 200's own mode wins, r2 gets its RT-3. no flooding disable: both say
    head-end replication, the mode resolves to PIM-SM, the RT-3 goes from r2
    as a cold start in this configuration has none."""
    config(tgen, EVPN + "flooding disable\n")
    config(tgen, VNI200 + "flooding head-end-replication\n")
    expect(check_rt3, tgen, "65000:200", True)
    expect(check_rt3, tgen, "65000:100", False)

    config(tgen, EVPN + "no flooding disable\n")
    expect(check_rt3, tgen, "65000:100", True)
    expect(check_rt3, tgen, "65000:200", False)

    config(tgen, VNI200 + "no flooding head-end-replication\n")
    expect(check_rt3, tgen, "65000:200", False)
    expect(check_rt3, tgen, "65000:100", True)


def test_flooding_disable_withdraws(tgen):
    """The control: a mode resolved to disabled from head-end replication
    takes the RT-3 away, as before."""
    config(tgen, VNI200 + "flooding disable\n")
    expect(check_rt3, tgen, "65000:200", False)
    config(tgen, EVPN + "flooding disable\n")
    config(tgen, VNI200 + "flooding head-end-replication\n")
    expect(check_rt3, tgen, "65000:200", True)
    config(tgen, VNI200 + "no flooding head-end-replication\n")
    expect(check_rt3, tgen, "65000:200", False)
    config(tgen, EVPN + "no flooding disable\n")
    expect(check_rt3, tgen, "65000:100", True)
    expect(check_rt3, tgen, "65000:200", False)


def test_pip_line_is_the_configured_one(tgen):
    """advertise-pip ip A mac M, then ip B without a MAC: the static MAC M
    stays, it is the one in effect and the one written; the removal of the
    written pair is accepted. Zebra's system MAC of RED is another one."""
    expect(check_zebra_mac, tgen)
    zebra_mac = r1_vni(tgen, 4001)["sysMac"]

    config(tgen, RED_EVPN + "advertise-pip ip 10.0.0.1 mac %s\n" % MAC_M)
    expect(check_r1_vni, tgen, 4001, sysMac=MAC_M)
    config(tgen, RED_EVPN + "advertise-pip ip 10.0.0.3\n")
    expect(check_r1_vni, tgen, 4001, sysIP="10.0.0.3", sysMac=MAC_M)
    expect(check_pip_line, tgen, "advertise-pip ip 10.0.0.3 mac %s" % MAC_M)

    out = config(tgen, RED_EVPN + "no advertise-pip ip 10.0.0.3 mac %s\n" % MAC_M)
    assert MISMATCH not in out, out
    expect(check_pip_line, tgen, None)
    expect(check_r1_vni, tgen, 4001, sysMac=zebra_mac)


def test_pip_mac_without_ip_is_written(tgen):
    """advertise-pip ip 0.0.0.0 mac M: a static MAC with the derived IP is
    in the running configuration (it was not written), and its removal is
    accepted."""
    expect(check_zebra_mac, tgen)
    zebra_mac = r1_vni(tgen, 4001)["sysMac"]

    config(tgen, RED_EVPN + "advertise-pip ip 0.0.0.0 mac %s\n" % MAC_N)
    expect(check_r1_vni, tgen, 4001, sysMac=MAC_N)
    expect(check_pip_line, tgen, "advertise-pip ip 0.0.0.0 mac %s" % MAC_N)

    out = config(tgen, RED_EVPN + "no advertise-pip ip 0.0.0.0 mac %s\n" % MAC_N)
    assert MISMATCH not in out, out
    expect(check_pip_line, tgen, None)
    expect(check_r1_vni, tgen, 4001, sysMac=zebra_mac)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
