#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The kernel's neighbor rows of EVPN hosts on the SVI of a leaf, after the SVI
or its VLAN changed, and after a write the kernel refused.

The topology, the hosts and the configuration are those of bgp_evpn_irb_mh in
its second mode: hm is on a segment of both leaves and sends through leaf2,
h2 and hx are behind leaf2 alone. On leaf1's vlan100 hm has a synchronized
row (externally validated, protocol zebra), h2 and hx have remote ones
(NOARP, externally learned, protocol zebra), each with its IPv4 and its IPv6
address.

- VNI 100 gets another VLAN: no row on the SVI of the old VLAN has a mark of
  zebra's any more. With the mark the kernel never fails a row.
- The SVI goes down and up, or is deleted and made again, while no host says
  anything: the remote and the synchronized rows are back.
- IPv6 is off on the SVI, so the kernel refuses the IPv6 rows. Back on, the
  row of a host known before and the one of a host learned meanwhile are in.
- Another program marks its own row as a synchronized one: the row stays as
  it was written. The mark is zebra's with zebra's protocol alone.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_mh"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_mh_common import (
    HM_IP,
    HM_IP6,
    HOSTS,
    case_config,
    case_convergence,
    check_sets,
    check_zebra_host,
    expect,
    mode2_dataplane,
    mode2_kernel,
    ping,
    start,
    unique_ip6,
    unique_ll,
    vip6,
)
from irb_edge_common import host_mac
from neigh_rows_common import check_rows, check_shown, holds, put_row, rows
from neigh_rows_segment import (
    SVI,
    SYNCHRONIZED,
    VNI,
    check_no_mark,
    everybody_speaks,
    hosts_rows,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

OTHER_VLAN = 150
NEW_IP6 = "2001:db8:100::21"
OTHER_MAC = "02:00:00:aa:00:71"
# any but zebra's
OTHER_PROTO = 100


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, mode2_dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def _tgen():
    # each test puts back what it changed: one that failed stops none after it
    return get_topogen()


def ipv6_addresses(leaf):
    "The SVI's IPv6 addresses again, which the kernel took away."
    for prefix in (unique_ip6(leaf.name, VNI), unique_ll(leaf.name, VNI)):
        leaf.cmd("ip -6 addr add %s/64 dev %s nodad" % (prefix, SVI))


def test_convergence():
    tgen = _tgen()
    case_convergence(tgen)
    case_config(tgen, 2, 0)
    everybody_speaks(tgen)


def move_vni(leaf, vlan, to):
    "VNI 100 moves from VLAN vlan to VLAN to on leaf's VXLAN device."
    for cmd in (
        "bridge vlan add vid %d dev bridge self" % to,
        "bridge vlan del vid %d dev vxlan0" % vlan,
        "bridge vlan add vid %d dev vxlan0" % to,
        "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (to, VNI),
    ):
        leaf.cmd_raises(cmd)


def test_vni_gets_another_vlan():
    """No row on the SVI of the old VLAN keeps a mark of zebra's: none is
    left, or it is the kernel's own."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    everybody_speaks(tgen)
    move_vni(leaf1, VNI, OTHER_VLAN)
    try:
        expect(check_no_mark, leaf1, count=20)
    finally:
        move_vni(leaf1, OTHER_VLAN, VNI)
        leaf1.cmd_raises("bridge vlan del vid %d dev bridge self" % OTHER_VLAN)
        # what a leftover row keeps from being resolved again
        leaf1.cmd("ip neigh flush dev %s nud all" % SVI)
    expect(check_sets, tgen, 2)


@pytest.mark.parametrize("change", ["down and up", "made again"])
def test_svi_comes_back(change):
    """The kernel took every row of the SVI. zebra still knows the hosts, and
    no host says anything: each has its row again."""
    tgen = _tgen()
    leaf1 = tgen.gears["leaf1"]
    everybody_speaks(tgen)
    if change == "made again":
        leaf1.cmd_raises("ip link del %s" % SVI)
        mode2_kernel(leaf1, VNI)
    else:
        leaf1.cmd_raises("ip link set %s down" % SVI)
        leaf1.cmd_raises("ip link set %s up" % SVI)
        ipv6_addresses(leaf1)
    expect(check_rows, leaf1, hosts_rows(tgen, "h2", "hx"), SVI)
    for ip in (HM_IP, HM_IP6):
        expect(check_zebra_host, leaf1, VNI, ip)
    expect(check_rows, leaf1, SYNCHRONIZED, SVI, count=20)


def test_refused_row_is_tried_again():
    """IPv6 off on leaf1's SVI: the kernel takes the IPv6 rows and refuses
    new ones. h2 has one more address by the time IPv6 is on again."""
    tgen = _tgen()
    leaf1, h2 = tgen.gears["leaf1"], tgen.gears["h2"]
    everybody_speaks(tgen)
    mac = host_mac(h2)
    switch = "sysctl -w net.ipv6.conf.%s.disable_ipv6=%%d" % SVI
    leaf1.cmd_raises(switch % 1)
    try:
        h2.cmd_raises("ip -6 addr add %s/64 dev h2-eth0 nodad" % NEW_IP6)
        expect(ping, h2, "-I %s %s" % (NEW_IP6, vip6(VNI)))
        expect(check_zebra_host, leaf1, VNI, NEW_IP6, mac, "remote")
        assert NEW_IP6 not in rows(leaf1, SVI), "leaf1 has a row with IPv6 off"
        expect(check_shown, leaf1, VNI, NEW_IP6, "refused")
        expect(check_shown, leaf1, VNI, HOSTS["h2"]["ip"], "stands")
    finally:
        leaf1.cmd_raises(switch % 0)
        ipv6_addresses(leaf1)
    want = {ip: ("remote", mac) for ip in (HOSTS["h2"]["ip6"], NEW_IP6)}
    expect(check_rows, leaf1, want, SVI)
    expect(check_shown, leaf1, VNI, NEW_IP6, "stands")


@pytest.mark.parametrize("ip", ["10.0.100.71", "2001:db8:100::71"])
def test_mark_of_another_program(ip):
    "zebra learns the neighbor as any other, and writes nothing over it."
    leaf1 = _tgen().gears["leaf1"]
    row = {"mac": OTHER_MAC, "state": "STALE", "valid": True, "proto": OTHER_PROTO}

    def as_written():
        found = rows(leaf1, SVI).get(ip) or {}
        wrong = {k: found.get(k) for k, v in row.items() if found.get(k) != v}
        return "%s %s: %s, expected %s" % (SVI, ip, wrong, row) if wrong else None

    put_row(leaf1, SVI, ip, row)
    try:
        expect(check_zebra_host, leaf1, VNI, ip, OTHER_MAC)
        # what zebra makes of it is written right behind that
        wrong = holds(as_written)
        assert wrong is None, wrong
    finally:
        leaf1.cmd("ip neigh del %s dev %s" % (ip, SVI))


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
