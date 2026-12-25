#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
VNI 100 gets another VLAN on a leaf where it has a VXLAN device of its own.

As the case of the same name of test_neigh_rows_svi.py, where one device
carries both VNIs. Here the VLAN of the VNI is the port's untagged one, and it
changes in one step: no message says that the old VLAN has no VNI. hm is on a
segment of both leaves and sends through leaf2, so leaf1 has synchronized rows
for it on vlan100. No row there has a mark of zebra's after the change.

Before that VNI 200 is in the VLAN too, for a while and twice. zebra's table of
the bridge's VLANs keeps the first VNI of a VLAN, and names none once that has
left. VNI 100 has the VLAN all the same: its rows are there, and a host in the
VLAN is heard as one of its own.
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
    HOSTS,
    VNIS,
    check_bgp_up,
    configure,
    expect,
    mode2_dataplane,
    start,
)
from irb_edge_common import LEAF_LO, host_mac
from neigh_rows_common import check_rows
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
OTHER_VNI = 200


def dataplane(leaf):
    "On leaf1 a device for each VNI in place of the one for both."
    mode2_dataplane(leaf)
    if leaf.name != "leaf1":
        return
    leaf.cmd_raises("ip link del vxlan0")
    for vni in VNIS:
        dev = "vxlan%d" % vni
        for cmd in (
            "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
            % (dev, vni, LEAF_LO["leaf1"]),
            "ip link set %s master bridge addrgenmode none" % dev,
            "bridge link set dev %s learning off neigh_suppress on" % dev,
            "bridge vlan del vid 1 dev %s" % dev,
            "bridge vlan add vid %d dev %s pvid untagged" % (vni, dev),
            "ip link set %s up" % dev,
        ):
            leaf.cmd_raises(cmd)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, dataplane)


def teardown_module(_mod):
    get_topogen().stop_topology()


def vlan_of(leaf, vni, vlan):
    "The VLAN of the VNI in one step, zebra has read the message of it."
    leaf.cmd_raises("bridge vlan add vid %d dev vxlan%d pvid untagged" % (vlan, vni))

    def check():
        out = leaf.vtysh_cmd("show interface vxlan%d json" % vni, isjson=True)
        vnis = out["vxlan%d" % vni].get("vxlanId", {})
        got = vnis.get(str(vni), {}).get("accessVlanId")
        return None if got == vlan else "VLAN of VNI %d: %s" % (vni, got)

    expect(check, count=20)


def mac_type(leaf, mac, want):
    "Whose MAC it is in VNI 100, as zebra has it. want None: it has not."
    out = leaf.vtysh_cmd("show evpn mac vni %d json" % VNI, isjson=True)
    got = out.get("macs", {}).get(mac, {}).get("type")
    return None if got == want else "%s: %s is %s" % (leaf.name, mac, got)


def host_comes(tgen):
    "h1 is in the VLAN of VNI 100 now, and the bridge has learned it there."
    leaf1, h1 = tgen.gears["leaf1"], tgen.gears["h1"]
    port, mac = HOSTS["h1"]["port"], host_mac(h1)
    leaf1.cmd_raises("bridge vlan add vid %d dev %s pvid untagged" % (VNI, port))

    def learned():
        # to its gateway: to a host leaf1 would ask for that one's MAC itself
        h1.cmd("ping -c 1 -W 1 10.0.%d.1" % OTHER_VNI)
        out = leaf1.cmd_raises("bridge fdb show br bridge dev %s vlan %d" % (port, VNI))
        return None if mac in out else "no row of %s: %s" % (mac, out)

    expect(learned, count=10)


def test_vlan_has_had_two_vnis():
    "The VNI that came second has its rows after the first one has left."
    tgen = get_topogen()
    leaf1 = tgen.gears["leaf1"]
    expect(check_bgp_up, tgen, count=60)
    configure(tgen, 2)
    everybody_speaks(tgen)
    want = dict(SYNCHRONIZED, **hosts_rows(tgen, "h2", "hx"))
    leaf1.cmd_raises("bridge vlan add vid %d dev bridge self" % OTHER_VLAN)
    vlan_of(leaf1, VNI, OTHER_VLAN)
    expect(check_no_mark, leaf1, count=20)
    vlan_of(leaf1, OTHER_VNI, VNI)
    vlan_of(leaf1, VNI, VNI)
    for vlan in (OTHER_VNI, VNI):
        vlan_of(leaf1, OTHER_VNI, vlan)
    # a host comes and is silent from then on
    host_comes(tgen)
    vlan_of(leaf1, OTHER_VNI, OTHER_VNI)
    expect(check_rows, leaf1, want, SVI, count=20)
    expect(mac_type, leaf1, host_mac(tgen.gears["h1"]), "local", count=20)


def test_host_in_a_vlan_that_has_had_two_vnis():
    "Behind the case before: the host goes, and comes back."
    tgen = get_topogen()
    leaf1, h1 = tgen.gears["leaf1"], tgen.gears["h1"]
    port, mac = HOSTS["h1"]["port"], host_mac(h1)
    h1.cmd_raises("ip link set h1-eth0 down")
    leaf1.cmd("bridge fdb del %s dev %s master vlan %d" % (mac, port, VNI))
    expect(mac_type, leaf1, mac, None, count=10)
    h1.cmd_raises("ip link set h1-eth0 up")
    host_comes(tgen)
    expect(mac_type, leaf1, mac, "local", count=10)


def test_vni_gets_another_vlan():
    "See the module's description."
    tgen = get_topogen()
    leaf1 = tgen.gears["leaf1"]
    vlan_of(leaf1, VNI, OTHER_VLAN)
    expect(check_no_mark, leaf1, count=20)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
