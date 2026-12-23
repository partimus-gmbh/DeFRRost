#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What a graceful start of zebra (-K) leaves in the kernel, with one VXLAN device
for all VNIs in a bridge with VLANs.

The routers, their tree and the rows of the VTEP 10.0.0.9 nobody says again are
those of test_bgp_evpn_zebra_restart.py. The rows of the VXLAN device name their
VNI here, and the L3 next hop has a second row on that device, which all L3VNIs
share.

- bgpd is back before the grace ends: the rows of 10.0.0.9 go with its end. The
  shared row stays: zebra never takes one in, and no route uses it.
- A bridge domain is declared after the grace: its rows of 10.0.0.9 stay, since
  the read of one VNI does not find them on such a device. They go when bgpd
  connects again and zebra reads everything.

What r2 announces stays in each case.
"""

import os
import sys

import pytest
from lib import topotest
from lib.evpn import evpn_zebra_replay_barrier
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
import test_bgp_evpn_zebra_restart as traditional
from test_bgp_evpn_zebra_restart import (
    DEAD,
    DEAD_RMAC,
    L3VNI,
    LIVE,
    SERVICES,
    ZERO,
    check_dead_taken_in,
    check_grace_over,
    expect,
    fdb_rows,
    host,
    neigh_rows,
    shape,
    write_dead_neigh,
    zebra_view,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

SHARED = "shared next hop"
KINDS = {"flood", "MAC", "bridge MAC", "neighbor"}
L3_KINDS = {"router MAC", "bridge router MAC", "next hop", SHARED}


def add_vni(router, vni, address=None):
    "VLAN vni of br0, on vxlan0 as VNI vni, with the SVI vlan<vni> in RED."
    for cmd in (
        "bridge vlan add vid %d dev br0 self",
        "bridge vlan add vid %d dev vxlan0",
        "bridge vlan add vid %d dev vxlan0 tunnel_info id %d",
        "ip link add link br0 name vlan%d type vlan id %d",
        "ip link set vlan%d addrgenmode none",
        "ip link set vlan%d master RED",
    ):
        router.cmd_raises(cmd % ((vni,) * cmd.count("%d")))
    if address:
        router.cmd_raises("ip addr add %s dev vlan%d" % (address, vni))
    router.cmd_raises("ip link set vlan%d up" % vni)


def add_host(router, vni):
    "The host of bridge domain vni at router: on a port, with its neighbor entry."
    mac, address = host(vni, "10.0.0.%s" % router.name[1:])
    router.cmd_raises("ip link add h%d type dummy" % vni)
    router.cmd_raises("ip link set h%d master br0 up" % vni)
    router.cmd_raises("bridge vlan add vid %d dev h%d pvid untagged" % (vni, vni))
    router.cmd_raises(
        "bridge fdb add %s dev h%d vlan %d master static" % (mac, vni, vni)
    )
    router.cmd_raises(
        "ip neigh add %s lladdr %s dev vlan%d nud permanent" % (address, mac, vni)
    )


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        number = int(name[1:])
        for cmd in (
            "ip link add RED type vrf table 1010",
            "ip link set RED up",
            "ip link add br0 type bridge stp_state 0 vlan_filtering 1",
            "ip link set br0 addrgenmode none",
            "ip link set br0 address 02:01:00:00:00:%02x" % number,
            "ip link add vxlan0 type vxlan dstport 4789 local 10.0.0.%d nolearning external"
            % number,
            "ip link set vxlan0 addrgenmode none",
            "ip link set vxlan0 master br0",
            "bridge link set dev vxlan0 vlan_tunnel on",
            "ip link set br0 up",
            "ip link set vxlan0 up",
        ):
            router.cmd_raises(cmd)
        add_vni(router, L3VNI)
        for vni in (100, 200):
            add_vni(router, vni, "10.1.%d.%d/24" % (vni // 100, number))
    for vni in (100, 200):
        add_host(tgen.gears["r2"], vni)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


#
# the kernel's rows
#


def rows_of(router, vtep, vni):
    """What the kernel has of the VTEP vtep for the bridge domain vni and, with
    vni 100, for the L3VNI: {kind: row}."""
    mac, address = host(vni, vtep)
    rows = {}
    for row in fdb_rows(router, "vxlan0"):
        if row.get("dst") == vtep:
            if row.get("src_vni") == vni:
                rows["flood" if row["mac"] == ZERO else "MAC"] = row
            elif row.get("src_vni") == L3VNI and vni == 100:
                rows["router MAC"] = row
        elif row.get("vlan") == vni and row["mac"] == mac:
            rows["bridge MAC"] = row
    for row in neigh_rows(router, "vlan%d" % vni):
        if row["dst"] == address and "lladdr" in row:
            rows["neighbor"] = row
    if vni == 100:
        for dev, kind in (("vlan%d" % L3VNI, "next hop"), ("vxlan0", SHARED)):
            for row in neigh_rows(router, dev):
                if row["dst"] == vtep and "lladdr" in row:
                    rows[kind] = row
        rmac = rows.get("router MAC", {}).get("mac")
        for row in fdb_rows(router, "vxlan0"):
            if rmac and row["mac"] == rmac and row.get("vlan") == L3VNI:
                rows["bridge router MAC"] = row
    return rows


def kinds(vni):
    return KINDS | L3_KINDS if vni == 100 else KINDS


def check_all_rows(router, vtep, vni):
    missing = kinds(vni) - set(rows_of(router, vtep, vni))
    return "no %s of %s, VNI %d" % (sorted(missing), vtep, vni) if missing else None


def check_rows_gone(router, vni):
    "No row of DEAD is left but the shared one, which zebra never takes in."
    left = set(rows_of(router, DEAD, vni)) - {SHARED}
    if not left:
        return None
    return "left of %s, VNI %d: %s, zebra has %s" % (
        DEAD,
        vni,
        sorted(left),
        zebra_view(router, vni),
    )


def write_dead_mac(router, vni, mac):
    for form in ("dst %s src_vni %d self" % (DEAD, vni), "vlan %d master" % vni):
        router.cmd_raises(
            "bridge fdb add %s dev vxlan0 %s dynamic extern_learn" % (mac, form)
        )


def write_dead_rows(router, vni):
    """The rows zebra would have written for the VTEP DEAD, its host of vni
    included, each of the form of the row LIVE has."""
    mac, address = host(vni, DEAD)
    router.cmd_raises(
        "bridge fdb append %s dev vxlan0 dst %s src_vni %d self permanent"
        % (ZERO, DEAD, vni)
    )
    write_dead_mac(router, vni, mac)
    write_dead_neigh(router, "vlan%d" % vni, address, mac)
    if vni == 100:
        write_dead_mac(router, L3VNI, DEAD_RMAC)
        write_dead_neigh(router, "vlan%d" % L3VNI, DEAD, DEAD_RMAC)
        write_dead_neigh(router, "vxlan0", DEAD, DEAD_RMAC)
    assert check_all_rows(router, DEAD, vni) is None


def check_live_known(router, vni):
    "bgpd has told zebra r2's host of vni again."
    out = router.vtysh_cmd("show bgp l2vpn evpn route type macip json", isjson=True)
    if host(vni, LIVE)[0] not in str(out):
        return "bgpd has no route of r2's host of VNI %d" % vni
    return check_all_rows(router, LIVE, vni)


def restart(router, grace, vni=None):
    """zebra and bgpd die, zebra first so that bgpd's end takes nothing away.
    With vni the kernel gets the rows of DEAD meanwhile. Both start again,
    zebra with the grace."""
    router.net.killRouterDaemons(["zebra"])
    router.net.killRouterDaemons(["bgpd"])
    if vni:
        write_dead_rows(router, vni)
        live, dead = rows_of(router, LIVE, vni), rows_of(router, DEAD, vni)
        for kind in kinds(vni):
            assert shape(live[kind]) == shape(dead[kind]), kind
    traditional.grace_marker(router)
    # no space: zebra reads "-K 30" as -K without a time, which is 500 seconds
    router.net.daemons_options["zebra"] = "-K%d" % grace
    traditional.start(router, "zebra")
    traditional.start(router, "bgpd")


def test_converged(tgen):
    "r1 has every kind of row for r2."
    expect(check_all_rows, tgen.gears["r1"], LIVE, 100)


def test_bridge_domain_declared_after_the_grace(tgen):
    """The grace is over with bgpd back. Then bd200 is declared, and vxlan0 has
    rows of 10.0.0.9 for its VNI. The read of that VNI alone does not find them.
    bgpd connects again: the read of everything does, and its end removes them."""
    r1 = tgen.gears["r1"]
    restart(r1, 3)
    expect(check_grace_over, r1)
    expect(check_live_known, r1, 100)
    write_dead_rows(r1, 200)
    vpls = SERVICES + "/vpls[name='bd200']"
    edit_ok(
        r1,
        "merge",
        vpls,
        {
            "frr-services:vpls": [
                {
                    "name": "bd200",
                    "vrf": "RED",
                    "domain": [{"name": "dc", "evpn": {"vni": 200}}],
                }
            ]
        },
    )
    expect(check_live_known, r1, 200)
    result = evpn_zebra_replay_barrier(r1, vni=200)
    assert result is None, result
    stay = {"MAC", "bridge MAC", "neighbor"}
    rows = set(rows_of(r1, DEAD, 200))
    assert stay <= rows, "the read of one VNI took in %s" % sorted(stay - rows)

    r1.net.killRouterDaemons(["bgpd"])
    traditional.start(r1, "bgpd")
    expect(check_live_known, r1, 200)
    expect(check_rows_gone, r1, 200, count=20)
    assert check_all_rows(r1, LIVE, 200) is None


def test_bgpd_back_within_the_grace(tgen):
    """bgpd is back long before the grace ends. zebra has taken the rows of
    10.0.0.9 in, nobody says them again, and the end of the grace removes
    them, but for the shared next hop. What r2 announces stays."""
    r1 = tgen.gears["r1"]
    restart(r1, 30, vni=100)
    expect(check_dead_taken_in, r1, 100)
    expect(check_live_known, r1, 100)
    assert check_grace_over(r1), "the grace ended before bgpd was back"
    expect(check_grace_over, r1)
    assert SHARED in rows_of(r1, DEAD, 100), "the shared next hop went with the grace"
    expect(check_rows_gone, r1, 100, count=20)
    assert SHARED in rows_of(r1, DEAD, 100), "the shared next hop went"
    assert check_all_rows(r1, LIVE, 100) is None
