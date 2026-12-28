#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The device binding of zebra's EVPN objects with a model bgpd on r1: an L3VNI
and an L2VNI are bound to the one device that carries their VNI, a VNI that
two devices carry is down and shown as ambiguous until one is left, and an
L3VNI is up only while the SVI its device leads to is in its VRF.

- RED's L3VNI 4001 on a device whose SVI is in BLUE stays down for
  vrf-mismatch and is not sent to bgpd, and comes up when the SVI moves to
  RED.
- The SVI moves to BLUE and back: the L3VNI goes down for vrf-mismatch
  (show evpn vni and show vrf vni, zebra warns once) and comes up again.
- With two MAC-VLANs up on the L3VNI's SVI, the one going down leaves the
  other as the router MAC.
- A second device with 4001 takes the L3VNI down as ambiguous (bgpd gets
  a delete). The second deleted: up on the first again. The first deleted
  instead: up on the second.
- r2 announces a subnet of RED behind its L3VNI 4001: a second device of
  4001 at r1 takes r2's router MAC, next hop and route out of r1's kernel
  while vxlan4001 and br4001 stay, one device left brings them back.
  vxlan4001 leaving br4001 takes them out too.
- A device that is up before it is attached to an up bridge with a
  MAC-VLAN brings the L3VNI up with the MAC-VLAN's MAC.
- On a VLAN-aware bridge, a second device on the VLAN of L2VNI 110 takes it
  down as ambiguous, also when the first goes down and up meanwhile. Either
  device deleted: 110 is up on the other one with the VLAN, bd110 is live.
- Three devices of 4001 are all named (show evpn vni, show vrf vni), an
  ambiguous declared L2VNI is in the list of all VNIs, a VNI that is not
  declared shows nowhere.
- zebra restarted with two devices of 4001 and of 110: both are ambiguous,
  and up again once the second devices are deleted.
- A second device of 4001 made while zebra is away and zebra started
  gracefully: r2's router MAC that the kernel kept leaves vxlan4001.
- zebra started gracefully with the declared VNI 110 ambiguous removes
  the entries of 110 the kernel kept, but not the bridge's entry of another
  VNI on a single VXLAN device that does not carry 110, nor a flood entry
  of a VNI the model does not declare.
- A MAC-VLAN of the L3VNI's SVI in another VRF gives no router MAC, neither
  when it comes up nor when the one in use goes down.
- The SVI of bd110 moves to BLUE and back with no other event: zebra's
  L2VNI 110 and bgpd's bridge domain follow its VRF (vrf-mismatch in BLUE).
- The L3VNI's SVI moves RED, BLUE, GREEN, BLUE: zebra warns once for BLUE
  and once for GREEN, BLUE again without the SVI back in RED is no news.
- On a VLAN-unaware bridge the SVI is the bridge: a VLAN child of it in
  the L3VNI's VRF brings no L3VNI up, one in another VRF moves no L2VNI.
- br4001 back in RED after v0 went down and up while it was in BLUE: the
  router MAC is v0's.
- A device that leaves its bridge, which stays up with another port, takes
  its L3VNI down for no-bridge: a later IP-VRF replay sends bgpd no L3VNI
  add. Moved to a bridge without an SVI up, the L3VNI is withdrawn.
- vxlan4001, configured as an interface, renamed and back: 4001 follows
  the device under its new name. The configuration goes again.
- A port of br4001 whose VNI has no object, visited before vxlan4001,
  does not hide the L3VNI from br4001's VRF move.
- A device of 4001 whose link is in another namespace counts against
  vxlan4001, and left alone it is 4001's, which does not serve there.
- A traditional device made with VNI zero next to a single VXLAN device
  carries no VNI: zebra stays up and counts it nowhere.
- The L3VNI of BLUE over a device linked in another namespace turned
  into an L2VNI in one commit: neither serves.
- The tenant of bd120 follows its VLAN-unaware bridge into BLUE while its
  VXLAN port is down.
- With 4001 on a single VXLAN device, an ambiguous L3VNI of BLUE on a
  traditional device drops none of RED's references to r2's next hop on
  the single devices, and 4001 ambiguous drops all of its own (one per
  route), with the kernel's neighbor.

r1 has the VRFs RED and BLUE, vxlan4001 in br4001 (also with the port d4001
that keeps the bridge up) and the VLAN-aware bridge brv in RED with vxlan110
on VLAN 10. The second devices (vxlan4001b, vxlan110b, on UDP port 4790: the
kernel refuses a second device of a VNI on the same port) exist only inside
the tests that make them. r2 is a VTEP, with devices of 4001 only
inside the test that makes them.

The tests run in order and each starts from the state the one before left:
a test puts back the devices and the configuration it changed, also when it
fails, and leaves no device it made, but for the MAC-VLANs br4001-v0 (up)
and br4001-v1 (down) that the third test makes for the tests after it.
"""

import json
import os
import sys

import pytest
from lib import static_model
from lib import topotest
from lib.evpn import evpn_zebra_replay_barrier
from lib.mgmt_edit import (
    config,
    edit_ok,
    edits_ok,
    vrf_edits,
    VRF_LIST,
    vrf_xpath,
)
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from services_lib import BGP, merge_base

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
MAC_V0 = "00:00:5e:00:01:01"
MAC_V1 = "00:00:5e:00:01:02"
MAC_V2 = "00:00:5e:00:01:03"
VRF_MISMATCH = "L3VNI 4001 of VRF RED is down: its SVI br4001 is in VRF BLUE"

BASE = {
    "frr-bgp:bgp": {
        "autonomous-system": 65000,
        "router-id": "10.0.0.1",
        "neighbor-defaults": {
            "timers": {"connect-retry": 1},
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "l2vpn-evpn": {"admin-state": "enable"},
            },
        },
        "neighbor": [{"address": "192.168.1.2", "remote-as": 65000}],
    }
}

SERVICES = {
    VRF_LIST: [
        {
            "name": "RED",
            "type": "tenant",
            "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"l3vni": 4001}}]},
        }
    ],
    MODULE: {
        "domain": [
            {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
        ],
        "vpls": [
            {
                "name": "bd110",
                "vrf": "RED",
                "domain": [{"name": "dc", "evpn": {"vni": 110}}],
            }
        ],
    },
}


def add_vxlan(router, name, vni, port, bridge):
    "A VXLAN device name of vni on the UDP port port, in bridge, up."
    router.cmd_raises(
        "ip link add %s type vxlan id %d dstport %d local %s nolearning"
        % (name, vni, port, LO[router.name])
    )
    router.cmd_raises("ip link set %s master %s addrgenmode none" % (name, bridge))
    router.cmd_raises("ip link set %s up" % name)


def add_bridge(router, name, vrf):
    router.cmd_raises("ip link add %s type bridge" % name)
    router.cmd_raises("ip link set %s master %s" % (name, vrf))
    router.cmd_raises("ip link set %s up" % name)


def vlan_port(router, dev, vid):
    "dev carries the VLAN vid untagged (its PVID) on its VLAN-aware bridge."
    router.cmd_raises("bridge vlan add dev %s vid %d pvid untagged" % (dev, vid))
    router.cmd_raises("bridge vlan del dev %s vid 1" % dev)


def build_topo(tgen):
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
    for router in tgen.routers().values():
        for vrf, table in (("RED", 10), ("BLUE", 20)):
            router.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
            router.cmd_raises("ip link set %s up" % vrf)
    # 4001's SVI br4001 starts in BLUE
    add_bridge(r1, "br4001", "BLUE")
    r1.cmd_raises("ip link add d4001 type dummy")
    r1.cmd_raises("ip link set d4001 master br4001")
    r1.cmd_raises("ip link set d4001 up")
    add_vxlan(r1, "vxlan4001", 4001, 4789, "br4001")
    # the VLAN-aware bridge of VNI 110 with two devices on VLAN 10
    r1.cmd_raises("ip link add brv type bridge vlan_filtering 1")
    r1.cmd_raises("ip link set brv master RED")
    r1.cmd_raises("bridge vlan add dev brv vid 10 self")
    r1.cmd_raises("ip link set brv up")
    r1.cmd_raises("ip link add link brv name brv.10 type vlan id 10")
    r1.cmd_raises("ip link set brv.10 master RED")
    r1.cmd_raises("ip link set brv.10 up")
    add_vxlan(r1, "vxlan110", 110, 4789, "brv")
    vlan_port(r1, "vxlan110", 10)
    r1.load_frr_config(
        os.path.join(CWD, "ipvrf/r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "ipvrf/r2/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def expect(check, what, count=60, wait=1):
    "Run check until it answers None (topotest.run_and_expect()), else fail."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def l3vni(router):
    return router.vtysh_cmd("show evpn vni 4001 json", isjson=True)


def check_l3vni(router, **fields):
    "zebra's L3VNI 4001 has fields (show evpn vni 4001 json)."
    want = {"vni": 4001, "type": "L3"}
    want.update(fields)
    return topotest.json_cmp(l3vni(router), want)


def check_vrf_vni(router, **fields):
    "RED's row of show vrf RED vni json has fields."
    want = {"vrf": "RED", "vni": 4001}
    want.update(fields)
    out = router.vtysh_cmd("show vrf RED vni json", isjson=True)
    return topotest.json_cmp(out, {"vrfs": [want]})


def l3vni_counts(router):
    "The L3VNI adds and deletes zebra sent the asynchronous BGP client."
    out = json.loads(router.vtysh_cmd("show zebra client json"))
    for client in out.get("bgp", []):
        if client.get("asynchronous"):
            l3 = client.get("evpn", {}).get("l3vni", {})
            return l3.get("add", 0), l3.get("delete", 0)
    return None


def log_length(router):
    return len(router.run("cat %s/zebra.log" % router.gearlogdir))


def log_count(router, text, at):
    log = router.run("cat %s/zebra.log" % router.gearlogdir)[at:]
    return sum(1 for line in log.splitlines() if text in line)


def kernel_marker(router, name):
    """A dummy device name made now, and the wait until zebra has it: zebra
    reads the kernel's link messages in order, so it has handled every one
    from before the marker, and what it decided on them."""
    router.cmd_raises("ip link add %s type dummy" % name)

    def seen():
        out = router.vtysh_cmd("show interface %s json" % name, isjson=True)
        return None if name in out else "zebra has no %s yet" % name

    expect(seen, "zebra read the marker %s" % name)
    router.cmd_raises("ip link del %s" % name)
    expect(device_gone(router, name), "marker %s deleted" % name)


def device_gone(router, name):
    """zebra has no interface name: show interface answers {} for one it
    does not have. A failed show is no answer."""

    def check():
        try:
            out = json.loads(router.vtysh_cmd("show interface %s json" % name))
        except ValueError:
            return "show interface %s json gave no JSON answer" % name
        if out == {}:
            return None
        if out.get(name, {}).get("pseudoInterface"):
            return "zebra keeps %s as a configured interface without device" % name
        return "zebra still has %s" % name

    return check


def test_l3vni_svi_in_another_vrf(tgen):
    """RED's L3VNI 4001 is declared while its device's SVI br4001 is in
    BLUE: zebra has the L3VNI down for vrf-mismatch and sends bgpd no L3VNI
    add. br4001 moves to RED: the L3VNI is up with br4001, without a down
    reason, and is sent."""
    r1 = tgen.gears["r1"]
    merge_base(r1, BASE)
    edits_ok(r1, vrf_edits("merge", SERVICES))
    expect(lambda: check_l3vni(r1, tenantVrf="RED", vxlanIntf="vxlan4001"), "L3VNI")
    expect(
        lambda: check_l3vni(
            r1, state="Down", sviIntf="br4001", downReason="vrf-mismatch"
        ),
        "L3VNI down for vrf-mismatch",
    )
    # the down reason is read from zebra's state when shown, it does not
    # say that zebra has handled what could send the add: bgpd's replay of
    # RED, asked when the commit declared it. A replay asked now answers
    # behind it, and sends the add itself if zebra had the L3VNI up.
    result = evpn_zebra_replay_barrier(r1, "RED")
    assert result is None, result
    assert l3vni_counts(r1)[0] == 0, l3vni_counts(r1)

    r1.cmd_raises("ip link set br4001 master RED")
    expect(
        lambda: check_l3vni(r1, state="Up", sviIntf="br4001", downReason=None),
        "L3VNI up",
    )
    expect(lambda: None if l3vni_counts(r1)[0] > 0 else "no L3VNI add", "sent")


def test_l3vni_svi_moves_to_another_vrf(tgen):
    """br4001 moves from RED to BLUE: the L3VNI goes down for vrf-mismatch
    in show evpn vni and show vrf vni, zebra sends bgpd an L3VNI delete and
    warns once. br4001 back in RED: the L3VNI is up without a down reason
    and is sent again."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    adds, deletes = l3vni_counts(r1)

    r1.cmd_raises("ip link set br4001 master BLUE")
    expect(
        lambda: check_l3vni(
            r1, state="Down", sviIntf="br4001", downReason="vrf-mismatch"
        ),
        "L3VNI down for vrf-mismatch",
    )
    expect(
        lambda: check_vrf_vni(r1, state="Down", downReason="vrf-mismatch"),
        "show vrf vni: down for vrf-mismatch",
    )
    expect(
        lambda: None if l3vni_counts(r1)[1] > deletes else "no L3VNI delete",
        "L3VNI delete sent",
    )
    expect(
        lambda: None if log_count(r1, VRF_MISMATCH, at) else "no vrf-mismatch warning",
        "warned",
    )

    r1.cmd_raises("ip link set br4001 master RED")
    expect(
        lambda: check_l3vni(r1, state="Up", sviIntf="br4001", downReason=None),
        "L3VNI up again",
    )
    expect(lambda: check_vrf_vni(r1, state="Up", downReason=None), "show vrf vni: up")
    expect(
        lambda: None if l3vni_counts(r1)[0] > adds else "no L3VNI add",
        "L3VNI add sent",
    )
    assert log_count(r1, VRF_MISMATCH, at) == 1, "warned %d times" % log_count(
        r1, VRF_MISMATCH, at
    )


def test_anycast_mac_stays_with_another_macvlan(tgen):
    """Two MAC-VLANs on br4001, v1 up last: the MAC of v0, the lower interface
    index, stays the router MAC, as after a restart of zebra. v0 goes down while
    v1 stays up: v1's MAC is the router MAC, not the SVI's. v0 up again: v0's."""
    r1 = tgen.gears["r1"]
    for name, mac in (("br4001-v0", MAC_V0), ("br4001-v1", MAC_V1)):
        r1.cmd_raises(
            "ip link add link br4001 name %s address %s type macvlan mode private"
            % (name, mac)
        )
        r1.cmd_raises("ip link set %s master RED" % name)
        r1.cmd_raises("ip link set %s up" % name)
        expect(lambda: check_l3vni(r1, routerMac=MAC_V0), "router MAC v0")
    kernel_marker(r1, "markv1")
    assert check_l3vni(r1, state="Up", routerMac=MAC_V0) is None, l3vni(r1)
    r1.cmd_raises("ip link set br4001-v0 down")
    expect(lambda: check_l3vni(r1, state="Up", routerMac=MAC_V1), "router MAC v1")
    r1.cmd_raises("ip link set br4001-v0 up")
    expect(lambda: check_l3vni(r1, state="Up", routerMac=MAC_V0), "router MAC v0")
    r1.cmd_raises("ip link set br4001-v1 down")
    expect(lambda: check_l3vni(r1, state="Up", routerMac=MAC_V0), "router MAC v0")


BOTH_4001 = ["vxlan4001", "vxlan4001b"]
BOTH_110 = ["vxlan110", "vxlan110b"]


def present(router, name):
    "Whether the kernel has the device name."
    status, _, _ = router.net.cmd_status("ip link show %s" % name, warn=False)
    return status == 0


def del_link(router, name):
    "The kernel device name deleted where it exists, a failed delete raises."
    if present(router, name):
        router.cmd_raises("ip link del %s" % name)


def ambiguity_said(router, vni, names, at):
    "zebra warned after the log offset at that the devices names carry vni."
    log = router.run("cat %s/zebra.log" % router.gearlogdir)[at:]
    for line in log.splitlines():
        if "VNI %d is carried by" % vni in line and "ambiguous" in line:
            if all(name in line for name in names):
                return None
    return "zebra did not say that %s carry VNI %d" % (names, vni)


def check_ambiguous(out, vni, kind, names, **fields):
    """A show evpn vni N json answer: vni of type kind (None: no type) is
    down as ambiguous, carried by exactly the devices names, with fields."""
    want = {"vni": vni, "type": kind, "downReason": "ambiguous"}
    if kind is None:
        del want["type"]
    want.update(fields)
    result = topotest.json_cmp(out, want)
    if result is not None:
        return result
    got = sorted(out.get("ambiguousVxlanIntfs", []))
    if got != sorted(names):
        return "ambiguous devices %s, not %s" % (got, sorted(names))
    return None


def l3vni_ambiguous(router):
    return check_ambiguous(
        l3vni(router), 4001, "L3", BOTH_4001, state="Down", vxlanIntf="None"
    )


def l3vni_up_on(router, dev, svi):
    "zebra's L3VNI 4001 is up on dev with svi, with no ambiguity."
    return check_l3vni(
        router,
        state="Up",
        vxlanIntf=dev,
        sviIntf=svi,
        downReason=None,
        ambiguousVxlanIntfs=None,
    )


def test_second_device_takes_the_l3vni_down(tgen):
    """vxlan4001b carries 4001 too, in br4001b of RED: the L3VNI has no
    device, it is down as ambiguous with both devices, zebra says so and
    sends bgpd an L3VNI delete. vxlan4001b deleted: 4001 is up on vxlan4001
    with br4001 again and bgpd gets an L3VNI add."""
    r1 = tgen.gears["r1"]
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    adds, deletes = l3vni_counts(r1)
    at = log_length(r1)
    try:
        add_bridge(r1, "br4001b", "RED")
        add_vxlan(r1, "vxlan4001b", 4001, 4790, "br4001b")
        expect(lambda: ambiguity_said(r1, 4001, BOTH_4001, at), "ambiguity said")
        expect(lambda: l3vni_ambiguous(r1), "L3VNI ambiguous")
        expect(
            lambda: None if l3vni_counts(r1)[1] > deletes else "no L3VNI delete",
            "L3VNI delete sent",
        )
        adds = l3vni_counts(r1)[0]
    finally:
        del_link(r1, "vxlan4001b")
        del_link(r1, "br4001b")
    expect(device_gone(r1, "vxlan4001b"), "vxlan4001b deleted")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    expect(
        lambda: None if l3vni_counts(r1)[0] > adds else "no L3VNI add",
        "L3VNI add sent",
    )


def test_first_device_deleted_second_takes(tgen):
    """vxlan4001b in br4001b again: ambiguous. vxlan4001 deleted: 4001 is
    up on vxlan4001b with br4001b, as on a new device. Restored: vxlan4001b
    deleted, vxlan4001 made again in br4001: up on vxlan4001."""
    r1 = tgen.gears["r1"]
    try:
        add_bridge(r1, "br4001b", "RED")
        add_vxlan(r1, "vxlan4001b", 4001, 4790, "br4001b")
        expect(lambda: l3vni_ambiguous(r1), "L3VNI ambiguous")
        r1.cmd_raises("ip link del vxlan4001")
        expect(device_gone(r1, "vxlan4001"), "vxlan4001 deleted")
        expect(lambda: l3vni_up_on(r1, "vxlan4001b", "br4001b"), "L3VNI on vxlan4001b")
    finally:
        del_link(r1, "vxlan4001b")
        del_link(r1, "br4001b")
        if not present(r1, "vxlan4001"):
            add_vxlan(r1, "vxlan4001", 4001, 4789, "br4001")
    expect(device_gone(r1, "vxlan4001b"), "vxlan4001b deleted")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")


R2_NET = "10.20.1.0/24"


def r2_redistribute(r2, vrf, present):
    "r2's redistribution of its connected routes in IPv4 unicast of vrf, or none."
    if not present:
        edit_ok(
            r2,
            "remove",
            "/frr-vrf:vrf[name='%s']/frr-bgp:bgp/address-family"
            "/ipv4-unicast/redistribute[protocol='connected']" % vrf,
        )
        return
    family = {"ipv4-unicast": {"redistribute": [{"protocol": "connected"}]}}
    edit_ok(
        r2,
        "merge",
        vrf_xpath(vrf),
        {"frr-vrf:vrf": [{"name": vrf, "frr-bgp:bgp": {"address-family": family}}]},
    )


def kernel_rows(router, cmd):
    "The rows the kernel answers to the ip or bridge command cmd with -j: a failed command fails."
    out = router.cmd_raises(cmd).strip()
    return json.loads(out) if out else []


def r2_rows_at_r1(router, rmac):
    """What r1's kernel has of r2's L3VNI 4001 behind its router MAC rmac:
    the next hop 10.0.0.2 on the SVI br4001, the router MAC's entries on
    vxlan4001 and the route to r2's subnet in RED's table."""
    neigh = [
        row
        for row in kernel_rows(router, "ip -j neigh show dev br4001")
        if row.get("dst") == LO["r2"]
    ]
    fdb = [
        row
        for row in kernel_rows(router, "bridge -j fdb show dev vxlan4001")
        if row.get("mac") == rmac
    ]
    route = kernel_rows(router, "ip -j route show table 10 %s" % R2_NET)
    return neigh, fdb, route


def r2_rows_installed(router, rmac):
    def check():
        neigh, fdb, route = r2_rows_at_r1(router, rmac)
        if not [row for row in neigh if row.get("lladdr") == rmac]:
            return "no next hop 10.0.0.2 with %s on br4001: %s" % (rmac, neigh)
        if not [row for row in fdb if row.get("dst") == LO["r2"]]:
            return "no entry of %s to 10.0.0.2 on vxlan4001: %s" % (rmac, fdb)
        if not route:
            return "no route to %s in RED" % R2_NET
        return None

    return check


def r2_rows_removed(router, rmac):
    def check():
        neigh, fdb, route = r2_rows_at_r1(router, rmac)
        if neigh or fdb or route:
            return "r1's kernel keeps %s" % ((neigh, fdb, route),)
        return None

    return check


def r2_l3vni_up(r2):
    """r2's L3VNI 4001 up (vxlan4001 in br4001 of RED) with its subnet
    R2_NET in RED, announced: r2's router MAC, br4001's MAC."""
    add_bridge(r2, "br4001", "RED")
    add_vxlan(r2, "vxlan4001", 4001, 4789, "br4001")
    r2.cmd_raises("ip link add red2 type dummy")
    r2.cmd_raises("ip link set red2 master RED")
    r2.cmd_raises("ip addr add 10.20.1.2/24 dev red2")
    r2.cmd_raises("ip link set red2 up")
    r2_redistribute(r2, "RED", True)
    return link_mac(r2, "br4001")


def r2_l3vni_gone(r2):
    r2_redistribute(r2, "RED", False)
    del_link(r2, "red2")
    del_link(r2, "vxlan4001")
    del_link(r2, "br4001")


def test_ambiguity_removes_the_remote_rows(tgen):
    """r2 has its L3VNI 4001 up and announces its subnet in RED: r1's
    kernel has r2's router MAC on vxlan4001, the next hop 10.0.0.2 on
    br4001 and the route. vxlan4001b makes 4001 ambiguous while vxlan4001
    and br4001 stay: the three rows go from r1's kernel. vxlan4001b
    deleted: 4001 is up on vxlan4001 and the rows are back. vxlan4001
    leaves br4001 and stays up: the rows go (the device's own entry of
    the router MAC too), back in br4001 they are back."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    try:
        rmac = r2_l3vni_up(r2)
        expect(r2_rows_installed(r1, rmac), "r2's rows at r1")

        try:
            add_bridge(r1, "br4001b", "RED")
            add_vxlan(r1, "vxlan4001b", 4001, 4790, "br4001b")
            expect(lambda: l3vni_ambiguous(r1), "L3VNI ambiguous")
            assert present(r1, "vxlan4001") and present(r1, "br4001")
            expect(r2_rows_removed(r1, rmac), "r2's rows gone with the ambiguity")
        finally:
            del_link(r1, "vxlan4001b")
            del_link(r1, "br4001b")
        expect(device_gone(r1, "vxlan4001b"), "vxlan4001b deleted")
        expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up again")
        expect(r2_rows_installed(r1, rmac), "r2's rows at r1 again")

        try:
            r1.cmd_raises("ip link set vxlan4001 nomaster")
            expect(r2_rows_removed(r1, rmac), "r2's rows gone with the bridge")
        finally:
            r1.cmd_raises("ip link set vxlan4001 master br4001")
        expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up in br4001")
        expect(r2_rows_installed(r1, rmac), "r2's rows at r1 in br4001")
    finally:
        r2_l3vni_gone(r2)
    expect(r2_rows_removed(r1, rmac), "r2's rows gone with its L3VNI")


def test_device_up_before_attach(tgen):
    """vxlan4001 deleted: 4001 has no device. A new vxlan4001 is up before
    it is attached to br4001 (up through d4001, with v0 up): attached, 4001
    is up with br4001 and v0's MAC."""
    r1 = tgen.gears["r1"]
    try:
        r1.cmd_raises("ip link del vxlan4001")
        expect(device_gone(r1, "vxlan4001"), "vxlan4001 deleted")
        expect(
            lambda: check_l3vni(r1, state="Down", downReason="no-vxlan-device"),
            "L3VNI down",
        )

        r1.cmd_raises(
            "ip link add vxlan4001 type vxlan id 4001 dstport 4789 local %s nolearning"
            % LO["r1"]
        )
        r1.cmd_raises("ip link set vxlan4001 addrgenmode none")
        r1.cmd_raises("ip link set vxlan4001 up")
        expect(lambda: check_l3vni(r1, vxlanIntf="vxlan4001"), "bound to vxlan4001")
        r1.cmd_raises("ip link set vxlan4001 master br4001")
        expect(
            lambda: check_l3vni(r1, state="Up", sviIntf="br4001", routerMac=MAC_V0),
            "L3VNI up after the attach",
        )
    finally:
        if not present(r1, "vxlan4001"):
            add_vxlan(r1, "vxlan4001", 4001, 4789, "br4001")
        r1.cmd_raises("ip link set vxlan4001 master br4001")
        r1.cmd_raises("ip link set vxlan4001 up")


def vni110(router):
    return router.vtysh_cmd("show evpn vni 110 json", isjson=True)


def access_vlan(router, dev):
    "VLAN 10 of brv is VNI 110's on dev (show evpn access-vlan)."
    out = router.vtysh_cmd("show evpn access-vlan brv 10 json", isjson=True)
    return topotest.json_cmp(out, {"vlan": 10, "vxlanIf": dev, "vni": 110})


def l2vni_up_on(router, dev):
    "zebra's L2VNI 110 is on dev with VLAN 10 of brv, bgpd's bd110 is live."
    result = topotest.json_cmp(
        vni110(router),
        {
            "vni": 110,
            "type": "L2",
            "vxlanInterface": dev,
            "downReason": None,
            "ambiguousVxlanIntfs": None,
        },
    )
    if result is not None:
        return "zebra: %s" % result
    result = access_vlan(router, dev)
    if result is not None:
        return "access VLAN: %s" % result
    return check_bd110(router, "RED", None)


def l2vni_ambiguous(router):
    "zebra's VNI 110 is down as ambiguous, bgpd's bd110 is not live."
    result = check_ambiguous(vni110(router), 110, "L2", BOTH_110)
    if result is not None:
        return "zebra: %s" % result
    out = bgpd_vni(router, 110)
    if out is None:
        return "bgpd gave no answer"
    if str(out.get("vni")) != "110" or out.get("inKernel") != "False":
        return "bd110 is not held, or live: %s" % out
    return None


def add_vxlan110b(router):
    add_vxlan(router, "vxlan110b", 110, 4790, "brv")
    vlan_port(router, "vxlan110b", 10)


def test_second_device_takes_the_l2vni_down(tgen):
    """vxlan110 down, vxlan110b maps VNI 110 to VLAN 10 of brv too,
    vxlan110 up again: VNI 110 is down as ambiguous with both devices and
    bgpd's bd110 is not live. vxlan110b deleted: 110 is up on vxlan110,
    VLAN 10 of brv is 110's on vxlan110 (the SVI's neighbors find the VNI
    through it) and bd110 is live."""
    r1 = tgen.gears["r1"]
    expect(lambda: l2vni_up_on(r1, "vxlan110"), "L2VNI 110 on vxlan110")
    try:
        r1.cmd_raises("ip link set vxlan110 down")
        add_vxlan110b(r1)
        expect(lambda: l2vni_ambiguous(r1), "VNI 110 ambiguous")
        r1.cmd_raises("ip link set vxlan110 up")
        kernel_marker(r1, "mark110a")
        expect(lambda: l2vni_ambiguous(r1), "VNI 110 ambiguous with vxlan110 up")
    finally:
        del_link(r1, "vxlan110b")
        r1.cmd_raises("ip link set vxlan110 up")
    expect(device_gone(r1, "vxlan110b"), "vxlan110b deleted")
    expect(lambda: l2vni_up_on(r1, "vxlan110"), "L2VNI 110 on vxlan110 again")


def test_first_l2_device_deleted_second_takes(tgen):
    """vxlan110b on VLAN 10 of brv again: ambiguous. vxlan110 deleted: 110
    is up on vxlan110b with VLAN 10 and bd110 is live. Restored: vxlan110b
    deleted, vxlan110 made again on VLAN 10."""
    r1 = tgen.gears["r1"]
    try:
        add_vxlan110b(r1)
        expect(lambda: l2vni_ambiguous(r1), "VNI 110 ambiguous")
        r1.cmd_raises("ip link del vxlan110")
        expect(device_gone(r1, "vxlan110"), "vxlan110 deleted")
        expect(lambda: l2vni_up_on(r1, "vxlan110b"), "L2VNI 110 on vxlan110b")
    finally:
        del_link(r1, "vxlan110b")
        if not present(r1, "vxlan110"):
            add_vxlan(r1, "vxlan110", 110, 4789, "brv")
            vlan_port(r1, "vxlan110", 10)
    expect(device_gone(r1, "vxlan110b"), "vxlan110b deleted")
    expect(lambda: l2vni_up_on(r1, "vxlan110"), "L2VNI 110 on vxlan110 again")


def all_vnis(router):
    "zebra's VNIs by number (show evpn vni json), None without an answer."
    return router.vtysh_json("show evpn vni json")


def test_views_of_ambiguous_vnis(tgen):
    """Three devices of 4001 and two of 110 (declared) and of 130 (not
    declared): show evpn vni 4001 and show vrf RED vni name all three
    devices of 4001. 110 is down as ambiguous in show evpn vni 110 and in
    the list of all VNIs. 130 is in neither: no VNI is declared for it."""
    r1 = tgen.gears["r1"]
    three = ["vxlan4001", "vxlan4001b", "vxlan4001c"]
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    expect(lambda: l2vni_up_on(r1, "vxlan110"), "L2VNI 110 on vxlan110")
    try:
        add_bridge(r1, "br4001b", "RED")
        add_vxlan(r1, "vxlan4001b", 4001, 4790, "br4001b")
        add_vxlan(r1, "vxlan4001c", 4001, 4791, "br4001b")
        add_vxlan110b(r1)
        for name, port in (("vxlan130", 4789), ("vxlan130b", 4790)):
            r1.cmd_raises(
                "ip link add %s type vxlan id 130 dstport %d local %s nolearning"
                % (name, port, LO["r1"])
            )
        kernel_marker(r1, "markviews")

        expect(
            lambda: check_ambiguous(
                l3vni(r1), 4001, "L3", three, state="Down", vxlanIntf="None"
            ),
            "L3VNI ambiguous with three devices",
        )

        def vrf_view():
            out = r1.vtysh_json("show vrf RED vni json")
            if out is None:
                return "show vrf RED vni json gave no answer"
            rows = [row for row in out.get("vrfs", []) if row.get("vni") == 4001]
            if len(rows) != 1:
                return "no single row of 4001: %s" % out
            return check_ambiguous(rows[0], 4001, None, three, state="Down")

        expect(vrf_view, "show vrf RED vni names the three devices")
        expect(lambda: l2vni_ambiguous(r1), "VNI 110 ambiguous")

        def inventory():
            out = all_vnis(r1)
            if out is None:
                return "show evpn vni json gave no answer"
            if "130" in out:
                return "130 is listed: %s" % out["130"]
            return check_ambiguous(out.get("110", {}), 110, "L2", BOTH_110)

        expect(inventory, "the list of all VNIs")
        out = r1.vtysh_json("show evpn vni 130 json")
        assert out == {}, "show evpn vni 130 json: %s" % out
    finally:
        for name in ("vxlan4001b", "vxlan4001c", "br4001b", "vxlan110b"):
            del_link(r1, name)
        del_link(r1, "vxlan130")
        del_link(r1, "vxlan130b")
    expect(device_gone(r1, "vxlan4001c"), "vxlan4001c deleted")
    expect(device_gone(r1, "vxlan110b"), "vxlan110b deleted")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    expect(lambda: l2vni_up_on(r1, "vxlan110"), "L2VNI 110 on vxlan110")


def test_zebra_restart_with_two_devices(tgen):
    """vxlan4001b in br4001b and vxlan110b on VLAN 10 of brv, then r1's
    zebra restarted: L3VNI 4001 and L2VNI 110 are down as ambiguous. The
    second devices deleted: both are up on the first ones again. zebra
    starts with frr.conf replayed: the tests after this one read zebra's
    vxlan debug lines."""
    r1 = tgen.gears["r1"]
    try:
        add_bridge(r1, "br4001b", "RED")
        add_vxlan(r1, "vxlan4001b", 4001, 4790, "br4001b")
        add_vxlan110b(r1)
        expect(lambda: l3vni_ambiguous(r1), "L3VNI ambiguous")
        expect(lambda: l2vni_ambiguous(r1), "VNI 110 ambiguous")
        r1.net.killRouterDaemons(["zebra"])
        error = r1.net.startRouterDaemons(["zebra"])
        assert error == "", "starting zebra: %s" % error
        expect(lambda: l3vni_ambiguous(r1), "L3VNI ambiguous after the restart")
        expect(lambda: l2vni_ambiguous(r1), "VNI 110 ambiguous after the restart")
    finally:
        del_link(r1, "vxlan4001b")
        del_link(r1, "br4001b")
        del_link(r1, "vxlan110b")
    expect(device_gone(r1, "vxlan4001b"), "vxlan4001b deleted")
    expect(device_gone(r1, "vxlan110b"), "vxlan110b deleted")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    expect(lambda: l2vni_up_on(r1, "vxlan110"), "L2VNI 110 on vxlan110")


def rmac_gone(router, rmac):
    "A check: r1's kernel has no entry of the router MAC rmac on vxlan4001."

    def check():
        fdb = [
            row
            for row in kernel_rows(router, "bridge -j fdb show dev vxlan4001")
            if row.get("mac") == rmac
        ]
        return "vxlan4001 keeps %s" % fdb if fdb else None

    return check


def start_waits(router):
    """The seconds zebra's start still has, None when it is over. Rows that nobody
    names stay so long."""
    rows = router.vtysh_cmd("show evpn json", isjson=True)["leftoverRows"]
    return None if rows["startOver"] else rows["startEndsInSeconds"]


def goes_with_the_start(router, rows, what):
    """Each of rows() is in the kernel until zebra's start is over, and none
    of them a few seconds later."""
    looks = []

    def start_over():
        there = rows()
        # asked behind the rows: they were read while the start went on
        left = start_waits(router)
        if left is None:
            return None
        assert all(there), "%s, %s s before the end: %s" % (what, left, there)
        looks.append(left)
        return "%s s left" % left

    expect(start_over, "the end of zebra's start")
    assert looks, "%s: the start was over before anybody looked" % what
    topotest.expect_within(
        lambda: [row for row in rows() if row], [], 10, "%s behind the end" % what
    )


def restart_zebra(router, options):
    "r1's zebra stopped and started again with options."
    router.net.killRouterDaemons(["zebra"])
    router.net.daemons_options["zebra"] = options
    error = router.net.startRouterDaemons(["zebra"])
    assert error == "", "starting zebra: %s" % error


def test_second_device_while_zebra_is_away(tgen):
    """r2 announces its subnet behind 4001: r1's kernel has r2's router MAC
    on vxlan4001. r1's zebra stopped, the kernel keeps the entries.
    vxlan4001b made while zebra is away, zebra started gracefully: 4001 is
    ambiguous. r2's router MAC on vxlan4001 and its next hop on br4001 stay
    until the start is over, then they go. vxlan4001b deleted: 4001 is up on
    vxlan4001 with r2's router MAC. zebra started once more without the
    graceful start, for the tests after this one."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    options = r1.net.daemons_options.get("zebra", "")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    try:
        rmac = r2_l3vni_up(r2)
        expect(r2_rows_installed(r1, rmac), "r2's rows at r1")
        try:
            r1.net.killRouterDaemons(["zebra"])
            assert rmac_gone(r1, rmac)() is not None, "the kernel lost r2's MAC"
            add_bridge(r1, "br4001b", "RED")
            add_vxlan(r1, "vxlan4001b", 4001, 4790, "br4001b")
            r1.net.daemons_options["zebra"] = (options + " -K15").strip()
            error = r1.net.startRouterDaemons(["zebra"])
            assert error == "", "starting zebra: %s" % error
            expect(lambda: l3vni_ambiguous(r1), "L3VNI ambiguous after the restart")
            goes_with_the_start(
                r1,
                lambda: r2_rows_at_r1(r1, rmac)[:2],
                "r2's next hop and router MAC under the ambiguous VNI",
            )
            assert l3vni_ambiguous(r1) is None, "the L3VNI is not ambiguous any more"
        finally:
            del_link(r1, "vxlan4001b")
            del_link(r1, "br4001b")
        expect(device_gone(r1, "vxlan4001b"), "vxlan4001b deleted")
        expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up again")
        expect(r2_rows_installed(r1, rmac), "r2's rows at r1 again")
    finally:
        r2_l3vni_gone(r2)
        restart_zebra(r1, options)
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up after zebra")


# a MAC of the single VXLAN device's VNI 200 on VLAN 20, and a VTEP no one has
MAC_SVD = "00:00:5e:00:02:01"
VTEP_ROW = "10.0.0.9"
STATIC_MARK = "10.99.99.0/24"


def fdb_rows(router, dev, mac):
    "The kernel's entries of mac on dev."
    return [
        row
        for row in kernel_rows(router, "bridge -j fdb show dev %s" % dev)
        if row.get("mac") == mac
    ]


def flood_row(router, dev):
    "The kernel's flood entries of dev to VTEP_ROW."
    return [
        row
        for row in fdb_rows(router, dev, "00:00:00:00:00:00")
        if row.get("dst") == VTEP_ROW
    ]


def svd_rows(router):
    "The bridge's entry of MAC_SVD on VLAN 20 of vxsvd, and vxsvd's own one."
    rows = fdb_rows(router, "vxsvd", MAC_SVD)
    bridge = [row for row in rows if row.get("vlan") == 20 and not row.get("dst")]
    own = [row for row in rows if row.get("dst") == VTEP_ROW]
    return bridge, own


def test_graceful_start_cleans_only_its_own_rows(tgen):
    """A single VXLAN device vxsvd on the VLAN-aware bridge brs carries VNI
    200 on VLAN 20, the bridge has MAC_SVD on VLAN 20 of vxsvd. VNI 130,
    which the model does not declare, is carried by vxlan130 (in brs) and
    vxlan130b. vxlan110b makes the declared VNI 110 ambiguous. While zebra
    is away the kernel gets a flood entry of 110 on vxlan110 with zebra's mark,
    one of 130 on vxlan130 without it, and vxsvd's own entry of MAC_SVD for
    VNI 110, which vxsvd does not carry. zebra started gracefully removes the
    entries of 110 when its start is over, vxsvd's own one not before. The
    bridge's entry of VNI 200 on VLAN 20 stays, and so does the flood entry of
    130."""
    r1 = tgen.gears["r1"]
    options = r1.net.daemons_options.get("zebra", "")
    expect(lambda: l2vni_up_on(r1, "vxlan110"), "L2VNI 110 on vxlan110")
    devices = ("vxlan110b", "vxlan130b", "vxlan130", "vxsvd", "brs")
    marked = False
    try:
        r1.cmd_raises("ip link add brs type bridge vlan_filtering 1")
        r1.cmd_raises("ip link set brs up")
        r1.cmd_raises(
            "ip link add vxsvd type vxlan dstport 4791 local %s nolearning external"
            % LO["r1"]
        )
        r1.cmd_raises("ip link set vxsvd master brs addrgenmode none")
        r1.cmd_raises("bridge link set dev vxsvd vlan_tunnel on")
        r1.cmd_raises("bridge vlan add dev vxsvd vid 20")
        r1.cmd_raises("bridge vlan add dev vxsvd vid 20 tunnel_info id 200")
        r1.cmd_raises("ip link set vxsvd up")
        add_vxlan(r1, "vxlan130", 130, 4792, "brs")
        r1.cmd_raises(
            "ip link add vxlan130b type vxlan id 130 dstport 4793 local %s nolearning"
            % LO["r1"]
        )
        r1.cmd_raises("ip link set vxlan130b addrgenmode none")
        r1.cmd_raises("ip link set vxlan130b up")
        add_vxlan110b(r1)
        expect(lambda: l2vni_ambiguous(r1), "VNI 110 ambiguous")
        r1.net.killRouterDaemons(["zebra"])
        r1.cmd_raises("bridge fdb add %s dev vxsvd vlan 20 master static" % MAC_SVD)
        r1.cmd_raises(
            "bridge fdb add %s dev vxsvd dst %s src_vni 110 self dynamic extern_learn"
            % (MAC_SVD, VTEP_ROW)
        )
        for dev, mark in (("vxlan110", " sticky router"), ("vxlan130", "")):
            r1.cmd_raises(
                "bridge fdb append 00:00:00:00:00:00 dev %s dst %s self permanent%s"
                % (dev, VTEP_ROW, mark)
            )
        bridge, own = svd_rows(r1)
        assert bridge and own, "vxsvd's entries not made: %s %s" % (bridge, own)
        r1.net.daemons_options["zebra"] = (options + " -K15").strip()
        error = r1.net.startRouterDaemons(["zebra"])
        assert error == "", "starting zebra: %s" % error
        # The removal of the entries of 110 shows that zebra has gone
        # through the kernel's FDB, the flood entry of 130 among it
        goes_with_the_start(
            r1, lambda: [svd_rows(r1)[1]], "vxsvd's own entry of VNI 110"
        )
        expect(
            lambda: flood_row(r1, "vxlan110") or None, "the flood entry of 110 removed"
        )
        # a route zebra installs after the cleanup: the kernel has had
        # every request zebra made before it
        static_model.config(
            r1, "configure terminal\nip route %s blackhole\n" % STATIC_MARK
        )
        marked = True
        expect(
            lambda: (
                None
                if kernel_rows(r1, "ip -j route show %s" % STATIC_MARK)
                else "no route to %s" % STATIC_MARK
            ),
            "zebra installed the route to %s" % STATIC_MARK,
        )
        lost = []
        if not svd_rows(r1)[0]:
            lost.append("the bridge's entry of VNI 200 on VLAN 20 of vxsvd")
        if not flood_row(r1, "vxlan130"):
            lost.append("the flood entry of the undeclared VNI 130")
        assert not lost, "the graceful start removed %s" % " and ".join(lost)
    finally:
        if marked:
            static_model.config(
                r1, "configure terminal\nno ip route %s blackhole\n" % STATIC_MARK
            )
        for dev in devices:
            del_link(r1, dev)
        if flood_row(r1, "vxlan110"):
            r1.cmd_raises(
                "bridge fdb del 00:00:00:00:00:00 dev vxlan110 dst %s self" % VTEP_ROW
            )
        restart_zebra(r1, options)
    for dev in devices:
        expect(device_gone(r1, dev), "%s deleted" % dev)
    expect(lambda: l2vni_up_on(r1, "vxlan110"), "L2VNI 110 on vxlan110 again")


def test_detached_device_takes_the_l3vni_down(tgen):
    """vxlan4001 leaves br4001, which stays up with d4001, and stays up
    itself: the L3VNI is down for no-bridge without an SVI, and zebra sends
    bgpd an L3VNI delete. RED's replay: zebra sends no L3VNI add. vxlan4001
    attached again: up and sent. (A frr-services L3VNI has no
    prefix-routes-only, the filter is a legacy l3vni-id's: its change is no
    path of this fixture.)"""
    r1 = tgen.gears["r1"]
    expect(lambda: check_l3vni(r1, state="Up", sviIntf="br4001"), "L3VNI up")
    adds, deletes = l3vni_counts(r1)

    r1.cmd_raises("ip link set vxlan4001 nomaster")
    try:
        expect(
            lambda: check_l3vni(
                r1, state="Down", downReason="no-bridge", sviIntf="None"
            ),
            "L3VNI down for no-bridge",
        )
        expect(
            lambda: None if l3vni_counts(r1)[1] > deletes else "no L3VNI delete",
            "L3VNI delete sent",
        )
        # The kernel takes the device's VLAN away before its master, and
        # zebra answers that first event with a delete and an add: the adds
        # are counted from the down state on.
        adds = l3vni_counts(r1)[0]
        result = evpn_zebra_replay_barrier(r1, "RED")
        assert result is None, result
        assert l3vni_counts(r1)[0] == adds, (l3vni_counts(r1), adds)
        assert check_l3vni(r1, state="Down", downReason="no-bridge") is None, l3vni(r1)
    finally:
        # the tests after this one start from vxlan4001 in br4001
        r1.cmd_raises("ip link set vxlan4001 master br4001")
    expect(
        lambda: check_l3vni(r1, state="Up", sviIntf="br4001", downReason=None),
        "L3VNI up again",
    )
    expect(
        lambda: None if l3vni_counts(r1)[0] > adds else "no L3VNI add",
        "L3VNI add sent",
    )


def test_device_moved_to_a_bridge_that_is_down(tgen):
    """br4001c in RED stays down. vxlan4001 moves from br4001 to br4001c in
    one command: zebra sends bgpd an L3VNI delete and has the L3VNI down for
    svi-down, the SVI is br4001c. Back in br4001: up again."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add br4001c type bridge")
    r1.cmd_raises("ip link set br4001c master RED")
    expect(lambda: check_l3vni(r1, state="Up", sviIntf="br4001"), "L3VNI up")
    deletes = l3vni_counts(r1)[1]

    r1.cmd_raises("ip link set vxlan4001 master br4001c")
    try:
        expect(
            lambda: check_l3vni(
                r1,
                state="Down",
                downReason="svi-down",
                bridge="br4001c",
                sviIntf="br4001c",
            ),
            "L3VNI down for svi-down",
        )
        expect(
            lambda: None if l3vni_counts(r1)[1] > deletes else "no L3VNI delete",
            "L3VNI delete sent",
        )
    finally:
        r1.cmd_raises("ip link set vxlan4001 master br4001")
        r1.cmd_raises("ip link del br4001c")
    expect(
        lambda: check_l3vni(r1, state="Up", sviIntf="br4001", bridge="br4001"),
        "L3VNI up in br4001",
    )


def link_mac(router, name):
    "The MAC address of the kernel device name."
    return json.loads(router.cmd_raises("ip -j link show %s" % name))[0]["address"]


def test_macvlan_of_another_vrf_gives_no_router_mac(tgen):
    """br4001-v2 on br4001 is in BLUE: up, the router MAC stays v0's. v0
    goes down: the router MAC is br4001's, not v2's. v0 up again: v0's."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_l3vni(r1, state="Up", routerMac=MAC_V0), "router MAC v0")
    r1.cmd_raises(
        "ip link add link br4001 name br4001-v2 address %s type macvlan mode private"
        % MAC_V2
    )
    try:
        r1.cmd_raises("ip link set br4001-v2 master BLUE")
        r1.cmd_raises("ip link set br4001-v2 up")
        kernel_marker(r1, "markv2")
        assert check_l3vni(r1, state="Up", routerMac=MAC_V0) is None, l3vni(r1)

        svi_mac = link_mac(r1, "br4001")
        r1.cmd_raises("ip link set br4001-v0 down")
        expect(
            lambda: check_l3vni(r1, state="Up", routerMac=svi_mac),
            "router MAC br4001's",
        )
    finally:
        r1.cmd_raises("ip link set br4001-v0 up")
        del_link(r1, "br4001-v2")
    expect(device_gone(r1, "br4001-v2"), "br4001-v2 deleted")
    expect(lambda: check_l3vni(r1, state="Up", routerMac=MAC_V0), "router MAC v0")


def bgpd_vni(router, vni):
    """bgpd's VNI vni (show bgp l2vpn evpn vni N json), None where bgpd gave
    no JSON object: no answer is no state."""
    try:
        out = json.loads(router.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def check_bd110(router, tenant, reason):
    """zebra's L2VNI 110 is in tenant and up, or down for reason, bgpd's bd110 is
    live or not with it."""
    out = router.vtysh_cmd("show evpn vni 110 json", isjson=True)
    want = {"vni": 110, "type": "L2", "tenantVrf": tenant, "state": "Up"}
    if reason:
        want.update({"state": "Down", "downReason": reason})
    result = topotest.json_cmp(out, want)
    if result is not None:
        return "zebra: %s" % result
    out = bgpd_vni(router, 110)
    if out is None:
        return "bgpd gave no answer"
    want = {"modelReason": "none", "inKernel": "True"}
    if reason:
        want = {"modelReason": "not published", "inKernel": "False"}
    result = topotest.json_cmp(out, want)
    return None if result is None else "bgpd: %s" % result


def test_l2_svi_vrf_move(tgen):
    """brv.10, the SVI of bd110, moves from RED to BLUE: zebra's L2VNI 110
    is down (vrf-mismatch), bgpd's bd110 is not live. Back in RED: tenant RED,
    live."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_bd110(r1, "RED", None), "bd110 live in RED")
    try:
        r1.cmd_raises("ip link set brv.10 master BLUE")
        expect(lambda: check_bd110(r1, "BLUE", "vrf-mismatch"), "bd110 in BLUE")
    finally:
        r1.cmd_raises("ip link set brv.10 master RED")
    expect(lambda: check_bd110(r1, "RED", None), "bd110 live in RED again")


def test_vrf_mismatch_warned_once_per_vrf(tgen):
    """br4001 moves RED, BLUE, GREEN, BLUE: one warning for BLUE, one for
    GREEN, none for BLUE again. Back in RED, then BLUE: warned again."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_l3vni(r1, state="Up", sviIntf="br4001"), "L3VNI up")
    green = VRF_MISMATCH.replace("BLUE", "GREEN")
    at = log_length(r1)
    try:
        r1.cmd_raises("ip link add GREEN type vrf table 30")
        r1.cmd_raises("ip link set GREEN up")
        for step, vrf in enumerate(("BLUE", "GREEN", "BLUE")):
            r1.cmd_raises("ip link set br4001 master %s" % vrf)
            kernel_marker(r1, "markvrf%d" % step)
            expect(
                lambda: check_l3vni(r1, state="Down", downReason="vrf-mismatch"),
                "down in %s" % vrf,
            )
        assert log_count(r1, VRF_MISMATCH, at) == 1, log_count(r1, VRF_MISMATCH, at)
        assert log_count(r1, green, at) == 1, log_count(r1, green, at)

        r1.cmd_raises("ip link set br4001 master RED")
        expect(lambda: check_l3vni(r1, state="Up", sviIntf="br4001"), "L3VNI up")
        r1.cmd_raises("ip link set br4001 master BLUE")
        expect(
            lambda: None
            if log_count(r1, VRF_MISMATCH, at) == 2
            else "not warned again",
            "warned again after RED",
        )
    finally:
        r1.cmd_raises("ip link set br4001 master RED")
        del_link(r1, "GREEN")
    expect(device_gone(r1, "GREEN"), "GREEN deleted")
    expect(lambda: check_l3vni(r1, state="Up", sviIntf="br4001"), "L3VNI up")


def rename(router, old, new):
    "The kernel device old down, renamed new, up."
    router.cmd_raises("ip link set %s down" % old)
    router.cmd_raises("ip link set %s name %s" % (old, new))
    router.cmd_raises("ip link set %s up" % new)


def test_configured_device_renamed(tgen):
    """vxlan4001 has an interface configuration (zebra keeps its interface
    when the device goes). Renamed vxlan4001r: 4001 is up on vxlan4001r,
    the configured vxlan4001 holds nothing. Renamed back: up on
    vxlan4001. Restored: the interface configuration removed, which zebra
    allows only for an interface without its device, so the device is
    vxlan4001r meanwhile. zebra then has no interface vxlan4001 that would
    outlive the device a later test deletes."""
    r1 = tgen.gears["r1"]
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    try:
        r1.vtysh_cmd(
            "configure terminal\ninterface vxlan4001\n description l3vni\nexit\nend",
            raises=True,
        )
        rename(r1, "vxlan4001", "vxlan4001r")
        expect(lambda: l3vni_up_on(r1, "vxlan4001r", "br4001"), "L3VNI on vxlan4001r")
        rename(r1, "vxlan4001r", "vxlan4001")
        expect(
            lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI on vxlan4001 again"
        )
    finally:
        if present(r1, "vxlan4001"):
            rename(r1, "vxlan4001", "vxlan4001r")
        expect(lambda: l3vni_up_on(r1, "vxlan4001r", "br4001"), "L3VNI on vxlan4001r")
        r1.vtysh_cmd("configure terminal\nno interface vxlan4001\nend", raises=True)
        expect(device_gone(r1, "vxlan4001"), "interface vxlan4001 unconfigured")
        rename(r1, "vxlan4001r", "vxlan4001")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI on vxlan4001")


def test_svi_found_past_a_port_without_vni(tgen):
    """vxamb, a port of br4001 before vxlan4001 (made again after it),
    carries VNI 120, which vxamb2 carries too: 120 has no object. br4001
    moves to BLUE: zebra finds 4001 through vxlan4001 all the same, the
    L3VNI is down for vrf-mismatch and bgpd gets an L3VNI delete. Back in
    RED: up, and bgpd gets an add."""
    r1 = tgen.gears["r1"]
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    try:
        add_vxlan(r1, "vxamb", 120, 4791, "br4001")
        r1.cmd_raises(
            "ip link add vxamb2 type vxlan id 120 dstport 4792 local %s nolearning"
            % LO["r1"]
        )
        r1.cmd_raises("ip link del vxlan4001")
        expect(device_gone(r1, "vxlan4001"), "vxlan4001 deleted")
        add_vxlan(r1, "vxlan4001", 4001, 4789, "br4001")
        expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up again")
        kernel_marker(r1, "markamb")
        adds, deletes = l3vni_counts(r1)

        r1.cmd_raises("ip link set br4001 master BLUE")
        expect(
            lambda: check_l3vni(r1, state="Down", downReason="vrf-mismatch"),
            "L3VNI down for vrf-mismatch",
        )
        expect(
            lambda: None if l3vni_counts(r1)[1] > deletes else "no L3VNI delete",
            "L3VNI delete sent",
        )
        r1.cmd_raises("ip link set br4001 master RED")
        expect(
            lambda: check_l3vni(r1, state="Up", sviIntf="br4001", downReason=None),
            "L3VNI up in RED",
        )
        expect(
            lambda: None if l3vni_counts(r1)[0] > adds else "no L3VNI add",
            "L3VNI add sent",
        )
    finally:
        del_link(r1, "vxamb")
        del_link(r1, "vxamb2")
        r1.cmd_raises("ip link set br4001 master RED")
        if not present(r1, "vxlan4001"):
            add_vxlan(r1, "vxlan4001", 4001, 4789, "br4001")
    expect(device_gone(r1, "vxamb"), "vxamb deleted")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")


def test_survivor_with_its_link_in_another_namespace(tgen):
    """vxfor, a device of 4001 made in r2's namespace and moved to r1 (its
    link stays in r2's), in br4001b of RED: 4001 is ambiguous with
    vxlan4001. vxlan4001 deleted: vxfor is left alone and is 4001's, but no
    VNI serves on a device whose link is in another namespace:
    link-other-namespace is the reason.
    Restored: vxfor deleted, vxlan4001 made again in br4001."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    try:
        add_bridge(r1, "br4001b", "RED")
        r2.cmd_raises(
            "ip link add vxfor type vxlan id 4001 dstport 4791 local %s nolearning"
            % LO["r1"]
        )
        r2.cmd_raises("ip link set vxfor netns %d" % r1.net.pid)
        r1.cmd_raises("ip link set vxfor master br4001b addrgenmode none")
        r1.cmd_raises("ip link set vxfor up")
        expect(
            lambda: check_ambiguous(
                l3vni(r1), 4001, "L3", ["vxlan4001", "vxfor"], vxlanIntf="None"
            ),
            "L3VNI ambiguous with vxfor",
        )
        r1.cmd_raises("ip link del vxlan4001")
        expect(device_gone(r1, "vxlan4001"), "vxlan4001 deleted")
        kernel_marker(r1, "markfor")
        assert (
            check_l3vni(
                r1,
                state="Down",
                vxlanIntf="vxfor",
                downReason="link-other-namespace",
                ambiguousVxlanIntfs=None,
            )
            is None
        ), l3vni(r1)
    finally:
        del_link(r1, "vxfor")
        del_link(r1, "br4001b")
        if not present(r1, "vxlan4001"):
            add_vxlan(r1, "vxlan4001", 4001, 4789, "br4001")
    expect(device_gone(r1, "vxfor"), "vxfor deleted")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")


def test_device_without_vni(tgen):
    """A single VXLAN device vxsvd (no VNI of its own, a table of VNIs) and a
    traditional device vx0 made with VNI zero: zebra counts vx0 as the
    carrier of no VNI. It stays up, says no VNI 0 is carried by several
    devices, and 4001 and 110 stay up on their devices."""
    r1 = tgen.gears["r1"]
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    expect(lambda: l2vni_up_on(r1, "vxlan110"), "L2VNI 110 on vxlan110")
    at = log_length(r1)
    try:
        r1.cmd_raises(
            "ip link add vxsvd type vxlan dstport 4791 local %s nolearning"
            " external vnifilter" % LO["r1"]
        )
        r1.cmd_raises(
            "ip link add vx0 type vxlan id 0 dstport 4792 local %s nolearning"
            % LO["r1"]
        )
        r1.cmd_raises("ip link set vx0 addrgenmode none")
        r1.cmd_raises("ip link set vx0 up")
        kernel_marker(r1, "markvni0")
        assert log_count(r1, "VNI 0 is carried by", at) == 0, "VNI 0 counted"
        assert l3vni_up_on(r1, "vxlan4001", "br4001") is None, l3vni(r1)
        assert l2vni_up_on(r1, "vxlan110") is None, vni110(r1)
    finally:
        del_link(r1, "vx0")
        del_link(r1, "vxsvd")
    expect(device_gone(r1, "vx0"), "vx0 deleted")
    expect(device_gone(r1, "vxsvd"), "vxsvd deleted")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")


def vni120(router):
    "zebra's VNI 120 (show evpn vni 120 json), None where zebra gave no answer."
    return router.vtysh_json("show evpn vni 120 json")


def check_vni120(router, **fields):
    out = vni120(router)
    if out is None:
        return "zebra gave no answer"
    want = {"vni": 120, "type": "L2"}
    want.update(fields)
    return topotest.json_cmp(out, want)


def test_vlan_child_of_an_unaware_bridge_is_no_svi(tgen):
    """br4001 is VLAN-unaware, its SVI is br4001 itself. br4001 in BLUE,
    br4001.20 (a VLAN child of it) up in RED: L3VNI 4001 stays down for
    vrf-mismatch with br4001 and is not sent. bd120 of RED on the unaware
    bridge br120 in RED: L2VNI 120 has the SVI br120 and the tenant RED;
    br120.30 up in BLUE changes neither."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_l3vni(r1, state="Up", sviIntf="br4001"), "L3VNI up")
    try:
        r1.cmd_raises("ip link set br4001 master BLUE")
        expect(
            lambda: check_l3vni(
                r1, state="Down", sviIntf="br4001", downReason="vrf-mismatch"
            ),
            "L3VNI down for vrf-mismatch",
        )
        adds = l3vni_counts(r1)[0]
        r1.cmd_raises("ip link add link br4001 name br4001.20 type vlan id 20")
        r1.cmd_raises("ip link set br4001.20 master RED")
        r1.cmd_raises("ip link set br4001.20 up")
        kernel_marker(r1, "markchild4001")
        result = check_l3vni(
            r1, state="Down", sviIntf="br4001", downReason="vrf-mismatch"
        )
        assert result is None, result
        assert l3vni_counts(r1)[0] == adds, (l3vni_counts(r1), adds)
    finally:
        del_link(r1, "br4001.20")
        r1.cmd_raises("ip link set br4001 master RED")
    expect(
        lambda: check_l3vni(r1, state="Up", sviIntf="br4001", downReason=None),
        "L3VNI up again",
    )

    bd120 = {
        "frr-vrf:vrf": [{"name": "RED", "type": "tenant"}],
        MODULE: {
            "vpls": [
                {
                    "name": "bd120",
                    "vrf": "RED",
                    "domain": [{"name": "dc", "evpn": {"vni": 120}}],
                }
            ]
        },
    }
    try:
        add_bridge(r1, "br120", "RED")
        add_vxlan(r1, "vxlan120", 120, 4789, "br120")
        edits_ok(r1, vrf_edits("merge", bd120))
        expect(
            lambda: check_vni120(r1, tenantVrf="RED", sviInterface="br120"),
            "L2VNI 120 on br120 in RED",
        )
        r1.cmd_raises("ip link add link br120 name br120.30 type vlan id 30")
        r1.cmd_raises("ip link set br120.30 master BLUE")
        r1.cmd_raises("ip link set br120.30 up")
        kernel_marker(r1, "markchild120")
        result = check_vni120(r1, tenantVrf="RED", sviInterface="br120")
        assert result is None, result
    finally:
        del_link(r1, "br120.30")
        del_link(r1, "vxlan120")
        del_link(r1, "br120")
        edit_ok(r1, "remove", ROOT + "/vpls[name='bd120']")
    expect(device_gone(r1, "vxlan120"), "vxlan120 deleted")


def vni4003(router):
    "zebra's VNI 4003 (show evpn vni 4003 json): a failed show fails."
    return json.loads(router.vtysh_cmd("show evpn vni 4003 json"))


def test_l3vni_to_l2vni_on_a_device_linked_elsewhere(tgen):
    """vxfor3, a device of 4003 made in r2's namespace and moved to r1 (its
    link stays in r2's), in br4003 of BLUE, which the port d4003 keeps up.
    BLUE declares the L3VNI 4003, which does not serve there. One commit
    removes it and declares 4003 on bd4003 of BLUE: nor does the L2VNI."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    l3 = {
        "frr-vrf:vrf": [
            {
                "name": "BLUE",
                "type": "tenant",
                "frr-services:l3vpn": {
                    "domain": [{"name": "dc", "evpn": {"l3vni": 4003}}]
                },
            }
        ]
    }
    bd = {
        "frr-vrf:vrf": [{"name": "BLUE", "type": "tenant"}],
        MODULE: {
            "vpls": [
                {
                    "name": "bd4003",
                    "vrf": "BLUE",
                    "domain": [{"name": "dc", "evpn": {"vni": 4003}}],
                }
            ]
        },
    }
    declared = False
    try:
        add_bridge(r1, "br4003", "BLUE")
        r1.cmd_raises("ip link add d4003 type dummy")
        r1.cmd_raises("ip link set d4003 master br4003")
        r1.cmd_raises("ip link set d4003 up")
        r2.cmd_raises(
            "ip link add vxfor3 type vxlan id 4003 dstport 4791 local %s nolearning"
            % LO["r1"]
        )
        r2.cmd_raises("ip link set vxfor3 netns %d" % r1.net.pid)
        r1.cmd_raises("ip link set vxfor3 master br4003 addrgenmode none")
        r1.cmd_raises("ip link set vxfor3 up")
        kernel_marker(r1, "markfor3")
        edits_ok(r1, vrf_edits("merge", l3))
        declared = True
        expect(
            lambda: topotest.json_cmp(
                vni4003(r1),
                {
                    "vni": 4003,
                    "type": "L3",
                    "vxlanIntf": "vxfor3",
                    "downReason": "link-other-namespace",
                },
            ),
            "L3VNI 4003 refuses its device",
        )
        edits_ok(
            r1,
            [
                (
                    "remove",
                    "/frr-vrf:vrf[name='BLUE']/frr-services:l3vpn/domain[name='dc']",
                    None,
                ),
                *vrf_edits("merge", bd),
            ],
        )

        expect(
            lambda: topotest.json_cmp(
                vni4003(r1),
                {
                    "vni": 4003,
                    "type": "L2",
                    "state": "Down",
                    "vxlanInterface": "vxfor3",
                    "downReason": "link-other-namespace",
                },
            ),
            "L2VNI 4003 refuses its device",
        )
    finally:
        for dev in ("vxfor3", "d4003", "br4003"):
            del_link(r1, dev)
        if declared:
            # bd4003 names BLUE: both go
            edits_ok(
                r1,
                [
                    ("remove", ROOT + "/vpls[name='bd4003']", None),
                    ("remove", "/frr-vrf:vrf[name='BLUE']", None),
                ],
            )
    expect(device_gone(r1, "vxfor3"), "vxfor3 deleted")


def test_l2vni_tenant_follows_its_bridge_while_its_device_is_down(tgen):
    """bd120 of RED on the VLAN-unaware bridge br120 in RED, which the port
    d120 keeps up: L2VNI 120 has the SVI br120 and the tenant RED.
    vxlan120 down, br120 moved to BLUE: the tenant is BLUE."""
    r1 = tgen.gears["r1"]
    bd120 = {
        "frr-vrf:vrf": [{"name": "RED", "type": "tenant"}],
        MODULE: {
            "vpls": [
                {
                    "name": "bd120",
                    "vrf": "RED",
                    "domain": [{"name": "dc", "evpn": {"vni": 120}}],
                }
            ]
        },
    }
    declared = False
    try:
        add_bridge(r1, "br120", "RED")
        r1.cmd_raises("ip link add d120 type dummy")
        r1.cmd_raises("ip link set d120 master br120")
        r1.cmd_raises("ip link set d120 up")
        add_vxlan(r1, "vxlan120", 120, 4789, "br120")
        edits_ok(r1, vrf_edits("merge", bd120))
        declared = True
        expect(
            lambda: check_vni120(r1, tenantVrf="RED", sviInterface="br120"),
            "L2VNI 120 on br120 in RED",
        )
        r1.cmd_raises("ip link set vxlan120 down")
        kernel_marker(r1, "markdown120")
        r1.cmd_raises("ip link set br120 master BLUE")
        kernel_marker(r1, "markmove120")
        result = check_vni120(r1, tenantVrf="BLUE", sviInterface="br120")
        assert result is None, result
    finally:
        for dev in ("vxlan120", "d120", "br120"):
            del_link(r1, dev)
        if declared:
            edit_ok(r1, "remove", ROOT + "/vpls[name='bd120']")
    expect(device_gone(r1, "vxlan120"), "vxlan120 deleted")


def test_svi_back_in_its_vrf_takes_the_macvlan(tgen):
    """br4001 in BLUE, br4001-v0 (in RED) goes down and up meanwhile: it is
    no anycast MAC of an SVI in another VRF. br4001 back in RED: the L3VNI
    is up with v0's MAC as the router MAC, not the SVI's."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_l3vni(r1, state="Up", routerMac=MAC_V0), "router MAC v0")
    try:
        r1.cmd_raises("ip link set br4001 master BLUE")
        expect(
            lambda: check_l3vni(r1, state="Down", downReason="vrf-mismatch"),
            "L3VNI down for vrf-mismatch",
        )
        r1.cmd_raises("ip link set br4001-v0 down")
        r1.cmd_raises("ip link set br4001-v0 up")
        kernel_marker(r1, "markv0back")
    finally:
        r1.cmd_raises("ip link set br4001 master RED")
        r1.cmd_raises("ip link set br4001-v0 up")
    expect(
        lambda: check_l3vni(r1, state="Up", sviIntf="br4001", downReason=None),
        "L3VNI up in RED",
    )
    # zebra chooses the router MAC where it brings the L3VNI up
    result = check_l3vni(r1, state="Up", routerMac=MAC_V0)
    assert result is None, result


BLUE_L3VNI = {
    "frr-vrf:vrf": [
        {
            "name": "BLUE",
            "type": "tenant",
            "frr-services:l3vpn": {"domain": [{"name": "dc", "evpn": {"l3vni": 4002}}]},
        }
    ]
}


def svd_l3vni(router):
    """vxsvd, a single VXLAN device on the VLAN-aware bridge brl3, carries
    4001 on VLAN 40, whose SVI brl3.40 is in RED."""
    router.cmd_raises("ip link add brl3 type bridge vlan_filtering 1")
    router.cmd_raises("bridge vlan add dev brl3 vid 40 self")
    router.cmd_raises("ip link set brl3 up")
    router.cmd_raises("ip link add link brl3 name brl3.40 type vlan id 40")
    router.cmd_raises("ip link set brl3.40 master RED")
    router.cmd_raises("ip link set brl3.40 up")
    router.cmd_raises(
        "ip link add vxsvd type vxlan dstport 4791 local %s nolearning external"
        % LO[router.name]
    )
    router.cmd_raises("ip link set vxsvd master brl3 addrgenmode none")
    router.cmd_raises("bridge link set dev vxsvd vlan_tunnel on")
    router.cmd_raises("bridge vlan add dev vxsvd vid 40")
    router.cmd_raises("bridge vlan add dev vxsvd vid 40 tunnel_info id 4001")
    router.cmd_raises("ip link set vxsvd up")


def svd_refs(router):
    """The references of zebra's next hop of r2 on the single VXLAN
    devices (show evpn next-hops svd ip ... json), 0 where it has none. A failed
    show is no answer."""
    out = json.loads(router.vtysh_cmd("show evpn next-hops svd ip %s json" % LO["r2"]))
    return sum(nexthop["refCount"] for nexthop in out.values())


def svd_neigh(router):
    "The kernel's neighbor 10.0.0.2 on vxsvd."
    return [
        row
        for row in kernel_rows(router, "ip -j neigh show dev vxsvd")
        if row.get("dst") == LO["r2"]
    ]


def check_svd(router, refs, neigh):
    "zebra's next hop of r2 has refs references, the kernel's neighbor is there or not."
    got = svd_refs(router)
    if got != refs:
        return "r2's next hop has %d references, not %d" % (got, refs)
    if bool(svd_neigh(router)) != neigh:
        return "vxsvd %s the neighbor %s" % (
            "lacks" if neigh else "keeps",
            LO["r2"],
        )
    return None


def svd_cleanup(r1):
    "r1 back to vxlan4001 alone in br4001 for 4001."
    for dev in ("vxsvd", "brl3.40", "brl3"):
        del_link(r1, dev)
    if not present(r1, "vxlan4001"):
        add_vxlan(r1, "vxlan4001", 4001, 4789, "br4001")
    expect(device_gone(r1, "vxsvd"), "vxsvd deleted")
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")


def check_vni4002(router, **fields):
    want = {"vni": 4002, "type": "L3"}
    want.update(fields)
    return topotest.json_cmp(
        router.vtysh_cmd("show evpn vni 4002 json", isjson=True), want
    )


def test_ambiguous_l3vni_keeps_the_svd_next_hop_of_another(tgen):
    """4001 moves to the single VXLAN device vxsvd, BLUE's L3VNI 4002 is on
    the traditional device vxlan4002. r2 announces one subnet in RED and
    one in BLUE: zebra's next hop of r2 on the single devices has one
    reference, RED's. vxlan4002b makes 4002 ambiguous: BLUE took no
    reference and drops none, the next hop keeps RED's."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    blue = False
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    try:
        r1.cmd_raises("ip link del vxlan4001")
        svd_l3vni(r1)
        expect(lambda: l3vni_up_on(r1, "vxsvd", "brl3.40"), "L3VNI up on vxsvd")
        edits_ok(r1, vrf_edits("merge", BLUE_L3VNI))
        blue = True
        add_bridge(r1, "br4002", "BLUE")
        add_vxlan(r1, "vxlan4002", 4002, 4789, "br4002")
        expect(
            lambda: check_vni4002(r1, state="Up", vxlanIntf="vxlan4002"),
            "L3VNI 4002 up on vxlan4002",
        )
        r2_l3vni_up(r2)
        add_bridge(r2, "br4002", "BLUE")
        add_vxlan(r2, "vxlan4002", 4002, 4789, "br4002")
        r2.cmd_raises("ip link add blue2 type dummy")
        r2.cmd_raises("ip link set blue2 master BLUE")
        r2.cmd_raises("ip addr add 10.20.3.2/24 dev blue2")
        r2.cmd_raises("ip link set blue2 up")
        r2_redistribute(r2, "BLUE", True)

        def blue_nh():
            out = json.loads(r1.vtysh_cmd("show evpn next-hops vni 4002 json"))
            return None if LO["r2"] in out else "BLUE has no next hop of r2: %s" % out

        expect(blue_nh, "BLUE's next hop of r2")
        expect(lambda: check_svd(r1, 1, True), "r2's next hop with RED's reference")
        add_bridge(r1, "br4002b", "BLUE")
        add_vxlan(r1, "vxlan4002b", 4002, 4790, "br4002b")
        expect(
            lambda: check_vni4002(r1, state="Down", downReason="ambiguous"),
            "L3VNI 4002 ambiguous",
        )
        result = check_svd(r1, 1, True)
        assert result is None, result
    finally:
        r2_redistribute(r2, "BLUE", False)
        for dev in ("blue2", "vxlan4002", "br4002"):
            del_link(r2, dev)
        r2_l3vni_gone(r2)
        for dev in ("vxlan4002b", "br4002b", "vxlan4002", "br4002"):
            del_link(r1, dev)
        if blue:
            edit_ok(r1, "remove", "/frr-vrf:vrf[name='BLUE']")
        svd_cleanup(r1)


def test_ambiguous_l3vni_drops_all_its_svd_references(tgen):
    """4001 moves to the single VXLAN device vxsvd. r2 announces two
    subnets in RED: zebra's next hop of r2 on the single devices has two
    references and is in the kernel on vxsvd. vxlan4001 made again makes
    4001 ambiguous: both references go, and the neighbor with them."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    expect(lambda: l3vni_up_on(r1, "vxlan4001", "br4001"), "L3VNI up on vxlan4001")
    try:
        r1.cmd_raises("ip link del vxlan4001")
        svd_l3vni(r1)
        expect(lambda: l3vni_up_on(r1, "vxsvd", "brl3.40"), "L3VNI up on vxsvd")
        r2_l3vni_up(r2)
        r2.cmd_raises("ip addr add 10.20.2.2/24 dev red2")
        expect(lambda: check_svd(r1, 2, True), "r2's next hop with two references")
        add_vxlan(r1, "vxlan4001", 4001, 4789, "br4001")
        expect(
            lambda: check_ambiguous(
                l3vni(r1), 4001, "L3", ["vxlan4001", "vxsvd"], state="Down"
            ),
            "L3VNI ambiguous",
        )
        expect(lambda: check_svd(r1, 0, False), "r2's next hop gone")
    finally:
        r2_l3vni_gone(r2)
        svd_cleanup(r1)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
