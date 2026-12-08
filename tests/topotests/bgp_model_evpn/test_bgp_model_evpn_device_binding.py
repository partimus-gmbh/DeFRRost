#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The device binding of zebra's EVPN objects with a model bgpd on r1: an L3VNI
and an L2VNI are bound to the first device that carries their VNI, events of
another device with the same VNI do not change them, and an L3VNI is up only
while the SVI its device leads to is in its VRF.

- RED's L3VNI 4001 on a device whose SVI is in BLUE stays down for
  vrf-mismatch and is not sent to bgpd, and comes up when the SVI moves to
  RED.
- The SVI moves to BLUE and back: the L3VNI goes down for vrf-mismatch
  (show evpn vni and show vrf vni, zebra warns once) and comes up again.
- With two MAC-VLANs up on the L3VNI's SVI, the one going down leaves the
  other as the router MAC.
- A second device with 4001 does not take it, its removal leaves 4001 up on
  the first; the first deleted, the second takes it.
- A device that is up before it is attached to an up bridge with a
  MAC-VLAN brings the L3VNI up with the MAC-VLAN's MAC.
- On a VLAN-aware bridge, the removal of a second device's mapping of an
  L2VNI's VLAN keeps the first device's access VLAN.
- A MAC-VLAN of the L3VNI's SVI in another VRF gives no router MAC, neither
  when it comes up nor when the one in use goes down.
- The SVI of bd110 moves to BLUE and back with no other event: zebra's
  L2VNI 110 and bgpd's bridge domain follow its VRF (wrong VRF in BLUE).
- The L3VNI's SVI moves RED, BLUE, GREEN, BLUE: zebra warns once for BLUE
  and once for GREEN, BLUE again without the SVI back in RED is no news.
- A device that leaves its bridge, which stays up with another port, takes
  its L3VNI down for no-bridge: a later IP-VRF replay sends bgpd no L3VNI
  add. Moved to a bridge without an SVI up, the L3VNI is withdrawn.

r1 has the VRFs RED and BLUE, vxlan4001 in br4001 (also with the port d4001
that keeps the bridge up) and the VLAN-aware bridge brv in RED with vxlan110
and vxlan110b on VLAN 10. r2 is a classic VTEP.

The tests run in order and each starts from the state the one before left.
"""

import json
import os

import pytest
from lib import topotest
from lib.evpn import evpn_zebra_replay_barrier
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ROOT = "/frr-services:services"
MODULE = "frr-services:services"
BGP = "/frr-bgp:bgp"
LO = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
MAC_V0 = "00:00:5e:00:01:01"
MAC_V1 = "00:00:5e:00:01:02"
MAC_V2 = "00:00:5e:00:01:03"
AMBIGUOUS = "VNI 4001 of interface vxlan4001b is bound to vxlan4001 already: ambiguous"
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
    MODULE: {
        "domain": [{"name": "dc", "transport": ["vxlan"]}],
        "l3vpn": [
            {
                "name": "RED",
                "domain": [{"name": "dc", "evpn": {"l3vni": 4001}}],
                "vpls": [
                    {"name": "bd110", "domain": [{"name": "dc", "evpn": {"vni": 110}}]}
                ],
            }
        ],
    }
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
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "ipvrf/r2/frr.conf"))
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


def device_gone(router, name):
    """zebra has no interface name: show interface answers {} for one it
    does not have. A failed show is no answer."""

    def check():
        try:
            out = json.loads(router.vtysh_cmd("show interface %s json" % name))
        except ValueError:
            return "show interface %s json gave no JSON answer" % name
        return None if out == {} else "zebra still has %s" % name

    return check


def test_l3vni_svi_in_another_vrf(tgen):
    """RED's L3VNI 4001 is declared while its device's SVI br4001 is in
    BLUE: zebra has the L3VNI down for vrf-mismatch and sends bgpd no L3VNI
    add. br4001 moves to RED: the L3VNI is up with br4001, without a down
    reason, and is sent."""
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", BGP, BASE)
    edit_ok(r1, "merge", ROOT, SERVICES)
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
    """Two MAC-VLANs on br4001, v1 up last: its MAC is the router MAC. v1
    goes down while v0 stays up: v0's MAC is the router MAC, not the SVI's."""
    r1 = tgen.gears["r1"]
    for name, mac in (("br4001-v0", MAC_V0), ("br4001-v1", MAC_V1)):
        r1.cmd_raises(
            "ip link add link br4001 name %s address %s type macvlan mode private"
            % (name, mac)
        )
        r1.cmd_raises("ip link set %s master RED" % name)
        r1.cmd_raises("ip link set %s up" % name)
        expect(lambda mac=mac: check_l3vni(r1, routerMac=mac), "router MAC %s" % mac)
    r1.cmd_raises("ip link set br4001-v1 down")
    expect(lambda: check_l3vni(r1, state="Up", routerMac=MAC_V0), "router MAC v0")


def test_second_device_does_not_take_the_l3vni(tgen):
    """vxlan4001b carries 4001 in br4001b of RED: zebra keeps 4001 on
    vxlan4001 and says the ambiguity. vxlan4001b deleted: 4001 stays up on
    vxlan4001, no L3VNI delete is sent."""
    r1 = tgen.gears["r1"]
    at = log_length(r1)
    add_bridge(r1, "br4001b", "RED")
    add_vxlan(r1, "vxlan4001b", 4001, 4790, "br4001b")
    expect(lambda: None if log_count(r1, AMBIGUOUS, at) else "no ambiguity", "said")
    kernel_marker(r1, "mark4001b")
    assert check_l3vni(r1, vxlanIntf="vxlan4001", sviIntf="br4001") is None, l3vni(r1)

    deletes = l3vni_counts(r1)[1]
    r1.cmd_raises("ip link del vxlan4001b")
    expect(device_gone(r1, "vxlan4001b"), "vxlan4001b deleted")
    kernel_marker(r1, "mark4001c")
    assert check_l3vni(r1, state="Up", vxlanIntf="vxlan4001") is None, l3vni(r1)
    assert l3vni_counts(r1)[1] == deletes, l3vni_counts(r1)


def test_first_device_deleted_second_takes(tgen):
    """vxlan4001b again, then vxlan4001 deleted: 4001 is bound to
    vxlan4001b and up with br4001b."""
    r1 = tgen.gears["r1"]
    add_vxlan(r1, "vxlan4001b", 4001, 4790, "br4001b")
    r1.cmd_raises("ip link del vxlan4001")
    expect(device_gone(r1, "vxlan4001"), "vxlan4001 deleted")
    expect(
        lambda: check_l3vni(r1, state="Up", vxlanIntf="vxlan4001b", sviIntf="br4001b"),
        "L3VNI on vxlan4001b",
    )


def test_device_up_before_attach(tgen):
    """vxlan4001b deleted: 4001 has no device. A new vxlan4001 is up before
    it is attached to br4001 (up through d4001, with v0 up): attached, 4001
    is up with br4001 and v0's MAC."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link del vxlan4001b")
    r1.cmd_raises("ip link del br4001b")
    expect(device_gone(r1, "vxlan4001b"), "vxlan4001b deleted")
    expect(lambda: check_l3vni(r1, state="Down"), "L3VNI down")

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


def test_second_device_vlan_mapping_removed(tgen):
    """vxlan110b maps VNI 110 to VLAN 10 of brv too, then its mapping is
    removed: VLAN 10 of brv keeps VNI 110 on vxlan110 (the SVI's neighbors
    find the VNI through it)."""
    r1 = tgen.gears["r1"]

    def access_vlan():
        out = r1.vtysh_cmd("show evpn access-vlan brv 10 json", isjson=True)
        return topotest.json_cmp(out, {"vlan": 10, "vxlanIf": "vxlan110", "vni": 110})

    expect(
        lambda: topotest.json_cmp(
            r1.vtysh_cmd("show evpn vni 110 json", isjson=True),
            {"type": "L2", "vxlanInterface": "vxlan110"},
        ),
        "L2VNI 110",
    )
    expect(access_vlan, "access VLAN 10")
    add_vxlan(r1, "vxlan110b", 110, 4790, "brv")
    vlan_port(r1, "vxlan110b", 10)
    r1.cmd_raises("bridge vlan del dev vxlan110b vid 10")
    kernel_marker(r1, "mark110")
    assert access_vlan() is None, access_vlan()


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


def test_device_moved_to_a_bridge_without_svi(tgen):
    """br4001c in RED stays down, so it is no SVI. vxlan4001 moves from
    br4001 to br4001c in one command: zebra sends bgpd an L3VNI delete and
    has the L3VNI down for no-svi. Back in br4001: up again."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add br4001c type bridge")
    r1.cmd_raises("ip link set br4001c master RED")
    expect(lambda: check_l3vni(r1, state="Up", sviIntf="br4001"), "L3VNI up")
    deletes = l3vni_counts(r1)[1]

    r1.cmd_raises("ip link set vxlan4001 master br4001c")
    try:
        expect(
            lambda: check_l3vni(
                r1, state="Down", downReason="no-svi", bridge="br4001c", sviIntf="None"
            ),
            "L3VNI down for no-svi",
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
    r1.cmd_raises("ip link set br4001-v0 up")
    expect(lambda: check_l3vni(r1, state="Up", routerMac=MAC_V0), "router MAC v0")
    r1.cmd_raises("ip link del br4001-v2")


def bgpd_vni(router, vni):
    """bgpd's VNI vni (show bgp l2vpn evpn vni N json), None where bgpd gave
    no JSON object: no answer is no state."""
    try:
        out = json.loads(router.vtysh_cmd("show bgp l2vpn evpn vni %d json" % vni))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def check_bd110(router, tenant, reason, live):
    "zebra's L2VNI 110 is in tenant, bgpd's bd110 has reason and is live or not."
    out = router.vtysh_cmd("show evpn vni 110 json", isjson=True)
    result = topotest.json_cmp(out, {"vni": 110, "type": "L2", "tenantVrf": tenant})
    if result is not None:
        return "zebra: %s" % result
    out = bgpd_vni(router, 110)
    if out is None:
        return "bgpd gave no answer"
    want = {"modelReason": reason, "inKernel": "True" if live else "False"}
    result = topotest.json_cmp(out, want)
    return None if result is None else "bgpd: %s" % result


def test_l2_svi_vrf_move(tgen):
    """brv.10, the SVI of bd110, moves from RED to BLUE: zebra's L2VNI 110
    has the tenant BLUE, bgpd's bd110 is not live (wrong VRF). Back in RED:
    tenant RED, live."""
    r1 = tgen.gears["r1"]
    expect(lambda: check_bd110(r1, "RED", "none", True), "bd110 live in RED")
    r1.cmd_raises("ip link set brv.10 master BLUE")
    expect(lambda: check_bd110(r1, "BLUE", "wrong VRF", False), "bd110 in BLUE")
    r1.cmd_raises("ip link set brv.10 master RED")
    expect(lambda: check_bd110(r1, "RED", "none", True), "bd110 live in RED again")


def test_vrf_mismatch_warned_once_per_vrf(tgen):
    """br4001 moves RED, BLUE, GREEN, BLUE: one warning for BLUE, one for
    GREEN, none for BLUE again. Back in RED, then BLUE: warned again."""
    r1 = tgen.gears["r1"]
    r1.cmd_raises("ip link add GREEN type vrf table 30")
    r1.cmd_raises("ip link set GREEN up")
    expect(lambda: check_l3vni(r1, state="Up", sviIntf="br4001"), "L3VNI up")
    green = VRF_MISMATCH.replace("BLUE", "GREEN")
    at = log_length(r1)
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
        lambda: None if log_count(r1, VRF_MISMATCH, at) == 2 else "not warned again",
        "warned again after RED",
    )
    r1.cmd_raises("ip link set br4001 master RED")
    expect(lambda: check_l3vni(r1, state="Up", sviIntf="br4001"), "L3VNI up")


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
