#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A MAC that is local on pe1 moves to an Ethernet segment of pe2: pe1 takes
its entry of the port down and installs the MAC through the segment's
nexthop group. The entry of a local MAC names a port, there is no VTEP in
it: no message to the kernel and no log line may take one from it.

pe1 and pe2 on one link, VNI 100 in the VLAN 100 of a VLAN-aware bridge on
both. The bond hostbond1 is Ethernet segment 1 on pe1 and Ethernet segment
2 on pe2, host1 is a port of pe1 without a segment.

Last the bond of pe2 goes to another bridge, where it has no VLAN: the segment
has no instance there.
"""

import os
import sys

import pytest
from lib import topotest
from lib.evpn_segment import carry_vni
from lib.mgmt_edit import config, config_loads_ok
from lib.topogen import Topogen

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
]

ESI2 = "03:44:38:39:ff:ff:02:00:00:02"


def expect(fn, *args, count=60):
    "Run fn(*args) until it answers None."
    _, result = topotest.run_and_expect(lambda: fn(*args), None, count=count, wait=1)
    assert result is None, result


def add_devices(router, address):
    "The bridge with VNI 100's VXLAN device and the bond, both in VLAN 100."
    router.cmd_raises("ip link add bridge type bridge stp_state 0 vlan_filtering 1")
    router.cmd_raises("ip link set bridge type bridge mcast_snooping 0")
    router.cmd_raises("ip link set bridge up")
    router.cmd_raises("bridge vlan add vid 100 dev bridge self")
    router.cmd_raises(
        "ip link add vx100 type vxlan dstport 4789 local %s nolearning external vnifilter"
        % address
    )
    router.cmd_raises("ip link add hostbond1 type bond mode active-backup")
    router.cmd_raises("ip link add member1 type dummy")
    router.cmd_raises("ip link set member1 master hostbond1")
    router.cmd_raises("ip link set member1 up")
    router.cmd_raises("ip link add host1 type dummy")
    for port in ("vx100", "hostbond1", "host1"):
        router.cmd_raises("ip link set %s master bridge" % port)
        router.cmd_raises("bridge vlan del vid 1 dev %s" % port)
        if port != "vx100":
            router.cmd_raises("bridge vlan add vid 100 dev %s pvid untagged" % port)
        router.cmd_raises("ip link set %s up" % port)
    carry_vni(router, "vx100", 100, 100)


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    tgen = Topogen({"s1": ("pe1", "pe2")}, request.module.__name__)
    tgen.start_topology()
    for number, name in enumerate(("pe1", "pe2"), 1):
        router = tgen.gears[name]
        add_devices(router, "10.0.1.%d" % number)
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def check_segment(router):
    "ESI2 is a segment of another router and its nexthop group is in the kernel."
    out = router.vtysh_cmd("show evpn es %s json" % ESI2, isjson=True)
    flags = out.get("flags", [])
    if "remote" not in flags or "nexthopGroupActive" not in flags:
        return "segment %s: %s" % (ESI2, out)
    return None


def check_mac(router, mac, want):
    "zebra's entry of mac in VNI 100 has the fields of want."
    out = router.vtysh_cmd("show evpn mac vni 100 mac %s json" % mac, isjson=True)
    return topotest.json_cmp(out.get(mac, {}), want)


def check_running(tgen):
    assert not tgen.routers_have_failure(), tgen.errors


def test_segment_of_pe2(tgen):
    "The configurations loaded, pe1 has the nexthop group of pe2's segment."
    for router in tgen.routers().values():
        config_loads_ok(router)
    expect(check_segment, tgen.gears["pe1"])


@pytest.mark.parametrize(
    "debug, last", [(None, 1), ("kernel", 2), ("dplane", 3)], ids=str
)
def test_mac_moves_to_the_segment(tgen, debug, last):
    """The MAC of a host at pe1's host1 is learnt at pe2's segment: it is
    remote behind the segment on pe1, without a debug and with each one that
    logs the messages to the kernel."""
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    mac = "00:00:5e:00:53:0%d" % last
    pe1.cmd_raises("bridge fdb add %s dev host1 master dynamic vlan 100" % mac)
    expect(check_mac, pe1, mac, {"type": "local", "intf": "host1"})
    expect(check_mac, pe2, mac, {"type": "remote"})

    if debug:
        config(pe1, "configure terminal\ndebug zebra %s\n" % debug)
    pe2.cmd_raises("bridge fdb replace %s dev hostbond1 master dynamic vlan 100" % mac)
    expect(check_mac, pe2, mac, {"type": "local"})
    expect(check_mac, pe1, mac, {"type": "remote", "remoteEs": ESI2})
    check_running(tgen)
    if debug:
        config(pe1, "configure terminal\nno debug zebra %s\n" % debug)


def test_sticky_mac_of_a_segment_moves(tgen):
    """A MAC of pe1's own segment is static on pe1 and on pe2, where it came
    to its segment after pe1 had it: pe2's route wins by its sequence number.
    pe1 warns of its static MAC and takes the route, a MAC of a segment has
    no port to name in it.

    pe1 drops the BGP segments of pe2 while both make the MAC static, so
    neither knows of the other's."""
    pe1, pe2 = tgen.gears["pe1"], tgen.gears["pe2"]
    mac = "00:00:5e:00:53:11"
    pe1.cmd_raises("bridge fdb add %s dev hostbond1 master dynamic vlan 100" % mac)
    expect(check_mac, pe1, mac, {"type": "local"})
    expect(check_mac, pe2, mac, {"type": "remote"})

    pe1.cmd_raises("nft add table inet hold")
    pe1.cmd_raises(
        "nft 'add chain inet hold in { type filter hook input priority 0 ; }'"
    )
    pe1.cmd_raises("nft add rule inet hold in tcp sport 179 drop")
    pe1.cmd_raises("nft add rule inet hold in tcp dport 179 drop")
    replace = "bridge fdb replace %s dev hostbond1 master static sticky vlan 100" % mac
    pe2.cmd_raises(replace)
    expect(
        check_mac,
        pe2,
        mac,
        {"type": "local", "stickyMac": True, "localSequence": 1},
    )
    pe1.cmd_raises(replace)
    expect(
        check_mac,
        pe1,
        mac,
        {"type": "local", "stickyMac": True, "localSequence": 0},
    )
    pe1.cmd_raises("nft delete table inet hold")
    expect(
        check_mac,
        pe1,
        mac,
        {"type": "remote", "stickyMac": True, "remoteEs": ESI2},
    )
    check_running(tgen)


def check_device(router, name):
    "zebra has a record of the device."
    out = router.vtysh_cmd("show evpn device json", isjson=True)
    names = [d["name"] for d in out["devices"]]
    return None if name in names else "no %s in %s" % (name, names)


def check_vni_bridge(router, bridge):
    "The VXLAN device of VNI 100 is in the bridge."
    out = router.vtysh_cmd("show evpn vni 100 json", isjson=True)
    return topotest.json_cmp(out, {"vxlanInterface": "vx100", "bridge": bridge})


def check_instances(router, want):
    "The VNIs that router's own segment 2 is in are want."
    out = router.vtysh_cmd("show evpn es-evi json", isjson=True)
    vnis = [e["vni"] for e in out if e["esi"] == ESI2 and "local" in e["type"]]
    return None if vnis == want else "segment %s is in %s" % (ESI2, vnis)


def test_bond_moves_to_another_bridge(tgen):
    """The bond of pe2's segment goes to a bridge that gives its ports no VLAN.
    VNI 100 is there in the same VLAN: the segment is in it only when the bond
    has the VLAN again."""
    pe2 = tgen.gears["pe2"]
    expect(check_instances, pe2, [100])
    pe2.cmd_raises(
        "ip link add bridge2 type bridge stp_state 0 vlan_filtering 1 "
        "vlan_default_pvid 0 mcast_snooping 0"
    )
    pe2.cmd_raises("ip link set bridge2 up")
    pe2.cmd_raises("ip link set hostbond1 master bridge2")
    expect(check_instances, pe2, [])
    pe2.cmd_raises("ip link set vx100 master bridge2")
    pe2.cmd_raises("bridge link set dev vx100 vlan_tunnel on")
    pe2.cmd_raises("bridge vlan add vid 100 dev vx100")
    pe2.cmd_raises("bridge vlan add vid 100 dev vx100 tunnel_info id 100")

    # zebra has read all of that when it has read the next device
    pe2.cmd_raises("ip link add behind type dummy")
    expect(check_device, pe2, "behind")
    expect(check_vni_bridge, pe2, "bridge2")
    result = check_instances(pe2, [])
    assert result is None, result

    pe2.cmd_raises("bridge vlan add vid 100 dev hostbond1 pvid untagged")
    expect(check_instances, pe2, [100])
    check_running(tgen)


def test_memory_leaks(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
