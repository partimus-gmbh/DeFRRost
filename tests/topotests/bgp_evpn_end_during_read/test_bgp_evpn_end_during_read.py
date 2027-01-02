#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Devices that go while zebra reads a table of the kernel.

What the kernel tells about its rows waits then until the rows of the read are
handed on. What it tells about devices does not wait. So the word that a host's
row is gone comes when the device it was on is gone already. The host has to go
all the same, from zebra and from bgpd.

One router without a peer. The bridge br0 has a VXLAN device for the VNIs of six
bridge domains. Each of these has a port, an SVI, and a host with a neighbor
entry. The bridge br1 has one bridge domain and a large table: with its VLAN
taken away and given again zebra reads it.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn_segment import no_segment_ok, segment_ok, type3  # noqa: E402
from lib.mgmt_edit import edit_ok  # noqa: E402
from lib.topogen import Topogen  # noqa: E402

pytestmark = [pytest.mark.evpn, pytest.mark.bgpd, pytest.mark.mgmtd]

DOMAINS = range(1, 7)
VNI, VID = 10000, 100
READ_VNI, READ_VID = 20000, 200
ROWS = 60000
SERVICES = "/frr-services:services"


def host(i):
    "The MAC of the host in the i-th bridge domain."
    return "02:00:00:00:00:%02x" % i


def host_ip(i):
    "Its address."
    return "10.1.%d.9" % i


def vpls(name, vni):
    return {"name": name, "domain": [{"name": "dc", "evpn": {"vni": vni}}]}


def run(router, *cmds):
    for cmd in cmds:
        router.cmd_raises(cmd)


def add_vxlan(router):
    "The VXLAN device of br0 with all VNIs."
    vids = "%d-%d" % (VID + DOMAINS[0], VID + DOMAINS[-1])
    vnis = "%d-%d" % (VNI + DOMAINS[0], VNI + DOMAINS[-1])
    run(
        router,
        "ip link add vxlan0 type vxlan dstport 4789 local 10.0.0.1 nolearning external",
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
        "bridge vlan add dev vxlan0 vid %s" % vids,
        "bridge vlan add dev vxlan0 vid %s tunnel_info id %s" % (vids, vnis),
        "ip link set vxlan0 up",
    )


def add_bridge(router):
    run(
        router,
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0 stp_state 0",
        # else it takes the lowest MAC of its ports, and its neighbors go with the old one
        "ip link set br0 address 02:be:ef:00:00:01",
        "ip link set br0 addrgenmode none up",
    )
    add_vxlan(router)
    for i in DOMAINS:
        add_svi(router, i)
        add_port(router, i)


def add_svi(router, i):
    run(
        router,
        "bridge vlan add dev br0 vid %d self" % (VID + i),
        "ip link add vlan%d link br0 type vlan id %d" % (i, VID + i),
        "ip link set vlan%d addrgenmode none up" % i,
        "ip addr add 10.1.%d.1/24 dev vlan%d" % (i, i),
    )
    topotest.neigh_gc_stale_time(router, devs=["vlan%d" % i])
    add_neighbor(router, i)


def add_neighbor(router, i):
    run(
        router,
        "ip neigh replace %s lladdr %s dev vlan%d nud reachable"
        % (host_ip(i), host(i), i),
    )


def add_port(router, i):
    run(
        router,
        "ip link add port%d type dummy" % i,
        "ip link set port%d addrgenmode none up" % i,
    )
    join(router, i)


def add_bond(router, i):
    "The same port as a bond, which a segment needs."
    run(
        router,
        "ip link add port%d type bond mode active-backup" % i,
        "ip link add member%d type dummy" % i,
        "ip link set member%d addrgenmode none master port%d" % (i, i),
        "ip link set port%d addrgenmode none up" % i,
    )
    _, carrier = topotest.run_and_expect(
        lambda: router.cmd_raises("cat /sys/class/net/port%d/carrier" % i).strip(),
        "1",
        count=30,
        wait=0.5,
    )
    assert carrier == "1", "port%d has no carrier" % i
    join(router, i)


def ports_go(router):
    there = router.cmd_raises("ls /sys/class/net").split()
    old = [d for d in there if d.startswith(("port", "member"))]
    run(router, *["ip link del %s" % d for d in old])


def join(router, i):
    "The port gets into the bridge and has its host."
    run(
        router,
        "ip link set port%d master br0" % i,
        "bridge vlan add dev port%d vid %d pvid untagged" % (i, VID + i),
        "bridge fdb replace %s dev port%d master dynamic vlan %d"
        % (host(i), i, VID + i),
    )


def whole(router, add=add_port):
    "Each case has all devices and hosts at its start, whatever an earlier one left."
    there = router.cmd_raises("ls /sys/class/net").split()
    if "br0" not in there:
        ports_go(router)
        if "vxlan0" in there:
            run(router, "ip link del vxlan0")
        add_bridge(router)
        all_there(router)
        return
    if "vxlan0" not in there:
        add_vxlan(router)
    for i in DOMAINS:
        if "port%d" % i in there:
            join(router, i)
        else:
            add(router, i)
        if "vlan%d" % i in there:
            run(router, "ip link set vlan%d up" % i)
            add_neighbor(router, i)
        else:
            add_svi(router, i)
    all_there(router)


def add_large_table(router, logdir):
    "br1 with its bridge domain and a table that takes a while to read."
    run(
        router,
        "ip link add br1 type bridge vlan_filtering 1 vlan_default_pvid 0 stp_state 0",
        "ip link add vxlan1 type vxlan id %d dstport 4790 local 10.0.0.1 nolearning"
        % READ_VNI,
        "ip link set vxlan1 master br1 addrgenmode none",
        "bridge link set dev vxlan1 learning off",
        "bridge vlan add dev vxlan1 vid %d pvid untagged" % READ_VID,
        "ip link add filler type dummy",
        "ip link set filler master br1 addrgenmode none",
        "bridge vlan add dev filler vid 999",
        "ip link set br1 addrgenmode none up",
        "ip link set vxlan1 up",
        "ip link set filler up",
    )
    batch = os.path.join(logdir, "rows.txt")
    with open(batch, "w", encoding="ascii") as f:
        for i in range(ROWS):
            f.write(
                "fdb add 02:cc:00:%02x:%02x:%02x dev filler master static vlan 999\n"
                % (i >> 16, (i >> 8) & 255, i & 255)
            )
    router.cmd_raises("bridge -batch %s" % batch)


@pytest.fixture(scope="module", name="r1")
def fixture_r1(request):
    "The router with both bridges, and zebra with all hosts."
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    router = tgen.gears["r1"]
    add_bridge(router)
    add_large_table(router, tgen.logdir)
    router.load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=[("bgpd", "--model")]
    )
    tgen.start_router()
    dc = {"name": "dc", "transport": {"vxlan": {}}, "underlay-vrf": "default"}
    domains = [vpls("bd%d" % i, VNI + i) for i in DOMAINS]
    domains.append(vpls("read", READ_VNI))
    edit_ok(
        router,
        "merge",
        SERVICES,
        {"frr-services:services": {"domain": [dc], "vpls": domains}},
    )
    yield router
    tgen.stop_topology()


def zebra_hosts(router):
    "The hosts and the neighbors that zebra has as this node's, by bridge domain."
    macs = router.vtysh_cmd("show evpn mac vni all json", isjson=True)
    neighbors = router.vtysh_cmd("show evpn arp-cache vni all json", isjson=True)
    has_mac, has_neighbor = [], []
    for i in DOMAINS:
        mac = macs.get(str(VNI + i), {}).get("macs", {}).get(host(i), {})
        neighbor = neighbors.get(str(VNI + i), {}).get(host_ip(i), {})
        if mac.get("type") == "local":
            has_mac.append(i)
        if isinstance(neighbor, dict) and neighbor.get("type") == "local":
            has_neighbor.append(i)
    return has_mac, has_neighbor


def bgp_hosts(router):
    "The bridge domains whose host bgpd has a route of, and those with its address."
    out = json.dumps(
        router.vtysh_cmd("show bgp l2vpn evpn route type macip json", isjson=True)
    )
    return (
        [i for i in DOMAINS if host(i) in out],
        [i for i in DOMAINS if "[%s]" % host_ip(i) in out],
    )


def has(router, macs, neighbors):
    """Which hosts and neighbors zebra and bgpd have in the end, once no read is
    under way any more. A neighbor whose MAC is not here has no route, and what
    zebra keeps of it is not asked (None)."""

    def check():
        reads = router.vtysh_cmd("show evpn json", isjson=True).get("hostReads", {})
        if reads.get("bridgesWaiting") != 0:
            return "reads under way: %s" % reads
        zebra, bgp = zebra_hosts(router), bgp_hosts(router)
        if zebra[0] != macs or bgp[0] != macs:
            return "hosts: zebra %s, bgpd %s, not %s" % (zebra[0], bgp[0], macs)
        want = neighbors or []
        if (neighbors is not None and zebra[1] != want) or bgp[1] != want:
            return "neighbors: zebra %s, bgpd %s, not %s" % (zebra[1], bgp[1], want)
        return None

    _, result = topotest.run_and_expect(check, None, count=30, wait=1)
    assert result is None, result


def all_there(router):
    everywhere = list(DOMAINS)
    has(router, everywhere, everywhere)


def reads_done(router):
    out = router.vtysh_cmd("show evpn json", isjson=True)
    return out["hostReads"]["bridgeReads"]


def during_a_read(router, *cmds):
    "Each command is given right behind a change that makes zebra read br1."
    before = reads_done(router)
    vlan = "bridge vlan %%s dev vxlan1 vid %d" % READ_VID
    again = "%s; %s pvid untagged" % (vlan % "del", vlan % "add")
    router.cmd_raises("; ".join("%s; %s" % (again, cmd) for cmd in cmds))
    topotest.run_and_expect(lambda: reads_done(router) > before, True, count=30, wait=1)
    assert reads_done(router) > before, "zebra did not read the bridge"


def test_ports_deleted(r1):
    "The hosts go with their ports."
    whole(r1)
    during_a_read(r1, *["ip link del port%d" % i for i in DOMAINS])
    has(r1, [], None)


def test_ports_leave_the_bridge(r1):
    "The hosts go when their ports leave the bridge and stay on the node."
    whole(r1)
    during_a_read(r1, *["ip link set port%d nomaster" % i for i in DOMAINS])
    has(r1, [], None)


def test_svis_deleted(r1):
    "The neighbors go with their SVI, the hosts are still on their ports."
    whole(r1)
    during_a_read(r1, *["ip link del vlan%d" % i for i in DOMAINS])
    has(r1, list(DOMAINS), [])


def test_svis_down(r1):
    "The neighbors go when their SVI goes down."
    whole(r1)
    during_a_read(r1, *["ip link set vlan%d down" % i for i in DOMAINS])
    has(r1, list(DOMAINS), [])


@pytest.fixture(name="segments")
def fixture_segments(r1):
    "Each port is a bond with a segment, and its host is one of the segment."
    whole(r1)
    ports_go(r1)
    whole(r1, add_bond)
    for i in DOMAINS:
        segment_ok(r1, "port%d" % i, type3("44:38:39:ff:ff:01", i))

    def of_segments():
        "A port forgets its hosts when it gets a segment, and they speak again."
        for i in DOMAINS:
            join(r1, i)
            add_neighbor(r1, i)
        out = [
            r1.vtysh_cmd(
                "show evpn mac vni %d mac %s json" % (VNI + i, host(i)), isjson=True
            )
            for i in DOMAINS
        ]
        return [i for i, mac in zip(DOMAINS, out) if '"esi"' in json.dumps(mac)]

    _, ready = topotest.run_and_expect(of_segments, list(DOMAINS), count=30, wait=1)
    assert ready == list(DOMAINS), "hosts of a segment: %s" % ready
    all_there(r1)
    yield r1
    for i in DOMAINS:
        no_segment_ok(r1, "port%d" % i)
    ports_go(r1)


def test_segments_ports_leave_the_bridge(segments):
    "The hosts of a segment go when its port leaves the bridge."
    during_a_read(segments, *["ip link set port%d nomaster" % i for i in DOMAINS])
    has(segments, [], None)


def test_segments_ports_deleted(segments):
    "The hosts of a segment go with its port."
    during_a_read(segments, *["ip link del port%d" % i for i in DOMAINS])
    has(segments, [], None)


def test_vxlan_device_deleted(r1):
    "The bridge domains have no place any more, and with it no host."
    whole(r1)
    during_a_read(r1, "ip link del vxlan0")
    has(r1, [], [])


def test_bridge_deleted(r1):
    "The bridge goes with all that is on it but for its ports."
    whole(r1)
    during_a_read(r1, "ip link del br0")
    has(r1, [], [])
    # and all of it can come again
    whole(r1)


def test_memory_leak(r1):
    "Run the memory leak test and report results."
    if not r1.tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    r1.tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
