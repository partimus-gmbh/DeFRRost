#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel does on a VRRP backup that takes the frames for the virtual
MAC itself, without FRR.

The topology is that of test_irb_vrrp_kernel.py: h1 on the access port p1 of
kb, m on the port p2 toward the fabric, h3 in another subnet. The devices
gw4 and gw6 are those of a backup: no address of the set and protodown. The
bridge's own entry for each MAC is in and no drop filter is on the SVI.

- Both families are routed here and none is bridged to the master, also a
  frame that comes from the fabric. A master that gets the other copy of a
  flooded frame routes it too.
- Reverse path filtering on the device or on all drops what gw4 should route.
- A packet to the gateway's own address goes nowhere, unless a host route
  leads to the master.
- A host whose neighbor entry for the gateway is checked keeps its traffic.
- The master's advertisements come in over an access port and leave the
  bridge's own entry alone.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413,W0611,W0621
from lib.topolog import logger

from test_irb_vrrp_kernel import (
    HELPER,
    PREF,
    V4,
    V6,
    counter,
    echos,
    fdb_state,
    helper,
    measure,
    tgen,
)

GATEWAY = "10.0.0.254"
H3 = "10.1.0.3"
ROUTED = {"routed4": 10, "routed6": 10, "master4": 0, "master6": 0}


@pytest.fixture(scope="module", autouse=True)
def backup(tgen):
    "kb as a backup that forwards, m as the master with the set's address"
    kb, m = tgen.gears["kb"], tgen.gears["m"]
    kb.cmd_raises("ip addr flush dev gw4")
    kb.cmd_raises("ip -6 addr flush dev gw6")
    for dev in ("gw4", "gw6"):
        kb.cmd_raises("ip link set %s protodown on" % dev)
    fdb_state(kb, "local")
    m.cmd_raises("ip link set eth0 address " + V4)
    m.cmd_raises("ip addr add 10.0.0.1/24 dev eth0")
    return kb


def _redirects(kb):
    "The ICMP redirects kb sent, both families"
    out = kb.cmd_raises("cat /proc/net/snmp").splitlines()
    heads, values = [line.split() for line in out if line.startswith("Icmp:")]
    sent = int(values[heads.index("OutRedirects")])
    for line in kb.cmd_raises("cat /proc/net/snmp6").splitlines():
        if line.startswith("Icmp6OutRedirects"):
            sent += int(line.split()[1])
    return sent


def _pings(node, target, count=5):
    "The answers to count echo requests"
    out = node.run("ping -c %d -i 0.1 -W 1 %s" % (count, target))
    return int(out.split(" received")[0].split()[-1])


def test_both_families_are_routed_here(tgen, backup):
    "Once, without an address on the devices, and without a redirect"
    before = _redirects(backup)
    assert measure(tgen, ROUTED) == ROUTED
    assert _redirects(backup) == before


@pytest.mark.parametrize("value", [0, 1, 2])
@pytest.mark.parametrize("where", ["all", "gw4"])
def test_reverse_path_filter(tgen, backup, where, value):
    "Any value but 0, on all or on the device, drops IPv4. IPv6 has no such check"
    path = "net.ipv4.conf.%s.rp_filter" % where
    old = backup.cmd_raises("sysctl -n " + path).strip()
    want = dict(ROUTED, routed4=0 if value else 10)
    backup.cmd_raises("sysctl -qw %s=%d" % (path, value))
    try:
        assert measure(tgen, want) == want
    finally:
        backup.cmd_raises("sysctl -qw %s=%s" % (path, old))


# prints "ready", then [ifindex, value] of the first message about IPv4's
# rp_filter (RTM_NEWNETCONF with NETCONFA_IFINDEX and NETCONFA_RP_FILTER)
NETCONF_READER = r"""
import json, socket, struct
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
s.bind((0, 1 << 23))  # RTNLGRP_IPV4_NETCONF
s.settimeout(5)
print("ready", flush=True)
while True:
    buf = s.recv(65536)
    size, kind = struct.unpack_from("=IH", buf)
    found, at = {}, 20
    while kind == 80 and at + 4 <= size:
        alen, attr = struct.unpack_from("=HH", buf, at)
        found[attr] = struct.unpack_from("=i", buf, at + 4)[0]
        at += (alen + 3) & ~3
    if 3 in found:
        print(json.dumps([found[1], found[3]]), flush=True)
        break
"""


@pytest.mark.parametrize("where", ["all", "gw4"])
def test_reverse_path_filter_is_told(backup, where):
    "The kernel tells a changed value of the device and of all, in a message"
    path = "net.ipv4.conf.%s.rp_filter" % where
    index = -1
    if where != "all":
        index = int(backup.cmd_raises("cat /sys/class/net/%s/ifindex" % where))
    reader = backup.popen([sys.executable, "-I", "-S", "-c", NETCONF_READER])
    assert reader.stdout.readline().split() in (["ready"], [b"ready"])
    backup.cmd_raises("sysctl -qw %s=2" % path)
    try:
        assert json.loads(reader.communicate(timeout=10)[0]) == [index, 2]
    finally:
        backup.cmd_raises("sysctl -qw %s=0" % path)


@pytest.mark.parametrize("closed", [False, True])
def test_frame_from_the_fabric(tgen, backup, closed):
    """A leaf that still has the backup as the MAC's VTEP, or floods: the
    backup routes the frame. Behind a drop filter it is lost, since a frame
    from the fabric is not sent back to it"""
    h3, m = tgen.gears["h3"], tgen.gears["m"]
    # a sender with a MAC of its own
    m.cmd_raises("ip link set eth0 address 02:00:00:00:00:20")
    m.cmd_raises("ip route add %s/32 via %s dev eth0 onlink" % (H3, GATEWAY))
    m.cmd_raises("ip neigh replace %s lladdr %s dev eth0 nud permanent" % (GATEWAY, V4))
    if closed:
        fdb_state(backup, "sticky")
        backup.cmd_raises("tc qdisc add dev vlan100 clsact")
        backup.cmd_raises(
            "tc filter add dev vlan100 ingress pref %d protocol all flower "
            "dst_mac %s action drop" % (PREF, V4)
        )
    before, back = echos(h3, 4), counter(m, "d4")
    try:
        _pings(m, H3)
        assert echos(h3, 4) - before == (0 if closed else 5)
        assert counter(m, "d4") == back
    finally:
        if closed:
            backup.cmd_raises("tc qdisc del dev vlan100 clsact")
            fdb_state(backup, "local")
        m.cmd_raises("ip neigh del %s dev eth0" % GATEWAY)
        m.cmd_raises("ip route del %s/32" % H3)
        m.cmd_raises("ip link set eth0 address " + V4)


def test_packet_to_the_gateway(tgen, backup):
    """With the master's MAC as the gateway's neighbor the packet leaves on the
    SVI, where the bridge has the MAC as its own: the master never sees it.
    A host route away from the SVI brings it to an owner of the address"""
    h1, h3, m = tgen.gears["h1"], tgen.gears["h3"], tgen.gears["m"]
    before, redirects = counter(m, "d4"), _redirects(backup)
    backup.cmd_raises(
        "ip neigh replace %s lladdr %s dev vlan100 nud permanent" % (GATEWAY, V4)
    )
    h3.cmd_raises("ip addr add %s/32 dev lo" % GATEWAY)
    try:
        assert _pings(h1, GATEWAY) == 0
        assert counter(m, "d4") == before
        backup.cmd_raises("ip route add %s/32 via %s vrf red" % (GATEWAY, H3))
        assert _pings(h1, GATEWAY) == 5
        assert _redirects(backup) == redirects
    finally:
        backup.run("ip route del %s/32 vrf red" % GATEWAY)
        backup.cmd_raises("ip neigh del %s dev vlan100" % GATEWAY)
        h3.cmd_raises("ip addr del %s/32 dev lo" % GATEWAY)


def test_host_checks_its_gateway(tgen, backup):
    """h1 asks the MAC itself first and gets no answer. Then it asks everybody,
    and the master answers. Its traffic to the other subnet goes on"""
    h1, m = tgen.gears["h1"], tgen.gears["m"]
    m.cmd_raises("ip addr add %s/32 dev eth0" % GATEWAY)
    asked = counter(m, "d4")

    def state():
        out = json.loads(h1.cmd_raises("ip -j neigh show %s dev eth0" % GATEWAY))
        return out[0]["state"] if out else []

    try:
        h1.cmd_raises(
            "ip neigh replace %s lladdr %s dev eth0 nud probe" % (GATEWAY, V4)
        )
        sent, lost, seen = 0, 0, []
        for _ in range(15):
            sent, lost = sent + 10, lost + 10 - _pings(h1, H3, 10)
            now = state()
            if now != seen[-1:]:
                seen += now
            if "REACHABLE" in now:
                break
        logger.info("h1 sent %d, lost %d, neighbor states %s", sent, lost, seen)
        assert "REACHABLE" in state(), seen
        assert counter(m, "d4") == asked, "a direct question reached the master"
        assert lost <= 1, "%d of %d lost, %s" % (lost, sent, seen)
    finally:
        h1.cmd_raises(
            "ip neigh replace %s lladdr %s dev eth0 nud permanent" % (GATEWAY, V4)
        )
        m.cmd_raises("ip addr del %s/32 dev eth0" % GATEWAY)


def test_advertisement_of_the_mac_on_an_access_port(tgen, backup):
    """Its source is a MAC the bridge has as its own: vrrpd's socket gets it,
    the entry stays, and the port does not become the MAC's"""
    h1 = tgen.gears["h1"]
    before = backup.run("dmesg | grep -c 'own address as source address'").strip()
    reader = backup.popen(
        [sys.executable, "-I", "-S", "-c", HELPER, "recv", "4", "vlan100"]
    )
    assert reader.stdout.readline().split() in (["ready"], [b"ready"])
    helper(h1, "tx", "4", "eth0", V4, "10.0.0.1")
    out = reader.communicate(timeout=10)[0]
    assert "rx 1" in (out.decode() if isinstance(out, bytes) else out)
    after = backup.run("dmesg | grep -c 'own address as source address'").strip()
    logger.info("kernel log lines of the own address: %s, %s", before, after)
    rows = json.loads(backup.cmd_raises("bridge -j fdb show br br0"))
    ports = {row["ifname"] for row in rows if row["mac"] == V4}
    assert "br0" in ports and "p1" not in ports, ports
    assert measure(tgen, ROUTED) == ROUTED


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
