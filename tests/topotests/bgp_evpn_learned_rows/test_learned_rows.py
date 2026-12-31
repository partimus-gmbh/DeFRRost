#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Which hosts a leaf has when ports move, end and get another name.

A host is learned in the bridge domain of the bridge that the kernel has its
row in, on the port the row names, and for as long as the kernel has the row.
That holds whatever happens to the port in between, and while zebra reads a
table that takes long.

leaf2 has two bridges beside "bridge": br2 with bridge domain 300 and br4 with
bridge domain 400, both in VLAN 100. br4 has 60,000 rows in another VLAN, so a
read of it is long. The host sits behind the port "hostb". The topology is the
one of bgp_evpn_owned_macs.
"""

import json
import os
import re
import sys
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_owned_macs"))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413,W0611
from lib import system_config, topotest
from lib.topolog import logger

from irb_receive_common import FRAME, leaf_python
from owned_macs_common import (
    LEAF_LO,
    ROOT,
    add_dummy,
    check_bgp_mac,
    check_link,
    check_ready,
    edit_ok,
    expect,
    fdb_rows,
    running,
    services,
    setup_module,
    teardown_module,
    vpls,
    zebra_log,
    zebra_mac,
)

ROWS = 60000
# how long behind the request for a read the port changes, in seconds: in front
# of the read, in it and behind it
WAITS = ("0", "0.01", "0.03", "0.05", "0.08", "0.12", "0.2", "0.3", "0.5")
# a read of all rows takes less, see the times in the log
LIMIT = 20

# frames of one host without a pause
FLOOD = r"""
import socket, sys
mac, dev = sys.argv[1:3]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
f = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) + b"\x08\x06" + bytes(28)
while True:
    try: s.send(f)
    except OSError: pass
"""

# one frame of each of so many hosts, 02:dd:00:00:<high>:<low>
MANY = r"""
import socket, sys
n, dev = int(sys.argv[1]), sys.argv[2]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
for i in range(n):
    s.send(b"\xff" * 6 + bytes((2, 0xdd, 0, 0, i >> 8, i & 255)) + b"\x08\x06" + bytes(28))
"""


def add_bridge(leaf, name, vni, port):
    "A bridge with the bridge domain of vni in VLAN 100."
    dev = "vxlan%d" % vni
    for cmd in (
        "ip link add %s type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 100 mcast_snooping 0" % name,
        "ip link set %s addrgenmode none" % name,
        "ip link set %s up" % name,
        "ip link add %s type vxlan id %d dstport %d local %s nolearning"
        % (dev, vni, port, LEAF_LO[leaf.name]),
        "ip link set %s master %s addrgenmode none" % (dev, name),
        "bridge link set dev %s learning off" % dev,
        "ip link set %s up" % dev,
    ):
        leaf.cmd_raises(cmd)
    edit_ok(leaf, "merge", ROOT, services(vpls(vni)))


def new_host_port(leaf):
    """hostb is the port, frames sent on hostp come in there. What a case before
    has left goes, whatever name its port has."""
    if "hostp" in leaf.cmd_raises("ip -br link show type veth"):
        leaf.cmd_raises("ip link del hostp")
    leaf.cmd_raises("ip link add hostb type veth peer name hostp")
    for dev in ("hostp", "hostb"):
        leaf.cmd_raises("ip link set %s addrgenmode none up" % dev)


def index_of(leaf, dev):
    return json.loads(leaf.cmd_raises("ip -j link show %s" % dev))[0]["ifindex"]


def check_domain(leaf, vni, bridge):
    out = leaf.vtysh_cmd("show evpn vni %d json" % vni, isjson=True)
    if out.get("vlan") == 100 and out.get("bridge") == bridge:
        return None
    return "%s vni %d: %s, expected VLAN 100 of %s" % (leaf.name, vni, out, bridge)


def check_learned(leaf, vni, mac, port):
    "zebra has mac on port, and bgpd has its route."
    m = zebra_mac(leaf, vni, mac) or {}
    if m.get("type") != "local" or m.get("intf") != port:
        return "%s vni %d %s: %s, expected on %s" % (leaf.name, vni, mac, m, port)
    return check_bgp_mac(leaf, vni, mac, LEAF_LO[leaf.name])


def check_unknown(leaf, vni, mac):
    "Neither zebra nor bgpd has mac."
    m = zebra_mac(leaf, vni, mac)
    if m:
        return "%s vni %d %s: %s, expected none" % (leaf.name, vni, mac, m)
    if check_bgp_mac(leaf, vni, mac, LEAF_LO[leaf.name]) is None:
        return "%s vni %d %s: bgpd has a route of it" % (leaf.name, vni, mac)
    return None


def host_behind(leaf, bridge, vni, mac):
    "The host mac speaks behind hostb, a port of the bridge."
    leaf.cmd_raises("ip link set hostb master %s" % bridge)
    expect(check_link, leaf, "hostb", None, bridge)
    leaf_python(leaf, FRAME, mac, "hostp")
    expect(check_learned, leaf, vni, mac, "hostb")


def while_read(leaf, wait, cmds):
    """zebra is made to read br4, by its bridge domain that goes and comes, and
    wait seconds later the commands run. What zebra logs from then on."""
    since = len(zebra_log(leaf))
    script = [
        "bridge vlan del vid 100 dev vxlan400",
        "bridge vlan add vid 100 dev vxlan400 pvid untagged",
        "sleep %s" % wait,
    ] + cmds
    leaf.cmd_raises("sh -e -c '%s'" % "; ".join(script))
    return since


def expect_soon(what, func, *args):
    "Within LIMIT seconds by its own clock, and still so two seconds later."
    for _ in range(2):
        topotest.expect_within(lambda: func(*args), None, LIMIT, what)
        time.sleep(2)
    result = func(*args)
    assert result is None, "%s: %s" % (what, result)


def named(leaf, since, mac, vni):
    "The lines of zebra's log behind since about mac in the bridge domain of vni."
    lines = [x for x in zebra_log(leaf)[since:] if mac in x and "vty[" not in x]
    logger.info("what zebra did with the MAC:\n%s", "\n".join(lines[:30]))
    return [x for x in lines if re.search(r"VNI %d\b" % vni, x)]


def test_evpn_convergence():
    tgen = running()
    leaf = tgen.gears["leaf2"]
    expect(check_ready, tgen)
    system_config.commit(leaf, [system_config.logging("timestamp-precision", 3)])
    add_bridge(leaf, "br2", 300, 4790)
    add_bridge(leaf, "br4", 400, 4791)
    new_host_port(leaf)
    expect(check_domain, leaf, 300, "br2")
    expect(check_domain, leaf, 400, "br4")

    add_dummy(leaf, "filler", "02:aa:00:00:06:11")
    leaf.cmd_raises("ip link set filler master br4")
    leaf.cmd_raises("bridge vlan add vid 999 dev filler")
    batch = os.path.join(tgen.logdir, "rows.txt")
    with open(batch, "w") as f:
        for i in range(ROWS):
            f.write(
                "fdb add 02:cc:00:%02x:%02x:%02x dev filler master static vlan 999\n"
                % (i >> 16, (i >> 8) & 255, i & 255)
            )
    leaf.cmd_raises("bridge -batch %s" % batch)
    # zebra has heard of them all: a host is learned behind them
    host_behind(leaf, "br4", 400, "02:aa:00:01:00:00")


def test_host_goes_with_its_port():
    """The port is deleted while zebra reads its bridge: no host stays."""
    leaf = running().gears["leaf2"]
    for i, wait in enumerate(WAITS):
        mac = "02:aa:00:02:00:%02x" % i
        new_host_port(leaf)
        host_behind(leaf, "br4", 400, mac)
        while_read(leaf, wait, ["ip link del hostb"])
        expect_soon("host of a deleted port", check_unknown, leaf, 400, mac)


def test_host_is_not_learned_where_its_port_goes():
    """The port goes from the bridge that zebra reads to another one: the host
    does not come up there, it has not spoken there."""
    leaf = running().gears["leaf2"]
    new_host_port(leaf)
    for i, wait in enumerate(WAITS):
        mac = "02:aa:00:03:00:%02x" % i
        host_behind(leaf, "br4", 400, mac)
        since = while_read(leaf, wait, ["ip link set hostb master br2"])
        expect_soon("host of a port that left", check_unknown, leaf, 400, mac)
        assert check_unknown(leaf, 300, mac) is None
        wrong = named(leaf, since, mac, 300)
        assert not wrong, "learned in bridge domain 300: %s" % wrong[:5]


def test_device_number_used_again():
    """The port is deleted while zebra reads its bridge, and a new device with
    its number is a port of the other bridge: no host of the old one is on it,
    and one that speaks there is."""
    leaf = running().gears["leaf2"]
    new_host_port(leaf)
    for i, wait in enumerate(WAITS):
        mac = "02:aa:00:04:00:%02x" % i
        host_behind(leaf, "br4", 400, mac)
        index = index_of(leaf, "hostb")
        since = while_read(
            leaf,
            wait,
            [
                "ip link del hostb",
                "ip link add hostb index %d type veth peer name hostp" % index,
                "ip link set hostb master br2 addrgenmode none up",
                "ip link set hostp addrgenmode none up",
            ],
        )
        assert index_of(leaf, "hostb") == index
        expect_soon("host of the device before", check_unknown, leaf, 400, mac)
        wrong = named(leaf, since, mac, 300)
        assert not wrong, "learned on the new device: %s" % wrong[:5]
        host_behind(leaf, "br2", 300, mac)
        assert check_unknown(leaf, 400, mac) is None


def test_host_goes_behind_a_new_name_of_its_port():
    """The port gets another name, and then the kernel's row of the host ends:
    the host goes, and the port's next one is learned under the new name."""
    leaf = running().gears["leaf2"]
    new_host_port(leaf)
    for i, wait in enumerate(WAITS):
        mac = "02:aa:00:05:00:%02x" % i
        host_behind(leaf, "br4", 400, mac)
        while_read(
            leaf,
            wait,
            [
                "ip link set hostb name hostc",
                "bridge fdb del %s dev hostc master vlan 100" % mac,
            ],
        )
        assert not fdb_rows(leaf, mac)
        expect_soon("host whose row is gone", check_unknown, leaf, 400, mac)
        leaf_python(leaf, FRAME, mac, "hostp")
        expect(check_learned, leaf, 400, mac, "hostc")
        leaf.cmd_raises("ip link set hostc name hostb")
        expect(check_learned, leaf, 400, mac, "hostb")


def test_host_speaks_while_its_port_moves():
    """The port moves and the host sends without a pause: it is where its port
    is, and nowhere else."""
    leaf = running().gears["leaf2"]
    new_host_port(leaf)
    mac = "02:aa:00:06:00:01"
    host_behind(leaf, "br4", 400, mac)
    p = leaf.popen(["python3", "-c", FLOOD, mac, "hostp"])
    try:
        for i in range(20):
            bridge, vni, other = (("br2", 300, 400), ("br4", 400, 300))[i % 2]
            leaf.cmd_raises("ip link set hostb master %s" % bridge)
            expect_soon("host behind its port", check_learned, leaf, vni, mac, "hostb")
            assert check_unknown(leaf, other, mac) is None
    finally:
        p.kill()
        p.wait()


def test_port_ends_with_many_hosts():
    """A port with 2,000 hosts is deleted, so their rows end in front of it: none
    of them stays, in zebra or in bgpd."""
    leaf = running().gears["leaf2"]
    new_host_port(leaf)
    leaf.cmd_raises("ip link set hostb master br4")
    expect(check_link, leaf, "hostb", None, "br4")
    leaf_python(leaf, MANY, "2000", "hostp")

    def hosts(want):
        out = leaf.vtysh_cmd("show evpn mac vni 400 json", isjson=True)
        have = sum(mac.startswith("02:dd:") for mac in out.get("macs", {}))
        routes = json.dumps(
            leaf.vtysh_cmd("show bgp vni 400 type macip mac json", isjson=True)
        )
        told = len(set(re.findall(r"02:dd:00:00:\w\w:\w\w", routes)))
        if (have, told) == (want, want):
            return None
        return "zebra has %d hosts, bgpd %d, expected %d" % (have, told, want)

    expect(hosts, 2000)
    leaf.cmd_raises("ip link del hostb")
    expect_soon("hosts of a deleted port", hosts, 0)
