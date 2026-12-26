#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel's forwarding tables of leaf1 have for the MACs of the VNIs 100,
200 and 300, against what zebra says about the same MACs.

leaf1, leaf2 and leaf3 are VTEPs on the switch s1 with full mesh iBGP. Each has
one VLAN-aware bridge br0 with the access port p1, tagged in all VLANs. The
VNI 100 has the VLAN 10, 200 the VLAN 20, 300 the VLAN 30. leaf1 and leaf2 have
the Ethernet segment es1, leaf2 alone has the segment es2, each a bond.

leaf2 and leaf3 have a VXLAN device for each VNI. leaf1 has the same in the
mode "own". In the mode "svd" it has the single device vxlan0 for the VNIs 100
and 200. The VNI 300 has a device of its own in both, with room for few MACs.

Where a leaf has a segment, its device of one VNI is external with a filter. In
the mode "plain" leaf1 has no segment, and each of its devices has its VNI from
the kernel ("id 100") and its VLAN as the port's own.

p1 and the devices in the bonds have a peer in the leaf itself. speak() sends
there what a host behind the port would: one frame, from its MAC to itself, so
that the bridge learns the MAC and nobody else hears of it.

A MAC has two rows in the kernel: the one of the bridge, with a VLAN and a
port, and the one of the VXLAN device, with a VTEP's address or a nexthop group.
A row the bridge learned has no mark. zebra's row on the VXLAN device has
extern_learn, or is static and sticky for a MAC a peer calls static. zebra's
row of a host that a peer on the segment has too is static, on the segment's
port.
"""

import functools
import json
import os
import sys
import time

from lib import topotest
from lib.evpn_segment import carry_vni
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

LEAVES = ("leaf1", "leaf2", "leaf3")
LO = {"leaf1": "10.0.0.1", "leaf2": "10.0.0.2", "leaf3": "10.0.0.3"}
VLAN = {100: 10, 200: 20, 300: 30}
SPARE_VLAN = 40
SEGMENTS = {"leaf1": ("es1",), "leaf2": ("es1", "es2"), "leaf3": ()}
ESI = {
    "es1": "03:44:38:39:ff:ff:01:00:00:01",
    "es2": "03:44:38:39:ff:ff:02:00:00:02",
}
# the rows the VXLAN device of the VNI 300 takes at leaf1, the one of the
# address zero for flooded frames among them
FEW = 4


def build_topo(tgen):
    "The leaves on s1."
    switch = tgen.add_switch("s1")
    for name in LEAVES:
        tgen.add_router(name)
        switch.add_link(tgen.gears[name])


def run(leaf, *commands):
    "The commands, each has to succeed."
    for command in commands:
        leaf.cmd_raises(command)


def vxlan_device(leaf, vni, name=None, port=4789, options="", vlan=None):
    """A VXLAN device for one VNI in br0, in the VNI's VLAN. On a leaf with a
    segment it is external with a filter, or zebra holds the segment's port down."""
    name = name or "vxlan%d" % vni
    vlan = vlan or VLAN[vni]
    external = by_vni(leaf, name)
    run(
        leaf,
        "ip link add %s type vxlan %s dstport %d local %s nolearning %s"
        % (
            name,
            "external vnifilter" if external else "id %d" % vni,
            port,
            LO[leaf.name],
            options,
        ),
        "ip link set %s master br0 addrgenmode none" % name,
    )
    if external:
        carry_vni(leaf, name, vni, vlan)
    else:
        run(
            leaf,
            "bridge link set dev %s learning off" % name,
            "bridge vlan add vid %d pvid untagged dev %s" % (vlan, name),
        )
    run(leaf, "ip link set %s up" % name)


def single_device(leaf):
    "vxlan0 for the VNIs 100 and 200."
    run(
        leaf,
        "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
        % LO[leaf.name],
        "ip link set vxlan0 master br0 addrgenmode none",
        "bridge link set dev vxlan0 vlan_tunnel on learning off",
    )
    for vni in (100, 200):
        map_vni(leaf, vni, VLAN[vni])
    run(leaf, "ip link set vxlan0 up")


def by_vni(leaf, device):
    "The device is external: its rows name the VNI, and its VLANs are mapped to VNIs."
    return device == "vxlan0" or bool(leaf.segments)


def source(leaf, device, vni):
    "What a command for a row of the device has to say about the VNI."
    return " src_vni %d" % vni if by_vni(leaf, device) else ""


def map_vni(leaf, vni, vlan, device="vxlan0"):
    "The VNI has the VLAN on the device."
    if not by_vni(leaf, device):
        run(leaf, "bridge vlan add vid %d pvid untagged dev %s" % (vlan, device))
        return
    run(
        leaf,
        "bridge vlan add vid %d dev %s" % (vlan, device),
        "bridge vlan add vid %d dev %s tunnel_info id %d" % (vlan, device, vni),
    )


def unmap_vni(leaf, vni, vlan, device="vxlan0"):
    "The VLAN leaves the device, and the VNI has none."
    if not by_vni(leaf, device):
        run(leaf, "bridge vlan del vid %d dev %s" % (vlan, device))
        return
    run(
        leaf,
        "bridge vlan del vid %d dev %s tunnel_info id %d" % (vlan, device, vni),
        "bridge vlan del vid %d dev %s" % (vlan, device),
    )


def setup_leaf(leaf, mode):
    "br0 with its ports, the VXLAN devices after them."
    run(
        leaf,
        # rows that are learned stay for the whole module
        "ip link add br0 type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 0 mcast_snooping 0 ageing_time 8640000",
        "ip link set br0 addrgenmode none",
        "ip link set br0 up",
        "ip link add p1 type veth peer name p1h",
        "ip link set p1h addrgenmode none",
        "ip link set p1h up",
        "ip link set p1 master br0 addrgenmode none",
        "ip link set p1 up",
    )
    for name in leaf.segments:
        run(
            leaf,
            "ip link add %s type bond mode active-backup miimon 50" % name,
            "ip link add %sm type veth peer name %sh" % (name, name),
            "ip link set %sh addrgenmode none" % name,
            "ip link set %sh up" % name,
            "ip link set %sm master %s" % (name, name),
            "ip link set %s master br0 addrgenmode none" % name,
            "ip link set %s up" % name,
            "ip link set %sm up" % name,
        )
    for port in ("p1",) + leaf.segments:
        for vlan in list(VLAN.values()) + [SPARE_VLAN]:
            run(leaf, "bridge vlan add vid %d dev %s" % (vlan, port))
    if leaf.name == "leaf1":
        vxlan_device(leaf, 300, port=4790, options="maxaddress %d" % FEW)
        if mode == "svd":
            single_device(leaf)
            return
    else:
        vxlan_device(leaf, 300, port=4790)
    vxlan_device(leaf, 100)
    vxlan_device(leaf, 200)


def start(module, mode):
    "The topology with leaf1 in the mode."
    tgen = Topogen(build_topo, module.__name__)
    tgen.start_topology()
    for name in LEAVES:
        alone = mode == "plain" and name == "leaf1"
        tgen.gears[name].segments = () if alone else SEGMENTS[name]
        setup_leaf(tgen.gears[name], mode)
        tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    return tgen


def expect(check, what, count=30):
    "check() returns None within count seconds."
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "%s: %s" % (what, result)


def stays(check, what, seconds=5):
    "check() returns None at every look for this many seconds, one a second."
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = check()
        assert result is None, "%s did not stay: %s" % (what, result)
        time.sleep(1)


#
# hosts
#


SPEAK = """
import socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((sys.argv[1], 0))
for mac in sys.argv[3:]:
    mac = bytes.fromhex(mac.replace(":", ""))
    tag = struct.pack("!HHH", 0x8100, int(sys.argv[2]), 0x88B5)
    s.send(mac + mac + tag + bytes(46))
"""


def speak(leaf, *macs, port="p1", vlan=10):
    "Hosts with these MACs behind the port of leaf say something."
    run(
        leaf,
        "python3 -c '%s' %sh %d %s" % (SPEAK, port, vlan, " ".join(macs)),
    )


# Counts the frames to a MAC that come out of a port, up to a broadcast of the
# same sender behind them, which every leaf floods.
LISTEN = """
import socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((sys.argv[1], 0))
s.settimeout(10)
print("ready", flush=True)
to, sender = [bytes.fromhex(m.replace(":", "")) for m in sys.argv[2:]]
got = 0
try:
    while True:
        frame = s.recv(2048)
        if frame[6:12] == sender and frame[:6] == to:
            got += 1
        elif frame[6:12] == sender and frame[:6] == b"\\xff" * 6:
            s.settimeout(1)
except socket.timeout:
    print(got)
"""
SEND = """
import socket, struct, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((sys.argv[1], 0))
to, sender = [bytes.fromhex(m.replace(":", "")) for m in sys.argv[3:]]
tag = struct.pack("!HHH", 0x8100, int(sys.argv[2]), 0x88B5)
for dst in [to] * 5 + [b"\\xff" * 6]:
    s.send(dst + sender + tag + bytes(46))
    time.sleep(0.05)
"""


def arrive(source, target, mac, sender, vlan=10):
    """How many of five frames for mac come out of target's port p1. A host
    with the MAC sender behind source's port p1 sends them."""
    ear = target.popen(["python3", "-c", LISTEN, "p1h", mac, sender])
    assert "ready" in str(ear.stdout.readline()), ear.communicate()
    run(source, "python3 -c '%s' p1h %d %s %s" % (SEND, vlan, mac, sender))
    out, err = ear.communicate(timeout=30)
    assert ear.returncode == 0, err
    return int(out)


def write_static(leaf, mac, port="p1", vlan=10):
    "The operator of leaf writes mac on the port as a static MAC."
    run(
        leaf,
        "bridge fdb replace %s dev %s vlan %d master static sticky" % (mac, port, vlan),
    )


def forget(leaf, mac, port="p1", vlan=10):
    "The bridge of leaf loses mac on port: the host is gone."
    run(leaf, "bridge fdb del %s dev %s vlan %d master" % (mac, port, vlan))


def carrier(leaf, segment, up):
    "The link of the segment's port."
    run(leaf, "ip link set %sm %s" % (segment, "up" if up else "down"))


#
# what the kernel and zebra have
#


def fdb(leaf):
    "All rows of the kernel."
    return json.loads(leaf.cmd_raises("bridge -j -d fdb show"))


def row_text(row):
    "The place, the destination and the marks of a row, in one form."
    marks = {f for f in row.get("flags", []) if f in ("extern_learn", "sticky")}
    if row.get("state") in ("static", "permanent"):
        marks.add(row["state"])
    where = row["ifname"]
    if "nhid" in row:
        where += " group"
    elif "dst" in row:
        where += " " + row["dst"]
    # one that is not the device's
    if "port" in row:
        where += " port %s" % row["port"]
    return " ".join([where] + sorted(marks))


def rows(leaf, mac, vni, device, vlan=None, table=None):
    """The bridge's rows of mac in the VLAN and the VXLAN device's rows of it in
    the VNI."""
    vlan = VLAN[vni] if vlan is None else vlan
    bridge, tunnel = [], []
    for row in fdb(leaf) if table is None else table:
        if row["mac"] != mac:
            continue
        if row.get("master") == "br0" and "self" not in row.get("flags", []):
            if row.get("vlan") == vlan:
                bridge.append(row_text(row))
        elif row["ifname"] == device and row.get("src_vni", vni) == vni:
            tunnel.append(row_text(row))
    return {"bridge": sorted(bridge), "device": sorted(tunnel)}


def remote_rows(device, vtep, static=False):
    "The two rows of a MAC behind vtep, or behind a segment by its group."
    marks = "static sticky" if static else "extern_learn"
    return {
        "bridge": ["%s %s" % (device, marks)],
        "device": ["%s %s %s" % (device, vtep, marks)],
    }


def local_rows(port, static=False):
    "The rows of a MAC on a port of the leaf: one of the bridge."
    return {"bridge": [port + (" static" if static else "")], "device": []}


NO_ROWS = {"bridge": [], "device": []}


def rows_are(leaf, mac, vni, device, wanted, vlan=None):
    "A check: the rows of mac are the wanted ones."

    def check():
        got = rows(leaf, mac, vni, device, vlan)
        if got == wanted:
            return None
        entry = zebra_mac(leaf, mac, vni)
        return "the kernel has %s, wanted %s, zebra has it %s %s" % (
            json.dumps(got),
            json.dumps(wanted),
            entry.get("type"),
            [entry[k] for k in ("intf", "remoteVtep", "remoteEs") if k in entry],
        )

    return check


def zebra_mac(leaf, mac, vni):
    "zebra's entry of mac, empty if none."
    out = leaf.vtysh_cmd("show evpn mac vni %d mac %s json" % (vni, mac), isjson=True)
    return (out or {}).get(mac, {})


def zebra_says(leaf, mac, vni, **wanted):
    "A check: zebra's entry of mac has these values, None for a key not there."

    def check():
        entry = zebra_mac(leaf, mac, vni)
        wrong = {k: entry.get(k) for k in wanted if entry.get(k) != wanted[k]}
        return "zebra has %s" % json.dumps(entry) if wrong else None

    return check


is_behind = functools.partial(zebra_says, type="remote")
is_here = functools.partial(zebra_says, type="local")


def is_gone(leaf, mac, vni):
    "A check: zebra has no host with mac."

    def check():
        entry = zebra_mac(leaf, mac, vni)
        if entry.get("type") in ("local", "remote"):
            return "zebra has %s" % json.dumps(entry)
        return None

    return check


def comes(leaf, mac, port="p1", vni=100, until=None):
    """A host with mac comes to the port of leaf, a peer of leaf1, and speaks
    until leaf's zebra has it there, or until the check until() is content. It
    comes after leaf knows where it was."""
    expect(
        lambda: None if zebra_mac(leaf, mac, vni) else "%s has no entry" % leaf.name,
        "%s knows %s" % (leaf.name, mac),
    )

    def check():
        speak(leaf, mac, port=port, vlan=VLAN[vni])
        return (until or is_here(leaf, mac, vni, intf=port))()

    expect(check, "%s on %s of %s" % (mac, port, leaf.name))
