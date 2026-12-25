#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What becomes of FDB rows when a VLAN, a port or the bridge goes and comes
back, daemon-free.

Run as root inside a fresh, empty network namespace:

    fdbevx.py TOPOLOGY EVENT

TOPOLOGY is "single" (one external VXLAN device, a VLAN tunnel mapping for
each VNI), "filter" (the same with a VNI filter) or "each" (one VXLAN
device for each VNI, its VLAN untagged). vxlan0 carries VLAN 100 on VNI
100, and VLAN 200 on VNI 200 but for "each", where vxlan1 does. p1 and p2
are access ports in both VLANs.

One MAC for each kind of row in ROWS is written, EVENT is applied and
undone. Output is one JSON object with a record for each of the two
halves: every message of the groups for links, bridge VLANs and neighbors
in the order the kernel sent them (one socket takes all three), the rows
afterwards and where a frame for each MAC goes. "put" is the errno of a new
write of each row while the event stands.

The messages end at a barrier, a row written and deleted on a bridge of
its own. A frame's copies are taken where they leave: on the underlay, on
p1, and on br0 for a frame the bridge takes itself. A frame through a pair
of its own ends the step.
"""

import errno
import json
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

# pylint: disable=C0413
import fdbx
from fdbx import NL, attr, ifindex, ifname, macb, macs, parse_attrs, sh

RTM_NEWLINK, RTM_DELLINK, RTM_NEWVLAN, RTM_DELVLAN = 16, 17, 112, 113
RTNLGRP_LINK, RTNLGRP_NEIGH, RTNLGRP_BRVLAN = 1, 3, 33
SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC = 263, 1, 1
IFLA_IFNAME, IFLA_MASTER, IFLA_LINKINFO = 3, 10, 18
NUD_REACHABLE, NUD_NOARP, NUD_PERMANENT = 0x02, 0x40, 0x80
NTF_SELF, NTF_MASTER, NTF_EXT, NTF_STICKY = 0x02, 0x04, 0x10, 0x40

TIMEOUT_S = 5.0

# name: (port, state, flags, activity tracking, destination, VLAN). A row on
# a VXLAN port with a destination is written in one message for both rows,
# as zebra does. "learn" is a frame from the host behind p1.
R, N, P = NUD_REACHABLE, NUD_NOARP, NUD_PERMANENT
ROWS = {
    # zebra's
    "remote": ("vxlan0", R, NTF_EXT, False, "10.0.0.2", 100),
    "remoteSticky": ("vxlan0", R | N, NTF_STICKY, False, "10.0.0.2", 100),
    "remoteGroup": ("vxlan0", R, NTF_EXT, False, 10, 100),
    "remoteStickyGroup": ("vxlan0", R | N, NTF_STICKY, False, 10, 100),
    "synced": ("p1", R | N, 0, True, None, 100),
    "gateway": ("br0", P, 0, False, None, 100),
    # another writer's, or the kernel's own
    "vxDynamic": ("vxlan0", R, 0, False, "10.0.0.2", 100),
    "vxStatic": ("vxlan0", R | N, 0, False, "10.0.0.2", 100),
    "vxLocal": ("vxlan0", P, 0, False, "10.0.0.2", 100),
    "learned": ("p1", "learn", 0, False, None, 100),
    "static": ("p1", R | N, 0, False, None, 100),
    # a host's row with activity tracking, not static
    "tracked": ("p1", R, 0, True, None, 100),
    "ext": ("p1", R, NTF_EXT, False, None, 100),
    "local": ("p1", P, 0, False, None, 100),
    # the other VLAN
    "remote200": ("vxlan1", R, NTF_EXT, False, "10.0.0.2", 200),
    "learned200": ("p1", "learn", 0, False, None, 200),
}
MACS = {name: "00:00:5e:00:03:%02x" % i for i, name in enumerate(ROWS, 1)}
NAMES = {mac: name for name, mac in MACS.items()}
NAMES["00:00:00:00:00:00"] = "flood"

VX100 = {
    "each": ["bridge vlan add vid 100 dev vxlan0 pvid untagged"],
    "single": [
        "bridge vlan add vid 100 dev vxlan0",
        "bridge vlan add vid 100 dev vxlan0 tunnel_info id 100",
    ],
}
VX100["filter"] = VX100["single"]
P1_VLANS = [
    "bridge vlan add vid 100 dev p1 pvid untagged",
    "bridge vlan add vid 200 dev p1",
]


def events(topo):
    """name: (commands, commands that undo them, port whose carrier or
    state to wait for, or None)"""
    vx = VX100[topo]
    vx_all = list(vx)
    if topo != "each":
        vx_all += [c.replace("100", "200") for c in vx]
    out = {
        "vlan-leaves-vxlan": (["bridge vlan del vid 100 dev vxlan0"], vx, None),
        "vlan-leaves-access": (
            ["bridge vlan del vid 100 dev p1"],
            P1_VLANS[:1],
            None,
        ),
        "vlan-leaves-bridge": (
            ["bridge vlan del vid 100 dev br0 self"],
            ["bridge vlan add vid 100 dev br0 self"],
            None,
        ),
        "vlan-leaves-all": (
            [
                "bridge vlan del vid 100 dev br0 self",
                "bridge vlan del vid 100 dev p1",
                "bridge vlan del vid 100 dev p2",
                "bridge vlan del vid 100 dev vxlan0",
            ],
            [
                "bridge vlan add vid 100 dev br0 self",
                P1_VLANS[0],
                P1_VLANS[0].replace("p1", "p2"),
            ]
            + vx,
            None,
        ),
        "vxlan-leaves-bridge": (
            ["ip link set vxlan0 nomaster"],
            ["ip link set vxlan0 master br0"] + vxport("vxlan0", topo) + vx_all,
            "vxlan0",
        ),
        "access-leaves-bridge": (
            ["ip link set p1 nomaster"],
            ["ip link set p1 master br0"] + P1_VLANS,
            "p1",
        ),
        "vxlan-down": (
            ["ip link set vxlan0 down"],
            ["ip link set vxlan0 up"],
            "vxlan0",
        ),
        "access-down": (["ip link set p1 down"], ["ip link set p1 up"], "p1"),
        "access-no-carrier": (["ip link set h1 down"], ["ip link set h1 up"], "p1"),
        "bridge-down": (["ip link set br0 down"], ["ip link set br0 up"], "p1"),
    }
    if topo == "each":
        out["mapping-goes"] = (["bridge vlan add vid 100 dev vxlan0"], vx, None)
    else:
        out["mapping-goes"] = (
            ["bridge vlan del vid 100 dev vxlan0 tunnel_info id 100"],
            vx[1:],
            None,
        )
    if topo == "filter":
        out["vni-leaves-filter"] = (
            ["bridge vni del vni 100 dev vxlan0"],
            ["bridge vni add vni 100 dev vxlan0"],
            None,
        )
    return out


def vxport(name, topo):
    tunnel = [] if topo == "each" else ["bridge link set dev %s vlan_tunnel on" % name]
    return tunnel + ["bridge link set dev %s learning off neigh_suppress on" % name]


def do(cmds):
    for c in cmds:
        rc, err = sh(c)
        if rc:
            raise RuntimeError("%s: %s" % (c, err))


def setup(topo):
    vxlan = "ip link add %s type vxlan dstport 4789 local 10.0.0.1 nolearning %s"
    do(
        [
            "ip link set lo up",
            "ip link add und type dummy",
            "ip addr add 10.0.0.1/24 dev und",
            "ip link set und up",
            "ip link add br0 type bridge stp_state 0 vlan_filtering 1"
            " vlan_default_pvid 0 mcast_snooping 0 ageing_time 8640000",
            "ip link set br0 address 02:00:00:00:00:01",
        ]
    )
    if topo == "each":
        do([vxlan % ("vxlan0", "id 100"), vxlan % ("vxlan1", "id 200")])
    else:
        do([vxlan % ("vxlan0", "external" + (" vnifilter" * (topo == "filter")))])
    for name in ("vxlan0", "vxlan1") if topo == "each" else ("vxlan0",):
        do(["ip link set %s master br0 addrgenmode none" % name])
        do(vxport(name, topo) + ["ip link set %s up" % name])
    if topo == "filter":
        do(["bridge vni add vni %d dev vxlan0" % v for v in (100, 200)])
    do(VX100[topo])
    other = [c.replace("100", "200") for c in VX100[topo]]
    do([c.replace("vxlan0", "vxlan1") for c in other] if topo == "each" else other)
    do(
        [
            "ip link add h1 type veth peer name p1",
            "ip link add h2 type veth peer name p2",
            "ip link add m1 type veth peer name m2",
            "ip link set p1 master br0",
            "ip link set p2 master br0",
            "bridge vlan add vid 100 dev br0 self",
            "bridge vlan add vid 200 dev br0 self",
        ]
        + P1_VLANS
        + [c.replace("p1", "p2") for c in P1_VLANS]
        + ["ip link set %s up" % i for i in ("p1", "p2", "h1", "h2", "m1", "m2")]
        + [
            "ip link set br0 up",
            "ip link add brm type bridge vlan_default_pvid 0",
            "ip link set brm up",
            "ip nexthop add id 1 via 10.0.0.2 fdb",
            "ip nexthop add id 10 group 1 fdb",
        ]
    )
    forwards("p1")
    forwards("p2")
    # the flood entries, to an address of their own
    for vni in (100, 200):
        dev = "vxlan1" if topo == "each" and vni == 200 else "vxlan0"
        src = "" if topo == "each" else " src_vni %d" % vni
        do(["bridge fdb append 00:00:00:00:00:00 dev %s dst 10.0.0.9%s" % (dev, src)])


def forwards(name, want=True):
    """Wait until the port's state in the bridge is forwarding, or not."""
    end = time.monotonic() + TIMEOUT_S
    path = "/sys/class/net/%s/brport/state" % name
    while (
        os.path.exists(path) and open(path, encoding="ascii").read().strip() == "3"
    ) != want:
        if time.monotonic() > end:
            raise RuntimeError("%s: forwarding does not become %s" % (name, want))
        time.sleep(0.005)


class Probe:
    def __init__(self, topo):
        self.topo = topo
        self.req = NL()
        self.mon = NL()
        for g in (RTNLGRP_LINK, RTNLGRP_NEIGH, RTNLGRP_BRVLAN):
            self.mon.s.setsockopt(fdbx.SOL_NETLINK, 1, g)
        self.taps = {}
        for name in ("und", "p1", "br0", "m2"):
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            s.bind((name, 3))
            mreq = struct.pack("IHH8s", ifindex(name), PACKET_MR_PROMISC, 0, b"")
            if name != "br0":
                s.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
            s.settimeout(TIMEOUT_S if name == "m2" else 0)
            self.taps[name] = s

    # -- rows ---------------------------------------------------------------

    def dev(self, name):
        return "vxlan0" if name == "vxlan1" and self.topo != "each" else name

    def ack(self, typ, flags, body):
        seq = self.req.send(typ, flags | fdbx.NLM_F_REQUEST | fdbx.NLM_F_ACK, body)
        for typ, fl, b in self.req.answer(seq):
            if typ == fdbx.NLMSG_ERROR:
                return fdbx.errof(fl, b)[0]
        raise RuntimeError("no ack")

    def put(self, name):
        """The write of the row, its errno."""
        dev, state, flags, track, dst, vid = ROWS[name]
        dev = self.dev(dev)
        if dev == "br0":
            flags |= NTF_SELF
        else:
            flags |= NTF_MASTER | (NTF_SELF if dst else 0)
        body = fdbx.ndmsg(ifindex(dev), state, flags)
        body += attr(fdbx.NDA_LLADDR, macb(MACS[name]))
        body += attr(fdbx.NDA_VLAN, struct.pack("H", vid))
        if isinstance(dst, int):
            body += attr(fdbx.NDA_NH_ID, struct.pack("I", dst))
        elif dst:
            body += attr(fdbx.NDA_DST, socket.inet_aton(dst))
        if dst:
            body += attr(fdbx.NDA_SRC_VNI, struct.pack("I", vid))
        if track:
            body += attr(fdbx.NDA_FDB_EXT_ATTRS | 0x8000, attr(1, b"\1"))
        return self.ack(fdbx.RTM_NEWNEIGH, fdbx.NLM_F_CREATE | fdbx.NLM_F_REPLACE, body)

    def frame(self, host, dst, src, vid):
        tag = b"" if vid == 100 else struct.pack(">HH", 0x8100, vid)
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        s.bind((host, 0))
        s.send(macb(dst) + macb(src) + tag + b"\x88\xb5" + b"\0" * 60)
        s.close()

    def fill(self):
        for name, spec in ROWS.items():
            if spec[1] == "learn":
                self.frame("h1", "02:00:00:00:ff:ff", MACS[name], spec[5])
            else:
                err = self.put(name)
                if err:
                    raise RuntimeError("%s: errno %d" % (name, err))
        self.settle()

    def rows(self):
        """name: {"bridge": [port, marks], "device": [destination, marks]}"""
        seq = self.req.send(
            fdbx.RTM_GETNEIGH, fdbx.NLM_F_REQUEST | fdbx.NLM_F_DUMP, fdbx.ndmsg(0, 0, 0)
        )
        out = {name: {} for name in ROWS}
        for typ, _, body in self.req.answer(seq):
            if typ == fdbx.RTM_NEWNEIGH:
                r = self.neigh(body)
                if r and r["name"] in ROWS:
                    out[r["name"]][r["half"]] = [r["at"], r["marks"]]
        return out

    # -- messages -----------------------------------------------------------

    def neigh(self, body):
        _, ifi, state, flags, _ = struct.unpack_from("BxxxiHBB", body)
        a = parse_attrs(body[12:])
        if fdbx.NDA_LLADDR not in a:
            return None
        dev = ifname(ifi)
        r = {"mac": macs(a[fdbx.NDA_LLADDR]), "dev": dev, "at": dev}
        r["name"] = NAMES.get(r["mac"], "")
        r["half"] = "device" if flags & NTF_SELF and dev.startswith("vx") else "bridge"
        if r["half"] == "device":
            if fdbx.NDA_NH_ID in a:
                r["at"] = struct.unpack("I", a[fdbx.NDA_NH_ID][:4])[0]
            elif fdbx.NDA_DST in a:
                r["at"] = socket.inet_ntoa(a[fdbx.NDA_DST][:4])
        r["vlan"] = (
            struct.unpack("H", a[fdbx.NDA_VLAN][:2])[0] if fdbx.NDA_VLAN in a else None
        )
        # the device's row has no VLAN, a single device tells its VNI
        if r["half"] == "device" and fdbx.NDA_SRC_VNI in a:
            r["vni"] = struct.unpack("I", a[fdbx.NDA_SRC_VNI][:4])[0]
        r["marks"] = sorted(
            m
            for m, on in (
                ("local", state & NUD_PERMANENT),
                ("static", state & NUD_NOARP),
                ("sticky", flags & NTF_STICKY),
                ("ext", flags & NTF_EXT),
            )
            if on
        )
        return r

    def told(self):
        """The messages up to the barrier, each [what, ...]: a row's is
        [NEW or DEL, half, name, port, VLAN, VNI], a VLAN's [ADDVLAN or DELVLAN,
        port, first, last], a link's [LINK or LINKGONE, port, family]."""
        for typ, fl in (
            (fdbx.RTM_NEWNEIGH, fdbx.NLM_F_CREATE | fdbx.NLM_F_REPLACE),
            (fdbx.RTM_DELNEIGH, 0),
        ):
            body = fdbx.ndmsg(ifindex("brm"), NUD_PERMANENT, NTF_SELF)
            if self.ack(typ, fl, body + attr(fdbx.NDA_LLADDR, macb(fdbx.MARK))):
                raise RuntimeError("marker refused")
        out = []
        while True:
            for typ, _, _, body in self.mon.recv():
                m = self.decode(typ, body)
                if m == "end":
                    return out
                if m and (not out or m != out[-1]):
                    out.append(m)

    def decode(self, typ, body):
        if typ in (fdbx.RTM_NEWNEIGH, fdbx.RTM_DELNEIGH):
            r = self.neigh(body)
            if not r:
                return None
            if r["mac"] == fdbx.MARK:
                return "end" if typ == fdbx.RTM_DELNEIGH else None
            if not r["name"]:
                return None
            what = "NEW" if typ == fdbx.RTM_NEWNEIGH else "DEL"
            return [what, r["half"], r["name"], r["dev"], r["vlan"], r.get("vni")]
        if typ in (RTM_NEWLINK, RTM_DELLINK):
            fam = "bridge" if body[0] == fdbx.AF_BRIDGE else "link"
            idx = struct.unpack_from("i", body, 4)[0]
            return ["LINK" if typ == RTM_NEWLINK else "LINKGONE", ifname(idx), fam]
        if typ in (RTM_NEWVLAN, RTM_DELVLAN):
            # struct br_vlan_msg, then BRIDGE_VLANDB_ENTRY nests, each with
            # the entry's struct bridge_vlan_info and the end of its range
            idx = struct.unpack_from("I", body, 4)[0]
            e = parse_attrs(parse_attrs(body[8:]).get(1, b""))
            vid = struct.unpack("HH", e[1][:4])[1] if 1 in e else None
            last = struct.unpack("H", e[2][:2])[0] if 2 in e else vid
            what = "ADDVLAN" if typ == RTM_NEWVLAN else "DELVLAN"
            return [what, ifname(idx), vid, last]
        return None

    # -- frames -------------------------------------------------------------

    def settle(self):
        """Every frame sent before from this CPU has left its last port."""
        for _ in range(3):
            self.frame("m1", "02:00:00:00:fd:01", "02:00:00:00:fd:02", 100)
            while self.taps["m2"].recv(2048)[:6] != macb("02:00:00:00:fd:01"):
                pass

    def drain(self, name):
        while True:
            try:
                yield self.taps[name].recvfrom(2048)
            except BlockingIOError:
                return
            except OSError as e:
                # told once when the interface went down
                if e.errno != errno.ENETDOWN:
                    raise

    def goes(self):
        """name: where a frame for its MAC from the host behind p2 goes"""
        self.settle()
        for tap in ("und", "p1", "br0"):
            for _ in self.drain(tap):
                pass
        for name, spec in ROWS.items():
            self.frame("h2", MACS[name], "02:00:00:00:aa:02", spec[5])
        self.settle()
        out = {name: [] for name in ROWS}
        for tap in ("und", "p1", "br0"):
            for f, addr in self.drain(tap):
                where = tap
                if tap == "und":
                    if f[12:14] != b"\x08\0" or f[23] != 17 or f[36:38] != b"\x12\xb5":
                        continue
                    vni = int.from_bytes(f[46:49], "big")
                    where = "%s vni %d" % (socket.inet_ntoa(f[30:34]), vni)
                    f = f[50:]
                    where += " tagged" if f[12:14] == b"\x81\0" else ""
                elif tap == "p1" and addr[2] != socket.PACKET_OUTGOING:
                    continue
                name = NAMES.get(macs(f[:6]))
                if name in out:
                    out[name].append(where)
        return out


def main():
    topo, event = sys.argv[1:]
    # one CPU, so that a frame's way ends before that of the frame behind it
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    setup(topo)
    p = Probe(topo)
    p.fill()
    p.told()
    away, back, wait = events(topo)[event]
    res = {"kernel": os.uname().release, "before": p.rows(), "goes": p.goes()}
    do(away)
    if wait:
        forwards(wait, False)
    res["away"] = {"told": p.told(), "rows": p.rows(), "goes": p.goes()}
    do(back)
    if wait:
        forwards(wait)
    res["back"] = {"told": p.told(), "rows": p.rows(), "goes": p.goes()}
    # once more, with a write of every row while the event stands
    do(away)
    if wait:
        forwards(wait, False)
    res["put"] = {n: p.put(n) for n, spec in ROWS.items() if spec[1] != "learn"}
    json.dump(res, sys.stdout)


if __name__ == "__main__":
    main()
