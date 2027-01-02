#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The tc objects of all-active EVPN multihoming on a VXLAN fabric, and what
the kernel does with the frames they meet. Daemon-free.

Run as root inside a fresh, empty network namespace:

    mhkx.py CASE PARAMS

CASE names a function below, PARAMS is a JSON object of its arguments.
Output is one JSON object: the kernel release and, per step, the commands
that may fail with their exit code and message, the tagged frames that
arrived at each capture point, and the packet counts of the tc filters.

The topology (topology()): a VLAN-aware bridge br0 with VLAN 100 on VNI
100, either on the single VXLAN device in external mode (vlan_tunnel) or
on a per-VNI device, both named vxlan0. Its underlay is the veth und
(10.0.0.1/16 and fd00::1/64) whose far end uph sends the VXLAN frames of
the peer VTEPs: peer i (1 to 127) is 10.0.1.i or fd00::1:i, a VTEP that
shares no segment is 10.0.0.4 or fd00::4. The ES port is the bond bond0
with one member bm1 (far end bh1). Access ports p1, p2, p3 (far ends h1,
h2, h3), the SVI vlan100 (192.168.100.1/24, fd10::1/64) on br0.

The tc objects (the install functions) carry the reserved identities:
preferences 17 (marker), 18 and 19 (peer marker IPv4 and IPv6), 20 (the
jump of frames with the group bit to chain 17) and 22 (clear) in chain 0,
20 (local-bias drop) and 23 (non-DF drop) in chain 17, handles 0x60000000
to 0x60ffffff outside chain 17, and the mark field 0xff000000: bit 31
"from VXLAN", bits 24 to 30 the peer index. The drops of chain 17 are fw
filters, whose handle is the mark.

Every frame a case sends carries a tag. A step ends at a barrier: frames
sent from h3, the one port no case captures, to a MAC held statically on
each capture point, after the frames under test and from the same CPU.
"""

import errno
import json
import os
import select
import socket
import struct
import subprocess
import sys
import time

ETH_P_ALL = 3
PACKET_OUTGOING = 4
SO_MARK = getattr(socket, "SO_MARK", 36)
ETH_TEST = 0x88B5

VNI = 100
VLAN = 100
LOCAL = {4: "10.0.0.1", 6: "fd00::1"}
OTHER = {4: "10.0.0.4", 6: "fd00::4"}
UND_MAC = "02:00:00:00:0f:00"
UPH_MAC = "02:00:00:00:0f:01"
BR_MAC = "02:00:00:00:00:01"
VMAC = "00:00:5e:00:01:64"
HOST = "02:00:00:00:aa:01"
BCAST = "ff:ff:ff:ff:ff:ff"
GROUP = "01:00:00:00:00:00/01:00:00:00:00:00"

# reserved identities
FIELD = 0xFF000000
FROM_VXLAN = 0x80000000
PREF_MARK, PREF_PEER4, PREF_PEER6 = 17, 18, 19
PREF_JUMP, PREF_CLEAR = 20, 22
H_MARK, H_PEER, H_JUMP, H_CLEAR = 0x60000001, 0x60010000, 0x60030001, 0x60040001
CHAIN_DROP, PREF_BIAS, PREF_NONDF = 17, 20, 23

# capture point -> bridge port, and the MAC held statically there
CAPS = {"bh1": "bond0", "h1": "p1", "h2": "p2"}
END = {"bh1": "02:00:00:00:e0:0b", "h1": "02:00:00:00:e0:01", "h2": "02:00:00:00:e0:02"}

TIMEOUT_S = 5.0


def peer_ip(af, i):
    return "10.0.1.%d" % i if af == 4 else "fd00::1:%x" % i


def peer_mark(i):
    return FROM_VXLAN | (i << 24)


def macb(s):
    return bytes.fromhex(s.replace(":", ""))


def macs(b):
    return ":".join("%02x" % x for x in b)


def sh(cmd):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr.strip()


def must(*cmds):
    for c in cmds:
        rc, _, err = sh(c)
        if rc:
            raise RuntimeError("setup: %s: %s" % (c, err))


def until(cond, timeout=TIMEOUT_S):
    """Wait for cond() to hold: True when it does, False at the deadline."""
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            return False
        select.select([], [], [], 0.02)
    return True


# -- frames ---------------------------------------------------------------


def eth(dst, src, etype, payload):
    p = macb(dst) + macb(src) + struct.pack("!H", etype) + payload
    return p + b"\0" * max(0, 60 - len(p))


def tagged(dst, src, tag):
    return eth(dst, src, ETH_TEST, tag.encode().ljust(16, b"\0"))


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def udp4(src, dst, sport, dport, data, ttl=64):
    u = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    h = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(u),
        0,
        0x4000,
        ttl,
        17,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + u


def udp6(src, dst, sport, dport, data):
    s = socket.inet_pton(socket.AF_INET6, src)
    d = socket.inet_pton(socket.AF_INET6, dst)
    n = 8 + len(data)
    u = struct.pack("!HHHH", sport, dport, n, 0) + data
    c = csum(s + d + struct.pack("!IxxxB", n, 17) + u) or 0xFFFF
    u = u[:6] + struct.pack("!H", c) + u[8:]
    return struct.pack("!IHBB", 6 << 28, n, 17, 64) + s + d + u


def vxlan(src, inner, af, vni=VNI):
    """A VXLAN frame of the VTEP src to this node, as uph sends it."""
    data = struct.pack("!II", 0x08000000, vni << 8) + inner
    if af == 6:
        return eth(UND_MAC, UPH_MAC, 0x86DD, udp6(src, LOCAL[6], 49152, 4789, data))
    return eth(UND_MAC, UPH_MAC, 0x0800, udp4(src, LOCAL[4], 49152, 4789, data))


def routed(src_ip, dst_ip, tag, src_mac="02:00:00:00:bb:01", dst_mac=BR_MAC):
    """A UDP frame to the SVI's MAC, to be routed."""
    if ":" in dst_ip:
        p = udp6(src_ip, dst_ip, 5000, 5001, tag.encode())
        return eth(dst_mac, src_mac, 0x86DD, p)
    p = udp4(src_ip, dst_ip, 5000, 5001, tag.encode())
    return eth(dst_mac, src_mac, 0x0800, p)


def summary(b):
    """What a captured frame is, or None if no case sent or caused it."""
    r = {"dst": macs(b[0:6]), "src": macs(b[6:12])}
    et, p = struct.unpack("!H", b[12:14])[0], b[14:]
    if et == ETH_TEST:
        r["tag"] = p[:16].rstrip(b"\0").decode(errors="replace")
        return r
    if et == 0x0806:
        r["arp"] = socket.inet_ntoa(p[24:28])
        return r
    if et == 0x0800 and p[9] == 17:
        ihl = (p[0] & 0x0F) * 4
        dport = struct.unpack("!H", p[ihl + 2 : ihl + 4])[0]
        r["ip_src"], r["ip_dst"] = socket.inet_ntoa(p[12:16]), socket.inet_ntoa(
            p[16:20]
        )
        data = p[ihl + 8 :]
        if dport == 4789:
            r["vni"] = struct.unpack("!I", data[4:8])[0] >> 8
            r["inner"] = summary(data[8:])
            return r if r["inner"] else None
        r["tag"] = data.rstrip(b"\0").decode(errors="replace")
        return r
    if et == 0x86DD and p[6] == 58 and p[40] == 135:
        r["nd"] = socket.inet_ntop(socket.AF_INET6, p[48:64])
        return r
    if et == 0x86DD and p[6] == 17:
        data = p[48:]
        r["tag"] = data.rstrip(b"\0").decode(errors="replace")
        return r
    return None


def send(ifname, *frames):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((ifname, 0))
    for f in frames:
        s.send(f)
    s.close()


class Cap:
    """Raw sockets on the far ends of ports: what arrives there."""

    def __init__(self, names):
        self.socks = {}
        self.got = {}
        for n in names:
            s = socket.socket(
                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL)
            )
            s.bind((n, 0))
            s.setblocking(False)
            self.socks[n] = s
            self.got[n] = []

    def drain(self):
        for n, s in self.socks.items():
            while True:
                try:
                    b, a = s.recvfrom(65535)
                except BlockingIOError:
                    break
                except OSError as e:
                    # the far end of a port set down
                    if e.errno != errno.ENETDOWN:
                        raise
                    break
                if a[2] == PACKET_OUTGOING:
                    continue
                r = summary(b)
                if r is not None:
                    self.got[n].append(r)

    def wait(self, pred, timeout=TIMEOUT_S):
        end = time.monotonic() + timeout
        while True:
            self.drain()
            if pred(self.got):
                return True
            left = end - time.monotonic()
            if left <= 0:
                return False
            select.select(list(self.socks.values()), [], [], min(left, 0.1))

    def tags(self, n):
        return sorted(r["tag"] for r in self.got[n] if "tag" in r)

    def close(self):
        for s in self.socks.values():
            s.close()


# -- tc state -------------------------------------------------------------


def filters(dev, hook):
    """The filters of a hook: pref, chain, kind, handle, the packets of
    each action."""
    rc, out, err = sh("tc -s -j filter show dev %s %s" % (dev, hook))
    if rc:
        return {"error": err}
    res = []
    for f in json.loads(out or "[]"):
        o = f.get("options")
        if o is None:
            continue
        h = o.get("handle", o.get("fh"))
        if "fw" in o:
            h = "%s/%s" % (o["fw"].get("mark"), o["fw"].get("mask"))
        acts = o.get("actions")
        if acts is None:
            continue
        res.append(
            {
                "pref": f["pref"],
                "chain": f.get("chain", 0),
                "kind": f["kind"],
                "protocol": f.get("protocol"),
                "handle": h if isinstance(h, str) else "0x%x" % h,
                "pkts": [a.get("stats", {}).get("packets") for a in acts],
                "index": [a.get("index") for a in acts],
            }
        )
    return res


def listed(dev, hook):
    """(pref, chain, kind) of every filter of a hook (or of a block, dev
    "block N" and no hook), without statistics."""
    rc, out, err = sh(
        "tc -j filter show %s %s"
        % (dev if dev.startswith("block") else "dev " + dev, hook)
    )
    if rc:
        return {"rc": rc, "error": err}
    return sorted(
        {(f["pref"], f.get("chain", 0), f["kind"]) for f in json.loads(out or "[]")}
    )


def count(fl, pref, chain=0, handle=None):
    """Packets of the first action of the filters at pref (and handle)."""
    n = None
    for f in fl:
        if f["pref"] == pref and f["chain"] == chain:
            if handle is None or f["handle"] == handle:
                n = (n or 0) + (f["pkts"][0] or 0)
    return n


# -- the reserved tc objects ----------------------------------------------


class TC:
    """Installs the tc objects and records each command's answer."""

    def __init__(self):
        self.cmds = []

    def run(self, cmd):
        rc, _, err = sh(cmd)
        self.cmds.append({"cmd": cmd, "rc": rc, "err": err})
        return rc

    def clsact(self, dev):
        return self.run("tc qdisc add dev %s clsact" % dev)

    def marker(self, dev, ctrl="continue"):
        """From VXLAN, no ES peer: bit 31 under the field's mask."""
        return self.run(
            "tc filter add dev %s ingress pref %d handle 0x%x protocol all flower"
            " action skbedit mark 0x%x/0x%x %s"
            % (dev, PREF_MARK, H_MARK, FROM_VXLAN, FIELD, ctrl)
        )

    def peers(self, dev, af, idxs, ctrl="continue", pref=None):
        """From VXLAN, peer i: one flower per peer VTEP on enc_src_ip."""
        rcs = []
        for i in idxs:
            rcs.append(
                self.run(
                    "tc filter add dev %s ingress pref %d handle 0x%x protocol all"
                    " flower enc_src_ip %s action skbedit mark 0x%x/0x%x %s"
                    % (
                        dev,
                        pref or (PREF_PEER4 if af == 4 else PREF_PEER6),
                        H_PEER | i,
                        peer_ip(af, i),
                        peer_mark(i),
                        FIELD,
                        ctrl,
                    )
                )
            )
        return rcs

    def drop(self, dev, pref, value, mask):
        """In chain 17 of the ES port's egress, a drop of frames whose
        mark field matches value under mask."""
        return self.run(
            "tc filter add dev %s egress chain %d pref %d protocol all"
            " handle 0x%x/0x%x fw action drop" % (dev, CHAIN_DROP, pref, value, mask)
        )

    def jump(self, dev):
        """Frames with the group bit go to chain 17."""
        return self.run(
            "tc filter add dev %s egress pref %d handle 0x%x protocol all"
            " flower dst_mac %s action goto chain %d"
            % (dev, PREF_JUMP, H_JUMP, GROUP, CHAIN_DROP)
        )

    def nondf(self, dev):
        return self.drop(dev, PREF_NONDF, FROM_VXLAN, FROM_VXLAN)

    def bias(self, dev, i):
        return self.drop(dev, PREF_BIAS, peer_mark(i), FIELD)

    def clear(self, dev, hook="ingress", ctrl="continue"):
        return self.run(
            "tc filter add dev %s %s pref %d handle 0x%x protocol all flower"
            " action skbedit mark 0/0x%x %s"
            % (dev, hook, PREF_CLEAR, H_CLEAR, FIELD, ctrl)
        )

    def probes(self, dev, values, base=40):
        """Counting fw filters at egress, one preference per value. Each
        lets classification go on."""
        for j, (v, m) in enumerate(values):
            self.run(
                "tc filter add dev %s egress pref %d protocol all"
                " handle 0x%x/0x%x fw action continue" % (dev, base + j, v, m)
            )


def probe_counts(fl, values, base=40):
    """The packets each value's probe counted."""
    return [count(fl, base + j) for j in range(len(values))]


# -- topology -------------------------------------------------------------


def no6(*devs):
    must(*["sysctl -qw net.ipv6.conf.%s.disable_ipv6=1" % d for d in devs])


def link_up(dev):
    rc, out, _ = sh("ip -j link show %s" % dev)
    return rc == 0 and "LOWER_UP" in json.loads(out)[0].get("flags", [])


def bond(name="bond0"):
    must(
        "ip link add %s address 02:00:00:00:0b:00 type bond mode active-backup"
        " miimon 10" % name,
        "ip link set bm1 master %s" % name,
    )
    no6(name)


def bond_port(name="bond0"):
    must(
        "ip link set %s master br0" % name,
        "bridge vlan add vid %d dev %s pvid untagged" % (VLAN, name),
        "bridge fdb add %s dev %s master static vlan %d" % (END["bh1"], name, VLAN),
        "bridge fdb add %s dev %s master static vlan %d" % (HOST, name, VLAN),
        "ip link set %s up" % name,
    )


def topology(mode="ext", af=4, npeers=2):
    """The node: underlay, bridge, VXLAN device, ES bond, access ports,
    SVI. mode "ext" is the single VXLAN device, "vni" a per-VNI one.
    Neighbors of peers 1..npeers and of the other VTEP on the underlay."""
    must(
        "ip link set lo up",
        "ip link add und address %s type veth peer name uph address %s"
        % (UND_MAC, UPH_MAC),
    )
    no6("uph")
    must(
        "ip addr add 10.0.0.1/16 dev und",
        "ip addr add fd00::1/64 dev und nodad",
        "ip link set und up",
        "ip link set uph up",
    )
    for i in range(1, npeers + 1):
        must(
            "ip neigh add %s lladdr %s dev und nud permanent"
            % (peer_ip(4, i), UPH_MAC),
            "ip neigh add %s lladdr %s dev und nud permanent"
            % (peer_ip(6, i), UPH_MAC),
        )
    must(
        "ip link add br0 address %s type bridge stp_state 0 vlan_filtering 1"
        " vlan_default_pvid 0 mcast_snooping 0" % BR_MAC
    )
    no6("br0")
    if mode == "ext":
        must(
            "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
            % LOCAL[af]
        )
    else:
        must(
            "ip link add vxlan0 type vxlan id %d dstport 4789 local %s nolearning"
            % (VNI, LOCAL[af])
        )
    no6("vxlan0")
    must("ip link set vxlan0 master br0", "bridge link set dev vxlan0 learning off")
    if mode == "ext":
        must(
            "bridge link set dev vxlan0 vlan_tunnel on",
            "bridge vlan add vid %d dev vxlan0" % VLAN,
            "bridge vlan add vid %d dev vxlan0 tunnel_info id %d" % (VLAN, VNI),
        )
    else:
        must("bridge vlan add vid %d dev vxlan0 pvid untagged" % VLAN)
    must("bridge vlan add vid %d dev br0 self" % VLAN)
    for n in ("1", "2", "3"):
        must("ip link add p%s type veth peer name h%s" % (n, n))
        no6("p" + n, "h" + n)
        must(
            "ip link set p%s master br0" % n,
            "bridge vlan add vid %d dev p%s pvid untagged" % (VLAN, n),
            "ip link set p%s up" % n,
            "ip link set h%s up" % n,
        )
    must("bridge fdb add %s dev p1 master static vlan %d" % (END["h1"], VLAN))
    must("bridge fdb add %s dev p2 master static vlan %d" % (END["h2"], VLAN))
    must("ip link add bm1 type veth peer name bh1")
    no6("bm1", "bh1")
    bond()
    must("ip link set bh1 up")
    bond_port()
    must(
        "ip link set br0 up",
        "ip link set vxlan0 up",
        "ip link add link br0 name vlan100 type vlan id %d" % VLAN,
        "ip addr add 192.168.100.1/24 dev vlan100",
        "ip addr add fd10::1/64 dev vlan100 nodad",
        "ip link set vlan100 up",
    )
    if not until(lambda: link_up("bond0")):
        raise RuntimeError("setup: bond0 has no carrier")


def barrier(cap, names=None, src="h3"):
    """Frames from h3 to the MAC held on each capture point; returns once
    each arrived. Raises if one did not."""
    names = names or list(cap.socks)
    tag = "end%d" % barrier.n
    barrier.n += 1
    send(src, *[tagged(END[n], "02:00:00:00:e0:03", tag) for n in names])
    if not cap.wait(lambda g: all(tag in [r.get("tag") for r in g[n]] for n in names)):
        raise RuntimeError("barrier %s lost: %s" % (tag, cap.got))
    for n in names:
        cap.got[n] = [r for r in cap.got[n] if r.get("tag") != tag]


barrier.n = 0


def bum_from(af, src_ip, tag):
    return vxlan(src_ip, tagged(BCAST, "02:00:00:00:c0:01", tag), af)


# -- cases ----------------------------------------------------------------


def case_mark(mode="ext", af=4, ctrl="continue", npeers=2):
    """Marker and peer markers at the VXLAN ingress; BUM from peers 1 and
    2 and the other VTEP; what each port's probes count."""
    topology(mode, af, npeers)
    tc = TC()
    tc.clsact("vxlan0")
    tc.marker("vxlan0", ctrl)
    tc.peers("vxlan0", af, range(1, npeers + 1), ctrl)
    vals = [(FROM_VXLAN, FIELD), (peer_mark(1), FIELD), (peer_mark(2), FIELD)]
    for p in CAPS.values():
        tc.clsact(p)
        tc.probes(p, vals)
    cap = Cap(CAPS)
    send(
        "uph",
        bum_from(af, peer_ip(af, 1), "k1"),
        bum_from(af, peer_ip(af, 2), "k2"),
        bum_from(af, OTHER[af], "kC"),
    )
    barrier(cap)
    st = {"cmds": tc.cmds, "frames": {n: cap.tags(n) for n in cap.got}}
    ing = filters("vxlan0", "ingress")
    st["ingress"] = ing
    st["marker"] = count(ing, PREF_MARK)
    pp = PREF_PEER4 if af == 4 else PREF_PEER6
    st["peer"] = [count(ing, pp, handle="0x%x" % (H_PEER | i)) for i in (1, 2)]
    st["probes"] = {p: probe_counts(filters(p, "egress"), vals) for p in CAPS.values()}
    cap.close()
    return [st]


def case_drop(mode="ext", af=4, marked=True):
    """bond0 non-DF, p2 an ES port shared with peer 1 (local bias), p1
    single-homed. BUM from peers 1, 2 and the other VTEP, known unicast
    from peer 1 to the host on bond0, BUM from h1. Not marked: bond0 drops
    on the group bit alone and p2 nothing."""
    topology(mode, af)
    tc = TC()
    for d in ("vxlan0", "bond0", "p2"):
        tc.clsact(d)
    tc.marker("vxlan0")
    tc.peers("vxlan0", af, (1, 2))
    if marked:
        tc.nondf("bond0")
        tc.jump("bond0")
        tc.bias("p2", 1)
        tc.jump("p2")
    else:
        tc.run(
            "tc filter add dev bond0 egress pref %d handle 0x%x protocol all"
            " flower dst_mac %s action drop" % (PREF_JUMP, H_JUMP, GROUP)
        )
    cap = Cap(CAPS)
    send(
        "uph",
        bum_from(af, peer_ip(af, 1), "k1"),
        bum_from(af, peer_ip(af, 2), "k2"),
        bum_from(af, OTHER[af], "kC"),
        vxlan(peer_ip(af, 1), tagged(HOST, "02:00:00:00:c0:01", "u1"), af),
    )
    send("h1", tagged(BCAST, "02:00:00:00:a1:01", "kL"))
    barrier(cap)
    st = {"cmds": tc.cmds, "frames": {n: cap.tags(n) for n in cap.got}}
    st["bond0"] = filters("bond0", "egress")
    st["p2"] = filters("p2", "egress")
    cap.close()
    return [st]


def fdb_row(mac):
    rc, out, _ = sh("bridge -j fdb show br br0")
    return [
        {k: r.get(k) for k in ("ifname", "vlan", "state", "flags")}
        for r in json.loads(out or "[]")
        if r.get("mac") == mac
    ]


def case_backup(mode="ext", fdb="static", nhid=True):
    """bond0's backup port vxlan0, with backup next hop 10 (peer 1) or,
    without it, a default destination of peer 1 on the per-VNI device.
    Known unicast from h1 to the host on bond0, before and after bond0
    lost its carrier."""
    topology(mode, 4)
    tc = TC()
    tc.run("ip nexthop add id 1 via %s fdb" % peer_ip(4, 1))
    tc.run("ip nexthop add id 10 group 1 fdb")
    must("bridge fdb del %s dev bond0 master vlan %d" % (HOST, VLAN))
    cap = Cap(["bh1", "uph", "h2"])
    if fdb == "static":
        must("bridge fdb add %s dev bond0 master static vlan %d" % (HOST, VLAN))
    else:
        send("bh1", tagged(BCAST, HOST, "learn"))
        if not until(lambda: fdb_row(HOST)):
            raise RuntimeError("setup: %s not learnt on bond0" % HOST)
    tc.run("bridge link set dev bond0 backup_port vxlan0")
    if nhid:
        tc.run("bridge link set dev bond0 backup_nhid 10")
    else:
        tc.run(
            "bridge fdb append 00:00:00:00:00:00 dev vxlan0 dst %s self permanent"
            % peer_ip(4, 1)
        )
    rc, out, _ = sh("bridge -j -d link show dev bond0")
    st0 = {"cmds": tc.cmds, "fdb": fdb_row(HOST), "link": json.loads(out or "[]")}
    send("h1", tagged(HOST, "02:00:00:00:a1:01", "u1"))
    cap.wait(lambda g: "u1" in [r.get("tag") for r in g["bh1"]])
    st0["frames"] = {n: cap.tags(n) for n in ("bh1", "h2")}
    must("ip link set bh1 down")
    st1 = {"carrier_lost": until(lambda: not link_up("bond0"))}
    st1["fdb"] = fdb_row(HOST)
    cap.got = {n: [] for n in cap.got}
    send("h1", tagged(HOST, "02:00:00:00:a1:01", "u2"))

    def seen(g):
        return any(
            r.get("tag") == "u2" or r.get("inner", {}).get("tag") == "u2"
            for n in g
            for r in g[n]
        )

    st1["arrived"] = cap.wait(seen, timeout=2.0)
    st1["frames"] = cap.got
    cap.close()
    return [st0, st1]


def case_origin(svi_clear=False):
    """bond0 non-DF. ARP and ND the SVI sends, BUM from h1, and frames of
    a socket with a mark in the field, with or without the clear at the
    SVI's egress."""
    topology("ext", 4)
    tc = TC()
    for d in ("vxlan0", "bond0"):
        tc.clsact(d)
    tc.marker("vxlan0")
    tc.peers("vxlan0", 4, (1, 2))
    tc.nondf("bond0")
    tc.jump("bond0")
    if svi_clear:
        tc.clsact("vlan100")
        tc.clear("vlan100", "egress")
    cap = Cap(["bh1", "h2"])
    out = []

    def udp(dst, mark=0, fam=socket.AF_INET, bcast=False, data=b""):
        s = socket.socket(fam, socket.SOCK_DGRAM)
        if mark:
            s.setsockopt(socket.SOL_SOCKET, SO_MARK, struct.pack("I", mark))
        if bcast:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            s.sendto(data, (dst, 9))
        except OSError as e:
            return e.errno
        finally:
            s.close()
        return 0

    def got(n, key, val):
        return lambda g: any(r.get(key) == val for r in g[n])

    # ARP and ND of the SVI, BUM from h1
    udp("192.168.100.77")
    udp("fd10::77", fam=socket.AF_INET6)
    send("h1", tagged(BCAST, "02:00:00:00:a1:01", "kL"))
    st = {"cmds": tc.cmds}
    st["arp"] = cap.wait(got("bh1", "arp", "192.168.100.77"))
    st["nd"] = cap.wait(got("bh1", "nd", "fd10::77"))
    barrier(cap)
    st["frames"] = {n: cap.got[n] for n in cap.got}
    out.append(st)
    # a broadcast of a socket with mark bit 31, then one without
    cap.got = {n: [] for n in cap.got}
    st = {
        "send": [
            udp("192.168.100.255", FROM_VXLAN, bcast=True, data=b"kM"),
            udp("192.168.100.255", 0, bcast=True, data=b"kN"),
        ]
    }
    st["unmarked"] = cap.wait(got("bh1", "tag", "kN"))
    st["frames"] = {n: cap.got[n] for n in cap.got}
    out.append(st)
    # ARP and ND resolution started by a marked socket, then by an unmarked one
    cap.got = {n: [] for n in cap.got}
    st = {
        "send": [
            udp("192.168.100.78", FROM_VXLAN),
            udp("fd10::78", FROM_VXLAN, fam=socket.AF_INET6),
            udp("192.168.100.79"),
            udp("fd10::79", fam=socket.AF_INET6),
        ]
    }
    st["unmarked"] = cap.wait(
        lambda g: got("bh1", "arp", "192.168.100.79")(g)
        and got("bh1", "nd", "fd10::79")(g)
    )
    st["frames"] = {n: cap.got[n] for n in cap.got}
    st["bond0"] = filters("bond0", "egress")
    out.append(st)
    cap.close()
    return out


class TcMon:
    """tc notifications (RTNLGRP_TC) up to a barrier."""

    def __init__(self):
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.s.bind((0, 1 << 3))
        self.s.setblocking(False)

    def collect(self):
        must(
            "tc filter add dev tcb ingress pref 1 protocol all matchall action pass",
            "tc filter del dev tcb ingress pref 1",
        )
        tcb = socket.if_nametoindex("tcb")
        res, end = [], time.monotonic() + TIMEOUT_S
        while time.monotonic() < end:
            select.select([self.s], [], [], 0.1)
            try:
                b = self.s.recv(65536)
            except BlockingIOError:
                continue
            o = 0
            while o + 16 <= len(b):
                ln, typ = struct.unpack("=IH", b[o : o + 6])
                if typ in (36, 37, 44, 45):
                    _, ifi, h, parent, info = struct.unpack(
                        "=BxxxiIII", b[o + 16 : o + 36]
                    )
                    if ifi == tcb and typ == 45:
                        return res
                    if ifi != tcb:
                        res.append(
                            {
                                "type": {
                                    36: "newq",
                                    37: "delq",
                                    44: "newf",
                                    45: "delf",
                                }[typ],
                                "ifindex": ifi,
                                "parent": "0x%x" % parent,
                                "pref": info >> 16,
                            }
                        )
                o += (ln + 3) & ~3
        raise RuntimeError("tc barrier lost: %s" % res)


def case_port():
    """Filters at bond0's egress when bond0 leaves the bridge, rejoins it,
    and is deleted."""
    topology("ext", 4)
    must(
        "ip link add tcb type dummy",
        "ip link set tcb up",
        "tc qdisc add dev tcb clsact",
    )
    tc = TC()
    for d in ("vxlan0", "bond0"):
        tc.clsact(d)
    tc.marker("vxlan0")
    tc.peers("vxlan0", 4, (1, 2))
    tc.nondf("bond0")
    tc.jump("bond0")
    out = [{"step": "installed", "cmds": tc.cmds, "filters": listed("bond0", "egress")}]
    must("ip link set bond0 nomaster")
    out.append({"step": "left", "filters": listed("bond0", "egress")})
    bond_port()
    until(lambda: link_up("bond0"))
    cap = Cap(["bh1"])
    send("uph", bum_from(4, OTHER[4], "kC"), bum_from(4, peer_ip(4, 1), "k1"))
    send("h1", tagged(BCAST, "02:00:00:00:a1:01", "kL"))
    barrier(cap)
    out.append(
        {
            "step": "rejoined",
            "filters": listed("bond0", "egress"),
            "frames": cap.tags("bh1"),
            "bond0": filters("bond0", "egress"),
        }
    )
    cap.close()
    old = socket.if_nametoindex("bond0")
    mon = TcMon()
    must("ip link del bond0")
    ntf = mon.collect()
    bond()
    out.append(
        {
            "step": "deleted",
            "old_ifindex": old,
            "ntf": ntf,
            "filters": listed("bond0", "egress"),
            "qdisc": sh("tc -j qdisc show dev bond0")[1].strip(),
        }
    )
    return out


def two_ways(svi, fwmark):
    """The node routes 192.168.200.0/24 and fd20::/64 out r1 by the main
    table, and out r2 by table 100, which an ip rule picks on fwmark."""
    must(
        "sysctl -qw net.ipv4.ip_forward=1",
        "sysctl -qw net.ipv6.conf.all.forwarding=1",
        "sysctl -qw net.ipv4.conf.all.rp_filter=0",
        "sysctl -qw net.ipv4.conf.%s.rp_filter=0" % svi,
    )
    for n, table in (("1", "main"), ("2", "100")):
        must("ip link add r%s type veth peer name r%sh" % (n, n))
        no6("r%sh" % n)
        must(
            "ip addr add 192.168.20%s.1/24 dev r%s" % (n, n),
            "ip addr add fd2%s::1/64 dev r%s nodad" % (n, n),
            "ip link set r%s up" % n,
            "ip link set r%sh up" % n,
            # a MAC that is not r1h's or r2h's: the far end only captures
            "ip neigh add 192.168.20%s.2 lladdr 02:00:00:00:d0:0%s dev r%s"
            " nud permanent" % (n, n, n),
            "ip neigh add fd2%s::2 lladdr 02:00:00:00:d0:0%s dev r%s"
            " nud permanent" % (n, n, n),
            "ip route add 192.168.200.0/24 via 192.168.20%s.2 table %s" % (n, table),
            "ip route add fd20::/64 via fd2%s::2 dev r%s table %s" % (n, n, table),
        )
    must(
        "ip rule add pref 100 fwmark %s lookup 100" % fwmark,
        "ip -6 rule add pref 100 fwmark %s lookup 100" % fwmark,
    )


def case_route(clear=False, rule="masked"):
    """A frame from VXLAN routed by the SVI: which table the mark picks.
    The ip rule matches bit 31 (masked) or the whole value 0x80000000."""
    topology("ext", 4)
    two_ways("vlan100", "0x80000000/0x80000000" if rule == "masked" else "0x80000000")
    tc = TC()
    tc.clsact("vxlan0")
    tc.marker("vxlan0")
    tc.peers("vxlan0", 4, (1, 2))
    if clear:
        tc.clsact("vlan100")
        tc.clear("vlan100")
    cap = Cap(["r1h", "r2h"])
    send(
        "uph",
        vxlan(peer_ip(4, 1), routed("192.168.100.50", "192.168.200.50", "r1"), 4),
        vxlan(OTHER[4], routed("192.168.100.51", "192.168.200.51", "rC"), 4),
    )
    send("h3", routed("192.168.100.60", "192.168.200.99", "rL", "02:00:00:00:e0:03"))
    ok = cap.wait(lambda g: "rL" in [r.get("tag") for r in g["r1h"]])
    st = {
        "cmds": tc.cmds,
        "barrier": ok,
        "frames": {n: cap.tags(n) for n in cap.got},
        "rules": json.loads(sh("ip -j rule show")[1] or "[]"),
    }
    if clear:
        st["svi"] = filters("vlan100", "ingress")
    cap.close()
    return [st]


def case_bridge_clear(where="svi", hooks=("ingress", "egress")):
    """The clear at br0 itself, at its hooks named. The node's address is
    on the SVI, on a macvlan of the SVI, or on br0 without VLAN filtering
    (over a per-VNI device). Frames from VXLAN to be routed over IPv4 and
    IPv6, BUM from VXLAN, and broadcasts of a socket of that address, one
    marked in the field and with 5 below it, one not. bond0 is non-DF."""
    topology("vni" if where == "bridge" else "ext", 4)
    dev, mac = {
        "svi": ("vlan100", BR_MAC),
        "macvlan": ("mv100", VMAC),
        "bridge": ("br0", BR_MAC),
    }[where]
    if where == "macvlan":
        must(
            "ip addr flush dev vlan100",
            "ip link add link vlan100 name mv100 address %s type macvlan"
            " mode bridge" % VMAC,
            "bridge fdb add %s dev br0 self permanent vlan %d" % (VMAC, VLAN),
        )
    elif where == "bridge":
        must(
            "ip link del vlan100",
            "ip link set br0 type bridge vlan_filtering 0",
            "sysctl -qw net.ipv6.conf.br0.disable_ipv6=0",
        )
    if where != "svi":
        must(
            "ip addr add 192.168.100.1/24 brd + dev %s" % dev,
            "ip addr add fd10::1/64 dev %s nodad" % dev,
            "ip link set %s up" % dev,
        )
    two_ways(dev, "0x80000000/0x80000000")
    tc = TC()
    for d in ("vxlan0", "br0", "bond0", "p1"):
        tc.clsact(d)
    for hook in hooks:
        tc.clear("br0", hook)
    tc.marker("vxlan0")
    tc.peers("vxlan0", 4, (1, 2))
    tc.nondf("bond0")
    tc.jump("bond0")
    vals = [(FROM_VXLAN, FROM_VXLAN), (5, 0xFFFFFFFF)]
    tc.probes("p1", vals)
    cap = Cap(["bh1", "h1", "r1h", "r2h"])
    send(
        "uph",
        *[
            vxlan(vtep, routed(ip, dst, name + fam, dst_mac=mac), 4)
            for name, vtep in (("r1", peer_ip(4, 1)), ("rC", OTHER[4]))
            for fam, ip, dst in (
                ("v4", "192.168.100.50", "192.168.200.50"),
                ("v6", "fd10::50", "fd20::50"),
            )
        ],
        bum_from(4, peer_ip(4, 1), "k1"),
        bum_from(4, OTHER[4], "kC"),
    )
    for ip, dst, tag in (
        ("192.168.100.60", "192.168.200.99", "rLv4"),
        ("fd10::60", "fd20::99", "rLv6"),
    ):
        send("h3", routed(ip, dst, tag, "02:00:00:00:e0:03", mac))
    st = {
        "cmds": tc.cmds,
        "barrier": cap.wait(
            lambda g: {"rLv4", "rLv6"} <= {r.get("tag") for r in g["r1h"]}
        ),
    }
    barrier(cap, ["bh1", "h1"])
    st["bridged"] = probe_counts(filters("p1", "egress"), vals)
    for mark, tag in ((FROM_VXLAN | 5, b"kM"), (0, b"kN")):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, SO_MARK, struct.pack("I", mark))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
        s.sendto(tag, ("192.168.100.255", 9))
        s.close()
    barrier(cap, ["bh1", "h1"])
    st["frames"] = {n: cap.tags(n) for n in cap.got}
    st["sent"] = probe_counts(filters("p1", "egress"), vals)
    st["br0"] = {h: filters("br0", h) for h in ("ingress", "egress")}
    cap.close()
    return [st]


def case_decap(markers=True):
    """A mark on the outer frame (5, set at the underlay's ingress) and
    the masked write at the VXLAN ingress: what p1's egress sees."""
    topology("ext", 4)
    tc = TC()
    tc.clsact("und")
    tc.run(
        "tc filter add dev und ingress pref 1 protocol ip flower ip_proto udp"
        " action skbedit mark 5 pipe"
    )
    tc.clsact("vxlan0")
    if markers:
        tc.marker("vxlan0")
        tc.peers("vxlan0", 4, (1, 2))
    tc.clsact("p1")
    vals = [(peer_mark(1) | 5, 0xFFFFFFFF), (peer_mark(1), 0xFFFFFFFF), (5, 0xFFFFFFFF)]
    tc.probes("p1", vals)
    cap = Cap(["h1"])
    send("uph", bum_from(4, peer_ip(4, 1), "k1"))
    barrier(cap)
    st = {"cmds": tc.cmds, "frames": cap.tags("h1")}
    st["probes"] = probe_counts(filters("p1", "egress"), vals)
    cap.close()
    return [st]


def case_mixed():
    """IPv4 and IPv6 enc_src_ip keys at one preference of the single
    VXLAN device with an IPv4 underlay; BUM over IPv4 and IPv6."""
    topology("ext", 4)
    tc = TC()
    tc.clsact("vxlan0")
    tc.marker("vxlan0")
    tc.peers("vxlan0", 4, (1,), pref=PREF_PEER4)
    tc.run(
        "tc filter add dev vxlan0 ingress pref %d handle 0x%x protocol all"
        " flower enc_src_ip %s action skbedit mark 0x%x/0x%x continue"
        % (PREF_PEER4, H_PEER | 2, peer_ip(6, 2), peer_mark(2), FIELD)
    )
    cap = Cap(["h1"])
    send("uph", bum_from(4, peer_ip(4, 1), "k1"), bum_from(6, peer_ip(6, 2), "k2"))
    barrier(cap)
    ing = filters("vxlan0", "ingress")
    st = {
        "cmds": tc.cmds,
        "frames": cap.tags("h1"),
        "ingress": ing,
        "peer": [count(ing, PREF_PEER4, handle="0x%x" % (H_PEER | i)) for i in (1, 2)],
    }
    cap.close()
    return [st]


def case_order():
    """At p1's egress, a pass at preference 30 added before a drop at 20,
    both on the source MAC of one frame from h2."""
    topology("ext", 4)
    tc = TC()
    tc.clsact("p1")
    src = "02:00:00:00:a2:01"
    tc.run(
        "tc filter add dev p1 egress pref 30 protocol all flower src_mac %s"
        " action pass" % src
    )
    tc.run(
        "tc filter add dev p1 egress pref 20 protocol all flower src_mac %s"
        " action drop" % src
    )
    cap = Cap(["h1"])
    send("h2", tagged(BCAST, src, "kO"))
    barrier(cap)
    fl = filters("p1", "egress")
    st = {
        "cmds": tc.cmds,
        "frames": cap.tags("h1"),
        "pref20": count(fl, 20),
        "pref30": count(fl, 30),
    }
    cap.close()
    return [st]


def case_chain():
    """At bond0's egress a jump to chain 17 while that chain does not
    exist, holds a drop that no frame matches, holds one that the marked
    frame matches, and is emptied again. Preference 40 of chain 0 counts
    whatever comes past the jump."""
    topology("ext", 4)
    tc = TC()
    for d in ("vxlan0", "bond0"):
        tc.clsact(d)
    tc.marker("vxlan0")
    tc.peers("vxlan0", 4, (1, 2))
    tc.run(
        "tc filter add dev bond0 egress pref 40 protocol all matchall action continue"
    )
    tc.jump("bond0")
    # other traffic of this node would count too
    must("ip link set vlan100 down")
    out = []
    cap = Cap(["bh1"])
    for step, install in (
        ("missing", lambda: None),
        ("no_match", lambda: tc.bias("bond0", 2)),
        ("match", lambda: tc.nondf("bond0")),
        (
            "emptied",
            lambda: [
                tc.run("tc filter del dev bond0 egress chain 17 pref %d" % p)
                for p in (PREF_BIAS, PREF_NONDF)
            ],
        ),
    ):
        install()
        st = {"step": step, "cmds": tc.cmds}
        tc.cmds = []
        for kind, dst in (("group", BCAST), ("unicast", HOST)):
            before = count(filters("bond0", "egress"), 40)
            inner = tagged(dst, "02:00:00:00:c0:01", kind)
            cap.got["bh1"] = []
            send("uph", vxlan(peer_ip(4, 1), inner, 4))
            barrier(cap)
            # the barrier's own frame is unicast and counts once
            st[kind] = {
                "arrived": cap.tags("bh1"),
                "past_the_jump": count(filters("bond0", "egress"), 40) - before - 1,
            }
        out.append(st)
    cap.close()
    return out


def case_plain_ingress():
    """p1 has a plain ingress qdisc and gets a drop "at its egress" of the
    frames of one source. A frame of it from p1's far end, and one that
    leaves on p1."""
    topology("ext", 4)
    tc = TC()
    tc.run("tc qdisc add dev p1 ingress")
    src = "02:00:00:00:a2:01"
    tc.run(
        "tc filter add dev p1 egress pref 20 protocol all flower src_mac %s"
        " action drop" % src
    )
    cap = Cap(["h1", "h2"])
    send("h1", tagged(BCAST, src, "in"))
    barrier(cap)
    send("h2", tagged(BCAST, src, "out"))
    barrier(cap)
    st = {"cmds": tc.cmds, "frames": {n: cap.tags(n) for n in cap.got}}
    st["dropped"] = count(filters("p1", "ingress"), 20)
    cap.close()
    return [st]


def case_unicast(on=True):
    """bond0 non-DF, with a host behind it that joined 239.1.1.1, and
    mcast_to_unicast on it on or off. A frame to that group from VXLAN."""
    topology("ext", 4)
    must(
        # the bridge trusts itself as querier one response interval later
        "ip link set br0 type bridge mcast_query_response_interval 10",
        "ip link set br0 type bridge mcast_snooping 1 mcast_querier 1",
        "bridge link set dev bond0 mcast_to_unicast %s" % ("on" if on else "off"),
    )
    tc = TC()
    for d in ("vxlan0", "bond0"):
        tc.clsact(d)
    tc.marker("vxlan0")
    tc.peers("vxlan0", 4, (1, 2))
    tc.nondf("bond0")
    tc.jump("bond0")
    group = socket.inet_aton("239.1.1.1")
    report = struct.pack("!BBH", 0x16, 0, 0) + group
    report = report[:2] + struct.pack("!H", csum(report)) + report[4:]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(report), 0, 0, 1, 2, 0)
    ip += socket.inet_aton("192.168.100.50") + group
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    dst = "01:00:5e:01:01:01"

    def data(tag):
        p = udp4("192.168.100.70", "239.1.1.1", 5000, 5001, tag.encode())
        return vxlan(peer_ip(4, 1), eth(dst, "02:00:00:00:c0:01", 0x0800, p), 4)

    send("bh1", eth(dst, HOST, 0x0800, ip + report))
    cap = Cap(["bh1", "h1"])

    def member_only():
        # until the bridge is a querier it floods the group to every port
        cap.got = {n: [] for n in cap.got}
        send("uph", data("m"))
        barrier(cap)
        return not cap.tags("h1")

    st = {"cmds": tc.cmds, "member_only": until(member_only)}
    st["frames"] = cap.got["bh1"]
    st["mdb"] = sh("bridge -j mdb show dev br0")[1]
    cap.close()
    return [st]


def case_rules():
    """What the kernel accepts at one hook: kinds and protocols per
    preference, automatic preferences, fw masks, mark write forms, action
    indices, a shared block."""
    must(
        "ip link set lo up",
        "ip link add t0 type dummy",
        "ip link set t0 up",
        "tc qdisc add dev t0 clsact",
    )
    out = []

    def step(name, *cmds, show=None):
        tc = TC()
        for c in cmds:
            tc.run(c)
        st = {"step": name, "cmds": tc.cmds}
        if show:
            st["show"] = show()
        out.append(st)

    e = "tc filter add dev t0 egress "
    step(
        "pref-kind-protocol",
        e + "pref 23 handle 1 protocol all flower action pass",
        e + "pref 23 handle 2 protocol all matchall action pass",
        e + "pref 23 handle 3 protocol ip flower action pass",
        e + "pref 23 handle 4 protocol all flower dst_mac %s action pass" % GROUP,
    )
    step(
        "auto-pref",
        e + "protocol all matchall action pass",
        e + "protocol all matchall action pass",
        show=lambda: listed("t0", "egress"),
    )
    step(
        "fw-mask",
        e + "pref 24 protocol all handle 0x81000000/0xff000000 fw action drop",
        e + "pref 24 protocol all handle 0x80000000/0x80000000 fw action drop",
        e + "pref 24 protocol all handle 0x82000000/0xff000000 fw action drop",
    )
    i = "tc filter add dev t0 ingress "
    m = i + "pref 17 handle %d protocol all flower dst_mac 02:00:00:00:00:0%d"
    step(
        "mark-forms",
        m % (1, 1) + " action skbedit mark 0x80000000/0xff000000 continue",
        m % (2, 2) + " action skbedit mark 0x81000000 continue",
        m % (3, 3) + " action skbedit mark 0/0xff000000 continue",
        m % (4, 4) + " action skbedit mark 0x81000000/0xff000000 pipe",
        show=lambda: [
            (f["handle"], f["index"])
            for f in filters("t0", "ingress")
            if f["pref"] == 17
        ],
    )
    step(
        "enc-src-v4-v6",
        i + "pref 18 handle 0x60010001 protocol all flower enc_src_ip 10.0.1.1"
        " action skbedit mark 0x81000000/0xff000000 continue",
        i + "pref 18 handle 0x60010002 protocol all flower enc_src_ip fd00::1:2"
        " action skbedit mark 0x82000000/0xff000000 continue",
    )
    must(
        "ip link add s1 type dummy",
        "ip link add s2 type dummy",
        "ip link set s1 up",
        "ip link set s2 up",
    )
    step(
        "shared-block",
        "tc qdisc add dev s1 ingress_block 7 egress_block 8 clsact",
        "tc qdisc add dev s2 ingress_block 7 egress_block 8 clsact",
        "tc filter add dev s1 egress pref 20 handle 0x%x protocol all flower"
        " dst_mac %s action drop" % (H_JUMP, GROUP),
        "tc filter add block 8 pref 20 handle 0x%x protocol all flower"
        " dst_mac %s action drop" % (H_JUMP, GROUP),
        show=lambda: {
            "s1": listed("s1", "egress"),
            "s2": listed("s2", "egress"),
            "block": listed("block 8", ""),
        },
    )
    return out


CASES = {
    "mark": case_mark,
    "drop": case_drop,
    "backup": case_backup,
    "origin": case_origin,
    "port": case_port,
    "route": case_route,
    "bridge-clear": case_bridge_clear,
    "decap": case_decap,
    "mixed": case_mixed,
    "order": case_order,
    "rules": case_rules,
    "chain": case_chain,
    "plain-ingress": case_plain_ingress,
    "unicast": case_unicast,
}


def run_case(cases):
    os.environ["PATH"] += ":/sbin:/usr/sbin"
    case, params = sys.argv[1], json.loads(sys.argv[2])
    # one CPU: the barrier's frames are handled after the frames before them
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    steps = cases[case](**params)
    print(json.dumps({"kernel": os.uname().release, "steps": steps}))
    return 0


if __name__ == "__main__":
    sys.exit(run_case(CASES))
