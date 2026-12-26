# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Shared topology, dataplane and frame counts of the bgp_evpn_mh_df modules.

An all-active Ethernet segment on a VXLAN fabric: which leaf puts BUM on
the segment, as the host on it sees it. The leaves leaf1, leaf2 and (in
the 3-node module) leaf3 share the segment ESI 03:44:38:39:ff:ff:01:00:00:01
on their hostbond1, with the DF preferences 50000, 40000 and 30000: leaf1 is
the DF. leaf4 is a VTEP without the segment. The spine reflects the EVPN routes and has no VNI.
All of them are on the underlay segment s1 (10.0.0.0/24, leafN is
10.0.0.N and the spine 10.0.0.254; with an IPv6 underlay fd00::/64,
fd00::N and fd00::254, and the frr.conf files of the directory v6), the
VTEP address of a leaf is its s1 address, so no routing is needed in the
underlay.

Each leaf has a VLAN-aware bridge with VLAN 100 mapped to VNI 100, by the
single VXLAN device vxlan0 in external mode or by the per-VNI device
vxlan100, the bridge domain bd100 of the tenant T1 (VRF t1), the SVI
vlan100 in t1, and its single-homed host hN (hN-eth0 to leafN-eth2, VLAN
100).

hm is multihomed: hm-eth0, hm-eth1 and hm-eth2 are direct veth pairs to
leaf1-eth1, leaf2-eth1 and leaf3-eth1, each leaf's member of hostbond1.
hm bonds its members in active-backup mode with all_slaves_active, so it
receives on each of them, and its frames are counted per member: the
member tells which leaf put a frame on the segment.

Frames are counted, not inferred from replies: a sender writes frames of
the local experimental ethertype 0x88b5 with a tag and a sequence number
to a group address (the broadcast address or an IPv4 multicast MAC), raw
on one interface, and a receiver on every port of interest records each
one that arrives there. The frames are BUM by their destination MAC
alone, the kind the segment's filtering is about.
"""

import json
import os
import subprocess
import sys
import time
from functools import partial

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_evpn_irb_edge"))

# pylint: disable=C0413
from lib import topotest
from lib.evpn import evpn_df_preference, evpn_zebra_es
from lib.evpn_segment import preference_ok
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

from irb_edge_common import (
    access_port,
    add_bridge,
    expect,
    keep_learned_neighbors,
    stop_checked,
    vni_map,
)

VNI = 100
ESI = "03:44:38:39:ff:ff:01:00:00:01"
ES_IF = "hostbond1"
REMOTE = "leaf4"
# the underlay of the module that runs: its address family (4 or 6) and the
# kind of VXLAN device (single: vxlan0 in external mode, per-vni: vxlan100)
UNDERLAY = {"family": 4, "device": "single"}
UNDERLAY_PREFIX = {4: "10.0.0.", 6: "fd00::"}


def vtep(name):
    """The s1 address of a router of the module that runs, a leaf's VTEP
    address: leafN is .N or ::N, the spine .254 or ::254."""
    n = 254 if name == "spine" else int(name[len("leaf") :])
    return "%s%d" % (UNDERLAY_PREFIX[UNDERLAY["family"]], n)


# the DF preference of each leaf's frr.conf
PREF = {"leaf1": 50000, "leaf2": 40000, "leaf3": 30000}
# each leaf's single-homed host, its port and address
HOST = {"leaf%d" % n: "h%d" % n for n in (1, 2, 3, 4)}
HOST_IP = {"h%d" % n: "10.0.100.%d" % (10 + n) for n in (1, 2, 3, 4)}
SVI_IP = {"leaf%d" % n: "10.0.100.%d" % (200 + n) for n in (1, 2, 3, 4)}

HM_MAC = "02:00:00:aa:00:50"
HM_IP = "10.0.100.50"
HM_BOND = "hmbond"
# hm's member towards each leaf of the segment
HM_MEMBER = {"leaf1": "hm-eth0", "leaf2": "hm-eth1", "leaf3": "hm-eth2"}

BROADCAST = "ff:ff:ff:ff:ff:ff"
MULTICAST = "01:00:5e:7f:01:01"
BUM = {"broadcast": BROADCAST, "multicast": MULTICAST}

FRAMES = 5
# a frame takes well under a millisecond in this topology: a copy that
# has not arrived this long after the last one is not on its way
SETTLE = 1.0
MAGIC = b"frr-mh-df"
ETHERTYPE = 0x88B5


def member(leaf):
    "leaf's member of hostbond1."
    return "%s-eth1" % leaf


def host_port(leaf):
    return "%s-eth2" % leaf


#
# topology
#


def topology(es_leaves):
    """The builder of the topology with es_leaves on the segment: those,
    leaf4 and the spine on s1, hm to each of es_leaves, every leaf's
    single-homed host."""

    def build_topo(tgen):
        switch = tgen.add_switch("s1")
        for name in es_leaves + (REMOTE, "spine"):
            tgen.add_router(name)
            switch.add_link(tgen.gears[name], nodeif="%s-eth0" % name)
        tgen.add_host("hm", HM_IP + "/24", "via %s" % SVI_IP["leaf1"])
        for leaf in es_leaves:
            tgen.add_link(
                tgen.gears[leaf], tgen.gears["hm"], member(leaf), HM_MEMBER[leaf]
            )
        for leaf in es_leaves + (REMOTE,):
            host = HOST[leaf]
            tgen.add_host(host, HOST_IP[host] + "/24", "via %s" % SVI_IP[leaf])
            tgen.add_link(
                tgen.gears[leaf], tgen.gears[host], host_port(leaf), host + "-eth0"
            )

    return build_topo


def add_vxlan(leaf):
    "leaf's VXLAN device with VNI 100 on VLAN 100, in the bridge."
    name = leaf.name
    if UNDERLAY["device"] == "single":
        leaf.cmd_raises(
            "ip link add vxlan0 type vxlan dstport 4789 local %s nolearning external"
            % vtep(name)
        )
        leaf.cmd_raises("ip link set vxlan0 master bridge addrgenmode none")
        leaf.cmd_raises("bridge link set dev vxlan0 vlan_tunnel on")
        leaf.cmd_raises("bridge link set dev vxlan0 learning off")
        leaf.cmd_raises("bridge vlan del vid 1 dev vxlan0")
        vni_map(leaf, VNI)
        leaf.cmd_raises("ip link set vxlan0 up")
    else:
        dev = "vxlan%d" % VNI
        leaf.cmd_raises(
            "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
            % (dev, VNI, vtep(name))
        )
        leaf.cmd_raises("ip link set %s master bridge addrgenmode none" % dev)
        leaf.cmd_raises("bridge link set dev %s learning off" % dev)
        leaf.cmd_raises("bridge vlan del vid 1 dev %s" % dev)
        leaf.cmd_raises("bridge vlan add vid %d pvid untagged dev %s" % (VNI, dev))
        leaf.cmd_raises("ip link set %s up" % dev)


def add_segment_bond(leaf):
    "hostbond1 over the leaf's member, in the bridge."
    leaf.cmd_raises("ip link add %s type bond mode active-backup miimon 100" % ES_IF)
    leaf.cmd_raises("ip link set %s down" % member(leaf.name))
    leaf.cmd_raises("ip link set %s master %s" % (member(leaf.name), ES_IF))
    leaf.cmd_raises("ip link set %s up" % member(leaf.name))
    access_port(leaf, ES_IF, VNI)


def dataplane(leaf, on_segment):
    """VRF t1, the bridge, vxlan0 with VNI 100 on VLAN 100, the SVI, the
    host port and, on_segment, hostbond1 over the leaf's member."""
    name = leaf.name
    leaf.cmd_raises("ip link add t1 type vrf table 10")
    leaf.cmd_raises("ip link set t1 up")
    add_bridge(leaf)
    add_vxlan(leaf)
    leaf.cmd_raises("bridge vlan add vid %d dev bridge self" % VNI)
    leaf.cmd_raises("ip link add link bridge name vlan%d type vlan id %d" % (VNI, VNI))
    leaf.cmd_raises("ip link set vlan%d master t1" % VNI)
    leaf.cmd_raises("ip addr add %s/24 dev vlan%d" % (SVI_IP[name], VNI))
    leaf.cmd_raises("ip link set vlan%d up" % VNI)
    if on_segment:
        add_segment_bond(leaf)
    access_port(leaf, host_port(name), VNI)


def hm_setup(hm, es_leaves):
    """hm's active-backup bond over its members, with its MAC and address.
    Peer notifications are off: the tests decide when the host speaks."""
    hm.cmd_raises("ip addr flush dev hm-eth0")
    hm.cmd_raises(
        "ip link add %s type bond mode active-backup miimon 100"
        " all_slaves_active 1 num_grat_arp 0" % HM_BOND
    )
    hm.cmd_raises("ip link set %s address %s" % (HM_BOND, HM_MAC))
    for leaf in es_leaves:
        hm.cmd_raises("ip link set %s down" % HM_MEMBER[leaf])
        hm.cmd_raises("ip link set %s master %s" % (HM_MEMBER[leaf], HM_BOND))
        hm.cmd_raises("ip link set %s up" % HM_MEMBER[leaf])
    hm.cmd_raises("ip link set %s up" % HM_BOND)
    hm.cmd_raises("ip addr add %s/24 dev %s" % (HM_IP, HM_BOND))


def start(mod, es_leaves, family=4, device="single"):
    """Start the topology with es_leaves on the segment over an underlay of
    family with VXLAN devices of the kind device, load each router's
    frr.conf (of the directory v6 for an IPv6 underlay) and start the
    daemons."""
    UNDERLAY["family"], UNDERLAY["device"] = family, device
    confdir = CWD if family == 4 else os.path.join(CWD, "v6")
    tgen = Topogen(topology(es_leaves), mod.__name__)
    tgen.start_topology()
    if family == 6:
        # the s1 addresses are usable at once, no duplicate detection
        for name in es_leaves + (REMOTE, "spine"):
            tgen.gears[name].cmd_raises(
                "sysctl -w net.ipv6.conf.%s-eth0.accept_dad=0" % name
            )
    for name in es_leaves + (REMOTE,):
        dataplane(tgen.gears[name], name in es_leaves)
    for name in es_leaves + (REMOTE, "spine"):
        tgen.gears[name].load_frr_config(
            os.path.join(confdir, name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    hm_setup(tgen.gears["hm"], es_leaves)
    keep_learned_neighbors(tgen)
    tgen.start_router()
    return tgen


def stop(tgen):
    stop_checked(tgen)


def running(es_leaves):
    """The topology, for a test of a module whose tests run independently:
    each test restores what it changes and checks the state it starts
    from, so a test that failed does not stop the ones after it. A daemon
    that is no longer running fails every test after it."""
    tgen = get_topogen()
    for name in es_leaves + (REMOTE, "spine"):
        err = tgen.gears[name].check_router_running()
        assert not err, err
    return tgen


#
# control plane
#


def case_config_loads(tgen, es_leaves):
    "frr.conf of every router, the YANG section included, loaded without a refusal."
    for name in es_leaves + (REMOTE, "spine"):
        config_loads_ok(tgen.gears[name])


def check_bgp_up(tgen, leaves):
    "The spine's EVPN sessions to leaves are established."
    out = tgen.gears["spine"].vtysh_cmd("show bgp l2vpn evpn summary json", isjson=True)
    peers = out.get("peers", {})
    for leaf in leaves:
        state = peers.get(vtep(leaf), {}).get("state")
        if state != "Established":
            return "spine: session to %s is %s" % (leaf, state)
    return None


def vxlan_dev():
    "The VXLAN device of VNI 100 in the module that runs."
    return "vxlan0" if UNDERLAY["device"] == "single" else "vxlan%d" % VNI


def check_vteps(tgen, leaves):
    """Every leaf of leaves has exactly every other one as remote VTEP of
    VNI 100 in zebra, and a flood entry to it on its VXLAN device."""
    for name in leaves:
        node = tgen.gears[name]
        others = sorted(vtep(o) for o in leaves if o != name)
        out = node.vtysh_cmd("show evpn vni %d json" % VNI, isjson=True)
        got = sorted(v.get("ip") for v in out.get("remoteVteps", []))
        if got != others:
            return "%s: zebra's remote VTEPs of VNI %d %s, expected %s" % (
                name,
                VNI,
                got,
                others,
            )
        fdb = json.loads(node.cmd_raises("bridge -j fdb show dev %s" % vxlan_dev()))
        flood = sorted(
            e.get("dst")
            for e in fdb
            if e.get("mac") == "00:00:00:00:00:00"
            and e.get("src_vni", VNI) == VNI
            and e.get("dst")
        )
        if flood != others:
            return "%s: flood entries of VNI %d on %s to %s, expected %s" % (
                name,
                VNI,
                vxlan_dev(),
                flood,
                others,
            )
    return None


def role(es):
    "The DF role in zebra's flags of an ES: df, nonDF or None."
    flags = es.get("flags", [])
    return "df" if "df" in flags else "nonDF" if "nonDF" in flags else None


def check_roles(tgen, es_leaves, df, down=()):
    """zebra's view of the segment: on every leaf of es_leaves local, oper
    up unless in down, with the other leaves of es_leaves that are not
    down as its VTEPs, df the DF and every other leaf non-DF. leaf4 has
    the segment as remote with the leaves not down as VTEPs."""
    up = [leaf for leaf in es_leaves if leaf not in down]
    for leaf in es_leaves:
        es = evpn_zebra_es(tgen.gears[leaf], ESI)
        flags = es.get("flags", [])
        if "local" not in flags:
            return "%s: ES not local: %s" % (leaf, es)
        if (leaf in up) != ("operUp" in flags):
            return "%s: ES operUp %s, expected %s: %s" % (
                leaf,
                "operUp" in flags,
                leaf in up,
                flags,
            )
        want = "df" if leaf == df else "nonDF"
        if role(es) != want:
            return "%s: DF role %s, expected %s: %s" % (leaf, role(es), want, flags)
        if leaf in up:
            vteps = sorted(v.get("vtep") for v in es.get("vteps", []))
            peers = sorted(vtep(o) for o in up if o != leaf)
            if vteps != peers:
                return "%s: ES VTEPs %s, expected %s" % (leaf, vteps, peers)
    es = evpn_zebra_es(tgen.gears[REMOTE], ESI)
    vteps = sorted(v.get("vtep") for v in es.get("vteps", []))
    if vteps != sorted(vtep(leaf) for leaf in up):
        return "%s: remote ES VTEPs %s, expected those of %s" % (REMOTE, vteps, up)
    return None


def case_convergence(tgen, es_leaves):
    """The spine's sessions, every leaf the others' remote VTEP, the segment
    local on each leaf of es_leaves with the others as VTEPs, leaf1 the DF."""
    leaves = es_leaves + (REMOTE,)
    expect(check_bgp_up, tgen, leaves, count=60)
    expect(check_vteps, tgen, leaves, count=60)
    expect(check_roles, tgen, es_leaves, "leaf1", count=60)


def set_pref(tgen, leaf, pref):
    """leaf's DF preference of the segment. frr-interface:lib is not
    model-driven, the interface configuration takes it."""
    preference_ok(tgen.gears[leaf], ES_IF, pref)

    def _check():
        got = evpn_df_preference(tgen.gears[leaf], ESI)
        return (
            None
            if got == pref
            else "%s: dfPreference %s, expected %d"
            % (
                leaf,
                got,
                pref,
            )
        )

    expect(_check)


#
# frames
#

# Records every frame of MAGIC that arrives on an interface, one line
# "tag seq source-MAC" each, until its standard input closes. Frames the
# interface sends are left out.
RECEIVER = r"""
import select, socket, struct, sys

iface, path, magic = sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((iface, 0))
out = open(path, "w")
print("ready", flush=True)
head = 14 + len(magic)
while True:
    r, _, _ = select.select([s, sys.stdin], [], [])
    if sys.stdin in r and not sys.stdin.readline():
        break
    if s not in r:
        continue
    data, addr = s.recvfrom(65535)
    if addr[2] == socket.PACKET_OUTGOING or len(data) < head + 6:
        continue
    if data[12:14] != b"\x88\xb5" or data[14:head] != magic:
        continue
    tag, seq = struct.unpack("!IH", data[head : head + 6])
    out.write("%d %d %s\n" % (tag, seq, data[6:12].hex()))
    out.flush()
"""

# Sends count frames of MAGIC with tag to a destination MAC, raw on an
# interface, with the interface's MAC as source.
SENDER = r"""
import socket, struct, sys

iface, dst, src = sys.argv[1], bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3])
magic, tag, count = bytes.fromhex(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((iface, 0))
for seq in range(1, count + 1):
    frame = dst + src + struct.pack("!H", 0x88B5) + magic + struct.pack("!IH", tag, seq)
    s.send(frame.ljust(60, b"\0"))
"""

# Sends a frame of MAGIC with tag every gap seconds until its standard input
# closes, and says then how many it sent.
STREAM = r"""
import select, socket, struct, sys, time

iface, dst, src = sys.argv[1], bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3])
magic, tag, gap = bytes.fromhex(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((iface, 0))
begin, seq = time.monotonic(), 0
while True:
    wait = max(0, begin + seq * gap - time.monotonic())
    if select.select([sys.stdin], [], [], wait)[0]:
        break
    seq += 1
    frame = dst + src + struct.pack("!H", 0x88B5) + magic + struct.pack("!IH", tag, seq)
    s.send(frame.ljust(60, b"\0"))
print(seq, flush=True)
"""

_TAG = [0]


def mac_of(node, iface):
    out = json.loads(node.cmd_raises("ip -j link show dev %s" % iface))
    return out[0]["address"]


class Receiver:
    "The frames of one tag that arrive on node's iface, from now until stop()."

    def __init__(self, tgen, name, iface, tag):
        self.point = (name, iface)
        self.tag = tag
        self.path = os.path.join(tgen.logdir, "frames-%d-%s-%s" % (tag, name, iface))
        self.proc = tgen.gears[name].popen(
            ["python3", "-I", "-S", "-c", RECEIVER, iface, self.path, MAGIC.hex()],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stdout.readline().strip()
        assert line == "ready", "receiver on %s %s: %s %s" % (
            name,
            iface,
            line,
            self.proc.stderr.read(),
        )

    def seqs(self):
        "{seq: copies} of this receiver's tag so far."
        out = {}
        if not os.path.exists(self.path):
            return out
        with open(self.path) as f:
            for line in f:
                words = line.split()
                if len(words) == 3 and int(words[0]) == self.tag:
                    seq = int(words[1])
                    out[seq] = out.get(seq, 0) + 1
        return out

    def stop(self):
        _, err = self.proc.communicate(timeout=30)
        assert self.proc.returncode == 0, "receiver on %s %s: %s" % (
            self.point[0],
            self.point[1],
            err,
        )
        return self.seqs()


def frames_settled(counts):
    "Waits until none of the functions counts has said anything new for SETTLE seconds."
    last, quiet_since = None, time.monotonic()
    while time.monotonic() - quiet_since < SETTLE:
        now = [count() for count in counts]
        if now != last:
            last, quiet_since = now, time.monotonic()
        time.sleep(0.1)


def send_frames(tgen, sender, iface, dst, points, witnesses, count=FRAMES):
    """Send count frames to dst from sender's iface and count them at points,
    [(node, iface)]. Waits until every point of witnesses (a subset of
    points) has had every frame, then until no copy came for SETTLE
    seconds. Returns {(node, iface): {seq: copies}}."""
    _TAG[0] += 1
    tag = _TAG[0]
    receivers = [Receiver(tgen, name, ifc, tag) for name, ifc in points]
    try:
        node = tgen.gears[sender]
        src = mac_of(node, iface).replace(":", "")
        proc = node.popen(
            [
                "python3",
                "-I",
                "-S",
                "-c",
                SENDER,
                iface,
                dst.replace(":", ""),
                src,
                MAGIC.hex(),
                str(tag),
                str(count),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        _, err = proc.communicate(timeout=30)
        assert proc.returncode == 0, "sender on %s %s: %s" % (sender, iface, err)
        want = set(range(1, count + 1))
        by_point = {r.point: r for r in receivers}
        deadline = time.monotonic() + 15
        while True:
            short = [p for p in witnesses if not want <= set(by_point[p].seqs().keys())]
            if not short or time.monotonic() > deadline:
                break
            time.sleep(0.1)
        frames_settled([r.seqs for r in receivers])
    finally:
        got = {r.point: r.stop() for r in receivers}
    logger.info(
        "frames %d from %s %s to %s: %s",
        tag,
        sender,
        iface,
        dst,
        {"%s %s" % p: v for p, v in got.items()},
    )
    for p in witnesses:
        missing = sorted(want - set(got[p].keys()))
        assert (
            not missing
        ), "frames from %s %s to %s: %s %s did not receive frames %s in 15 s: %s" % (
            sender,
            iface,
            dst,
            p[0],
            p[1],
            missing,
            got,
        )
    return got


class Stream:
    """Broadcast from h4, one frame every GAP seconds, counted at each member
    of hm, from now until stop(). via: hm sends it instead, on its member to that
    leaf, and what it has back on the others is counted."""

    GAP = 0.02

    def __init__(self, tgen, es_leaves, via=None):
        _TAG[0] += 1
        self.points = hm_points([leaf for leaf in es_leaves if leaf != via])
        self.receivers = [Receiver(tgen, n, ifc, _TAG[0]) for n, ifc in self.points]
        host = "hm" if via else HOST[REMOTE]
        iface = HM_MEMBER[via] if via else host + "-eth0"
        self.source = host
        self.proc = tgen.gears[host].popen(
            ["python3", "-I", "-S", "-c", STREAM, iface]
            + [BROADCAST.replace(":", "")]
            + [mac_of(tgen.gears[host], iface).replace(":", "")]
            + [MAGIC.hex(), str(_TAG[0]), str(self.GAP)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.got, self.count = {}, 0

    def stop(self):
        "Ends it. The last frames have a moment to arrive."
        out, err = self.proc.communicate(timeout=30)
        frames_settled([r.seqs for r in self.receivers])
        self.got = {r.point: r.stop() for r in self.receivers}
        assert self.proc.returncode == 0, "the stream from %s: %s" % (self.source, err)
        self.count = int(out)

    def through(self, leaf):
        "The numbers of the frames hm had through leaf."
        return sorted(self.got[("hm", HM_MEMBER[leaf])])

    def came(self, leaf):
        """The same as [first, last] of each stretch, in seconds of the stream. Frames
        up to a tenth of a second apart are of one stretch."""
        stretches = []
        for seq in self.through(leaf):
            at = seq * self.GAP
            if stretches and at - stretches[-1][1] <= 0.1:
                stretches[-1][1] = at
            else:
                stretches.append([at, at])
        return [["%.2f" % at for at in stretch] for stretch in stretches]

    def lost_and_doubled(self):
        "For how many seconds hm had no copy of the frames, and more than one."
        c = copies(self.got, self.points, self.count)
        lost, doubled = c.count(0), sum(1 for n in c if n > 1)
        logger.info("%d frames: %d lost, %d doubled", self.count, lost, doubled)
        return lost * self.GAP, doubled * self.GAP


def copies(got, points, count=FRAMES):
    "[copies of frame seq at points together, for seq 1..count]."
    return [sum(got[p].get(seq, 0) for p in points) for seq in range(1, count + 1)]


def hm_points(es_leaves):
    return [("hm", HM_MEMBER[leaf]) for leaf in es_leaves]


def host_point(leaf):
    host = HOST[leaf]
    return (host, host + "-eth0")


def assert_copies(got, points, n, what, count=FRAMES):
    """Each frame arrived n times at points together. what names the frames
    and the place in the message."""
    c = copies(got, points, count)
    assert c == [n] * count, "%s: copies of each frame %s, expected %d each: %s" % (
        what,
        c,
        n,
        got,
    )


#
# unicast
#


def ping(node, target):
    "run_and_expect-compatible: None when one ping gets through."
    out = node.run("ping -c 1 -W 1 %s" % target)
    return None if " 0% packet loss" in out else out


def hm_active(hm):
    "The active member of hm's bond."
    out = hm.cmd_raises("ip -d -j link show dev %s" % HM_BOND)
    return json.loads(out)[0]["linkinfo"]["info_data"].get("active_slave")


def set_active(tgen, leaf):
    "Make hm send on its member towards leaf."
    hm = tgen.gears["hm"]
    hm.cmd_raises(
        "ip link set %s type bond active_slave %s" % (HM_BOND, HM_MEMBER[leaf])
    )

    def _check():
        got = hm_active(hm)
        return None if got == HM_MEMBER[leaf] else "hm active member %s" % got

    expect(_check)


#
# port down
#


def port_down(tgen, leaf, how):
    """Take leaf's segment port down: "member" takes its member of hostbond1
    down (hm's member towards it loses its carrier), "bond" takes hostbond1
    down. hm sends towards another leaf first."""
    other = "leaf2" if leaf == "leaf1" else "leaf1"
    set_active(tgen, other)
    node = tgen.gears[leaf]
    if how == "member":
        node.cmd_raises("ip link set %s down" % member(leaf))
    else:
        node.cmd_raises("ip link set %s down" % ES_IF)


def port_up(tgen, leaf, how):
    node = tgen.gears[leaf]
    if how == "member":
        node.cmd_raises("ip link set %s up" % member(leaf))
    else:
        node.cmd_raises("ip link set %s up" % ES_IF)


#
# cases shared by the 2-node and the 3-node module
#


def ready(tgen, es_leaves, df="leaf1"):
    "The state every case starts from: the segment up everywhere, df the DF."
    expect(check_roles, tgen, es_leaves, df, count=60)


def from_remote(tgen, es_leaves, kind):
    """Frames of kind from h4 (behind leaf4, a VTEP without the segment),
    counted at every single-homed host and every member of hm. Each host
    on a leaf of the segment has each frame once: every leaf of the
    segment had it from VXLAN."""
    hosts = [host_point(leaf) for leaf in es_leaves]
    got = send_frames(
        tgen,
        HOST[REMOTE],
        HOST[REMOTE] + "-eth0",
        BUM[kind],
        hosts + hm_points(es_leaves),
        hosts,
    )
    for point in hosts:
        assert_copies(got, [point], 1, "%s from h4 at %s" % (kind, point[0]))
    return got


def case_bum_from_remote_reaches(tgen, es_leaves, kind):
    """BUM from a VTEP without the segment reaches every single-homed host
    once and hm at least once."""
    ready(tgen, es_leaves)
    got = from_remote(tgen, es_leaves, kind)
    c = copies(got, hm_points(es_leaves))
    assert min(c) >= 1, "%s from h4: copies of each frame at hm %s: %s" % (
        kind,
        c,
        got,
    )


def case_bum_from_remote_once(tgen, es_leaves, kind, df="leaf1"):
    """BUM from a VTEP without the segment reaches hm once, through the DF:
    a leaf that is not the DF puts no BUM from VXLAN on the segment."""
    ready(tgen, es_leaves, df)
    got = from_remote(tgen, es_leaves, kind)
    assert_copies(got, hm_points(es_leaves), 1, "%s from h4 at hm" % kind)
    assert_copies(
        got, [("hm", HM_MEMBER[df])], 1, "%s from h4 at hm's member to the DF" % kind
    )


def from_hm(tgen, es_leaves, via, kind="broadcast"):
    """Frames of kind sent by hm on its member towards via, counted at every
    single-homed host and every member of hm. Every host has each frame
    once, and none comes back on the member it was sent on."""
    hosts = [host_point(leaf) for leaf in es_leaves + (REMOTE,)]
    got = send_frames(
        tgen, "hm", HM_MEMBER[via], BUM[kind], hosts + hm_points(es_leaves), hosts
    )
    for point in hosts:
        assert_copies(
            got, [point], 1, "%s from hm through %s at %s" % (kind, via, point[0])
        )
    assert_copies(
        got,
        [("hm", HM_MEMBER[via])],
        0,
        "%s from hm back at its member to %s" % (kind, via),
    )
    return got


def case_hm_bum_reaches_others(tgen, es_leaves, via):
    """BUM from hm through one leaf of the segment reaches every
    single-homed host once, the ones on the other leaves of the segment
    and behind leaf4 included."""
    ready(tgen, es_leaves)
    from_hm(tgen, es_leaves, via)


def case_local_bias(tgen, es_leaves, via):
    """BUM from hm through one leaf of the segment does not come back to hm
    through another: a leaf puts no BUM on the segment that it has from a
    VTEP of the same segment, whether it is the DF or not."""
    ready(tgen, es_leaves)
    got = from_hm(tgen, es_leaves, via)
    others = [("hm", HM_MEMBER[leaf]) for leaf in es_leaves if leaf != via]
    assert_copies(got, others, 0, "broadcast from hm through %s back at hm" % via)


def from_local(tgen, es_leaves, leaf, sender, iface):
    """Frames sent by sender on iface into leaf's bridge (from a port or
    from the leaf itself), counted at every single-homed host but the
    sender and every member of hm. Every host has each frame once, and so
    has hm's member towards leaf: leaf bridges them onto the segment."""
    hosts = [host_point(o) for o in es_leaves + (REMOTE,) if HOST[o] != sender]
    own = ("hm", HM_MEMBER[leaf])
    got = send_frames(
        tgen, sender, iface, BROADCAST, hosts + hm_points(es_leaves), hosts + [own]
    )
    for point in hosts + [own]:
        assert_copies(
            got,
            [point],
            1,
            "broadcast of %s %s at %s %s" % (sender, iface, point[0], point[1]),
        )
    return got


def case_local_port_bum(tgen, es_leaves, leaf):
    """BUM from a single-homed host on a leaf of the segment reaches hm
    through that leaf, whether it is the DF or not: frames bridged from a
    local port are not filtered."""
    ready(tgen, es_leaves)
    from_local(tgen, es_leaves, leaf, HOST[leaf], HOST[leaf] + "-eth0")


def case_local_port_bum_once(tgen, es_leaves, leaf):
    """BUM from a single-homed host on a leaf of the segment reaches hm
    only through that leaf: the other leaves have it from a VTEP of the
    segment."""
    ready(tgen, es_leaves)
    got = from_local(tgen, es_leaves, leaf, HOST[leaf], HOST[leaf] + "-eth0")
    others = [("hm", HM_MEMBER[o]) for o in es_leaves if o != leaf]
    assert_copies(got, others, 0, "broadcast of %s at hm's other members" % HOST[leaf])


def case_node_frames(tgen, es_leaves, leaf):
    """BUM the leaf sends from its SVI (as its ARP and ND) reaches hm through
    that leaf, whether it is the DF or not."""
    ready(tgen, es_leaves)
    from_local(tgen, es_leaves, leaf, leaf, "vlan%d" % VNI)


def case_node_frames_once(tgen, es_leaves, leaf):
    """BUM a leaf of the segment sends from its SVI reaches hm only through
    that leaf."""
    ready(tgen, es_leaves)
    got = from_local(tgen, es_leaves, leaf, leaf, "vlan%d" % VNI)
    others = [("hm", HM_MEMBER[o]) for o in es_leaves if o != leaf]
    assert_copies(got, others, 0, "broadcast of %s's SVI at hm's other members" % leaf)


def restore_prefs(tgen, es_leaves):
    for leaf in es_leaves:
        if evpn_df_preference(tgen.gears[leaf], ESI) != PREF[leaf]:
            set_pref(tgen, leaf, PREF[leaf])
    expect(check_roles, tgen, es_leaves, "leaf1", count=60)


def case_df_role_by_preference(tgen, es_leaves, steps):
    """steps: (leaf, preference, DF): with leaf's preference set, zebra on
    every leaf of the segment has DF as the DF, the others as non-DF.
    The preferences of frr.conf are restored at the end."""
    ready(tgen, es_leaves)
    try:
        for leaf, pref, df in steps:
            set_pref(tgen, leaf, pref)
            expect(check_roles, tgen, es_leaves, df, count=60)
    finally:
        restore_prefs(tgen, es_leaves)


def case_bum_follows_df(tgen, es_leaves, steps):
    """steps as for case_df_role_by_preference: after each, BUM from h4
    reaches hm once, through the DF of the step."""
    ready(tgen, es_leaves)
    try:
        for leaf, pref, df in steps:
            set_pref(tgen, leaf, pref)
            expect(check_roles, tgen, es_leaves, df, count=60)
            got = from_remote(tgen, es_leaves, "broadcast")
            what = "broadcast from h4 with %s at preference %d" % (leaf, pref)
            assert_copies(got, hm_points(es_leaves), 1, what + " at hm")
            assert_copies(
                got, [("hm", HM_MEMBER[df])], 1, what + " at hm's member to " + df
            )
    finally:
        restore_prefs(tgen, es_leaves)


def next_df(es_leaves, down):
    "The leaf of es_leaves not in down with the highest preference."
    return max((o for o in es_leaves if o not in down), key=lambda o: PREF[o])


def port_down_state(tgen, es_leaves, how):
    """leaf1's segment port down by how: zebra has it oper down and non-DF,
    the next leaf by preference is the DF, leaf4 has the segment without
    leaf1."""
    port_down(tgen, "leaf1", how)
    expect(
        check_roles,
        tgen,
        es_leaves,
        next_df(es_leaves, ("leaf1",)),
        ("leaf1",),
        count=60,
    )


def port_back(tgen, es_leaves, how):
    port_up(tgen, "leaf1", how)
    expect(check_roles, tgen, es_leaves, "leaf1", count=60)


def case_port_down_takeover(tgen, es_leaves, how):
    """leaf1, the DF, loses its segment port (how): BUM from h4 and from h1
    (behind leaf1) reaches hm at least once and never through leaf1, and
    h4 reaches hm. The port back up makes leaf1 the DF again."""
    ready(tgen, es_leaves)
    expect(ping, tgen.gears[HOST[REMOTE]], HM_IP)
    try:
        port_down_state(tgen, es_leaves, how)
        for sender in (HOST[REMOTE], HOST["leaf1"]):
            hosts = [host_point(o) for o in es_leaves + (REMOTE,) if HOST[o] != sender]
            got = send_frames(
                tgen,
                sender,
                sender + "-eth0",
                BROADCAST,
                hosts + hm_points(es_leaves),
                hosts,
            )
            what = "broadcast from %s with leaf1's port down (%s)" % (sender, how)
            c = copies(got, hm_points(es_leaves))
            assert min(c) >= 1, "%s: copies of each frame at hm %s: %s" % (what, c, got)
            assert_copies(
                got, [("hm", HM_MEMBER["leaf1"])], 0, what + " at hm's member to leaf1"
            )
        expect(ping, tgen.gears[HOST[REMOTE]], HM_IP)
    finally:
        port_back(tgen, es_leaves, how)


def case_port_down_once(tgen, es_leaves, how):
    """leaf1, the DF, loses its segment port (how): BUM from h4 and from h1
    reaches hm once, through the new DF."""
    ready(tgen, es_leaves)
    try:
        port_down_state(tgen, es_leaves, how)
        df = next_df(es_leaves, ("leaf1",))
        for sender in (HOST[REMOTE], HOST["leaf1"]):
            hosts = [host_point(o) for o in es_leaves + (REMOTE,) if HOST[o] != sender]
            got = send_frames(
                tgen,
                sender,
                sender + "-eth0",
                BROADCAST,
                hosts + hm_points(es_leaves),
                hosts,
            )
            what = "broadcast from %s with leaf1's port down (%s)" % (sender, how)
            assert_copies(got, hm_points(es_leaves), 1, what + " at hm")
            assert_copies(
                got, [("hm", HM_MEMBER[df])], 1, what + " at hm's member to " + df
            )
    finally:
        port_back(tgen, es_leaves, how)


def case_port_down_unicast(tgen, es_leaves, how):
    """leaf1, the DF, loses its segment port (how): h1, single-homed on leaf1,
    still reaches hm, over the segment's other leaves."""
    ready(tgen, es_leaves)
    h1 = tgen.gears[HOST["leaf1"]]
    expect(ping, h1, HM_IP)
    try:
        port_down_state(tgen, es_leaves, how)
        _, result = topotest.run_and_expect(
            partial(ping, h1, HM_IP), None, count=30, wait=1
        )
        if result is not None:
            leaf1 = tgen.gears["leaf1"]
            logger.info(
                "leaf1 with its port down (%s), its bridge's entries of hm: %s",
                how,
                leaf1.run("bridge fdb show | grep -i %s" % HM_MAC),
            )
            logger.info(
                "leaf1's zebra MAC entry of hm: %s",
                leaf1.run(
                    "vtysh -c 'show evpn mac vni %d mac %s json'" % (VNI, HM_MAC)
                ),
            )
        assert (
            result is None
        ), "h1 does not reach hm with leaf1's port down (%s): %s" % (
            how,
            result,
        )
    finally:
        port_back(tgen, es_leaves, how)
