# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A switch below two leaves: the topology, and the ruler that counts loops.

      h3 --- leaf3 --- s1 (underlay) --- leaf1 --- o1
                            |              |
                          leaf2 --- o2     |
                            |              |
                        sw-eth1         sw-eth0
                            +----- sw -----+
                                   |
                                   h1

sw is a Linux bridge with two separate trunk ports to the leaves: no bond over
them and no spanning tree. h1 is below it, o1 and o2 are at another port of
leaf1 and leaf2, h3 is at the remote leaf3. Each host is in all VLANS. The
port of leaf1 and of leaf2 to sw is hostbond1, a bond with one member.

The ruler: each host floods frames that have a number (numbered_frames.py). A
frame of h1 that comes in at a trunk port of sw is a returned one, the two
leaves forward the VLAN at once. All of them are counted, in two ways that do
not know each other: a socket on the trunk ports, which also names the frame,
and a tc filter for h1's MAC behind it.

A loop does not take the machine down. The tc filter drops a returned frame
after it was counted, so a frame of h1 returns at most once by each leaf. What
the others flood may go round, a police of POLICE frames a second and port
bounds it. Neither changes a correct network: no frame of h1 comes in there,
and the police passes several times what the hosts send.

What it cannot see: two forwarders for a shorter time than between two frames
of h1 in one VLAN, that is SEND_MS times the number of VLANs.
"""

import json
import os
import shlex
import signal
import time
from contextlib import contextmanager

from lib import topotest
from lib.in_memory import InMemory

CWD = os.path.dirname(os.path.realpath(__file__))
TOOL = os.path.join(CWD, "numbered_frames.py")
LEAVES = ("leaf1", "leaf2", "leaf3")
VLANS = (100, 101, 102)
ES_PORT = "hostbond1"
GATEWAY_MAC = "00:00:5e:00:53:01"
ADDRESS = {
    "ipv4": {"leaf1": "10.0.0.1", "leaf2": "10.0.0.2", "leaf3": "10.0.0.3"},
    "ipv6": {
        "leaf1": "2001:db8::1",
        "leaf2": "2001:db8::2",
        "leaf3": "2001:db8::3",
    },
}
# the trunk port of sw to each leaf
TRUNK = {"leaf1": "sw-eth0", "leaf2": "sw-eth1"}
BELOW = "h1"
FAR = "h3"
# the number and the MAC of each host in the frames it sends
SENDER = {"h1": 11, "h3": 13, "o1": 21, "o2": 22}
MAC = {
    "h1": "00:00:5e:00:53:11",
    "h3": "00:00:5e:00:53:13",
    "o1": "00:00:5e:00:53:21",
    "o2": "00:00:5e:00:53:22",
}
GATEWAY = 1
# hosts at h3 and o2 that only speak while no VLAN is open twice: a loop makes
# the leaves take a MAC for one of the segment, and that ends some time later
SILENT = {"h3": "00:00:5e:00:53:33", "o2": "00:00:5e:00:53:34"}
# many more hosts at h3, MANY_HOSTS addresses from MANY on
MANY = "00:00:5e:01:00:00"
MANY_HOSTS = 1000
SEND_MS = 1
OTHERS_MS = 5
POLICE = 2000


def run(node, *commands):
    for command in commands:
        node.cmd_raises(command)


def expect(check, what, count=40, wait=1):
    "check() returns None within count tries, wait seconds apart."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


#
# the topology
#


def build_topo(tgen):
    "See the picture above. The first link of sw goes to leaf1."
    underlay = tgen.add_switch("s1")
    for name in LEAVES:
        tgen.add_router(name)
        underlay.add_link(tgen.gears[name])
    # host_setup() takes the addresses away: the hosts only send raw frames
    for number, host in enumerate(("sw", "h1", "h3", "o1", "o2"), start=11):
        tgen.add_host(host, "192.0.2.%d/24" % number, "via 192.0.2.1")
    for leaf, host in (
        ("leaf1", "sw"),
        ("leaf2", "sw"),
        ("leaf3", "h3"),
        ("leaf1", "o1"),
        ("leaf2", "o2"),
    ):
        tgen.add_link(tgen.gears[leaf], tgen.gears[host])
    tgen.add_link(tgen.gears["sw"], tgen.gears["h1"])


def trunk(node, port, vlans=VLANS, bridge="br0"):
    "port is a port of bridge with all vlans tagged, each one or a range as text."
    run(node, "ip link set %s master %s" % (port, bridge))
    for vlan in vlans:
        run(node, "bridge vlan add vid %s dev %s" % (vlan, port))
    run(node, "ip link set %s up" % port)


def add_bridge(node):
    run(
        node,
        "ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0",
        "ip link set br0 addrgenmode none",
        "ip link set br0 up",
    )


def leaf_setup(leaf, family):
    "The bridge, a VXLAN device for each VLAN and the port to sw or to h3."
    name = leaf.name
    add_bridge(leaf)
    for vlan in VLANS:
        dev = "vxlan%d" % vlan
        run(
            leaf,
            "ip link add %s type vxlan id %d dstport 4789 local %s nolearning"
            % (dev, vlan, ADDRESS[family][name]),
            "ip link set %s master br0 addrgenmode none" % dev,
            "bridge link set dev %s learning off" % dev,
            "bridge vlan add vid %d dev %s pvid untagged" % (vlan, dev),
            "ip link set %s up" % dev,
        )
    leaf_ports(leaf)


def leaf_ports(leaf, vlans=VLANS):
    "The port to sw, a bond, and the one to o1 or o2. leaf3 has the port to h3."
    name = leaf.name
    if name == "leaf3":
        trunk(leaf, "leaf3-eth1", vlans)
        return
    run(
        leaf,
        "ip link add %s type bond mode active-backup miimon 100" % ES_PORT,
        "ip link set %s down" % (name + "-eth1"),
        "ip link set %s master %s" % (name + "-eth1", ES_PORT),
        "ip link set %s up" % (name + "-eth1"),
    )
    trunk(leaf, ES_PORT, vlans)
    trunk(leaf, name + "-eth2", vlans)


def add_gateways(leaf):
    "The SVI of each VLAN in RED, the same MAC and addresses on each leaf."
    run(
        leaf,
        "ip link add RED type vrf table 10",
        "ip link set RED up",
        "ip link set br0 address %s" % GATEWAY_MAC,
    )
    for vlan in VLANS:
        svi = "vlan%d" % vlan
        run(
            leaf,
            "bridge vlan add vid %d dev br0 self" % vlan,
            "ip link add link br0 name %s type vlan id %d" % (svi, vlan),
            "ip link set %s addrgenmode none master RED" % svi,
            "ip link set %s up" % svi,
            "ip addr add 10.10.%d.1/24 dev %s" % (vlan, svi),
            "ip addr add 2001:db8:%d::1/64 dev %s nodad" % (vlan, svi),
        )


def host_setup(tgen, vlans=VLANS):
    "sw with its bridge, its count of returned frames and its police."
    for name in SENDER:
        run(
            tgen.gears[name],
            "ip addr flush dev %s-eth0" % name,
            "ip link set %s-eth0 addrgenmode none" % name,
            "ip link set %s-eth0 up" % name,
        )
    switch = tgen.gears["sw"]
    run(switch, "ip addr flush dev sw-eth0")
    add_bridge(switch)
    for port in ("sw-eth0", "sw-eth1", "sw-eth2"):
        run(switch, "ip link set %s addrgenmode none" % port)
    for port in TRUNK.values():
        run(
            switch,
            "tc qdisc add dev %s clsact" % port,
            "tc filter add dev %s ingress pref 1 protocol all flower src_mac %s"
            " action drop" % (port, MAC[BELOW]),
            # what tells the switch about many hosts is no loop
            "tc filter add dev %s ingress pref 2 protocol all flower src_mac"
            " %s/ff:ff:ff:ff:00:00 action pass" % (port, MANY),
            "tc filter add dev %s ingress pref 3 protocol all matchall action"
            " police pkts_rate %d pkts_burst %d conform-exceed drop/ok"
            % (port, POLICE, POLICE // 10),
        )
        trunk(switch, port, vlans)
    trunk(switch, "sw-eth2", vlans)


def close_by_hand(leaf):
    "No frame goes in or out at the leaf's port to sw."
    run(leaf, "tc qdisc replace dev %s clsact" % ES_PORT)
    for hook in ("ingress", "egress"):
        run(
            leaf,
            "tc filter add dev %s %s pref 1 handle 0x1 protocol all matchall"
            " action drop" % (ES_PORT, hook),
        )


def open_by_hand(leaf):
    "Undo close_by_hand(), without a word when there was none."
    for hook in ("ingress", "egress"):
        leaf.run(
            "tc filter del dev %s %s pref 1 handle 0x1 protocol all matchall"
            % (ES_PORT, hook)
        )


def drop_from(tgen, name, other, match=""):
    """The leaf name takes no frame from the leaf other at the underlay, or none
    of those that match (words of tc's flower)."""
    mac = tgen.gears[other].cmd_raises("cat /sys/class/net/%s-eth0/address" % other)
    run(
        tgen.gears[name],
        "tc qdisc replace dev %s-eth0 clsact" % name,
        "tc filter add dev %s-eth0 ingress protocol %s flower src_mac %s %s"
        " action drop" % (name, "ip" if match else "all", mac.strip(), match),
    )


def drop_nothing(tgen, name):
    "Undo each drop_from() of the leaf name."
    run(tgen.gears[name], "tc filter del dev %s-eth0 ingress" % name)


#
# the ruler
#


def filter_count(switch):
    "How many frames of h1 the tc filters have seen come in at the trunk ports."
    total = 0
    for port in TRUNK.values():
        out = switch.cmd_raises("tc -s -j filter show dev %s ingress pref 1" % port)
        for entry in json.loads(out):
            for action in entry.get("options", {}).get("actions", []):
                total += action["stats"]["packets"]
    return total


class Ruler:
    """Numbered frames of all hosts, and what came in at sw's trunk ports and
    at h3, from the start of a with block to its end.

    returned, twice and lost have the counts after the block. phases has them for
    each phase() of the block, with its length in seconds.
    """

    runs = 0

    def __init__(self, tgen, vlans=VLANS, hosts=tuple(SENDER)):
        Ruler.runs += 1
        self.tgen = tgen
        self.vlans = vlans
        self.hosts = hosts
        self.phases = {}
        self.files = InMemory(tgen.logdir)
        self.name = "ruler%d" % Ruler.runs
        self.procs = []
        self.returned = self.twice = self.lost = self.filtered = None

    def _path(self, node, what):
        return self.files.path("%s-%s-%s" % (self.name, node, what))

    def _start(self, node, args, out):
        command = "exec python3 %s %s --out %s 2> %s" % (
            shlex.quote(TOOL),
            args,
            shlex.quote(self._path(node, out)),
            shlex.quote(self._path(node, out + ".err")),
        )
        proc = self.tgen.gears[node].popen(command)
        self.procs.append((node, out, proc))

    def _watch(self, node, args):
        self._start(
            node, "watch %s --events %s" % (args, self._path(node, "events")), "seen"
        )
        expect(lambda: None if self._live(node) else "not yet", "watching at " + node)

    def _live(self, node):
        try:
            with open(self._path(node, "seen.live"), encoding="utf-8") as live:
                return json.load(live)
        except FileNotFoundError:
            return None

    def _read(self, node, out):
        with open(self._path(node, out), encoding="utf-8") as result:
            return json.load(result)

    def _stop(self, which):
        for node, out, proc in self.procs:
            if out == which:
                proc.send_signal(signal.SIGTERM)
        for node, out, proc in self.procs:
            if out == which:
                proc.wait(timeout=60)
                with open(self._path(node, out + ".err"), encoding="utf-8") as err:
                    text = err.read()
                assert proc.returncode == 0, "%s at %s: %s" % (out, node, text)

    def __enter__(self):
        self.before = filter_count(self.tgen.gears["sw"])
        ports = " ".join("--dev " + port for port in TRUNK.values())
        self._watch("sw", "%s --below %d" % (ports, SENDER[BELOW]))
        self._watch(FAR, "--dev %s-eth0" % FAR)
        for host in self.hosts:
            self._start(
                host,
                "send --dev %s-eth0 --sender %d --mac %s --vlans %s --interval %d"
                % (
                    host,
                    SENDER[host],
                    MAC[host],
                    ",".join(str(v) for v in self.vlans),
                    SEND_MS if host == BELOW else OTHERS_MS,
                ),
                "sent",
            )
        return self

    def __exit__(self, kind, value, trace):
        try:
            self._end(kind)
        finally:
            self.files.keep()

    def _end(self, kind):
        if kind is not None:
            for _, _, proc in self.procs:
                proc.terminate()
                proc.wait(timeout=60)
            return
        self._stop("sent")
        self._stop("seen")
        seen = self._read("sw", "seen")
        self.returned, self.twice = seen["returned"], seen["twice"]
        self.unknown = seen["unknown"]
        self.lost = seen["lost"] + self._read(FAR, "seen")["lost"]
        self.filtered = filter_count(self.tgen.gears["sw"]) - self.before
        topotest.logger.info("the ruler: %s", self)

    def sent(self, host):
        "The frames of host in all VLANs."
        return sum(self._read(host, "sent")["sent"].values())

    def first(self, host, port):
        "Per VLAN when the first frame of host came in at that port of sw."
        return {
            flow["vlan"]: flow["first"]
            for flow in self._live("sw")["flows"]
            if flow["sender"] == SENDER[host] and flow["port"] == port
        }

    def arrived(self, host):
        "The frames of host that came to h3."
        return sum(
            flow["frames"]
            for flow in self._read(FAR, "seen")["flows"]
            if flow["sender"] == SENDER[host]
        )

    def events(self, what="returned"):
        "The first events of the kind what, in the order of their time."
        with open(self._path("sw", "events"), encoding="utf-8") as lines:
            events = [json.loads(line) for line in lines if line.endswith("\n")]
        return [e for e in events if e["what"] == what]

    def _heard(self):
        "Per VLAN the number of h1's frames that came to h3 so far."
        flows = self._live(FAR)["flows"]
        mine = {f["vlan"]: f["frames"] for f in flows if f["sender"] == SENDER[BELOW]}
        return {vlan: mine.get(vlan, 0) for vlan in self.vlans}

    def counts(self):
        "returned and twice of all that came in at sw until now."
        now = time.monotonic()
        seen = {}

        def reported():
            seen.update(self._live("sw"))
            return None if seen["time"] >= now else "no report yet"

        expect(reported, "the report of sw", 200, 0.1)
        return seen["returned"], seen["twice"]

    @contextmanager
    def phase(self, name):
        "Count what comes back during the block for itself, in phases[name]."
        began, before = time.monotonic(), self.counts()
        yield
        length, after = time.monotonic() - began, self.counts()
        self.phases[name] = {
            "returned": after[0] - before[0],
            "twice": after[1] - before[1],
            "seconds": round(length, 1),
        }

    def silence(self):
        "The longest time in seconds in which h3 heard nothing of h1 in a VLAN."
        flows = self._read(FAR, "seen")["flows"]
        return max(f["gap"] for f in flows if f["sender"] == SENDER[BELOW])

    def passes(self, what, frames=100, count=60, to_end=False):
        """h3 gets frames more frames of h1 in each VLAN. It ends early at the
        first returned frame, or not with to_end."""
        start = self._heard()

        def check():
            if not to_end and self.events():
                return None
            have = self._heard()
            dark = [v for v in self.vlans if have[v] < start[v] + frames]
            return "h3 hears nothing of h1 in the VLANs %s" % dark if dark else None

        expect(check, what, count)

    def __str__(self):
        first = self.events()[:1]
        text = "%s frames of h1 came back to the switch" % self.returned
        if first:
            e = first[0]
            text += ", the first was its %s number %d of VLAN %d, by %s" % (
                e["kind"],
                e["number"],
                e["vlan"],
                {port: leaf for leaf, port in TRUNK.items()}[e["port"]],
            )
        gaps = {
            f["vlan"]: round(f["gap"], 3)
            for f in self._read(FAR, "seen")["flows"]
            if f["sender"] == SENDER[BELOW]
        }
        text += "; %s of other hosts came twice; longest silence at h3: %s" % (
            self.twice,
            gaps,
        )
        return text + ("; by phase: %s" % self.phases if self.phases else "")


def check_sound(ruler):
    "The ruler itself: it lost no frame and its two counts are the same."
    assert ruler.lost == 0, "the sockets dropped %d frames" % ruler.lost
    assert (
        ruler.filtered == ruler.returned
    ), "the filters counted %d returned frames, the socket %d" % (
        ruler.filtered,
        ruler.returned,
    )
