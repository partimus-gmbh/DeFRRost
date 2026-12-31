#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The host of the segment with one bond to leaf1 and leaf2, what of its frames gets
to h3 behind leaf3, and how often the kernel says that a link goes and comes.
"""

import json
import os
import re
import sys
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.mgmt_edit import edit_ok  # noqa: E402

from mh_devices_common import ES_IF, ES_LEAVES, running, vtep  # noqa: E402
from mh_port_down_common import member  # noqa: E402

SYS_ID = "02:00:00:00:00:aa"
HOST_BOND = "hmbond"
# the addresses that the host sends from
HOST_SOURCES = ",".join("02:00:00:5e:01:%02x" % n for n in range(8))

# One frame each ms, first a broadcast and then one to the address given, or to those
# given in turn, from 8 sources in turn. Each has its number.
SEND = """
import socket, sys, time
dev, to, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
to = [bytes.fromhex(a.replace(":", "")) for a in to.split(",")]
begin = time.monotonic()
for n in range(count):
    dst = b"\\xff" * 6 if n % 2 == 0 else to[n // 2 % len(to)]
    src = bytes.fromhex("0200005e01%02x" % (n // 2 % 8))
    try:
        s.send(dst + src + b"\\x88\\xb6" + n.to_bytes(4, "big") + bytes(46))
    except OSError:
        pass
    time.sleep(max(0, begin + (n + 1) / 1000 - time.monotonic()))
"""
HEAR = """
import signal, socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x88b6))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
s.bind((sys.argv[1], 0))
got = {}
def end(*_):
    print(sorted(got.items()), flush=True)
    sys.exit(0)
signal.signal(signal.SIGTERM, end)
print("ready", flush=True)
while True:
    n = int.from_bytes(s.recv(2048)[14:18], "big")
    got[n] = got.get(n, 0) + 1
"""


# FLOWS flows of UDP in turn, one frame each ms. The kernel picks the leaf of a flow by its
# hash: the ports are in it, the addresses of a frame that is not IP are not.
FLOWS = 16
FLOW_PORT = 7777
SEND_FLOWS = """
import socket, struct, sys, time
dev, count, flows, port = sys.argv[1], *map(int, sys.argv[2:])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
eth = bytes.fromhex("0200005e0100" "0200005e02aa" "0800")
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 48, 0, 0, 64, 17, 0, b"\\x0a\\1\\0\\x42", b"\\x0a\\1\\0\\x4d")
total = sum(struct.unpack("!10H", ip))
total = (total & 0xffff) + (total >> 16)
ip = ip[:10] + struct.pack("!H", ~total & 0xffff) + ip[12:]
begin = time.monotonic()
for n in range(count):
    try:
        s.send(eth + ip + struct.pack("!HHHHI", 20000 + n % flows, port, 28, 0, n) + bytes(16))
    except OSError:
        pass
    time.sleep(max(0, begin + (n + 1) / 1000 - time.monotonic()))
"""
# all protocols: a bridge takes a frame before a socket for one of them sees it
HEAR_FLOWS = """
import signal, socket, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
s.bind((sys.argv[1], 0))
port = int(sys.argv[2]).to_bytes(2, "big")
got = {}
def end(*_):
    print(sorted(got.items()), flush=True)
    sys.exit(0)
signal.signal(signal.SIGTERM, end)
print("ready", flush=True)
while True:
    try:
        f, where = s.recvfrom(2048)
    except OSError:
        # the device went away, what was heard before counts
        continue
    if where[2] == socket.PACKET_OUTGOING or f[12:14] != b"\\x08\\0" or f[23] != 17:
        continue
    if f[36:38] == port:
        n = int.from_bytes(f[42:46], "big")
        got[n] = got.get(n, 0) + 1
"""


def bond(node, name, members, mode, left_down=False):
    """The bond anew in this mode, with its members and its place in a bridge. left_down: the
    links of the members stay down, and somebody else sets them up."""
    for port in members:
        node.cmd_raises("ip link set %s nomaster" % port)
    node.cmd_raises("ip link set %s down" % name)
    node.cmd_raises("ip link set %s type bond mode %s" % (name, mode))
    if mode == "802.3ad":
        node.cmd_raises(
            "ip link set %s type bond lacp_rate fast ad_actor_system %s"
            % (name, SYS_ID if name == ES_IF else "02:00:00:00:00:bb")
        )
    for port in members:
        node.cmd_raises("ip link set %s down" % port)
        node.cmd_raises("ip link set %s master %s" % (port, name))
        # the kernel has set it up for the bond
        node.cmd_raises("ip link set %s %s" % (port, "down" if left_down else "up"))
    node.cmd_raises("ip link set %s up" % name)


def host_bond(mode):
    "The host's bond in this mode, and the bonds of leaf1 and leaf2 that it ends in."
    tgen = running()
    hm = tgen.gears["hm"]
    if HOST_BOND not in hm.cmd_raises("ip -br link show"):
        hm.cmd_raises("ip link add %s type bond miimon 100" % HOST_BOND)
        hm.cmd_raises("ip link set %s up" % HOST_BOND)
        hm.cmd_raises(
            "ip link add link %s name %s.100 type vlan id 100" % (HOST_BOND, HOST_BOND)
        )
        hm.cmd_raises("ip link set %s.100 up" % HOST_BOND)
    # a VLAN device of a member would take the frames of the bond
    hm.cmd_raises("ip link del hm-eth0.100; ip link del hm-eth1.100 || true")
    for name in ES_LEAVES:
        bond(tgen.gears[name], ES_IF, [member(tgen.gears[name])], mode)
    bond(hm, HOST_BOND, ["hm-eth0", "hm-eth1"], mode)


# the bond takes frames from that link and sends there (IEEE 802.1AX)
DISTRIBUTING = 0x20


def host_sends(leaf):
    "What the host says of itself in LACP on the link to leaf."
    text = leaf.cmd_raises("cat /proc/net/bonding/%s" % ES_IF)
    state = re.search(r"details partner lacp pdu:.*?port state: (\d+)", text, re.S)
    return bool(int(state.group(1)) & DISTRIBUTING)


def _rate(node, dev, rate):
    node.cmd_raises("ip link set %s down" % dev)
    node.cmd_raises("ip link set %s type bond lacp_rate %s" % (dev, rate))
    node.cmd_raises("ip link set %s up" % dev)


def lacp_rate(rate):
    "How often the host and the leaves ask for a frame of LACP."
    _rate(running().gears["hm"], HOST_BOND, rate)
    for name in ES_LEAVES:
        _rate(running().gears[name], ES_IF, rate)
    for name in ES_LEAVES:
        leaf = running().gears[name]
        topotest.expect_within(
            lambda leaf=leaf: host_sends(leaf), True, 60, "the host sends by " + name
        )


def told(node, during, dev=None):
    "How often the kernel said that the link of the port went down, or came up."
    dev = dev or member(node)
    watch = node.popen(["ip", "-o", "monitor", "link", "dev", dev], text=True)
    time.sleep(0.5)
    try:
        during()
    finally:
        watch.terminate()
        out, _ = watch.communicate(timeout=10)
    up = [",UP" in line or "<UP" in line for line in out.splitlines()]
    return {
        "down": sum(1 for a, b in zip([True] + up, up) if a and not b),
        "up": sum(1 for a, b in zip([True] + up, up) if b and not a),
    }


#
# traffic of the host
#


def _known(address):
    "Both leaves of the segment have the address of h3 behind leaf3."
    rows = {}
    for name in ES_LEAVES:
        fdb = json.loads(
            running().gears[name].cmd_raises("bridge -j fdb show dev vxlan100")
        )
        rows[name] = any(r["mac"] == address and r.get("dst") for r in fdb)
    return rows


# in ms: what the kernels take to filter as the zebra of each leaf has written to its log
KERNEL_MS = 100
# in ms: a leaf that has the route closes without a wait by time, the shortest is 3000
CLOSES_MS = 1000
STAMP = r"^\S+ (\d+):(\d+):(\d+\.\d+) .*"
FORWARDS = re.compile(STAMP + r"df-change es \S+ non-df to df, ")
ENDS = re.compile(STAMP + r"df-change es \S+ df to non-df, ")


class Turns:
    """In a with block: when leaf2 begins to forward, when leaf1 has the A-D route of that,
    and when it does not forward any more, by what their daemons write to their logs. A leaf
    whose port came back opens at once, and the other one closes when the route has come to
    it. How long that takes is the load of the host."""

    def __enter__(self):
        self._begin = {}
        logging = {"frr-system:system": {"logging": {"timestamp-precision": 3}}}
        for name in ES_LEAVES:
            edit_ok(running().gears[name], "merge", "/frr-system:system", logging)
            for daemon in ("zebra", "bgpd"):
                self._begin[name, daemon] = os.path.getsize(self._log(name, daemon))
        return self

    def __exit__(self, *_):
        for name in ES_LEAVES:
            path = "/frr-system:system/logging/timestamp-precision"
            edit_ok(running().gears[name], "remove", path)
        route = re.compile(STAMP + r"add es \S+ evi \d+ vtep %s ead" % vtep("leaf2"))
        self._opens = self._read("leaf2", "zebra", FORWARDS)
        self._hears = self._read("leaf1", "bgpd", route)
        self._closes = self._read("leaf1", "zebra", ENDS)

    @staticmethod
    def _log(name, daemon):
        return os.path.join(running().gears[name].gearlogdir, daemon + ".log")

    def _read(self, name, daemon, what):
        "The lines that are that, each in ms of the day."
        with open(self._log(name, daemon), encoding="utf-8", errors="replace") as log:
            log.seek(self._begin[name, daemon])
            found = [what.match(line) for line in log]
        return [
            round((int(f[1]) * 3600 + int(f[2]) * 60 + float(f[3])) * 1000)
            for f in found
            if f
        ]

    def both_ms(self):
        "How long both leaves forward. leaf1 closes as soon as it has the route."
        seen = "leaf2 opens %s, leaf1 has the route %s and closes %s" % (
            self._opens,
            self._hears,
            self._closes,
        )
        topotest.logger.info(seen)
        assert self._opens and self._hears and self._closes, seen
        assert self._closes[-1] - self._hears[-1] < CLOSES_MS, seen
        return max(0, self._closes[-1] - self._opens[0])


def _blocks(numbers):
    "The first and the last number of each block of frames of a kind in a row, in ms."
    blocks = []
    for n in numbers:
        if blocks and n == blocks[-1][1] + 2:
            blocks[-1][1] = n
        else:
            blocks.append([n, n])
    return blocks


def once_opened(result, turns):
    """What came twice did so in a row, for no longer than both leaves forward by their
    words."""
    blocks, both = result["twice at"], turns.both_ms()
    topotest.logger.info("both leaves forward for %d ms, twice at: %s", both, blocks)
    return len(blocks) <= 1 and all(b - a < both + KERNEL_MS for a, b in blocks)


def _result(got, count):
    res = {}
    for what, first in (("broadcast", 0), ("unicast", 1)):
        lost = [n for n in range(first, count, 2) if n not in got]
        twice = [n for n in range(first, count, 2) if got.get(n, 0) > 1]
        res[what] = {
            "lost": len(lost),
            "ms": lost[-1] - lost[0] if lost else 0,
            "last": lost[-1] if lost else None,
            "twice": len(twice),
            "twice at": _blocks(twice),
        }
    return res


class _Flow:
    "The frames that one node sends by dev, and what another one hears of them at its ear."

    def __init__(self, kind, sources):
        # each direction has an EtherType and addresses of its own
        self.send = SEND.replace("0200005e01", sources).replace("\\x88\\xb6", kind[0])
        self.hear = HEAR.replace("0x88b6", kind[1])
        self.ear = self.mouth = None

    def listen(self, node, dev):
        self.ear = node.popen(["python3", "-c", self.hear, dev], text=True)
        assert self.ear.stdout.readline().strip() == "ready"

    def speak(self, node, dev, address, count):
        args = ["python3", "-c", self.send, dev, address, str(count)]
        self.mouth = node.popen(args, text=True)

    def heard(self):
        self.ear.terminate()
        got = self.ear.communicate(timeout=10)[0]
        # {number: how often}
        return dict(eval(got))  # pylint: disable=eval-used


def flows_to_host(seconds, during):
    """h3 sends to the host for so long, during runs 3 s after the begin. First the leaves
    of each flow before that, and for how many ms its frames were lost and came twice.
    Then the broadcasts of the host's own that came back to it: it sends all the time, and
    every second frame is one. The others go to h3, whose address ages out while it sends
    with that of the flows. What nobody knows is flooded and passes on every node.
    """
    tgen = running()
    hm, h3 = tgen.gears["hm"], tgen.gears["h3"]
    count, vlan = seconds * 1000, "%s.100" % HOST_BOND
    ears = {name: (tgen.gears[name], "vxlan100") for name in ES_LEAVES}
    ears["hm"] = (hm, vlan)
    for name, (node, dev) in ears.items():
        args = ["python3", "-c", HEAR_FLOWS, dev, str(FLOW_PORT)]
        ears[name] = node.popen(args, text=True)
        assert ears[name].stdout.readline().strip() == "ready"
    own = _Flow(("\\x88\\xb6", "0x88b6"), "0200005e01")
    own.listen(hm, vlan)
    # the leaves have the address of the host for as long as it speaks
    address = json.loads(h3.cmd_raises("ip -j link show h3-eth0"))[0]["address"]
    args = ["python3", "-c", SEND, vlan, address, str(count + 1000)]
    host = hm.popen(args, text=True)
    time.sleep(1)
    args = [
        "python3",
        "-c",
        SEND_FLOWS,
        "h3-eth0",
        str(count),
        str(FLOWS),
        str(FLOW_PORT),
    ]
    mouth = h3.popen(args, text=True)
    time.sleep(3)
    during()
    assert mouth.wait(timeout=seconds + 60) == 0
    assert host.wait(timeout=60) == 0
    time.sleep(0.5)
    heard = {}
    for name, ear in ears.items():
        ear.terminate()
        got = ear.communicate(timeout=10)[0]
        heard[name] = dict(eval(got))  # pylint: disable=eval-used
    flows = {
        flow: {
            "by": [
                n
                for n in ES_LEAVES
                if any(i in heard[n] for i in range(flow, 2500, FLOWS))
            ],
            "lost": FLOWS
            * sum(1 for i in range(flow, count, FLOWS) if i not in heard["hm"]),
            "twice": FLOWS
            * sum(1 for i in range(flow, count, FLOWS) if heard["hm"].get(i, 0) > 1),
        }
        for flow in range(FLOWS)
    }
    return flows, sorted(n for n in own.heard() if n % 2 == 0)


def traffic(seconds, during, leaves=ES_LEAVES, back=False):
    """The host sends for so long, during runs 1 s after the begin. leaves have the
    address of h3 before that. What h3 behind
    leaf3 did not get: how many frames, and the time from the first of them to the
    last in ms, broadcast and known unicast apart, and what came twice, with the ms of the
    first and the last frame of each block that did. back: h3
    sends to the host in the same way at the same time, and that is the second result.
    """
    tgen = running()
    hm, h3 = tgen.gears["hm"], tgen.gears["h3"]
    address = json.loads(h3.cmd_raises("ip -j link show h3-eth0"))[0]["address"]

    def _speaks():
        h3.cmd_raises("ping -c 1 -W 1 -I h3-eth0 10.1.0.51 || true")
        rows = _known(address)
        return {name: rows[name] for name in leaves}

    want = {name: True for name in leaves}
    topotest.expect_within(_speaks, want, 60, "the address of h3 is known")
    count = seconds * 1000
    vlan = "%s.100" % HOST_BOND
    flows = [(_Flow(("\\x88\\xb6", "0x88b6"), "0200005e01"), hm, vlan, h3, "h3-eth0")]
    if back:
        flows.append(
            (_Flow(("\\x88\\xb7", "0x88b7"), "0200005e02"), h3, "h3-eth0", hm, vlan)
        )
    for flow, _, _, node, dev in flows:
        flow.listen(node, dev)
    for flow, node, dev, _, _ in flows:
        flow.speak(node, dev, address if node is hm else HOST_SOURCES, count)
    time.sleep(1)
    during()
    for flow, *_ in flows:
        assert flow.mouth.wait(timeout=seconds + 60) == 0
    time.sleep(0.5)
    results = [_result(flow.heard(), count) for flow, *_ in flows]
    return results if back else results[0]
