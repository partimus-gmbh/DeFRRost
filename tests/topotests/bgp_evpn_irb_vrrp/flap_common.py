# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a flap below a gateway set's macvlans needs: the frames a node itself
sends out of its SVI, the carrier of a device, and the flaps.

A frame with a set's MAC on a host's port does not say who sent it: the
serving node's come from the fabric with the same MAC. What the node hands
to its SVI does: a macvlan sends through the SVI, and a packet socket there
sees such a frame as an outgoing one, the frames of others as incoming.
"""

import json
import subprocess
import threading

from functools import partial

from scapy.layers.inet import ICMP, IP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6ND_NA, ICMPv6ND_RA, IPv6
from scapy.layers.inet6 import ICMPv6MLReport2
from scapy.layers.l2 import ARP, Ether

from lib import topotest

# prints "ready", then each outgoing frame of a device in hex with the time
# it was sent, until its stdin ends. The time is the kernel's (SO_TIMESTAMPNS):
# this process may get to a frame long after that
SENT = """
import select, socket, struct, sys
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
s.setsockopt(socket.SOL_SOCKET, 35, 1)
s.bind((sys.argv[1], 0))
print("ready", flush=True)
while True:
    r = select.select([s, sys.stdin], [], [])[0]
    if s in r:
        try:
            f, more, _, a = s.recvmsg(65535, 64)
        except OSError:
            # the device went down: the socket goes on when it is up again
            continue
        if a[2] == socket.PACKET_OUTGOING:
            sec, nsec = struct.unpack("@ll", more[0][2])
            print("%d.%09d %s" % (sec, nsec, f.hex()), flush=True)
    elif sys.stdin in r:
        break
"""


class SentWatch:
    "The frames node itself sends out of dev, from now until stop()."

    def __init__(self, node, dev):
        self.name = "%s %s" % (node.name, dev)
        self.proc = node.popen(
            ["python3", "-I", "-S", "-c", SENT, dev],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        line = self.proc.stdout.readline().strip()
        assert line == "ready", "watch on %s: %s %s" % (
            self.name,
            line,
            self.proc.stderr.read(),
        )
        self.lines = []
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            self.lines.append(line.split())

    def frames(self):
        "[(time, frame)] so far in the order sent, frames as scapy packets."
        return [(float(t), Ether(bytes.fromhex(f))) for t, f in list(self.lines)]

    def stop(self):
        "End the watch: the frames up to now."
        self.proc.stdin.close()
        assert self.proc.wait(timeout=30) == 0, "watch on %s: %s" % (
            self.name,
            self.proc.stderr.read(),
        )
        self.reader.join(timeout=30)
        return self.frames()


def sent_with(frames, macs):
    "The frames with one of macs as Ethernet source."
    return [(t, p) for t, p in frames if p[Ether].src in macs]


def answers_for(frames, addresses):
    """The frames that answer for one of addresses: an ARP reply, a neighbor
    or a router advertisement and an echo reply."""
    out = []
    for t, p in frames:
        if ARP in p:
            hit = p[ARP].op == 2 and p[ARP].psrc in addresses
        elif ICMPv6ND_NA in p:
            hit = p[ICMPv6ND_NA].tgt in addresses
        elif ICMPv6ND_RA in p or ICMPv6EchoReply in p:
            hit = p[IPv6].src in addresses
        else:
            hit = ICMP in p and p[ICMP].type == 0 and p[IP].src in addresses
        if hit:
            out.append((t, p))
    return out


def reports(frames):
    "The MLDv2 reports among frames."
    return [(t, p) for t, p in frames if ICMPv6MLReport2 in p]


def summary(frames):
    return ["%s %s" % (p[Ether].src, p.summary()) for _, p in frames]


def carrier(node, dev):
    "(carrier, protodown) of dev in the kernel."
    link = json.loads(node.cmd_raises("ip -d -j link show dev %s" % dev))[0]
    return "LOWER_UP" in link["flags"], link.get("proto_down", False)


def check_carrier(node, devs, want):
    "Each of devs is protodown and has the carrier want."
    for dev in devs:
        got = carrier(node, dev)
        if got != (want, True):
            return "%s %s: (carrier, protodown) %s, expected %s" % (
                node.name,
                dev,
                got,
                (want, True),
            )
    return None


def check_device_carrier(node, dev, want):
    up = carrier(node, dev)[0]
    return None if up == want else "%s %s: carrier %s" % (node.name, dev, up)


def flap(node, devs, svi):
    """Take devs down and up again. The SVI has lost its carrier before they
    come back: the loss of a bridge's last port reaches the devices on the
    bridge from a work item, a faster flap would not be one for them."""
    for dev in devs:
        node.cmd_raises("ip link set %s down" % dev)
    for want in (False, True):
        _, result = topotest.run_and_expect(
            partial(check_device_carrier, node, svi, want), None, count=100, wait=0.1
        )
        assert result is None, result
        if not want:
            for dev in devs:
                node.cmd_raises("ip link set %s up" % dev)
