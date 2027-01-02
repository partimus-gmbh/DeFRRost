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
import sys
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402

from mh_devices_common import ES_IF, ES_LEAVES, running  # noqa: E402
from mh_port_down_common import member  # noqa: E402

SYS_ID = "02:00:00:00:00:aa"
HOST_BOND = "hmbond"

# One frame each ms, first a broadcast and then one to the address given, from 8
# sources in turn. Each has its number.
SEND = """
import socket, sys, time
dev, to, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
begin = time.monotonic()
for n in range(count):
    dst = b"\\xff" * 6 if n % 2 == 0 else bytes.fromhex(to.replace(":", ""))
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


def bond(node, name, members, mode):
    "The bond anew in this mode, with its members and its place in a bridge."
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
        node.cmd_raises("ip link set %s up" % port)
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
    for name in ES_LEAVES:
        bond(tgen.gears[name], ES_IF, [member(tgen.gears[name])], mode)
    bond(hm, HOST_BOND, ["hm-eth0", "hm-eth1"], mode)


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


def traffic(seconds, during, leaves=ES_LEAVES):
    """The host sends for so long, during runs 1 s after the begin. leaves have the
    address of h3 before that. What h3 behind
    leaf3 did not get: how many frames, and the time from the first of them to the
    last in ms, broadcast and known unicast apart, and what came twice."""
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
    ear = h3.popen(["python3", "-c", HEAR, "h3-eth0"], text=True)
    assert ear.stdout.readline().strip() == "ready"
    args = ["python3", "-c", SEND, "%s.100" % HOST_BOND, address, str(count)]
    mouth = hm.popen(args, text=True)
    time.sleep(1)
    during()
    assert mouth.wait(timeout=seconds + 60) == 0
    time.sleep(0.5)
    ear.terminate()
    got = dict(eval(ear.communicate(timeout=10)[0]))  # pylint: disable=eval-used
    res = {}
    for what, first in (("broadcast", 0), ("unicast", 1)):
        lost = [n for n in range(first, count, 2) if n not in got]
        res[what] = {
            "lost": len(lost),
            "ms": lost[-1] - lost[0] if lost else 0,
            "last": lost[-1] if lost else None,
            "twice": sum(1 for n in range(first, count, 2) if got.get(n, 0) > 1),
        }
    return res
