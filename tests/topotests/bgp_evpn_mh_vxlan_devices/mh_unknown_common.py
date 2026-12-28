#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The filter for unknown unicast at the port of an all-active segment: what zebra says
of it, what the kernel has, and how often frames to an address come to a host.
"""

import json
import os
import sys
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest  # noqa: E402
from lib.evpn import evpn_zebra_es  # noqa: E402

from mh_devices_common import ES_IF, ESI, running  # noqa: E402
from mh_host_common import HEAR, HOST_BOND  # noqa: E402

VLAN = HOST_BOND + ".100"
# the first of the filters with this preference and kind at egress leads to the drops
PREFERENCE = 21
VERIFIED = ("verified", "frame", False)

# COUNT frames to an address, one each ms and each with its number, from 8 sources in turn
SEND = """
import socket, sys, time
dev, to, source, count = sys.argv[1], sys.argv[2].split(","), sys.argv[3], int(sys.argv[4])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((dev, 0))
to = [bytes.fromhex(a.replace(":", "")) for a in to]
source = bytes.fromhex(source.replace(":", ""))
begin = time.monotonic()
for n in range(count):
    s.send(to[n % len(to)] + source + b"\\x88\\xb6" + n.to_bytes(4, "big") + bytes(46))
    time.sleep(max(0, begin + (n + 1) / 1000 - time.monotonic()))
"""


def unknown_filter(leaf):
    "The state, what it was found by, and whether that is an alarm. None: it is not told."
    told = evpn_zebra_es(leaf, ESI).get("unknownUnicastFilter")
    return told and (told["state"], told["checkedBy"], told["alarm"])


def filter_is(leaf, want, limit=30):
    def _now():
        return unknown_filter(leaf)

    topotest.expect_within(_now, want, limit, "%s: unknown unicast" % leaf.name)


def row(leaf, dev=ES_IF):
    "The kernel has the filter at the port."
    if dev not in leaf.cmd_raises("ip -br link show"):
        return False
    rows = json.loads(leaf.cmd_raises("tc -j filter show dev %s egress" % dev) or "[]")
    return any(
        r.get("pref") == PREFERENCE and not r.get("chain") and "options" in r
        for r in rows
    )


def row_is(leaf, want, limit=30):
    def _now():
        return row(leaf)

    topotest.expect_within(_now, want, limit, "%s: the filter" % leaf.name)


def filters(leaf, dev=ES_IF):
    "The filters of zebra at the port, by their purpose."
    shown = json.loads(leaf.vtysh_cmd("show evpn es-filter json"))
    looks = [d for d in shown.get("devices", []) if d.get("name") == dev]
    return [f.get("purpose") for d in looks for f in d.get("filters", [])]


def heard(sender, dev, to, source, ears, count=1000, during=None):
    """sender sends count frames to the addresses in turn. {ear: (frames that came, frames
    that came more than once)}, ears: {name: (node, device)}."""
    nodes = running().gears
    procs = {}
    for name, (node, ear) in ears.items():
        procs[name] = nodes[node].popen(["python3", "-c", HEAR, ear], text=True)
        assert procs[name].stdout.readline().strip() == "ready"
    args = ["python3", "-c", SEND, dev, ",".join(to), source, str(count)]
    mouth = nodes[sender].popen(args, text=True)
    if during:
        time.sleep(0.5)
        during()
    assert mouth.wait(timeout=60 + count // 1000) == 0
    time.sleep(0.5)
    result = {}
    for name, proc in procs.items():
        proc.terminate()
        # {number: how often}
        got = dict(eval(proc.communicate(timeout=20)[0]))  # pylint: disable=eval-used
        result[name] = (len(got), sum(1 for often in got.values() if often > 1))
    return result
