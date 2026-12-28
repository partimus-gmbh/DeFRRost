#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
When a leaf opened and closed each VLAN at its port, as the kernel tells it: the tc
filters that let the frames of one VLAN pass, and the link of the port.

    port_rows.py DEVICE OUT

Runs in the leaf until SIGTERM. OUT.ready is there once it listens, OUT at the end:
{"start": state, "events": [[after, until, what, hook, VLAN]], "lost": bool}. An event
was between the two times of the monotonic clock: the reader had read all there was at
the first one, and has the message at the second one. It takes no filter's content from
the messages: the preference and the handle name the VLAN, see zebra/zebra_tc_ident.c.
"""

import errno
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time

GROUPS = 1 << 0 | 1 << 3  # RTMGRP_LINK, RTMGRP_TC
SO_RCVBUFFORCE = 33
NEWLINK, DELLINK, NEWTFILTER, DELTFILTER = 16, 17, 44, 45
LOWER_UP = 0x10000
HEADER = struct.Struct("=IHHII")
FILTER = struct.Struct("=BBHiIII")
LINK = struct.Struct("=BxHiII")
HOOKS = {0xFFFFFFF2: "ingress", 0xFFFFFFF3: "egress"}
# the filters that let one VLAN pass, and those behind them that drop the rest
ACCEPT, DROPS = 17, (18, 19)
FIRST = 0x60030001

_stop = []


def state(device):
    "The VLANs that pass at each hook, and whether the port has a link."
    out = {}
    for hook in HOOKS.values():
        text = subprocess.run(
            ["tc", "-j", "filter", "show", "dev", device, hook],
            check=True,
            stdout=subprocess.PIPE,
        ).stdout
        rows = [row for row in json.loads(text or "[]") if "options" in row]
        assert set(DROPS) <= {row["pref"] for row in rows}, "no drop at " + hook
        out[hook] = [
            int(str(row["options"]["handle"]), 0) - FIRST
            for row in rows
            if row["pref"] == ACCEPT and "handle" in row["options"]
        ]
    with open("/sys/class/net/%s/carrier" % device, encoding="utf-8") as carrier:
        out["link"] = carrier.read().strip() == "1"
    return out


def events(index, after, until, data):
    "What the messages of one read say of the port."
    at = 0
    while at + HEADER.size <= len(data):
        length, kind, _, _, _ = HEADER.unpack_from(data, at)
        body = at + HEADER.size
        at += (length + 3) & ~3
        if kind in (NEWLINK, DELLINK):
            _, _, which, flags, _ = LINK.unpack_from(data, body)
            if which == index:
                up = kind == NEWLINK and bool(flags & LOWER_UP)
                yield after, until, "up" if up else "down", None, None
        elif kind in (NEWTFILTER, DELTFILTER):
            _, _, _, which, handle, parent, info = FILTER.unpack_from(data, body)
            if which != index or parent not in HOOKS:
                continue
            gone = kind == DELTFILTER
            if info >> 16 in DROPS and gone:
                yield after, until, "no-drop", HOOKS[parent], None
            if info >> 16 == ACCEPT:
                # without a handle: all of the preference
                vlan = handle - FIRST if handle else None
                yield after, until, "close" if gone else "open", HOOKS[parent], vlan


def main():
    device, out = sys.argv[1:]
    signal.signal(signal.SIGTERM, lambda *_: _stop.append(True))
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 512 * 1024 * 1024)
    sock.bind((0, GROUPS))
    sock.setblocking(False)
    os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(1))
    index = socket.if_nametoindex(device)
    start = state(device)
    with open(out + ".ready", "w", encoding="utf-8"):
        pass
    reads, lost, empty = [], False, time.monotonic()
    while not _stop:
        select.select([sock], [], [], 0.2)
        while True:
            began = time.monotonic()
            try:
                data = sock.recv(65536)
            except BlockingIOError:
                empty = began
                break
            except OSError as error:
                if error.errno != errno.ENOBUFS:
                    raise
                lost = True
                continue
            reads.append((empty, time.monotonic(), data))
    result = {
        "start": start,
        "events": [event for read in reads for event in events(index, *read)],
        "lost": lost,
    }
    with open(out + ".new", "w", encoding="utf-8") as file:
        json.dump(result, file)
    os.rename(out + ".new", out)


if __name__ == "__main__":
    main()
