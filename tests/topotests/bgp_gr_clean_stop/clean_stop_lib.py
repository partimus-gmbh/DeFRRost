# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"The two ends of a bgpd, and traffic over them."

import json
import re
import signal
import subprocess
import time
from functools import partial

from lib.common_config import kill_router_daemons, stop_router_daemons

# a kill that saves the configuration would keep what a case has changed for later ones
ENDS = (partial(kill_router_daemons, save_config=False), stop_router_daemons)
# seconds between two pings
GAP = 0.02


def stays(func, want, seconds):
    """What func() returns at the end of seconds, or the first time it is not want
    (run_and_expect() makes a minute of a short time)."""
    until = time.monotonic() + seconds
    got = func()
    while got == want and time.monotonic() < until:
        time.sleep(0.5)
        got = func()
    return got


class Pings:
    "host pings each of targets until stop()."

    def __init__(self, host, targets):
        self.procs = [
            host.popen(
                ["ping", "-n", "-q", "-i", str(GAP), target],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for target in targets
        ]

    def stop(self):
        "The seconds without an answer, for each target."
        lost = []
        for proc in self.procs:
            proc.send_signal(signal.SIGINT)
            out, err = proc.communicate(timeout=30)
            found = re.search(r"(\d+) packets transmitted, (\d+) received", out)
            assert found, out + err
            lost.append(round((int(found.group(1)) - int(found.group(2))) * GAP, 2))
        return lost


# What a host sees of the end of its bgpd, by one clock: when the first NOTIFICATION went
# to each address, by the kernel's time of the packet, and when a route from BGP was gone
# first, by the time it was read, which is never too early.
WATCH = r"""
import json, select, socket, struct, sys, time

RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_ROUTE, RTM_DELROUTE, RTPROT_BGP = 0x40, 0x400, 25, 186
SO_TIMESTAMPNS, ETH_P_ALL = 35, 3
NOTIFICATION = b"\xff" * 16
packets = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
packets.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
routes = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
routes.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
routes.bind((0, RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE))
told, gone = {}, None
print("ready", flush=True)
while True:
    ready = select.select([routes, packets, sys.stdin], [], [])[0]
    if routes in ready:
        data, now = routes.recv(1 << 20), time.time()
        while len(data) >= 16:
            size, kind = struct.unpack_from("=IH", data)
            if kind == RTM_DELROUTE and data[16 + 5] == RTPROT_BGP and gone is None:
                gone = now
            data = data[(size + 3) & ~3 :]
    if packets in ready:
        frame, extra, _, _ = packets.recvmsg(1 << 16, 256)
        at = frame.find(NOTIFICATION)
        if at >= 0 and frame[at + 18 : at + 19] == b"\x03":
            seconds, nanoseconds = struct.unpack("@qq", extra[0][2])
            four = frame[12:14] == b"\x08\x00"
            to = socket.inet_ntop(
                socket.AF_INET if four else socket.AF_INET6,
                frame[30:34] if four else frame[38:54],
            )
            told.setdefault(to, seconds + nanoseconds / 1e9)
    if sys.stdin in ready:
        break
print(json.dumps({"told": told, "gone": gone}), flush=True)
"""


class Watch:
    "What router sends of its end, and when its kernel loses the routes, until stop()."

    def __init__(self, router):
        self.proc = router.popen(
            ["python3", "-I", "-S", "-c", WATCH],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout.readline().strip() == "ready", self.proc.stderr.read()

    def stop(self):
        "({neighbor: the time it was told}, the time the first route was gone)"
        out, err = self.proc.communicate(timeout=30)
        assert self.proc.returncode == 0, err
        seen = json.loads(out)
        return seen["told"], seen["gone"]
