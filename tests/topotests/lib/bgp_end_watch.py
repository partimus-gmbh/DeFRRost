# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"When the neighbors of a bgpd that ends hear of it, and when its routes go."

import json
import subprocess

# One clock for both: the kernel's time of the first packet to each address that ends the
# session, a NOTIFICATION or the end of the TCP connection, and when a route from BGP was
# gone first, by the time it was read, which is never too early.
WATCH = r"""
import json, select, socket, struct, sys, time

RTMGRP_IPV4_ROUTE, RTMGRP_IPV6_ROUTE, RTM_DELROUTE, RTPROT_BGP = 0x40, 0x400, 25, 186
SO_TIMESTAMPNS, ETH_P_ALL, PACKET_OUTGOING, TCP, BGP = 35, 3, 4, 6, 179
FIN, RST = 1, 4
NOTIFICATION = b"\xff" * 16
packets = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
packets.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
packets.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
routes = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
routes.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
routes.bind((0, RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE))


def ends(frame):
    "The address that hears of the end of a session by this frame, or None."
    if frame[12:14] == b"\x08\x00" and frame[23] == TCP:
        tcp, family, to = 14 + (frame[14] & 15) * 4, socket.AF_INET, frame[30:34]
    elif frame[12:14] == b"\x86\xdd" and frame[20] == TCP:
        tcp, family, to = 54, socket.AF_INET6, frame[38:54]
    else:
        return None
    if BGP not in struct.unpack_from("!HH", frame, tcp):
        return None
    at = frame.find(NOTIFICATION, tcp)
    told = at >= 0 and frame[at + 18 : at + 19] == b"\x03"
    return socket.inet_ntop(family, to) if told or frame[tcp + 13] & (FIN | RST) else None


told, gone = {}, None
print("ready", flush=True)
while True:
    ready = select.select([routes, packets, sys.stdin], [], [])[0]
    if routes in ready:
        try:
            data, now = routes.recv(1 << 20), time.time()
        except OSError:
            # more than the buffer holds: the first ones were read before
            data = b""
        while len(data) >= 16:
            size, kind = struct.unpack_from("=IH", data)
            if kind == RTM_DELROUTE and data[16 + 5] == RTPROT_BGP and gone is None:
                gone = now
            data = data[(size + 3) & ~3 :]
    if packets in ready:
        frame, extra, _, address = packets.recvmsg(1 << 16, 256)
        to = ends(frame) if address[2] == PACKET_OUTGOING else None
        if to:
            seconds, nanoseconds = struct.unpack("@qq", extra[0][2])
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
