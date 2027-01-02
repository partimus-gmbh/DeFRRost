#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BGP speaker that sends the UPDATEs of one case, octet by octet:

    python3 update_peer.py CASE LOCAL_IP PEER_IP AS

It opens the session (iBGP, AS for both ends) with the families of the
case, sends the UPDATEs of the case, and keeps the session up until it is
terminated or the router closes it. No BGP implementation can be asked for
these UPDATEs: which routes share one, and which attributes they have, is
what each case is about.

labeled   IPv4 labeled unicast. One UPDATE of 10.1.1.0/24 and 10.1.2.0/24
          with AIGP.
vpn       IPv4 VPN. An UPDATE of 10.2.1.0/24, then one of 10.2.2.0/24 to
          10.2.4.0/24 with another MED.
mixed     IPv4 unicast and IPv4 flowspec. An UPDATE of 10.3.1.0/24, then
          one with another MED: 10.3.2.0/24 in its NLRI field, two flowspec
          rules in MP_REACH_NLRI.
"""

import os
import socket
import struct
import sys
import threading

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../lib"))

# pylint: disable=C0413
from bgp_evpn_inject import (
    HOLD,
    KEEPALIVE,
    NOTIFICATION,
    OPEN,
    UPDATE,
    attribute,
    capability,
    keepalives,
    log,
    message,
    recv_message,
)
from bgp_vpn_inject import nlri as vpn_nlri

UNICAST, LABELED, FLOWSPEC, VPN = 1, 4, 133, 128
FAMILIES = {"labeled": [LABELED], "vpn": [VPN], "mixed": [UNICAST, FLOWSPEC]}
AIGP_METRIC = 50


def open_message(local_ip, local_as, safis):
    caps = b"".join(capability(1, struct.pack("!HBB", 1, 0, safi)) for safi in safis)
    caps += capability(65, struct.pack("!I", local_as))
    opt = struct.pack("!BB", 2, len(caps)) + caps
    body = struct.pack("!BHH", 4, local_as, HOLD) + socket.inet_aton(local_ip)
    return message(OPEN, body + struct.pack("!B", len(opt)) + opt)


def network(third, case):
    "The three octets of 10.CASE.THIRD.0/24."
    return bytes([10, case, third])


def labeled(third):
    "10.1.THIRD.0/24 with the label 100."
    return b"\x30" + struct.pack("!I", (100 << 4) | 1)[1:] + network(third, 1)


def flowspec(third):
    "The rule of the destination 10.3.THIRD.0/24."
    return b"\x05\x01\x18" + network(third, 3)


def update(local_ip, med, field=b"", reach=None, aigp=None):
    """field: the NLRI field (IPv4 unicast), reach: SAFI, next hop and NLRI of
    MP_REACH_NLRI."""
    attrs = attribute(0x40, 1, b"\x00")  # ORIGIN IGP
    attrs += attribute(0x40, 2, b"")  # AS_PATH empty (iBGP)
    if field:
        attrs += attribute(0x40, 3, socket.inet_aton(local_ip))  # NEXT_HOP
    attrs += attribute(0x80, 4, struct.pack("!I", med))
    attrs += attribute(0x40, 5, struct.pack("!I", 100))  # LOCAL_PREF
    if reach:
        safi, nexthop, routes = reach
        head = struct.pack("!HBB", 1, safi, len(nexthop)) + nexthop + b"\x00"
        attrs += attribute(0x80, 14, head + routes)
    if aigp is not None:
        attrs += attribute(0x80, 26, struct.pack("!BHQ", 1, 11, aigp))
    return message(UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs + field)


def updates(case, local_ip):
    "The UPDATEs of case."
    nexthop = socket.inet_aton(local_ip)
    if case == "labeled":
        routes = labeled(1) + labeled(2)
        return [
            update(local_ip, 10, reach=(LABELED, nexthop, routes), aigp=AIGP_METRIC)
        ]
    if case == "vpn":
        first = vpn_nlri("10.2.1.0/24", 100)
        more = b"".join(vpn_nlri("10.2.%d.0/24" % n, 100) for n in (2, 3, 4))
        return [
            update(local_ip, 10, reach=(VPN, bytes(8) + nexthop, first)),
            update(local_ip, 20, reach=(VPN, bytes(8) + nexthop, more)),
        ]
    rules = flowspec(1) + flowspec(2)
    return [
        update(local_ip, 10, field=b"\x18" + network(1, 3)),
        update(
            local_ip,
            20,
            field=b"\x18" + network(2, 3),
            reach=(FLOWSPEC, b"", rules),
        ),
    ]


def main():
    case, local_ip, peer_ip = sys.argv[1:4]
    local_as = int(sys.argv[4])
    listener = socket.create_server((local_ip, 179))
    # the router is the side that connects: it does so once it has the neighbor
    while True:
        sock, remote = listener.accept()
        if remote[0] == peer_ip:
            break
        sock.close()
    sock.sendall(open_message(local_ip, local_as, FAMILIES[case]))
    lock = threading.Lock()
    while True:
        kind, body = recv_message(sock)
        if kind == OPEN:
            sock.sendall(message(KEEPALIVE, b""))
        elif kind == NOTIFICATION:
            log("received NOTIFICATION %s", body[:2].hex())
            return
        elif kind == KEEPALIVE:
            break
    threading.Thread(target=keepalives, args=(sock, lock), daemon=True).start()
    for data in updates(case, local_ip):
        with lock:
            sock.sendall(data)
    log("sent the UPDATEs of %s", case)
    while True:
        try:
            kind, body = recv_message(sock)
        except (EOFError, OSError) as err:
            log("the session ended: %s", err)
            return
        if kind == NOTIFICATION:
            log("received NOTIFICATION %s", body[:2].hex())
            return


if __name__ == "__main__":
    main()
