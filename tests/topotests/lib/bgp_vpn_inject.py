#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BGP speaker of the family IPv4 VPN only, a PE that sends the routes a
test gives it:

    python3 bgp_vpn_inject.py LOCAL_IP PEER_IP AS

It opens the session (iBGP, AS for both ends) and keeps it up with
KEEPALIVEs until it is terminated. A line on its standard input is one JSON
object and sends one UPDATE of one route under the RD 65001:1 with the next
hop LOCAL_IP:

    prefix      the IPv4 prefix
    targets     the route targets, N for 65001:N, [1] if it is left out
    med         the MED, none if it is left out
    transport   "mpls", the default: the MPLS label 100. "srv6": an SRv6 L3
                service (RFC 9252, the SID 2001:db8:1::, its label field the
                implicit null)
    withdraw    true: the withdrawal of the prefix, nothing else is read
"""

import ipaddress
import json
import os
import socket
import struct
import sys
import threading
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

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

AFI_IP, SAFI_MPLS_VPN = 1, 128
END_DT4 = 19
SID = "2001:db8:1::"


def open_message(local_ip, local_as):
    caps = capability(1, struct.pack("!HBB", AFI_IP, 0, SAFI_MPLS_VPN))
    caps += capability(65, struct.pack("!I", local_as))
    opt = struct.pack("!BB", 2, len(caps)) + caps
    body = struct.pack("!BHH", 4, local_as, HOLD) + socket.inet_aton(local_ip)
    return message(OPEN, body + struct.pack("!B", len(opt)) + opt)


def nlri(prefix, label):
    "65001:1:prefix with label, or the withdrawal's label."
    network = ipaddress.ip_network(prefix)
    field = struct.pack("!I", (label << 4) | 1)[1:]
    value = field + struct.pack("!HHI", 0, 65001, 1)
    length = 8 * len(value) + network.prefixlen
    value += network.network_address.packed[: (network.prefixlen + 7) // 8]
    return struct.pack("!B", length) + value


def srv6_l3_service():
    "The Prefix-SID attribute with one SRv6 L3 Service TLV, nothing transposed."
    structure = struct.pack("!BHBBBBBB", 1, 6, 40, 24, 16, 0, 0, 0)
    info = b"\x00" + socket.inet_pton(socket.AF_INET6, SID)
    info += struct.pack("!BHB", 0, END_DT4, 0) + structure
    service = b"\x00" + struct.pack("!BH", 1, len(info)) + info
    return attribute(0xC0, 40, struct.pack("!BH", 5, len(service)) + service)


def update(attrs):
    return message(UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs)


def announcement(local_ip, route):
    srv6 = route.get("transport", "mpls") == "srv6"
    attrs = attribute(0x40, 1, b"\x00")  # ORIGIN IGP
    attrs += attribute(0x40, 2, b"")  # AS_PATH empty (iBGP)
    if "med" in route:
        attrs += attribute(0x80, 4, struct.pack("!I", route["med"]))
    attrs += attribute(0x40, 5, struct.pack("!I", 100))  # LOCAL_PREF
    targets = [struct.pack("!BBHI", 0, 2, 65001, n) for n in route.get("targets", [1])]
    attrs += attribute(0xC0, 16, b"".join(targets))  # EXTENDED_COMMUNITIES
    reach = struct.pack("!HBB", AFI_IP, SAFI_MPLS_VPN, 12)
    reach += bytes(8) + socket.inet_aton(local_ip) + b"\x00"
    attrs += attribute(0x80, 14, reach + nlri(route["prefix"], 3 if srv6 else 100))
    if srv6:
        attrs += srv6_l3_service()
    return update(attrs)


def withdrawal(route):
    unreach = struct.pack("!HB", AFI_IP, SAFI_MPLS_VPN) + nlri(route["prefix"], 0)
    return update(attribute(0x80, 15, unreach))


def establish(local_ip, peer_ip, local_as):
    sock = socket.create_connection(
        (peer_ip, 179), timeout=60, source_address=(local_ip, 0)
    )
    sock.sendall(open_message(local_ip, local_as))
    while True:
        kind, body = recv_message(sock)
        if kind == OPEN:
            sock.sendall(message(KEEPALIVE, b""))
        elif kind == KEEPALIVE:
            log("session established")
            return sock
        elif kind == NOTIFICATION:
            raise RuntimeError("NOTIFICATION %s in the handshake" % body[:2].hex())


def establish_with_retry(local_ip, peer_ip, local_as):
    "bgpd refuses connections until its neighbor exists: try again for a minute."
    deadline = time.time() + 60
    while True:
        try:
            return establish(local_ip, peer_ip, local_as)
        except (OSError, EOFError, RuntimeError) as err:
            if time.time() >= deadline:
                raise
            log("handshake failed (%s), again", err)
            time.sleep(1)


def commands(sock, lock, local_ip):
    for line in sys.stdin:
        route = json.loads(line)
        if route.get("withdraw"):
            data = withdrawal(route)
        else:
            data = announcement(local_ip, route)
        with lock:
            sock.sendall(data)
        log("sent %s", line.strip())


def main():
    local_ip, peer_ip, local_as = sys.argv[1], sys.argv[2], int(sys.argv[3])
    sock = establish_with_retry(local_ip, peer_ip, local_as)
    sock.settimeout(None)
    lock = threading.Lock()
    threading.Thread(target=keepalives, args=(sock, lock), daemon=True).start()
    threading.Thread(target=commands, args=(sock, lock, local_ip), daemon=True).start()
    while True:
        kind, body = recv_message(sock)
        if kind == NOTIFICATION:
            log("received NOTIFICATION %s", body[:2].hex())
            return


if __name__ == "__main__":
    main()
