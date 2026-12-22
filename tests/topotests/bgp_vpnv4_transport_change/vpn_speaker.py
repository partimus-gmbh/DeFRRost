#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BGP speaker of the family IPv4 VPN only, the other PE of the suite:

    python3 vpn_speaker.py LOCAL_IP PEER_IP AS

It opens the session (iBGP, AS for both ends) and keeps it up with
KEEPALIVEs until it is terminated. A line on its standard input sends one
UPDATE of the one route 65001:1:198.51.100.0/24, always with the route
target 65001:1 and the next hop LOCAL_IP: "mpls" with the MPLS label 100,
"srv6" with an SRv6 L3 service (RFC 9252, the SID 2001:db8:1::, its label
field the implicit null), "withdraw" its withdrawal.
"""

import os
import socket
import struct
import sys
import threading
import time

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

AFI_IP, SAFI_MPLS_VPN = 1, 128
END_DT4 = 19
SID = "2001:db8:1::"


def open_message(local_ip, local_as):
    caps = capability(1, struct.pack("!HBB", AFI_IP, 0, SAFI_MPLS_VPN))
    caps += capability(65, struct.pack("!I", local_as))
    opt = struct.pack("!BB", 2, len(caps)) + caps
    body = struct.pack("!BHH", 4, local_as, HOLD) + socket.inet_aton(local_ip)
    return message(OPEN, body + struct.pack("!B", len(opt)) + opt)


def nlri(label):
    "65001:1:198.51.100.0/24 with label, or the withdrawal's label."
    field = struct.pack("!I", (label << 4) | 1)[1:]
    value = field + struct.pack("!HHI", 0, 65001, 1) + bytes([198, 51, 100])
    return struct.pack("!B", 8 * len(value)) + value


def srv6_l3_service():
    "The Prefix-SID attribute with one SRv6 L3 Service TLV, nothing transposed."
    structure = struct.pack("!BHBBBBBB", 1, 6, 40, 24, 16, 0, 0, 0)
    info = b"\x00" + socket.inet_pton(socket.AF_INET6, SID)
    info += struct.pack("!BHB", 0, END_DT4, 0) + structure
    service = b"\x00" + struct.pack("!BH", 1, len(info)) + info
    return attribute(0xC0, 40, struct.pack("!BH", 5, len(service)) + service)


def update(attrs):
    return message(UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs)


def announcement(local_ip, srv6):
    attrs = attribute(0x40, 1, b"\x00")  # ORIGIN IGP
    attrs += attribute(0x40, 2, b"")  # AS_PATH empty (iBGP)
    attrs += attribute(0x40, 5, struct.pack("!I", 100))  # LOCAL_PREF
    # EXTENDED_COMMUNITIES: the route target 65001:1
    attrs += attribute(0xC0, 16, struct.pack("!BBHI", 0, 2, 65001, 1))
    reach = struct.pack("!HBB", AFI_IP, SAFI_MPLS_VPN, 12)
    reach += bytes(8) + socket.inet_aton(local_ip) + b"\x00"
    attrs += attribute(0x80, 14, reach + nlri(3 if srv6 else 100))
    if srv6:
        attrs += srv6_l3_service()
    return update(attrs)


def withdrawal():
    unreach = struct.pack("!HB", AFI_IP, SAFI_MPLS_VPN) + nlri(0)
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
        word = line.strip()
        if word == "withdraw":
            data = withdrawal()
        else:
            data = announcement(local_ip, word == "srv6")
        with lock:
            sock.sendall(data)
        log("sent %s", word)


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
