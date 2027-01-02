#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BGP speaker of the family L2VPN EVPN that stands for the leaves of a fabric:
it sends the routes it is told to, with the VTEP, the segment, the gateway IP
and the communities it is told to.

    python3 route_speaker.py LOCAL_IP PEER_IP AS PEER_AS

Each line of its standard input is a JSON object and becomes one UPDATE:

    {"withdraw": false, "rd": IPV4, "vtep": IP, "rts": [N, ...], "rmac": MAC,
     "color": N, "local-pref": N, "esi-label": true, "mobility": N,
     "static": true, "default-gateway": true, "immutable": true,
     "routes": [ROUTE, ...]}

rd is the address in the route distinguishers, vtep the BGP next hop.
rts are route targets PEER_AS:N. mobility is the sequence number of the MAC
Mobility community, static its flag. A ROUTE is an object with "type":

- "mac-ip": mac, ip, l2vni, l3vni (absent: one label), esi, tag
- "prefix": prefix, gateway (absent: none), l3vni
- "segment": esi (Ethernet A-D per segment), "evi": the same per EVI, l2vni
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
sys.path.append(os.path.join(CWD, "../lib"))

# pylint: disable=C0413
from bgp_evpn_inject import (
    AFI_L2VPN,
    KEEPALIVE,
    NOTIFICATION,
    SAFI_EVPN,
    UPDATE,
    attribute,
    establish_with_retry,
    keepalives,
    log,
    message,
    rd_type1,
    recv_message,
    route,
    withdraw_message,
)

NO_ESI = "00" * 10
ALL_TAGS = 0xFFFFFFFF


def octets(mac):
    return bytes.fromhex(mac.replace(":", ""))


def vni(number):
    return struct.pack("!I", number)[1:]


def nlri(rd_ip, spec):
    "The EVPN NLRI of a ROUTE (see the head of the file)."
    kind = spec["type"]
    esi = bytes.fromhex(spec.get("esi", NO_ESI))
    tag = struct.pack("!I", spec.get("tag", 0))
    if kind == "mac-ip":
        addr = ipaddress.ip_address(spec["ip"])
        value = rd_type1(rd_ip, spec["l2vni"]) + esi + tag
        value += b"\x30" + octets(spec["mac"])
        value += struct.pack("!B", addr.max_prefixlen) + addr.packed
        value += vni(spec["l2vni"])
        if spec.get("l3vni"):
            value += vni(spec["l3vni"])
        return route(2, value)
    if kind == "prefix":
        net = ipaddress.ip_network(spec["prefix"])
        gateway = spec.get("gateway")
        value = rd_type1(rd_ip, spec["l3vni"]) + esi + tag
        value += struct.pack("!B", net.prefixlen) + net.network_address.packed
        if gateway:
            value += ipaddress.ip_address(gateway).packed
        else:
            value += bytes(net.max_prefixlen // 8)
        return route(5, value + vni(spec["l3vni"]))
    if kind == "segment":
        value = rd_type1(rd_ip, 1) + esi + struct.pack("!I", ALL_TAGS) + vni(0)
        return route(1, value)
    if kind == "evi":
        return route(1, rd_type1(rd_ip, spec["l2vni"]) + esi + tag + vni(spec["l2vni"]))
    raise ValueError(kind)


def communities(peer_as, line):
    value = b"".join(struct.pack("!HHI", 0x0002, peer_as, rt) for rt in line["rts"])
    # Encapsulation VXLAN
    value += struct.pack("!HIH", 0x030C, 0, 8)
    if "rmac" in line:
        value += struct.pack("!H", 0x0603) + octets(line["rmac"])
    if "color" in line:
        value += struct.pack("!HHI", 0x030B, 0, line["color"])
    if line.get("esi-label"):
        # all-active, no split-horizon label
        value += struct.pack("!HBHBH", 0x0601, 0, 0, 0, 0)
    if "mobility" in line or line.get("static"):
        flags = 1 if line.get("static") else 0
        value += struct.pack("!HBBI", 0x0600, flags, 0, line.get("mobility", 0))
    if line.get("default-gateway"):
        value += struct.pack("!H", 0x030D) + bytes(6)
    if line.get("immutable"):
        # ARP/ND, the flag I
        value += struct.pack("!HB", 0x0608, 0x08) + bytes(5)
    return value


def announcement(local_as, peer_as, line, routes):
    attrs = attribute(0x40, 1, b"\x00")
    if local_as == peer_as:
        attrs += attribute(0x40, 2, b"")
        attrs += attribute(0x40, 5, struct.pack("!I", line.get("local-pref", 100)))
    else:
        attrs += attribute(0x40, 2, struct.pack("!BBI", 2, 1, local_as))
    attrs += attribute(0xC0, 16, communities(peer_as, line))
    next_hop = ipaddress.ip_address(line["vtep"]).packed
    reach = struct.pack("!HBB", AFI_L2VPN, SAFI_EVPN, len(next_hop)) + next_hop
    attrs += attribute(0x80, 14, reach + b"\x00" + b"".join(routes))
    return message(UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs)


def updates(sock, lock, local_as, peer_as):
    "An UPDATE per line of the standard input, until it ends."
    for text in sys.stdin:
        line = json.loads(text)
        routes = [nlri(line["rd"], spec) for spec in line["routes"]]
        if line.get("withdraw"):
            update = withdraw_message(routes)
        else:
            update = announcement(local_as, peer_as, line, routes)
        with lock:
            sock.sendall(update)
        log("sent %s", text.strip()[:300])


def main():
    local_ip, peer_ip = sys.argv[1:3]
    local_as, peer_as = int(sys.argv[3]), int(sys.argv[4])
    sock = establish_with_retry(local_ip, peer_ip, local_as, time.time() + 120)
    sock.settimeout(None)
    lock = threading.Lock()
    for target, args in (
        (keepalives, (sock, lock)),
        (updates, (sock, lock, local_as, peer_as)),
    ):
        threading.Thread(target=target, args=args, daemon=True).start()
    while True:
        try:
            kind, body = recv_message(sock)
        except (OSError, EOFError) as err:
            log("session ends: %s", err)
            return
        if kind == NOTIFICATION:
            log("received NOTIFICATION %s", body.hex())
            return
        if kind not in (KEEPALIVE, UPDATE):
            log("received message type %s", kind)


if __name__ == "__main__":
    main()
