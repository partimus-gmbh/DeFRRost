# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What hosts say when they come: announce.py '[[DEV, MAC, IP4, GW4, IP6, GW6],
...]' sends from each device one ARP request and one neighbor solicitation
for the gateway, or for the host's own address where it has no gateway.
announce.py ... advertise sends one unsolicited neighbor advertisement in place
of both: the host is no router.
"""

import json
import socket
import struct
import sys


def octets(mac):
    return bytes(int(part, 16) for part in mac.split(":"))


def checksum(data):
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def arp(mac, ip4, target):
    frame = (
        b"\xff" * 6 + octets(mac) + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1)
    )
    frame += octets(mac) + socket.inet_aton(ip4)
    return frame + b"\0" * 6 + socket.inet_aton(target)


def neighbor(mac, ip6, group, kind, flags, wanted, option):
    "A neighbor discovery message to the group, with the MAC in the option."
    source = socket.inet_pton(socket.AF_INET6, ip6)
    body = wanted + bytes((option, 1)) + octets(mac)
    head = struct.pack("!BBHI", kind, 0, 0, flags)
    pseudo = source + group + struct.pack("!II", len(head + body), 58)
    head = struct.pack("!BBHI", kind, 0, checksum(pseudo + head + body), flags)
    frame = b"\x33\x33" + group[12:] + octets(mac) + struct.pack("!H", 0x86DD)
    frame += struct.pack("!IHBB", 6 << 28, len(head + body), 58, 255)
    return frame + source + group + head + body


def solicit(mac, ip6, target):
    wanted = socket.inet_pton(socket.AF_INET6, target)
    group = socket.inet_pton(socket.AF_INET6, "ff02::1:ff00:0")[:13] + wanted[13:]
    return neighbor(mac, ip6, group, 135, 0, wanted, 1)


def advertise(mac, ip6):
    "O is set and R is not, nobody has asked."
    group = socket.inet_pton(socket.AF_INET6, "ff02::1")
    own = socket.inet_pton(socket.AF_INET6, ip6)
    return neighbor(mac, ip6, group, 136, 0x20000000, own, 2)


for dev, mac, ip4, gw4, ip6, gw6 in json.loads(sys.argv[1]):
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
        sock.bind((dev, 0))
        if sys.argv[2:] == ["advertise"]:
            sock.send(advertise(mac, ip6))
            continue
        sock.send(arp(mac, ip4, gw4 or ip4))
        sock.send(solicit(mac, ip6, gw6 or ip6))
