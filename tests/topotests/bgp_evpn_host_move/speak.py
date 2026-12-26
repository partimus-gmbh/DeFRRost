# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
One frame of a host: speak.py DEV MAC KIND IP GATEWAY.

arp, solicit   a request for the gateway
rarp           what a hypervisor sends for a guest that has moved: the MAC alone
garp-request, garp-reply, advertise
               the host announces its own address, nobody has asked
data           a packet to the gateway's MAC, for an address that is not here
"""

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


def arp(mac, operation, ip, target_mac, target):
    head = struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, operation)
    frame = b"\xff" * 6 + mac + head + mac + socket.inet_aton(ip)
    return frame + target_mac + socket.inet_aton(target)


def request(mac, ip, target):
    return arp(mac, 1, ip, b"\0" * 6, target)


def rarp(mac, _ip, _target):
    head = struct.pack("!HHHBBH", 0x8035, 1, 0x0800, 6, 4, 3)
    return b"\xff" * 6 + mac + head + (mac + b"\0" * 4) * 2


def garp_request(mac, ip, _target):
    return arp(mac, 1, ip, b"\0" * 6, ip)


def garp_reply(mac, ip, _target):
    return arp(mac, 2, ip, b"\xff" * 6, ip)


def discovery(mac, ip, kind, flags, wanted, group, option):
    source = socket.inet_pton(socket.AF_INET6, ip)
    body = wanted + bytes((option, 1)) + mac
    head = struct.pack("!BBHI", kind, 0, 0, flags)
    pseudo = source + group + struct.pack("!II", len(head + body), 58)
    head = struct.pack("!BBHI", kind, 0, checksum(pseudo + head + body), flags)
    frame = b"\x33\x33" + group[12:] + mac + struct.pack("!H", 0x86DD)
    frame += struct.pack("!IHBB", 6 << 28, len(head + body), 58, 255)
    return frame + source + group + head + body


def solicit(mac, ip, target):
    wanted = socket.inet_pton(socket.AF_INET6, target)
    group = socket.inet_pton(socket.AF_INET6, "ff02::1:ff00:0")[:13] + wanted[13:]
    return discovery(mac, ip, 135, 0, wanted, group, 1)


def advertise(mac, ip, _target):
    "O is set, the host is no router and nobody has asked."
    own = socket.inet_pton(socket.AF_INET6, ip)
    group = socket.inet_pton(socket.AF_INET6, "ff02::1")
    return discovery(mac, ip, 136, 0x20000000, own, group, 2)


def data(mac, ip, _target):
    "No next header, both families have one for that."
    if ":" in ip:
        head = struct.pack("!IHBB", 6 << 28, 0, 59, 64)
        head += socket.inet_pton(socket.AF_INET6, ip)
        head += socket.inet_pton(socket.AF_INET6, "2001:db8:ff::1")
        return GATEWAY_MAC + mac + struct.pack("!H", 0x86DD) + head
    ends = socket.inet_aton(ip) + socket.inet_aton("192.0.2.1")
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20, 1, 0, 64, 59, 0)
    head = head[:10] + struct.pack("!H", checksum(head + ends)) + ends
    return GATEWAY_MAC + mac + struct.pack("!H", 0x0800) + head


GATEWAY_MAC = octets("00:00:5e:00:01:01")
KINDS = {
    "arp": request,
    "solicit": solicit,
    "rarp": rarp,
    "garp-request": garp_request,
    "garp-reply": garp_reply,
    "advertise": advertise,
    "data": data,
}

with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
    sock.bind((sys.argv[1], 0))
    frame = KINDS[sys.argv[3]](octets(sys.argv[2]), sys.argv[4], sys.argv[5])
    sock.send(frame.ljust(60, b"\0"))
