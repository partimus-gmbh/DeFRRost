#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BGP speaker of the family L2VPN EVPN only, which sends hand-made EVPN
UPDATEs that bgpd's own speaker never builds: a route that is malformed in
the sense of bgp_nlri_parse_evpn() (bgpd/bgp_evpn.c) beside a well-formed
one in the same UPDATE.

Run as a script in the namespace of a host next to the router:

    python3 bgp_evpn_inject.py LOCAL_IP PEER_IP AS

It opens the session (iBGP, AS for both ends) and keeps it up with
KEEPALIVEs until it is terminated or the router closes it. Round N (a
number from 1 to 6553) uses the RDs LOCAL_IP:10N+x and comes in two lines
on its standard input, so that the caller can see the router hold the
routes of the first before it sends the second:

- "install N": one UPDATE with the well-formed routes PRIOR (RT-3, RD
  10N+1), MATCH (RT-2 of the MAC MATCH_MAC without an IP address, RD
  10N+2) and KEEP (RT-2 of the MAC KEEP_MAC without an IP address, RD
  10N+2), which the router accepts.
- "round N": two UPDATEs.
  1. PRIOR again, the well-formed route NEW (RT-3, RD 10N+3), MATCH's key
     in a malformed RT-2 (its whole key, the label cut to one octet) and
     an RT-2 malformed before its key ends (MAC Address Length 47, RD
     10N+4), in one UPDATE,
  2. the well-formed route SENTINEL (RT-3, RD 10N+9) alone: when the
     router holds it, it has processed the UPDATE before.

So the routes of a round the router holds tell its handling apart: PRIOR,
NEW and SENTINEL without MATCH where only the malformed routes are left
out and the one with a key withdraws it, SENTINEL alone where the whole
UPDATE is withdrawn, PRIOR, SENTINEL and MATCH where the UPDATE would be
ignored. KEEP stays in each of them: a malformed route with a key
withdraws that key only.
A line "es ESI ORIGINATOR" (the ESI as 20 hex digits) sends an Ethernet
Segment route (RT-4) of that ESI and originating router, RD LOCAL_IP:9999,
with LOCAL_IP as its next hop and the ES-Import Route Target of the ESI's
octets 2 to 7, "esdel ESI ORIGINATOR" withdraws it. A NOTIFICATION of the router is logged as "received
NOTIFICATION" with its code and subcode in hex. The progress goes to
stderr.
"""

import socket
import struct
import sys
import threading
import time

MARKER = b"\xff" * 16
HEADER_LEN = 19
OPEN, UPDATE, NOTIFICATION, KEEPALIVE = 1, 2, 3, 4
AFI_L2VPN, SAFI_EVPN = 25, 70
HOLD = 30
MATCH_MAC = "00:00:5e:00:53:98"
# KEEP's MAC, under MATCH's RD
KEEP_MAC = "00:00:5e:00:53:97"
# the VNI of MATCH's label (the raw VNI in the 24-bit field)
MATCH_VNI = 100


def log(fmt, *args):
    sys.stderr.write("%s evpn-inject: %s\n" % (time.strftime("%H:%M:%S"), fmt % args))
    sys.stderr.flush()


def message(kind, body):
    return MARKER + struct.pack("!HB", HEADER_LEN + len(body), kind) + body


def capability(code, value):
    return struct.pack("!BB", code, len(value)) + value


def open_message(local_ip, local_as):
    caps = capability(1, struct.pack("!HBB", AFI_L2VPN, 0, SAFI_EVPN))
    caps += capability(65, struct.pack("!I", local_as))
    opt = struct.pack("!BB", 2, len(caps)) + caps
    body = struct.pack("!BHH", 4, local_as if local_as < 65536 else 23456, HOLD)
    body += socket.inet_aton(local_ip) + struct.pack("!B", len(opt)) + opt
    return message(OPEN, body)


def rd_type1(ip, number):
    "A type 1 RD, IP:number."
    return struct.pack("!H", 1) + socket.inet_aton(ip) + struct.pack("!H", number)


def route(rtype, value):
    return struct.pack("!BB", rtype, len(value)) + value


def imet(ip, number):
    "RT-3 of 17 octets: RD, Ethernet Tag 0, IP Address Length 32, the address."
    return route(
        3, rd_type1(ip, number) + struct.pack("!IB", 0, 32) + socket.inet_aton(ip)
    )


def mac_ip_bad_mac_length(ip, number):
    """RT-2 of 33 octets (a length the type has) whose MAC Address Length is
    47: malformed (bgp_nlri_parse_evpn(), type 2)."""
    value = rd_type1(ip, number) + b"\x00" * 10 + struct.pack("!I", 0)
    value += struct.pack("!B", 47) + bytes.fromhex("00005e005399")
    value += struct.pack("!B", 0) + b"\x00\x00\x01"
    return route(2, value)


def mac_only(ip, number, label_octets=3, mac=MATCH_MAC):
    """RT-2 of mac without an IP address: the key of 30 octets (RD, ESI 0,
    Ethernet Tag 0, MAC Address Length 48, the MAC, IP Address Length 0)
    and the first label_octets of the label MATCH_VNI. With 3 it is
    well-formed (33 octets), with fewer the route is malformed with its
    whole key (bgp_evpn_nlri_keyed_malformed())."""
    value = rd_type1(ip, number) + b"\x00" * 10 + struct.pack("!I", 0)
    value += struct.pack("!B", 48) + bytes.fromhex(mac.replace(":", ""))
    value += struct.pack("!B", 0)
    value += struct.pack("!I", MATCH_VNI)[1:][:label_octets]
    return route(2, value)


def es_route(ip, esi, originator):
    "RT-4 of 23 octets: RD ip:9999, the ESI, IP Address Length 32, originator."
    value = rd_type1(ip, 9999) + bytes.fromhex(esi)
    value += struct.pack("!B", 32) + socket.inet_aton(originator)
    return route(4, value)


def es_import_rt(esi):
    "The ES-Import Route Target of an ESI: its octets 2 to 7."
    return struct.pack("!BB", 0x06, 0x02) + bytes.fromhex(esi)[1:7]


def attribute(flags, code, value):
    if len(value) > 255:
        return struct.pack("!BBH", flags | 0x10, code, len(value)) + value
    return struct.pack("!BBB", flags, code, len(value)) + value


def update_message(next_hop, routes, ext_communities=b""):
    attrs = attribute(0x40, 1, b"\x00")  # ORIGIN IGP
    attrs += attribute(0x40, 2, b"")  # AS_PATH empty (iBGP)
    attrs += attribute(0x40, 5, struct.pack("!I", 100))  # LOCAL_PREF
    if ext_communities:
        attrs += attribute(0xC0, 16, ext_communities)  # EXTENDED_COMMUNITIES
    reach = struct.pack("!HBB", AFI_L2VPN, SAFI_EVPN, 4) + socket.inet_aton(next_hop)
    reach += b"\x00" + b"".join(routes)
    attrs += attribute(0x80, 14, reach)
    return message(UPDATE, struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs)


def recv_exactly(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError("the router closed the connection")
        data += chunk
    return data


def recv_message(sock):
    header = recv_exactly(sock, HEADER_LEN)
    length, kind = struct.unpack("!HB", header[16:HEADER_LEN])
    return kind, recv_exactly(sock, length - HEADER_LEN)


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


def establish_with_retry(local_ip, peer_ip, local_as, deadline):
    "bgpd refuses connections until its neighbor exists: try again until deadline."
    while True:
        try:
            return establish(local_ip, peer_ip, local_as)
        except (OSError, EOFError, RuntimeError) as err:
            if time.time() >= deadline:
                raise
            log("handshake failed (%s), again", err)
            time.sleep(1)


def keepalives(sock, lock):
    while True:
        time.sleep(HOLD / 3.0)
        try:
            with lock:
                sock.sendall(message(KEEPALIVE, b""))
        except OSError as err:
            log("keepalive failed: %s", err)
            return


def install_updates(local_ip, number):
    "The UPDATE of the step install of round number (see the head of the file)."
    base = 10 * number
    return [
        update_message(
            local_ip,
            [
                imet(local_ip, base + 1),
                mac_only(local_ip, base + 2),
                mac_only(local_ip, base + 2, mac=KEEP_MAC),
            ],
        )
    ]


def round_updates(local_ip, number):
    "The two UPDATEs of the step round of round number (see the head of the file)."
    base = 10 * number
    return [
        update_message(
            local_ip,
            [
                imet(local_ip, base + 1),
                imet(local_ip, base + 3),
                mac_only(local_ip, base + 2, label_octets=1),
                mac_ip_bad_mac_length(local_ip, base + 4),
            ],
        ),
        update_message(local_ip, [imet(local_ip, base + 9)]),
    ]


def withdraw_message(routes):
    "An UPDATE that withdraws routes (MP_UNREACH_NLRI)."
    unreach = struct.pack("!HB", AFI_L2VPN, SAFI_EVPN) + b"".join(routes)
    attrs = attribute(0x80, 15, unreach)
    return message(UPDATE, struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs)


def es_updates(local_ip, esi, originator):
    "The UPDATE of the line es (see the head of the file)."
    routes = [es_route(local_ip, esi, originator)]
    return [update_message(local_ip, routes, es_import_rt(esi))]


def es_withdraws(local_ip, esi, originator):
    "The UPDATE of the line esdel (see the head of the file)."
    return [withdraw_message([es_route(local_ip, esi, originator)])]


STEPS = {"install": install_updates, "round": round_updates}
ES_STEPS = {"es": es_updates, "esdel": es_withdraws}


def rounds(sock, lock, local_ip):
    "A step of a round per line of the standard input, until it ends."
    for line in sys.stdin:
        step, *args = line.split()
        if step in ES_STEPS:
            updates = ES_STEPS[step](local_ip, *args)
        else:
            updates = STEPS[step](local_ip, int(args[0]))
        try:
            with lock:
                for update in updates:
                    sock.sendall(update)
        except OSError as err:
            log("%s %s failed: %s", step, " ".join(args), err)
            return
        log("sent %s %s", step, " ".join(args))


def main():
    local_ip, peer_ip, local_as = sys.argv[1], sys.argv[2], int(sys.argv[3])
    sock = establish_with_retry(local_ip, peer_ip, local_as, time.time() + 120)
    lock = threading.Lock()
    threading.Thread(target=keepalives, args=(sock, lock), daemon=True).start()
    threading.Thread(target=rounds, args=(sock, lock, local_ip), daemon=True).start()
    while True:
        try:
            kind, body = recv_message(sock)
        except (OSError, EOFError) as err:
            log("session ends: %s", err)
            return
        if kind == NOTIFICATION:
            log("received NOTIFICATION %s", body[:2].hex())
            return


if __name__ == "__main__":
    main()
