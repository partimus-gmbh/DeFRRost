#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BGP speaker that sends the UPDATEs a test makes, byte for byte.

A test makes the messages with the functions of this module and sends them
through a Feed:

    feed = Feed(node, "192.0.2.2", "192.0.2.1", 65002)
    feed.send(announce("10.1.0.0/24", "192.0.2.2", as_path=[65002]))
    feed.send(withdraw("10.1.0.0/24"))
    feed.stop()

The module run as a script is the speaker: it opens the session, answers
nothing but keepalives and sends every line of a pipe, a message in
hexadecimal. It speaks IPv4 and IPv6 unicast, multicast, labeled unicast, VPN
and flowspec, and EVPN. The session ends with it.

With restart, a restart time and a long-lived stale time in seconds, it
announces graceful restart and the long-lived one for all of these families,
and the forwarding state as kept: stop() then leaves its routes to the router.
"""

import ipaddress
import os
import socket
import struct
import sys
import threading
import time

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import bgp_evpn_inject as wire

UNICAST = 1
MULTICAST = 2
LABELED = 4
VPN = 128
FLOWSPEC = 133
AFI_IP = 1
AFI_IP6 = 2
FAMILIES = [
    (afi, safi)
    for afi in (AFI_IP, AFI_IP6)
    for safi in (UNICAST, MULTICAST, LABELED, VPN, FLOWSPEC)
]
FAMILIES.append((wire.AFI_L2VPN, wire.SAFI_EVPN))
ACCEPT_OWN = (0xFFFF, 0x0001)


def afi_of(prefix):
    "The address family of a prefix."
    return AFI_IP6 if ":" in prefix else AFI_IP


def rd_as2(administrator, number):
    "A route distinguisher of type 0."
    return struct.pack("!HHI", 0, administrator, number)


def route_target(administrator, number):
    "A route target with an AS number of two octets."
    return struct.pack("!BBHI", 0, 2, administrator, number)


def _label(label):
    "One label with the bottom of the stack set."
    return struct.pack("!I", label << 4 | 1)[1:]


def _nlri(prefix, front=b""):
    "A prefix as NLRI, with front (a label, a label and a RD) before it."
    network = ipaddress.ip_network(prefix)
    octets = network.network_address.packed[: (network.prefixlen + 7) // 8]
    return struct.pack("!B", network.prefixlen + 8 * len(front)) + front + octets


def nlri(prefix, label=None, rd=None):
    "The SAFI and the NLRI of prefix: with a RD VPN, with a label labeled."
    if rd is not None:
        return VPN, _nlri(prefix, _label(label) + rd)
    if label is not None:
        return LABELED, _nlri(prefix, _label(label))
    return UNICAST, _nlri(prefix)


def flow_to(prefix):
    "The NLRI of the flowspec rule for the packets to prefix (RFC 8955, 8956)."
    network = ipaddress.ip_network(prefix)
    octets = network.network_address.packed[: (network.prefixlen + 7) // 8]
    offset = b"\x00" if network.version == 6 else b""
    rule = struct.pack("!BB", 1, network.prefixlen) + offset + octets
    return struct.pack("!B", len(rule)) + rule


def traffic_rate(rate):
    "The flowspec action that limits the packets to rate octets a second."
    return struct.pack("!BBHf", 0x80, 0x06, 0, rate)


def ip_prefix(prefix, label, rd):
    "The NLRI of an EVPN IP prefix route without a gateway."
    network = ipaddress.ip_network(prefix)
    value = rd + b"\x00" * 10 + struct.pack("!I", 0)
    value += struct.pack("!B", network.prefixlen) + network.network_address.packed
    value += b"\x00" * len(network.network_address.packed)
    return wire.route(5, value + _label(label))


def attributes(
    as_path=(), local_pref=None, med=None, communities=(), originator=None, targets=()
):
    "The attributes of a route apart from its next hop and NLRI."
    out = wire.attribute(0x40, 1, b"\x00")
    segment = b"".join(struct.pack("!I", number) for number in as_path)
    if as_path:
        segment = struct.pack("!BB", 2, len(as_path)) + segment
    out += wire.attribute(0x40, 2, segment)
    if med is not None:
        out += wire.attribute(0x80, 4, struct.pack("!I", med))
    if local_pref is not None:
        out += wire.attribute(0x40, 5, struct.pack("!I", local_pref))
    if communities:
        value = b"".join(struct.pack("!HH", *pair) for pair in communities)
        out += wire.attribute(0xC0, 8, value)
    if originator:
        out += wire.attribute(0x80, 9, socket.inet_aton(originator))
        # the cluster of the route reflector, which is not the originator
        out += wire.attribute(0x80, 10, socket.inet_aton("0.0.0.1"))
    if targets:
        out += wire.attribute(0xC0, 16, b"".join(targets))
    return out


def _update(attrs):
    "The UPDATE with these attributes and no IPv4 NLRI of its own."
    return wire.message(wire.UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs)


def _reach(afi, safi, next_hop, routes, **attrs):
    "The UPDATE that announces routes, a list of NLRI."
    # a flowspec rule has no next hop
    address = ipaddress.ip_address(next_hop).packed if next_hop else b""
    if safi == VPN:
        address = b"\x00" * 8 + address
    value = struct.pack("!HBB", afi, safi, len(address)) + address + b"\x00"
    value += b"".join(routes)
    return _update(attributes(**attrs) + wire.attribute(0x80, 14, value))


def _unreach(afi, safi, routes):
    "The UPDATE that withdraws routes, a list of NLRI."
    value = struct.pack("!HB", afi, safi) + b"".join(routes)
    return _update(wire.attribute(0x80, 15, value))


def announce(prefixes, next_hop, label=None, rd=None, **attrs):
    "The UPDATE that announces a prefix, or a list of one family."
    prefixes = [prefixes] if isinstance(prefixes, str) else prefixes
    routes = [nlri(prefix, label, rd) for prefix in prefixes]
    return _reach(
        afi_of(prefixes[0]), routes[0][0], next_hop, [r[1] for r in routes], **attrs
    )


def withdraw(prefix, label=None, rd=None):
    "The UPDATE that withdraws a prefix."
    safi, route = nlri(prefix, label, rd)
    return _unreach(afi_of(prefix), safi, [route])


def announce_multicast(prefix, next_hop, **attrs):
    "The UPDATE that announces a prefix of the multicast SAFI."
    return _reach(afi_of(prefix), MULTICAST, next_hop, [_nlri(prefix)], **attrs)


def withdraw_multicast(prefix):
    "The UPDATE that withdraws a prefix of the multicast SAFI."
    return _unreach(afi_of(prefix), MULTICAST, [_nlri(prefix)])


def announce_flow(prefix, rate, **attrs):
    "The UPDATE that announces the rule: the packets to prefix at most at rate."
    targets = (traffic_rate(rate),)
    return _reach(
        afi_of(prefix), FLOWSPEC, None, [flow_to(prefix)], targets=targets, **attrs
    )


def withdraw_flow(prefix):
    "The UPDATE that withdraws the rule for the packets to prefix."
    return _unreach(afi_of(prefix), FLOWSPEC, [flow_to(prefix)])


def announce_evpn(route, next_hop, **attrs):
    "The UPDATE that announces an EVPN route, its NLRI."
    return _reach(wire.AFI_L2VPN, wire.SAFI_EVPN, next_hop, [route], **attrs)


def withdraw_evpn(route):
    "The UPDATE that withdraws an EVPN route."
    return _unreach(wire.AFI_L2VPN, wire.SAFI_EVPN, [route])


def announce_ip_prefix(prefix, next_hop, label, rd, **attrs):
    "The UPDATE that announces an EVPN IP prefix route."
    route = ip_prefix(prefix, label, rd)
    return _reach(wire.AFI_L2VPN, wire.SAFI_EVPN, next_hop, [route], **attrs)


def withdraw_ip_prefix(prefix, label, rd):
    "The UPDATE that withdraws an EVPN IP prefix route."
    return _unreach(wire.AFI_L2VPN, wire.SAFI_EVPN, [ip_prefix(prefix, label, rd)])


class Feed:
    "The speaker of a node, from local to the router's address peer."

    def __init__(self, node, local, peer, asn, restart=()):
        # in the directory of the test: other tests run at the same time
        self.pipe = os.path.join(node.tgen.logdir, node.name, "feed-" + local)
        node.cmd_raises("rm -f %s && mkfifo %s" % (self.pipe, self.pipe))
        self.node = node
        self.process = node.popen(
            ["python3", os.path.realpath(__file__), local, peer, str(asn), self.pipe]
            + [str(seconds) for seconds in restart]
        )

    def send(self, *messages):
        "Send messages in this order."
        for message in messages:
            # nothing reads the pipe before the session is up
            self.node.cmd_raises(
                "timeout 90 sh -c 'echo %s > %s'" % (message.hex(), self.pipe)
            )

    def stop(self):
        "End the session."
        self.process.kill()
        self.process.wait()


def restart_capabilities(restart_time, stale_time):
    "Graceful restart and the long-lived one, the forwarding state is kept."
    kept = [struct.pack("!HBB", afi, safi, 0x80) for afi, safi in FAMILIES]
    stale = struct.pack("!I", stale_time)[1:]
    return wire.capability(
        64, struct.pack("!H", restart_time) + b"".join(kept)
    ) + wire.capability(71, b"".join(family + stale for family in kept))


def open_message(local, asn, restart=()):
    "The OPEN with every family and AS numbers of four octets."
    caps = b"".join(
        wire.capability(1, struct.pack("!HBB", afi, 0, safi)) for afi, safi in FAMILIES
    )
    caps += wire.capability(65, struct.pack("!I", asn))
    if restart:
        caps += restart_capabilities(*restart)
    options = struct.pack("!BB", 2, len(caps)) + caps
    body = struct.pack("!BHH", 4, asn if asn < 65536 else 23456, wire.HOLD)
    body += socket.inet_aton(local) + struct.pack("!B", len(options)) + options
    return wire.message(wire.OPEN, body)


def _drain(sock):
    "Read what the router sends. Its end is ours."
    try:
        while True:
            kind, body = wire.recv_message(sock)
            if kind == wire.NOTIFICATION:
                wire.log("NOTIFICATION %s", body.hex())
    except (OSError, EOFError) as err:
        wire.log("the session ended: %s", err)
        os._exit(1)


def _keepalives(sock, lock):
    "A keepalive every second: the hold time is the router's to choose."
    while True:
        time.sleep(1)
        with lock:
            sock.sendall(wire.message(wire.KEEPALIVE, b""))


def main():
    "The speaker."
    local, peer, asn, pipe = sys.argv[1:5]
    restart = [int(seconds) for seconds in sys.argv[5:]]
    # the handshake of the module it takes the rest from, with this OPEN
    wire.open_message = lambda *who: open_message(*who, restart)
    sock = wire.establish_with_retry(local, peer, int(asn), float("inf"))
    sock.settimeout(None)
    lock = threading.Lock()
    threading.Thread(target=_keepalives, args=(sock, lock), daemon=True).start()
    threading.Thread(target=_drain, args=(sock,), daemon=True).start()
    # open for writing too: the pipe has no end when a writer closes it
    with open(os.open(pipe, os.O_RDWR), encoding="ascii") as lines:
        for line in lines:
            with lock:
                sock.sendall(bytes.fromhex(line.strip()))


if __name__ == "__main__":
    main()
