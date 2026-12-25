#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
ExaBGP 6 as EVPN speaker: announce Ethernet A-D, MAC/IP, Ethernet Segment
and IP Prefix routes from a JSON file that ExaBGP's configuration language
cannot express.

ExaBGP 6 encodes and decodes EVPN NLRI, but neither its configuration nor
its API has an EVPN route statement. This launcher runs ExaBGP's own
reactor on a normal configuration file (neighbor, family l2vpn evpn) and
adds the routes of the JSON file, built with ExaBGP's EVPN classes, to the
static routes of every neighbor each time ExaBGP reads its configuration.
So ExaBGP speaks BGP, encodes the routes, and on SIGUSR1 (its configuration
reload) sends exactly the routes that changed and withdraws the ones gone,
on the same session.

Usage, with ExaBGP 6 installed (Python 3.12):

    exabgp6_evpn.py exabgp.conf routes.json

routes.json is a list of objects, MAC/IP Advertisement routes (type 2)

    {"rd": "10.20.1.9:100", "mac": "02:aa:00:00:00:01",
     "ip": "10.0.100.99" (optional), "vni": 100, "rt": "65000:100",
     "static": true, "seq": 0, "default_gateway": false,
     "rmac": (optional), "esi": "03:44:38:39:ff:ff:01:00:00:01" (optional),
     "arp_nd": [flags octets] (optional), "rmacs": [MACs] (optional),
     "mm": [[seq, sticky], ...] (optional), "nexthop": "10.20.1.9"}

A route of any type can carry octets no encoder would produce, as hex
strings (ExaBGP's own generic classes, which pack what they are given):

    "nlri": the whole EVPN NLRI, route type and length octet included,
            in place of the one built from the other fields
    "ecom": the value of the Extended Communities attribute, of any
            length, in place of the communities built from the other
            fields

Whole BGP messages go out as they are, for an UPDATE no route statement
gives (several fields of one UPDATE, a ROUTE-REFRESH subtype): the file
<routes.json>.raw holds one message a line as hex, header included. The
launcher sends them on each established session and renames the file to
<routes.json>.raw.sent. ExaBGP's RIB does not know these routes.

Ethernet A-D routes (type 1, RFC 7432 7.1), per EVI with "etag": 0 and
the VNI, per ES with "etag": 4294967295 and "vni": 0

    {"type": 1, "rd": "10.20.1.9:100", "esi": "03:44:38:39:ff:ff:01:00:00:01",
     "etag": 0, "vni": 100, "rt": "65000:100", "nexthop": "10.20.1.9"}

Ethernet Segment routes (type 4, RFC 7432 7.4)

    {"type": 4, "rd": "10.20.1.9:5", "esi": "03:44:38:39:ff:ff:01:00:00:01",
     "ip": "10.20.1.9", "es_import": "44:38:39:ff:ff:01",
     "df": [[alg, preference], ...] (optional), "nexthop": "10.20.1.9"}

or IP Prefix routes (type 5, RFC 9136)

    {"type": 5, "rd": "10.20.1.9:4000", "prefix": "192.0.2.0/24",
     "vni": 4000, "rt": "65000:4000", "rmac": "02:aa:00:00:00:44",
     "nexthop": "10.20.1.9"}
"""

import ipaddress
import json
import os
import struct
import sys

from exabgp.bgp.message import Action
from exabgp.bgp.message.update.attribute.aspath import ASPath
from exabgp.bgp.message.update.attribute.collection import AttributeCollection
from exabgp.bgp.message.update.attribute.community.extended.community import (
    ExtendedCommunity,
)
from exabgp.bgp.message.update.attribute.community.extended.communities import (
    ExtendedCommunities,
)
from exabgp.bgp.message.update.attribute.community.extended.encapsulation import (
    Encapsulation,
)
from exabgp.bgp.message.update.attribute.community.extended.mac_mobility import (
    MacMobility,
)
from exabgp.bgp.message.update.attribute.community.extended.rt import (
    RouteTargetASN2Number,
)
from exabgp.bgp.message.update.attribute.generic import GenericAttribute
from exabgp.bgp.message.update.attribute.localpref import LocalPreference
from exabgp.bgp.message.update.attribute.origin import Origin
from exabgp.bgp.message.update.nlri.evpn.ethernetad import EthernetAD
from exabgp.bgp.message.update.nlri.evpn.mac import MAC
from exabgp.bgp.message.update.nlri.evpn.nlri import GenericEVPN
from exabgp.bgp.message.update.nlri.evpn.prefix import Prefix
from exabgp.bgp.message.update.nlri.evpn.segment import EthernetSegment
from exabgp.bgp.message.update.nlri.qualifier.esi import ESI
from exabgp.bgp.message.update.nlri.qualifier.etag import EthernetTag
from exabgp.bgp.message.update.nlri.qualifier.labels import Labels
from exabgp.bgp.message.update.nlri.qualifier.mac import MAC as MACQUAL
from exabgp.bgp.message.update.nlri.qualifier.rd import RouteDistinguisher
from exabgp.configuration.grammar import install as install_module
from exabgp.protocol.ip import IP
from exabgp.rib.route import Route

import exabgp6_reader

ROUTES = None
# the file of whole messages to send, see the usage
RAW = None

# VXLAN (RFC 9012 tunnel type 8)
VXLAN = 8

# Extended Communities (RFC 4360): attribute type 16, optional transitive
EXTENDED_COMMUNITIES = 16
OPTIONAL_TRANSITIVE = 0xC0


def vni_label(vni):
    "RFC 8365: the 24-bit label field carries the VNI itself."
    return Labels(struct.pack("!I", vni)[1:])


def raw_community(type_, subtype, value):
    "An extended community ExaBGP has no class for, from its 8 octets."
    return ExtendedCommunity.from_packet(struct.pack("!BB", type_, subtype) + value)


def mac_octets(mac):
    return bytes(int(b, 16) for b in mac.split(":"))


def communities(r):
    """RT (RFC 4360, when r has one), encapsulation (RFC 9012), MAC
    Mobility and default gateway (RFC 7432 sections 7.7 and 7.8), Router's
    MAC (RFC 9135), ES-Import Route Target (RFC 7432 7.6, r["es_import"]),
    one MAC Mobility community per [seq, sticky] in r["mm"], one DF
    Election community (RFC 8584 2.2, RFC 9785 3) per [alg, preference] in
    r["df"], one ARP/ND community (RFC 9047 2) per flags octet in
    r["arp_nd"] and one Router's MAC community per MAC in r["rmacs"].
    Those of the lists go last and in the order given: the RFCs name the
    first one on the list or count them, and ExaBGP's own constructor
    sorts."""
    ecs = [Encapsulation.make_encapsulation(VXLAN)]
    if r.get("rt"):
        asn, num = r["rt"].split(":")
        ecs.append(RouteTargetASN2Number.make_route_target(int(asn), int(num)))
    if r.get("es_import"):
        ecs.append(raw_community(0x06, 0x02, mac_octets(r["es_import"])))
    if r.get("static") or r.get("seq"):
        ecs.append(
            MacMobility.make_mac_mobility(r.get("seq", 0), bool(r.get("static")))
        )
    if r.get("default_gateway"):
        ecs.append(raw_community(0x03, 0x0D, b"\x00" * 6))
    if r.get("rmac"):
        mac = bytes(int(b, 16) for b in r["rmac"].split(":"))
        ecs.append(raw_community(0x06, 0x03, mac))
    nds = [
        raw_community(0x06, 0x00, struct.pack("!BBI", 1 if sticky else 0, 0, seq))
        for seq, sticky in r.get("mm", ())
    ]
    nds += [
        raw_community(0x06, 0x06, struct.pack("!BHBH", alg & 0x1F, 0, 0, pref))
        for alg, pref in r.get("df", ())
    ]
    nds += [
        raw_community(0x06, 0x08, bytes([f]) + bytes(5)) for f in r.get("arp_nd", ())
    ]
    nds += [
        raw_community(0x06, 0x03, bytes(int(b, 16) for b in m.split(":")))
        for m in r.get("rmacs", ())
    ]
    packed = b"".join(bytes(c.pack()) for c in sorted(ecs) + nds)
    return ExtendedCommunities(packed)


def esi(r):
    "The route's ESI, 10 octets as aa:bb:..., all zero without one."
    if not r.get("esi"):
        return ESI.make_default()
    return ESI.make_esi(bytes(int(b, 16) for b in r["esi"].split(":")))


def build(r):
    "One ExaBGP Route from a route of the JSON file."
    admin, num = r["rd"].split(":")
    rd = RouteDistinguisher.make_from_elements(admin, int(num))
    if "nlri" in r:
        nlri = GenericEVPN(bytes.fromhex(r["nlri"]))
    elif r.get("type") == 1:
        nlri = EthernetAD.make_ethernetad(
            rd,
            esi(r),
            EthernetTag.make_etag(r["etag"]),
            vni_label(r["vni"]),
            Action.ANNOUNCE,
        )
    elif r.get("type") == 4:
        nlri = EthernetSegment.make_ethernetsegment(
            rd, esi(r), IP.from_string(r["ip"]), Action.ANNOUNCE
        )
    elif r.get("type") == 5:
        net = ipaddress.ip_network(r["prefix"])
        zero = "0.0.0.0" if net.version == 4 else "::"
        nlri = Prefix.make_prefix(
            rd,
            ESI.make_default(),
            EthernetTag.make_etag(0),
            vni_label(r["vni"]),
            IP.from_string(str(net.network_address)),
            net.prefixlen,
            IP.from_string(zero),
            Action.ANNOUNCE,
        )
    else:
        nlri = MAC.make_mac(
            rd,
            esi(r),
            EthernetTag.make_etag(0),
            MACQUAL(r["mac"]),
            48,
            vni_label(r["vni"]),
            IP.from_string(r["ip"]) if r.get("ip") else None,
            Action.ANNOUNCE,
        )
    attributes = AttributeCollection()
    attributes.add(Origin.from_int(0))
    attributes.add(ASPath.make_aspath([]))
    attributes.add(LocalPreference.from_int(100))
    if "ecom" in r:
        attributes.add(
            GenericAttribute(
                bytes.fromhex(r["ecom"]), EXTENDED_COMMUNITIES, OPTIONAL_TRANSITIVE
            )
        )
    else:
        attributes.add(communities(r))
    return Route(nlri, attributes, nexthop=IP.from_string(r["nexthop"]))


def install(neighbor_settings):
    """ExaBGP's install(), with the JSON routes added to every neighbor.
    <routes.json>.loaded then holds the text it read: a reload has taken
    the routes when that file is back with them."""
    with open(ROUTES) as f:
        text = f.read()
    routes = [build(r) for r in json.loads(text)]
    for each in neighbor_settings:
        each.routes = list(each.routes) + routes
    result = ORIGINAL_INSTALL(neighbor_settings)
    with open(ROUTES + ".loaded.new", "w") as f:
        f.write(text)
    os.rename(ROUTES + ".loaded.new", ROUTES + ".loaded")
    return result


class UnbufferedStderr:
    """stderr for ExaBGP's log: each write one os.write(2), no buffer and
    no lock. ExaBGP's signal handlers log before they take the signal. A
    handler that runs while the main loop writes to Python's buffered
    stderr gets "reentrant call", and the signal (a reload, a shutdown)
    is lost."""

    def write(self, text):
        data = text.encode(errors="replace")
        while data:
            data = data[os.write(2, data) :]
        return len(text)

    def flush(self):
        pass

    def fileno(self):
        return 2

    def isatty(self):
        return False


ORIGINAL_INSTALL = install_module.install
ORIGINAL_SEND_REFRESH = None
# all that take_raw() took so far
RAW_MESSAGES = []


def take_raw():
    "The messages of the file RAW, which is renamed: they are sent once."
    taken = RAW + ".sent"
    try:
        os.rename(RAW, taken)
    except FileNotFoundError:
        return []
    with open(taken) as f:
        return [bytes.fromhex(line) for line in f.read().split()]


async def send_refresh_and_raw(peer):
    """ExaBGP's step that sends its queued ROUTE-REFRESH messages, run on
    each turn of an established session's loop, and then the messages of
    the file RAW: the first session whose turn it is takes the file, all that
    are established send what is in it."""
    await ORIGINAL_SEND_REFRESH(peer)
    session, sent = getattr(peer, "raw_sent", (None, 0))
    if session is not peer.proto:
        sent = len(RAW_MESSAGES)
    RAW_MESSAGES.extend(take_raw())
    peer.raw_sent = (peer.proto, len(RAW_MESSAGES))
    for message in RAW_MESSAGES[sent:]:
        await peer.proto.send(message)


def main():
    global ROUTES, RAW, ORIGINAL_SEND_REFRESH
    if len(sys.argv) != 3:
        sys.exit("usage: exabgp6_evpn.py <exabgp.conf> <routes.json>")
    conf, ROUTES = sys.argv[1], sys.argv[2]
    RAW = ROUTES + ".raw"
    sys.stderr = UnbufferedStderr()
    install_module.install = install
    # reads that a cancellation cannot take bytes from
    exabgp6_reader.install()
    # no command line socket: its helper process would run this launcher
    os.environ.setdefault("exabgp_api_cli", "false")

    from exabgp.application.main import main as exabgp_main
    from exabgp.reactor.peer.peer import Peer

    ORIGINAL_SEND_REFRESH = Peer._send_refresh_messages
    Peer._send_refresh_messages = send_refresh_and_raw

    sys.argv = ["exabgp", "server", conf]
    sys.exit(exabgp_main())


if __name__ == "__main__":
    main()
