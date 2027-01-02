#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Octets, cases and checks of the test_irb_receive_malformed*.py modules.

Layout and injector as in irb_receive_common.py: ExaBGP 6 at 10.20.1.9 in
the spine's namespace, an iBGP neighbor of leaf2 only. It sends octets no
encoder produces: lib/exabgp6_evpn.py takes the whole NLRI ("nlri") as a
hex string and hands it to ExaBGP's generic class.

A malformed EVPN route is one whose route type and length octets are
intact and whose content is wrong. What leaf2 does with it is the setting
all-instances/evpn-malformed-route-handling of frr-bgp, one value of the
bgpd process (classic: `bgp evpn malformed-route-handling`, outside
`router bgp`):

- withdraw-single-nlri, the default: the route is not used, a route with its key
  is withdrawn if the key can be read, the other routes of the UPDATE are
  processed and the session stays.
- withdraw-update, RFC 7606 section 2: "the UPDATE message containing the
  path attribute in question MUST be treated as though all contained
  routes had been withdrawn just as if they had been listed in the
  WITHDRAWN ROUTES field (or in the MP_UNREACH_NLRI attribute if
  appropriate)".
- disable-safi, RFC 4760 section 7: "the speaker MUST delete all the BGP
  routes received from that neighbor whose AFI/SAFI is the same as the
  one carried in the incorrect MP_REACH_NLRI or MP_UNREACH_NLRI
  attribute. For the duration of the BGP session over which the UPDATE
  message was received, the speaker then SHOULD ignore all the subsequent
  routes with that AFI/SAFI received over that session."
- reset-session, RFC 7606 section 2: "a NOTIFICATION is sent and the
  session terminated."

Every case starts from routes leaf2 accepted and installed on a new
session of the injector, and changes the injector's routes on that
session. A session that stays is that one: its counters of established
and dropped connections do not move.
"""

import ipaddress
import os
import struct
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import bgp_merge, classic_bgpd, config, edit_ok, expect, zebra_mac
from irb_receive_common import (
    INJ_HOLD,
    INJ_IP,
    check_injected,
    check_remote_mac,
    inject,
    injector_peer,
    reload_injector,
    route,
)

VNI = 100

# a route no case changes: it must stay through every case
CONTROL = "02:aa:00:00:03:01"
# the route a case sends along with the malformed one
MAC_A = "02:aa:00:00:03:02"
# the MAC inside the malformed NLRI and of its well-formed twin
MAC_B = "02:aa:00:00:03:03"
# a second well-formed route in an UPDATE of three
MAC_C = "02:aa:00:00:03:04"

VALUES = ["withdraw-single-nlri", "withdraw-update", "disable-safi", "reset-session"]

SETTING = "bgp evpn malformed-route-handling"
# the setting in a model bgpd: a leaf of all instances of the process
BGP_TOP = "/frr-bgp:bgp"
HANDLING = BGP_TOP + "/all-instances/evpn-malformed-route-handling"


#
# octets
#


def mac_octets(mac):
    return bytes(int(b, 16) for b in mac.split(":"))


def rd_octets():
    "RD of type 1: the injector's address and the VNI."
    rd = struct.pack("!H", 1) + ipaddress.ip_address(INJ_IP).packed
    return rd + struct.pack("!H", VNI)


def label_octets(vni=VNI):
    "RFC 8365 5.1.3: the 24-bit label field carries the VNI itself."
    return struct.pack("!I", vni)[1:]


def nlri(route_type, body):
    "RFC 7432 7: Route Type (1 octet), Length (1 octet), the route."
    return (bytes([route_type, len(body)]) + body).hex()


ESI = bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9])


def type1_nlri(tail=b"", size=None):
    """An Ethernet Auto-discovery NLRI as hex, RFC 7432 7.1: RD (8), ESI
    (10), Ethernet Tag ID (4), MPLS Label (3). tail goes behind it, size
    cuts the route to its first size octets."""
    return nlri(1, (rd_octets() + ESI + bytes(4) + label_octets() + tail)[:size])


def type2_nlri(
    mac, ip=None, mac_len=48, ip_len=None, tail=b"", route_type=2, size=None
):
    """A MAC/IP Advertisement NLRI as hex, RFC 7432 7.2: RD (8), ESI (10),
    Ethernet Tag ID (4), MAC Address Length (1), MAC Address (6), IP
    Address Length (1), IP Address (0, 4 or 16), MPLS Label1 (3).
    mac_len and ip_len replace the two length octets ("Both the IP and
    MAC address lengths are in bits"), tail goes behind the label, size
    cuts the route to its first size octets."""
    addr = ipaddress.ip_address(ip).packed if ip else b""
    if ip_len is None:
        ip_len = len(addr) * 8
    body = rd_octets() + bytes(10) + bytes(4)
    body += bytes([mac_len]) + mac_octets(mac)
    body += bytes([ip_len]) + addr
    body += label_octets() + tail
    return nlri(route_type, body[:size])


def type3_nlri(ip_len=32, tail=b""):
    """An Inclusive Multicast Ethernet Tag NLRI as hex, RFC 7432 7.3: RD
    (8), Ethernet Tag ID (4), IP Address Length (1), Originating Router's
    IP Address (4). tail goes behind it."""
    body = rd_octets() + bytes(4) + bytes([ip_len])
    return nlri(3, body + ipaddress.ip_address(INJ_IP).packed + tail)


def type4_nlri(ip_len=32, tail=b""):
    """An Ethernet Segment NLRI as hex, RFC 7432 7.4: RD (8), ESI (10), IP
    Address Length (1), Originating Router's IP Address (4). tail goes
    behind it."""
    body = rd_octets() + ESI + bytes([ip_len])
    return nlri(4, body + ipaddress.ip_address(INJ_IP).packed + tail)


def type5_nlri(prefix_len=24, esi=bytes(10), gateway="0.0.0.0", vni=VNI):
    """An IP Prefix NLRI as hex, RFC 9136 3.1: RD (8), ESI (10), Ethernet
    Tag ID (4), IP Prefix Length (1), IP Prefix (4), GW IP Address (4),
    MPLS Label (3)."""
    body = rd_octets() + esi + bytes(4) + bytes([prefix_len])
    body += ipaddress.ip_address("192.0.2.0").packed
    body += ipaddress.ip_address(gateway).packed
    return nlri(5, body + label_octets(vni))


def plain(mac, seq=0, ip=None):
    "A dynamic MAC/IP route built by ExaBGP's own classes."
    return route(mac, ip, vni=VNI, static=False, seq=seq)


def raw(octets, seq=0, **fields):
    """A route whose NLRI field is octets (hex), with the attributes of
    plain() and the fields given (lib/exabgp6_evpn.py)."""
    r = plain(MAC_B, seq)
    r["nlri"] = octets
    r.update(fields)
    return r


class Case:
    """A malformed route and its well-formed twin, both as routes of the
    injector. keyed: the route's key can be read, so withdraw-single-nlri
    and withdraw-update withdraw the route held with that key (the twin).
    retained: the key cannot be read, and the case shows that the twin,
    held before, stays. unreach: the route is malformed in an
    MP_UNREACH_NLRI too, where only its NLRI counts."""

    def __init__(self, name, bad, twin, keyed=False, unreach=None, retained=False):
        self.name = name
        self.bad = bad
        self.twin = twin
        self.keyed = keyed
        self.retained = retained
        self.unreach = not keyed if unreach is None else unreach


def _cases():
    twin2 = raw(type2_nlri(MAC_B))
    twin5 = raw(type5_nlri())
    # a complete route with one octet behind it: every field of its key
    # is where the RFC puts it
    long = {"keyed": True, "unreach": True}
    twin1 = raw(type1_nlri())
    return [
        # RFC 7432 7.1: the route has 25 octets
        Case("type-1 one octet long", raw(type1_nlri(b"\x00")), twin1, **long),
        # the key of a type-1 route is its first 22 octets, RD, ESI and
        # Ethernet Tag ID: the label behind them is no part of it
        Case("type-1 without label", raw(type1_nlri(size=22)), twin1, **long),
        Case("type-1 label one octet short", raw(type1_nlri(size=24)), twin1, **long),
        Case(
            "type-1 key one octet short",
            raw(type1_nlri(size=21)),
            twin1,
            retained=True,
        ),
        # RFC 9135 9.1.1
        Case("type-2 MAC length 0", raw(type2_nlri(MAC_B, mac_len=0)), twin2),
        # RFC 7432 7.2: a MAC address of 6 octets, an IP address of 0, 4
        # or 16
        Case("type-2 MAC length 40", raw(type2_nlri(MAC_B, mac_len=40)), twin2),
        Case(
            "type-2 IP length 24",
            raw(type2_nlri(MAC_B, ip="10.0.100.122", ip_len=24)),
            twin2,
        ),
        # 33 octets, a length of a MAC-only route: the key of a route with
        # an IPv4 address ends one octet behind them
        Case(
            "type-2 IP length 32 without address",
            raw(type2_nlri(MAC_B, ip_len=32)),
            twin2,
            retained=True,
        ),
        # the key of a type-2 route ends with its IP address, 30 octets
        # for a MAC-only route: the labels behind it are no part of it
        Case("type-2 without label", raw(type2_nlri(MAC_B, size=30)), twin2, **long),
        Case(
            "type-2 label one octet short",
            raw(type2_nlri(MAC_B, size=32)),
            twin2,
            **long
        ),
        Case(
            "type-2 key one octet short",
            raw(type2_nlri(MAC_B, size=29)),
            twin2,
            retained=True,
        ),
        # 37 octets are the length of a route with an IPv4 address: the
        # IP Address Length 0 says MAC-only, whose key is complete
        Case(
            "type-2 MAC-only in 37 octets",
            raw(type2_nlri(MAC_B, ip_len=0, tail=bytes(4))),
            twin2,
            **long
        ),
        Case(
            "type-2 one octet long", raw(type2_nlri(MAC_B, tail=b"\x00")), twin2, **long
        ),
        # RFC 7432 7.3 and 7.4: an address of 4 or 16 octets
        Case("type-3 IP length 24", raw(type3_nlri(24)), raw(type3_nlri())),
        Case("type-4 IP length 24", raw(type4_nlri(24)), raw(type4_nlri())),
        Case(
            "type-3 one octet long",
            raw(type3_nlri(tail=b"\x00")),
            raw(type3_nlri()),
            **long
        ),
        Case(
            "type-4 one octet long",
            raw(type4_nlri(tail=b"\x00")),
            raw(type4_nlri()),
            **long
        ),
        # RFC 9136 3.1: "The IP prefix length can be set to a value
        # between 0 and 32 (bits) for IPv4"
        Case("type-5 prefix length 33", raw(type5_nlri(33)), twin5),
        # RFC 9136 3.2: "A route containing a non-zero GW IP and a
        # non-zero ESI (at the same time) SHOULD be treat as withdraw"
        Case(
            "type-5 ESI and gateway",
            raw(type5_nlri(esi=ESI, gateway="192.0.2.1")),
            twin5,
            keyed=True,
        ),
        # RFC 9136 3.2: "A route where ESI, GW IP, MAC, and Label are all
        # zero at the same time SHOULD be treat as withdraw."
        Case("type-5 all zero", raw(type5_nlri(vni=0)), twin5, keyed=True),
        # RFC 9136 3.2: "Examples of invalid MAC addresses are broadcast
        # or multicast MAC addresses. The route MUST be treat as withdraw
        # in case of an invalid MAC address."
        Case(
            "type-5 multicast router MAC",
            raw(type5_nlri(), rmac="01:00:5e:00:00:01", seq=1),
            twin5,
            keyed=True,
        ),
    ]


#
# whole BGP messages, sent as they are (lib/exabgp6_evpn.py, the .raw file)
#

# RFC 4360 3.1 Route Target 65000:100 and RFC 9012 4.1 encapsulation
# VXLAN (8): the two communities of an accepted route
RT_ENCAP = struct.pack("!BBHI", 0x00, 0x02, 65000, VNI)
RT_ENCAP += struct.pack("!BBIH", 0x03, 0x0C, 0, 8)

UPDATE = 2
ROUTE_REFRESH = 5
# RFC 7313 3: the Message Subtype of a ROUTE-REFRESH
BORR = 1
EORR = 2


def message(kind, body):
    "RFC 4271 4.1: Marker (16), Length (2), Type (1), the message."
    return (b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body).hex()


def attribute(flags, code, value):
    "RFC 4271 4.3: a path attribute with a length of one octet."
    return bytes([flags, code, len(value)]) + value


def prefix_octets(prefix):
    "RFC 4271 4.3: an IPv4 prefix as Length (1) and Prefix."
    net = ipaddress.ip_network(prefix)
    return (
        bytes([net.prefixlen]) + net.network_address.packed[: (net.prefixlen + 7) // 8]
    )


# AFI and SAFI of an MP_REACH_NLRI: L2VPN EVPN, IPv4 with the
# unreachability SAFI of draft-tantsura-idr-unreachability-safi, and IPv4
# labeled-unicast (RFC 8277)
EVPN = (25, 70)
UNREACHABILITY = (1, 81)
LABELED = (1, 4)


def unreachability_nlri(prefix):
    """An NLRI of the unreachability SAFI as hex: NLRI Length (2), the
    prefix as Length (1) and Prefix, and one Reporter TLV: Type 1, Length
    (2), Reporter Identifier (4), Reporter AS Number (4)."""
    reporter = ipaddress.ip_address(INJ_IP).packed + struct.pack("!I", 65000)
    body = prefix_octets(prefix) + struct.pack("!BH", 1, len(reporter)) + reporter
    return (struct.pack("!H", len(body)) + body).hex()


def labeled_nlri(prefix, label=100):
    """A labeled IPv4 prefix as hex, RFC 8277 2.2: Length (1, in bits),
    Label (3, bottom of stack), Prefix."""
    net = ipaddress.ip_network(prefix)
    size = (net.prefixlen + 7) // 8
    body = struct.pack("!I", (label << 4) | 1)[1:] + net.network_address.packed[:size]
    return (bytes([24 + net.prefixlen]) + body).hex()


def update(
    reach=(),
    unreach=(),
    prefixes=(),
    withdrawn=(),
    seq=0,
    family=EVPN,
    mandatory=True,
    extra=b"",
    front=b"",
    next_hop=INJ_IP,
    unreach_family=EVPN,
):
    """One UPDATE: the NLRIs of reach (hex) in an MP_REACH_NLRI of family
    (EVPN, LABELED, or UNREACHABILITY, which has no next hop) with the
    next hop next_hop, the NLRIs of unreach in an MP_UNREACH_NLRI of
    unreach_family (RFC 4760 3 and 4), the IPv4 prefixes of prefixes as
    NLRI and those of withdrawn as Withdrawn Routes (RFC 4271 4.3). The
    attributes are those of an accepted route, with MAC Mobility sequence
    seq. mandatory False leaves out ORIGIN, AS_PATH, NEXT_HOP and
    LOCAL_PREF. front (attribute()) goes in front of the other
    attributes, extra behind them."""
    nexthop = ipaddress.ip_address(INJ_IP).packed
    attrs = front
    if mandatory and (reach or prefixes):
        attrs += attribute(0x40, 1, b"\x00") + attribute(0x40, 2, b"")
        if prefixes:
            attrs += attribute(0x40, 3, nexthop)
        attrs += attribute(0x40, 5, struct.pack("!I", 100))
    if reach:
        hop = b""
        if family != UNREACHABILITY:
            hop = ipaddress.ip_address(next_hop).packed
        value = struct.pack("!HBB", family[0], family[1], len(hop)) + hop + b"\x00"
        attrs += attribute(0x80, 14, value + bytes.fromhex("".join(reach)))
    if unreach:
        value = struct.pack("!HB", *unreach_family)
        value += bytes.fromhex("".join(unreach))
        attrs += attribute(0x80, 15, value)
    if reach:
        ecom = RT_ENCAP
        if seq:
            ecom += struct.pack("!BBBBI", 0x06, 0x00, 0, 0, seq)
        attrs += attribute(0xC0, 16, ecom)
    attrs += extra
    gone = b"".join(prefix_octets(p) for p in withdrawn)
    body = struct.pack("!H", len(gone)) + gone + struct.pack("!H", len(attrs))
    return message(UPDATE, body + attrs + b"".join(prefix_octets(p) for p in prefixes))


def route_refresh(subtype):
    "RFC 7313 3: a ROUTE-REFRESH of L2VPN EVPN with Message Subtype subtype."
    return message(ROUTE_REFRESH, struct.pack("!HBB", 25, subtype, 70))


def send_raw(tgen, messages):
    "The injector sends messages (message()) once, in this order."
    path = os.path.join(tgen.logdir, "inject-routes.json.raw")
    with open(path + ".new", "w") as f:
        f.write("\n".join(messages) + "\n")
    os.rename(path + ".new", path)


def overrun_nlri():
    """A MAC/IP NLRI whose Length octet says 7 octets more than the
    attribute has left."""
    octets = type2_nlri(MAC_B)
    return octets[:2] + "%02x" % (int(octets[2:4], 16) + 7) + octets[4:]


V4_CONF = """neighbor 10.20.1.2 {
	router-id %s;
	local-address %s;
	local-as 65000;
	peer-as 65000;
	hold-time %d;
	capability {
		route-refresh enable;
	}
	family {
		l2vpn evpn;
		ipv4 unicast;
	}
	static {
%s	}
}
"""


def v4_conf(tgen, prefixes):
    "The injector's configuration with IPv4 unicast and routes for prefixes."
    routes = "".join("\t\troute %s next-hop %s;\n" % (p, INJ_IP) for p in prefixes)
    text = V4_CONF % (INJ_IP, INJ_IP, INJ_HOLD, routes)
    with open(os.path.join(tgen.logdir, "exabgp6.conf"), "w") as f:
        f.write(text)
    return text


def check_v4(leaf2, prefixes):
    "leaf2 holds exactly the IPv4 unicast routes of prefixes from the injector."
    out = leaf2.vtysh_cmd(
        "show bgp ipv4 unicast neighbors %s routes json" % INJ_IP, isjson=True
    )
    got = sorted(out.get("routes", {}))
    if got != sorted(prefixes):
        return "leaf2: IPv4 routes of the injector %s, expected %s" % (got, prefixes)
    return None


def check_unreachability(leaf2, prefixes):
    "leaf2 holds exactly the routes of prefixes in IPv4 unreachability."
    out = leaf2.vtysh_cmd("show bgp ipv4 unreachability json", isjson=True)
    got = sorted(key for key in out if "/" in key)
    if got != sorted(prefixes):
        return "leaf2: unreachability routes %s, expected %s" % (got, prefixes)
    return None


def accepted_v4(tgen, prefixes):
    """accepted() on a session with IPv4 unicast next to EVPN, on which
    the injector also announces prefixes. Returns that session."""
    leaf2 = tgen.gears["leaf2"]
    injector_peer(leaf2)
    if classic_bgpd():
        config(
            leaf2,
            "configure terminal\nrouter bgp 65000\naddress-family ipv4 unicast\n"
            "neighbor %s activate" % INJ_IP,
        )
    else:
        v4 = {"ipv4-unicast": {"admin-state": "enable"}}
        bgp_merge(leaf2, {"neighbor": [{"address": INJ_IP, "address-family": v4}]})
    inject(tgen, [plain(CONTROL), plain(MAC_A)], conf=v4_conf(tgen, prefixes))
    expect(check_v4, leaf2, prefixes)
    for mac in (CONTROL, MAC_A):
        expect(check_remote_mac, leaf2, VNI, mac, True)
    return session(leaf2)


CASES = _cases()
CASE_IDS = [c.name for c in CASES]
UNREACH_CASES = [c for c in CASES if c.unreach]


def case(name):
    "The case of that name."
    return next(c for c in CASES if c.name == name)


UNREACH_IDS = [c.name for c in UNREACH_CASES]


#
# state of leaf2
#


def session(leaf2):
    "bgpd's neighbor entry of the injector."
    out = leaf2.vtysh_cmd("show bgp neighbors %s json" % INJ_IP, isjson=True)
    return out[INJ_IP]


def evpn_family(leaf2):
    "The injector's L2VPN EVPN entry of the neighbor output."
    return session(leaf2)["addressFamilyInfo"]["l2VpnEvpn"]


def malformed_count(leaf2):
    """The malformed EVPN routes leaf2 counted for the injector so far, the
    start of a count: check_counted() reads the counter itself."""
    return evpn_family(leaf2).get("malformedRoutesReceived", 0)


def set_handling(leaf2, value):
    "The setting, None for unset."
    if not classic_bgpd():
        if value:
            data = {"all-instances": {"evpn-malformed-route-handling": value}}
            edit_ok(leaf2, "merge", BGP_TOP, {"frr-bgp:bgp": data})
        else:
            edit_ok(leaf2, "remove", HANDLING)
        return
    line = "%s %s" % (SETTING, value) if value else "no " + SETTING
    config(leaf2, "configure terminal\n" + line)


def handling(leaf2):
    "The setting in effect."
    out = leaf2.vtysh_cmd("show bgp router json", isjson=True)
    return out["evpnMalformedRouteHandling"]


#
# checks
#


def check_session_kept(leaf2, before):
    """The injector's session is the one of before (session()): up, no
    connection established or dropped since."""
    now = session(leaf2)
    for key in ("bgpState", "connectionsEstablished", "connectionsDropped"):
        if now.get(key) != before.get(key) or now.get("bgpState") != "Established":
            return "leaf2: injector %s is %s, was %s" % (
                key,
                now.get(key),
                before.get(key),
            )
    return None


def check_session_reset(leaf2, before):
    """leaf2 dropped the injector's session after before with a
    NOTIFICATION of its own, Error Code 3 (UPDATE Message Error)."""
    now = session(leaf2)
    if now["connectionsDropped"] <= before["connectionsDropped"]:
        return "leaf2: the injector's session was not dropped"
    if now.get("lastResetDueTo") != "BGP Notification send":
        return "leaf2: last reset due to %s" % now.get("lastResetDueTo")
    if not now.get("lastErrorCodeSubcode", "").startswith("03"):
        return "leaf2: NOTIFICATION %s (%s), expected code 03" % (
            now.get("lastErrorCodeSubcode"),
            now.get("lastNotificationReason"),
        )
    return None


def check_more_updates(leaf2, before, more=1):
    """leaf2 received more UPDATEs from the injector since before. bgpd
    counts an UPDATE and handles it in one step, so what the UPDATE does
    is done when the count shows."""
    got = session(leaf2)["messageStats"]["updatesRecv"]
    if got < before["messageStats"]["updatesRecv"] + more:
        return "leaf2: %d UPDATEs from the injector, expected %d more than %d" % (
            got,
            more,
            before["messageStats"]["updatesRecv"],
        )
    return None


def check_sequence(leaf2, mac, seq):
    "zebra has mac as remote MAC with the sequence number seq."
    m = zebra_mac(leaf2, VNI, mac)
    if not m or m.get("type") != "remote" or m.get("remoteSequence", 0) != seq:
        return "leaf2 %s: %s, expected remote with sequence %d" % (mac, m, seq)
    return None


def check_counted(leaf2, value, before, counted):
    """What leaf2 counted since counted (malformed_count()) for the
    UPDATEs since before (session()), each of which carried one malformed
    route and nothing else. The injector sends such a route once or
    twice. Under withdraw-single-nlri and withdraw-update every one of
    them counts, under disable-safi the first one only, the others are
    ignored, and under reset-session the session ends at the first."""
    now = session(leaf2)
    updates = now["messageStats"]["updatesRecv"]
    updates -= before["messageStats"]["updatesRecv"]
    got = now["addressFamilyInfo"]["l2VpnEvpn"]["malformedRoutesReceived"] - counted
    if value == "disable-safi":
        want = 1
    elif value == "reset-session":
        want = max(got, 1)
    else:
        want = updates
    if updates < 1 or got != want:
        return "leaf2 counted %d malformed routes in %d UPDATEs, expected %d" % (
            got,
            updates,
            want,
        )
    return None


def check_family_disabled(leaf2, disabled):
    """The injector's EVPN routes are ignored (RFC 4760 section 7), with
    a reason and a time in the neighbor output, or they are not."""
    state = evpn_family(leaf2).get("receiveDisabled")
    if not disabled:
        return "leaf2: EVPN receive disabled: %s" % state if state else None
    if not state:
        return "leaf2: EVPN receive of the injector is not disabled"
    if "malformed" not in state.get("reason", "") or "disabledEpoch" not in state:
        return "leaf2: EVPN receive disabled without reason and time: %s" % state
    return None


def check_routes_kept(leaf2, before, count):
    """The session is the one of before, leaf2 holds count routes of the
    injector, CONTROL and MAC_A among them, and takes its EVPN routes."""
    return (
        check_session_kept(leaf2, before)
        or check_injected(leaf2, count)
        or check_remote_mac(leaf2, VNI, CONTROL, True)
        or check_remote_mac(leaf2, VNI, MAC_A, True)
        or check_family_disabled(leaf2, False)
    )


def check_routes_deleted(leaf2, before):
    """The session is the one of before, leaf2 holds no EVPN route of the
    injector and ignores its EVPN routes."""
    return (
        check_session_kept(leaf2, before)
        or check_injected(leaf2, 0)
        or check_remote_mac(leaf2, VNI, CONTROL, False)
        or check_family_disabled(leaf2, True)
    )


def bgpd_log(leaf2, text):
    "The lines of leaf2's bgpd log with text."
    log = leaf2.run("cat %s/bgpd.log" % leaf2.gearlogdir)
    return [line for line in log.splitlines() if text in line]


#
# what a value does with one malformed route
#


def accepted(tgen, more=()):
    """The start of a case: leaf2 has CONTROL, MAC_A (sequence 0) and the
    routes of more from a new session of the injector. Returns that
    session."""
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, [plain(CONTROL), plain(MAC_A)] + list(more))
    for mac in (CONTROL, MAC_A):
        expect(check_remote_mac, leaf2, VNI, mac, True)
    return session(leaf2)


def check_outcome(leaf2, value, before, kept):
    """What value does when a malformed route arrived on the session of
    before, on which leaf2 would hold kept routes had the route been
    discarded."""
    if value in (None, "withdraw-single-nlri", "withdraw-update"):
        return check_routes_kept(leaf2, before, kept)
    if value == "disable-safi":
        return check_routes_deleted(leaf2, before)
    return check_session_reset(leaf2, before)


def run_reach(tgen, value, case):
    """The malformed route of case arrives in an MP_REACH_NLRI, alone in
    its UPDATE, on a session with two routes (three with the twin of a
    route whose key can be read, which a discard withdraws, or with the
    twin a retained case shows to stay).
    withdraw-single-nlri and withdraw-update keep the session and the two
    routes (three in a retained case), disable-safi deletes them and
    ignores the family,
    reset-session resets. check_counted() has what each value counts."""
    leaf2 = tgen.gears["leaf2"]
    base = [plain(CONTROL), plain(MAC_A)]
    held = [case.twin] if case.keyed or case.retained else []
    if value:
        set_handling(leaf2, value)
    before = accepted(tgen, held)
    counted = malformed_count(leaf2)
    reload_injector(tgen, base + held + [case.bad])
    expect(check_more_updates, leaf2, before)
    expect(check_outcome, leaf2, value, before, 3 if case.retained else 2)
    expect(check_counted, leaf2, value, before, counted)


def run_unreach(tgen, value, case):
    """The malformed route of case arrives in an MP_UNREACH_NLRI: the
    injector announces it under withdraw-single-nlri, which keeps the session,
    and withdraws it under value. The same outcomes as run_reach()."""
    leaf2 = tgen.gears["leaf2"]
    base = [plain(CONTROL), plain(MAC_A)]
    if value:
        set_handling(leaf2, None)
    before = accepted(tgen)
    counted = malformed_count(leaf2)
    reload_injector(tgen, base + [case.bad])
    expect(check_more_updates, leaf2, before)
    expect(check_routes_kept, leaf2, before, 2)
    expect(check_counted, leaf2, None, before, counted)
    if value:
        set_handling(leaf2, value)
    mark = session(leaf2)
    counted = malformed_count(leaf2)
    reload_injector(tgen, base)
    expect(check_more_updates, leaf2, mark)
    expect(check_outcome, leaf2, value, before, 2)
    expect(check_counted, leaf2, value, mark, counted)


#
# several routes in one UPDATE
#

POSITIONS = ["first", "middle", "last"]

# the malformed NLRI of an UPDATE of three
TRIPLE_BAD = [
    ("MAC length 0", type2_nlri(MAC_B, mac_len=0)),
    ("MAC length 40", type2_nlri(MAC_B, mac_len=40)),
]


def triple(octets, position, seq):
    """One UPDATE with three NLRI: MAC_A and MAC_C, well-formed, and
    octets (hex) before, between or behind them. ExaBGP sends one NLRI
    per UPDATE, so the three are the "nlri" octets of one route of its
    own. The attributes are those of plain(MAC_A, seq)."""
    parts = [type2_nlri(MAC_A), type2_nlri(MAC_C)]
    parts.insert(POSITIONS.index(position), octets)
    return dict(plain(MAC_A, seq), nlri="".join(parts))


def send_triple(tgen, octets, position):
    """leaf2 holds CONTROL and MAC_A (sequence 0), then the UPDATE of
    triple() arrives with sequence 1. Returns the session."""
    leaf2 = tgen.gears["leaf2"]
    before = accepted(tgen)
    reload_injector(tgen, [plain(CONTROL), plain(MAC_A), triple(octets, position, 1)])
    expect(check_more_updates, leaf2, before)
    return before


def check_triple(leaf2, before, macs):
    """Of the three routes of triple() leaf2 holds those of macs, with
    sequence 1, next to CONTROL, on the session of before."""
    result = check_session_kept(leaf2, before) or check_injected(leaf2, 1 + len(macs))
    for mac in (MAC_A, MAC_B, MAC_C):
        if mac in macs:
            result = result or check_sequence(leaf2, mac, 1)
        else:
            result = result or check_remote_mac(leaf2, VNI, mac, False)
    return result or check_remote_mac(leaf2, VNI, CONTROL, True)


def run_triple_control(tgen, position):
    """The control of the UPDATEs of three: with a well-formed NLRI in
    the place of the malformed one, leaf2 takes all three routes."""
    leaf2 = tgen.gears["leaf2"]
    before = send_triple(tgen, type2_nlri(MAC_B), position)
    expect(check_triple, leaf2, before, (MAC_A, MAC_B, MAC_C))
