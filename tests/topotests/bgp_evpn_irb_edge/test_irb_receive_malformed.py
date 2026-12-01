#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Malformed EVPN routes and attributes on receive, against RFC 7606.

Layout and injector as in irb_receive_common.py: ExaBGP 6 at 10.20.1.9 in
the spine's namespace, an iBGP neighbor of leaf2 only. Here it sends
octets no encoder produces: lib/exabgp6_evpn.py takes the whole NLRI
("nlri") and the value of the Extended Communities attribute ("ecom") as
hex strings and hands them to ExaBGP's generic classes.

Every case starts from routes leaf2 accepted and installed, sent the same
way (test_raw_twins_accepted is the control of the raw path itself), and
changes one of them into the malformed one on the same session. So a
route that vanishes was withdrawn by the malformed UPDATE, and a session
that stays is the one the malformed UPDATE came on: its counters of
established and dropped connections do not move.

The three approaches a case can ask for (RFC 7606 section 2):
- Session reset: "a NOTIFICATION is sent and the session terminated."
- Treat-as-withdraw: "the UPDATE message containing the path attribute in
  question MUST be treated as though all contained routes had been
  withdrawn just as if they had been listed in the WITHDRAWN ROUTES field
  (or in the MP_UNREACH_NLRI attribute if appropriate)".
- Attribute discard: no case here asks for it.
"""

import ipaddress
import os
import struct
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from irb_edge_common import (
    ROOT,
    check_vteps,
    edit_ok,
    expect,
    start,
    std_services,
    stop_checked,
    zebra_mac,
)
from irb_receive_common import (
    EXABGP6,
    INJ_IP,
    check_injected,
    check_remote_mac,
    dataplane,
    inject,
    reload_injector,
    route,
    stop_injector,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

VNI = 100

# a route no case changes: it must stay through every case
CONTROL = "02:aa:00:00:03:01"
# the route a case turns into the malformed one, or sends along with it
MAC_A = "02:aa:00:00:03:02"
# the MAC inside the malformed NLRI
MAC_B = "02:aa:00:00:03:03"

# RFC 4360 3.1 Route Target 65000:100 and RFC 9012 4.1 encapsulation
# VXLAN (8): the two communities of an accepted route of this module
RT = struct.pack("!BBHI", 0x00, 0x02, 65000, VNI)
ENCAP = struct.pack("!BBIH", 0x03, 0x0C, 0, 8)


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    if not os.path.exists(EXABGP6):
        pytest.skip("ExaBGP 6 is not installed in /opt/exabgp6")
    tgen = start(mod, dataplane)
    tgen.gears["spine"].cmd_raises("ip addr add %s/24 dev spine-eth0" % INJ_IP)


def teardown_module(_mod):
    stop_injector()
    stop_checked(get_topogen())


def _tgen():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


#
# octets
#


def mac_octets(mac):
    return bytes(int(b, 16) for b in mac.split(":"))


def type2_nlri(mac, ip=None, mac_len=48, ip_len=None, tail=b"", route_type=2):
    """A MAC/IP Advertisement NLRI as hex, RFC 7432 7.2: RD (8 octets,
    type 1, the injector's address and the VNI), ESI (10), Ethernet Tag ID
    (4), MAC Address Length (1), MAC Address (6), IP Address Length (1),
    IP Address (0, 4 or 16), MPLS Label1 (3, the VNI itself, RFC 8365
    5.1.3), behind the route type and the length octet of RFC 7432 7.
    mac_len and ip_len replace the two length octets ("Both the IP and
    MAC address lengths are in bits"), tail goes behind the label."""
    addr = ipaddress.ip_address(ip).packed if ip else b""
    if ip_len is None:
        ip_len = len(addr) * 8
    body = struct.pack("!H", 1) + ipaddress.ip_address(INJ_IP).packed
    body += struct.pack("!H", VNI)
    body += bytes(10) + bytes(4)
    body += bytes([mac_len]) + mac_octets(mac)
    body += bytes([ip_len]) + addr
    body += struct.pack("!I", VNI)[1:] + tail
    return (bytes([route_type, len(body)]) + body).hex()


def plain(mac, seq=0, ip=None):
    "A dynamic MAC/IP route built by ExaBGP's own classes."
    return route(mac, ip, vni=VNI, static=False, seq=seq)


def raw(mac, seq=0, **fields):
    "plain(), its NLRI given as octets: the layout of type2_nlri()."
    r = plain(mac, seq)
    r["nlri"] = type2_nlri(mac, **fields)
    return r


#
# checks
#


def session(leaf2):
    "bgpd's neighbor entry of the injector."
    out = leaf2.vtysh_cmd("show bgp neighbors %s json" % INJ_IP, isjson=True)
    return out[INJ_IP]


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


def check_sequence(leaf2, mac, seq):
    "zebra has mac as remote MAC with the sequence number seq."
    m = zebra_mac(leaf2, VNI, mac)
    if not m or m.get("type") != "remote" or m.get("remoteSequence", 0) != seq:
        return "leaf2 %s: %s, expected remote with sequence %d" % (mac, m, seq)
    return None


def bgpd_errors(leaf2, text):
    "The lines of leaf2's bgpd log with text."
    log = leaf2.run("cat %s/bgpd.log" % leaf2.gearlogdir)
    return [line for line in log.splitlines() if text in line]


def check_logged(leaf2, text, since):
    "bgpd logged a line with text and the injector's address after since."
    lines = bgpd_errors(leaf2, text)[since:]
    if not any(INJ_IP in line for line in lines):
        return "leaf2: no bgpd log line with '%s' naming %s" % (text, INJ_IP)
    return None


def accepted(tgen):
    """The start of a case: leaf2 has CONTROL and MAC_A (sequence 0) from
    a new session of the injector. Returns that session."""
    leaf2 = tgen.gears["leaf2"]
    inject(tgen, [plain(CONTROL), plain(MAC_A)])
    for mac in (CONTROL, MAC_A):
        expect(check_remote_mac, leaf2, VNI, mac, True)
    return session(leaf2)


def check_withdrawn(leaf2, before):
    """MAC_A is gone, CONTROL is the one route left of the injector and
    the session is the one of before."""
    return (
        check_injected(leaf2, 1)
        or check_remote_mac(leaf2, VNI, MAC_A, False)
        or check_remote_mac(leaf2, VNI, CONTROL, True)
        or check_session_kept(leaf2, before)
    )


def check_announced_again(leaf2, before, seq):
    """MAC_A is back with sequence seq next to CONTROL, on the session of
    before."""
    return (
        check_injected(leaf2, 2)
        or check_sequence(leaf2, MAC_A, seq)
        or check_session_kept(leaf2, before)
    )


#
# tests
#


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP and take the standard sets."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))


def test_raw_twins_accepted():
    """The control of every case below: the well-formed twins of the
    malformed octets, sent the same way, are accepted and installed. A
    MAC-only NLRI, one with an IPv4 and one with an IPv6 address given as
    octets, and the two communities of an accepted route given as the
    octets of the attribute."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    macs = ["02:aa:00:00:03:1%d" % i for i in range(4)]
    routes = [
        raw(macs[0], seq=1),
        raw(macs[1], seq=2, ip="10.0.100.121"),
        raw(macs[2], seq=3, ip="2001:db8:100::121"),
        dict(plain(macs[3]), ecom=(RT + ENCAP).hex()),
    ]
    inject(tgen, routes)
    for mac in macs:
        expect(check_remote_mac, leaf2, VNI, mac, True)


# (name, octets of the Extended Communities attribute)
BAD_ECOMS = [
    ("one octet short", (RT + ENCAP)[:-1]),
    ("one octet long", RT + ENCAP + b"\x00"),
    ("less than one community", RT[:7]),
    ("empty", b""),
]


@pytest.mark.parametrize("name,octets", BAD_ECOMS, ids=[c[0] for c in BAD_ECOMS])
def test_extended_communities_length(name, octets):
    """RFC 7606 7.14: "The Extended Community attribute SHALL be
    considered malformed if its length is not a non-zero multiple of 8."
    and "An UPDATE message with a malformed Extended Community attribute
    SHALL be handled using the approach of "treat-as-withdraw"."

    MAC_A, accepted and installed, comes again with such an attribute:
    leaf2 withdraws it, keeps the session and the other route, and takes
    MAC_A again when it comes with a well-formed attribute."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    before = accepted(tgen)
    reload_injector(tgen, [plain(CONTROL), dict(plain(MAC_A), ecom=octets.hex())])
    expect(check_withdrawn, leaf2, before)
    reload_injector(tgen, [plain(CONTROL), plain(MAC_A, seq=2)])
    expect(check_announced_again, leaf2, before, 2)


def test_unknown_extended_community():
    """RFC 7606 7.14: "Note that a BGP speaker MUST NOT treat an
    unrecognized Extended Community Type or Sub-Type as an error."

    MAC_A comes again with a community of a type and one of a sub-type
    IANA has not assigned, between its Route Target and encapsulation:
    leaf2 takes the route, sequence 0 turning to the one of the MAC
    Mobility community behind them."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    before = accepted(tgen)
    unknown_type = bytes([0x47, 0x01]) + bytes(6)
    unknown_subtype = bytes([0x06, 0xEE]) + bytes(6)
    mobility = struct.pack("!BBBBI", 0x06, 0x00, 0, 0, 4)
    octets = RT + unknown_type + unknown_subtype + ENCAP + mobility
    reload_injector(tgen, [plain(CONTROL), dict(plain(MAC_A), ecom=octets.hex())])
    expect(check_announced_again, leaf2, before, 4)


def together(bad, order, seq):
    """One UPDATE with two NLRI: MAC_A, well-formed, and bad (hex), bad
    first or last as order says. ExaBGP sends one NLRI per UPDATE, so
    both are the "nlri" octets of one route of its own. The attributes
    are those of plain(MAC_A, seq)."""
    good = type2_nlri(MAC_A)
    r = plain(MAC_A, seq)
    r["nlri"] = bad + good if order == "first" else good + bad
    return r


def check_more_updates(leaf2, before):
    "leaf2 received an UPDATE from the injector since before."
    got = session(leaf2)["messageStats"]["updatesRecv"]
    if got <= before["messageStats"]["updatesRecv"]:
        return "leaf2: no UPDATE from the injector since"
    return None


def withdraw_together(tgen, before):
    """The injector withdraws the route of together(): both NLRI in one
    MP_UNREACH_NLRI. leaf2 keeps the session, then takes MAC_A again
    with sequence 2."""
    leaf2 = tgen.gears["leaf2"]
    mark = session(leaf2)
    reload_injector(tgen, [plain(CONTROL), plain(MAC_A)])
    expect(check_more_updates, leaf2, mark)
    reload_injector(tgen, [plain(CONTROL), plain(MAC_A, seq=2)])
    expect(check_announced_again, leaf2, before, 2)


@pytest.mark.parametrize("order", ["first", "last"])
def test_unknown_route_type(order):
    """RFC 7606 5.4: "A BGP speaker advertising support for such a typed
    address family MUST handle routes with unrecognized NLRI types within
    that address family by discarding them, unless the relevant
    specification for that address family specifies otherwise."

    An NLRI of route type 200 comes in one UPDATE with MAC_A (sequence
    1), before it and behind it: leaf2 takes MAC_A, counts no route for
    the other and keeps the session, also when both are withdrawn."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    before = accepted(tgen)
    unknown = type2_nlri(MAC_B, route_type=200)
    reload_injector(tgen, [plain(CONTROL), plain(MAC_A), together(unknown, order, 1)])
    expect(check_announced_again, leaf2, before, 1)
    withdraw_together(tgen, before)


@pytest.mark.parametrize("order", ["first", "last"])
def test_mac_length_zero(order):
    """RFC 9135 9.1.1: "If the receiving NVE receives [...] an EVPN RT-2
    with a MAC address length of zero, then it MUST use the
    treat-as-withdraw approach [RFC7606] and SHOULD log an error
    message."

    A MAC/IP NLRI with MAC Address Length 0 comes in one UPDATE with
    MAC_A (sequence 1), before it and behind it. leaf2 has MAC_A with
    sequence 0: it withdraws MAC_A, the route the UPDATE contains, keeps
    the session and the other route, and logs the error with the peer's
    address. The withdrawal of both NLRI keeps the session too, and
    MAC_A is taken again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    text = "MAC address length 0"
    logged = len(bgpd_errors(leaf2, text))
    before = accepted(tgen)
    bad = type2_nlri(MAC_B, mac_len=0)
    reload_injector(tgen, [plain(CONTROL), plain(MAC_A), together(bad, order, 1)])
    expect(check_withdrawn, leaf2, before)
    assert check_remote_mac(leaf2, VNI, MAC_B, False) is None
    expect(check_logged, leaf2, text, logged)
    withdraw_together(tgen, before)


# (name, fields of type2_nlri())
BAD_NLRIS = [
    ("MAC length 40", {"mac_len": 40}),
    ("IP length 24", {"ip": "10.0.100.122", "ip_len": 24}),
    ("IP length 32 without address", {"ip_len": 32}),
    ("one octet long", {"tail": b"\x00"}),
]


@pytest.mark.parametrize("name,fields", BAD_NLRIS, ids=[c[0] for c in BAD_NLRIS])
def test_nlri_length_inconsistent(name, fields):
    """RFC 7606 5.3: "the MP_REACH_NLRI or MP_UNREACH_NLRI attribute of
    an update SHALL be considered to be incorrect if any of the following
    are true: The length of any of the included NLRI is inconsistent with
    the given AFI/SAFI" and 3 (j): "in order to use the approach of
    "treat-as-withdraw", the entire NLRI field and/or the MP_REACH_NLRI
    and MP_UNREACH_NLRI attributes need to be successfully parsed [...]
    If this is not possible, the procedures of [RFC4271] and/or [RFC4760]
    continue to apply, meaning that the "session reset" approach (or the
    "AFI/SAFI disable" approach) MUST be followed."

    RFC 7432 7.2 gives the MAC/IP NLRI a MAC address of 6 octets and an
    IP address of 0, 4 or 16, and no rule of its own for other lengths
    (RFC 9135 has one for MAC Address Length 0, test_mac_length_zero).
    leaf2 reads a MAC Address Length other than 48, an IP Address Length
    that is none of 0, 32 and 128 or does not fit the NLRI, and an NLRI
    of a length no MAC/IP route has, as such an inconsistent length: it
    resets the session with a NOTIFICATION of Error Code UPDATE Message
    Error (3 (a)). After the reset the well-formed routes are accepted
    again."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    before = accepted(tgen)
    bad = raw(MAC_B, seq=1, **fields)
    reload_injector(tgen, [plain(CONTROL), plain(MAC_A), bad])
    expect(check_session_reset, leaf2, before)
    assert check_remote_mac(leaf2, VNI, MAC_B, False) is None
    accepted(tgen)
