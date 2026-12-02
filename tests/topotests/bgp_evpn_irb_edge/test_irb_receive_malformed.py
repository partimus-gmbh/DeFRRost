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

What a malformed EVPN route does is the setting malformed-route-handling
(test_irb_receive_malformed_default.py and its siblings). The approaches
a case here asks for (RFC 7606 section 2):
- Session reset: "a NOTIFICATION is sent and the session terminated."
- Treat-as-withdraw: "the UPDATE message containing the path attribute in
  question MUST be treated as though all contained routes had been
  withdrawn just as if they had been listed in the WITHDRAWN ROUTES field
  (or in the MP_UNREACH_NLRI attribute if appropriate)".
- Attribute discard: no case here asks for it.
"""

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
    config,
    edit_ok,
    expect,
    start,
    std_services,
    stop_checked,
)
from irb_receive_common import (
    EXABGP6,
    INJ_IP,
    check_injected,
    check_remote_mac,
    dataplane,
    inject,
    reload_injector,
    stop_injector,
)
from irb_receive_malformed_common import (
    VALUES,
    check_routes_kept,
    check_session_reset,
    evpn_family,
    handling,
    overrun_nlri,
    set_handling,
    CONTROL,
    MAC_A,
    MAC_B,
    VNI,
    accepted,
    check_more_updates,
    check_sequence,
    check_session_kept,
    plain,
    session,
    type2_nlri,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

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
# checks
#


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
    addrs = [None, "10.0.100.121", "2001:db8:100::121"]
    routes = [
        dict(plain(mac, seq + 1), nlri=type2_nlri(mac, ip=addrs[seq]))
        for seq, mac in enumerate(macs[:3])
    ]
    routes += [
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


def test_nlri_past_the_attribute_resets():
    """RFC 7606 5.3: "the MP_REACH_NLRI or MP_UNREACH_NLRI attribute of an
    update SHALL be considered to be incorrect if any of the following
    are true: [...] When parsing NLRI contained in the attribute, the
    length of the last NLRI found exceeds the amount of unconsumed data
    remaining in the attribute." and 3 (j): "If this is not possible, the
    procedures of [RFC4271] and/or [RFC4760] continue to apply, meaning
    that the "session reset" approach (or the "AFI/SAFI disable"
    approach) MUST be followed."

    bgpd cannot find the next route, so this is no malformed route in the
    sense of the setting: under every value and with the setting unset
    leaf2 resets the session with a NOTIFICATION of Error Code 3 and
    counts no malformed route."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    bad = dict(plain(MAC_B), nlri=overrun_nlri())
    for value in [None] + VALUES:
        set_handling(leaf2, value)
        before = accepted(tgen)
        counted = evpn_family(leaf2)["malformedRoutesReceived"]
        reload_injector(tgen, [plain(CONTROL), plain(MAC_A), bad])
        expect(check_session_reset, leaf2, before)
        assert evpn_family(leaf2)["malformedRoutesReceived"] == counted, value
    set_handling(leaf2, None)
    accepted(tgen)


def running_config_lines(leaf2):
    "The lines of leaf2's running configuration that name the setting."
    out = leaf2.vtysh_cmd("show running-config")
    return [line for line in out.splitlines() if "malformed-route-handling" in line]


def test_setting_round_trip():
    """Each value shows in `show bgp l2vpn evpn vni json`, and in the
    running configuration when it is not the default. `no
    malformed-route-handling` returns to the default."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    assert handling(leaf2) == VALUES[0]
    assert running_config_lines(leaf2) == []
    for value in VALUES:
        set_handling(leaf2, value)
        assert handling(leaf2) == value
        want = [] if value == VALUES[0] else ["  malformed-route-handling " + value]
        assert running_config_lines(leaf2) == want
        set_handling(leaf2, None)
        assert handling(leaf2) == VALUES[0]
        assert running_config_lines(leaf2) == []


def test_no_form_in_the_address_family():
    """The setting has one place. bgpd refuses a form of it under
    address-family l2vpn evpn and keeps the value in effect.

    Control: test_setting_round_trip sets each value in that place."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    assert handling(leaf2) == VALUES[0]
    try:
        out = leaf2.vtysh_multicmd(
            "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
            "malformed-route-handling reset-session"
        )
        assert "% Unknown command" in out, out
        assert handling(leaf2) == VALUES[0]
    finally:
        set_handling(leaf2, None)


def test_setting_is_one_for_the_process():
    """The setting is one value of the bgpd process, not of a BGP
    instance: EVPN neighbors in more than one BGP instance are not
    supported. Given in the address family of a second instance, one
    without neighbors, it is the value the show output names, the one
    line of the running configuration, and what leaf2 does with a
    malformed route of the injector, a neighbor of the first instance.
    `no malformed-route-handling` in the first instance removes it."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    other = "configure terminal\nrouter bgp 65000 vrf a52\n"
    assert handling(leaf2) == VALUES[0]
    try:
        config(
            leaf2,
            other + "address-family l2vpn evpn\nmalformed-route-handling reset-session",
        )
        assert handling(leaf2) == "reset-session"
        assert running_config_lines(leaf2) == [
            "  malformed-route-handling reset-session"
        ]
        before = accepted(tgen)
        bad = dict(plain(MAC_B), nlri=type2_nlri(MAC_B, mac_len=40))
        reload_injector(tgen, [plain(CONTROL), plain(MAC_A), bad])
        expect(check_session_reset, leaf2, before)
        set_handling(leaf2, None)
        assert handling(leaf2) == VALUES[0]
        assert running_config_lines(leaf2) == []
    finally:
        set_handling(leaf2, None)
        config(leaf2, "configure terminal\nno router bgp 65000 vrf a52")
    accepted(tgen)


def test_setting_change_keeps_held_routes():
    """A change of the setting applies to the next UPDATE and does nothing
    to the routes leaf2 holds: they and the session stay through every
    value. (That the next UPDATE follows the new value is run_unreach()
    of the modules of the values.)"""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    before = accepted(tgen)
    for value in VALUES + [None]:
        set_handling(leaf2, value)
        assert check_routes_kept(leaf2, before, 2) is None, value
