#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A malformed EVPN route and the other fields of its UPDATE.

RFC 7606 section 2 defines treat-as-withdraw for "all contained routes"
of the UPDATE, and 5.1 has a receiver handle an UPDATE that carries
several of the fields Withdrawn Routes, NLRI, MP_REACH_NLRI and
MP_UNREACH_NLRI. So leaf2 decides what an UPDATE does before it takes
any route of it:

- withdraw-update withdraws the routes of every field
- disable-safi and reset-session act before a route is taken
- withdraw-single-nlri takes the well-formed routes of every field

The injector sends such UPDATEs as whole messages
(irb_receive_malformed_common.py, update()), on a session with IPv4
unicast next to EVPN. Each case has a control: the same UPDATE with a
well-formed route in the place of the malformed one, which leaf2 takes.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from irb_edge_common import ROOT, check_vteps, config, edit_ok, expect, std_services
from irb_receive_common import (
    INJ_IP,
    _tgen,
    check_injected,
    check_remote_mac,
    injector_peer,
    setup_module,  # pylint: disable=unused-import
    teardown_module,  # pylint: disable=unused-import
)
from irb_receive_malformed_common import (
    CONTROL,
    ESI,
    MAC_A,
    MAC_B,
    MAC_C,
    UNREACHABILITY,
    VALUES,
    VNI,
    accepted_v4,
    attribute,
    check_family_disabled,
    check_more_updates,
    check_sequence,
    check_session_kept,
    check_session_reset,
    check_unreachability,
    check_v4,
    malformed_count,
    overrun_nlri,
    send_raw,
    session,
    set_handling,
    type2_nlri,
    type5_nlri,
    unreachability_nlri,
    update,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

# a route only the UPDATE under test announces
MAC_D = "02:aa:00:00:03:05"

# the IPv4 route no case changes, one held before the UPDATE under test
# and one only that UPDATE announces
V4_CONTROL = "192.0.2.0/24"
V4_HELD = "198.51.100.0/24"
V4_NEW = "203.0.113.0/24"

# the unreachability route no case changes and one the UPDATE under test
# announces again
UN_CONTROL = "198.18.1.0/24"
UN_HELD = "198.18.2.0/24"

BAD = type2_nlri(MAC_B, mac_len=40)
GOOD = type2_nlri(MAC_B)


# its run-time configuration is classic BGP text
CLASSIC_BGPD = True


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP and take the standard sets."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))


def check_state(leaf2, before, macs, prefixes, seq=None):
    """On the session of before leaf2 holds, of the injector, exactly the
    EVPN routes of macs (MAC_C with sequence seq when given) and exactly
    the IPv4 routes of prefixes."""
    result = check_session_kept(leaf2, before) or check_injected(leaf2, len(macs))
    for mac in (CONTROL, MAC_A, MAC_B, MAC_C, MAC_D):
        result = result or check_remote_mac(leaf2, VNI, mac, mac in macs)
    if seq is not None and MAC_C in macs:
        result = result or check_sequence(leaf2, MAC_C, seq)
    return result or check_v4(leaf2, prefixes)


def check_disabled(leaf2, before, prefixes):
    """On the session of before leaf2 holds no EVPN route of the injector,
    ignores its EVPN routes and holds the IPv4 routes of prefixes."""
    return check_state(leaf2, before, (), prefixes) or check_family_disabled(
        leaf2, True
    )


def send(tgen, before, messages):
    "The injector sends messages, leaf2 has handled them when this returns."
    leaf2 = tgen.gears["leaf2"]
    mark = session(leaf2)
    send_raw(tgen, messages)
    expect(check_more_updates, leaf2, mark, len(messages))
    return before


@pytest.mark.parametrize("value", VALUES)
def test_reach_with_malformed_unreach(value):
    """One UPDATE announces MAC_C, held before, with a new sequence and
    MAC_D in its MP_REACH_NLRI and carries a malformed route in its
    MP_UNREACH_NLRI.

    Control: with a well-formed route in the MP_UNREACH_NLRI leaf2 takes
    both announcements."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, value)
    before = accepted_v4(tgen, [V4_CONTROL])
    base = (CONTROL, MAC_A)
    reach = [type2_nlri(MAC_C), type2_nlri(MAC_D)]

    send(tgen, before, [update(reach=reach, unreach=[GOOD], seq=1)])
    expect(check_state, leaf2, before, base + (MAC_C, MAC_D), [V4_CONTROL], seq=1)
    send(tgen, before, [update(unreach=[type2_nlri(MAC_D)])])
    expect(check_state, leaf2, before, base + (MAC_C,), [V4_CONTROL], seq=1)

    send(tgen, before, [update(reach=reach, unreach=[BAD], seq=2)])
    if value == "withdraw-single-nlri":
        expect(check_state, leaf2, before, base + (MAC_C, MAC_D), [V4_CONTROL], seq=2)
    elif value == "withdraw-update":
        expect(check_state, leaf2, before, base, [V4_CONTROL])
    elif value == "disable-safi":
        expect(check_disabled, leaf2, before, [V4_CONTROL])
    else:
        expect(check_session_reset, leaf2, before)


@pytest.mark.parametrize("value", VALUES)
def test_ipv4_with_malformed_reach(value):
    """One UPDATE announces V4_HELD, held before, and V4_NEW as IPv4 NLRI
    and carries a malformed EVPN route and MAC_D in its MP_REACH_NLRI.
    The IPv4 routes follow the UPDATE under withdraw-update only: the
    other values leave the other address family alone.

    Control: with a well-formed route in the place of the malformed one
    leaf2 takes the routes of both address families."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, value)
    before = accepted_v4(tgen, [V4_CONTROL])
    base = (CONTROL, MAC_A)
    held = [V4_CONTROL, V4_HELD]

    send(tgen, before, [update(reach=[GOOD, type2_nlri(MAC_C)], prefixes=[V4_HELD])])
    expect(check_state, leaf2, before, base + (MAC_B, MAC_C), held)

    send(
        tgen,
        before,
        [update(reach=[BAD, type2_nlri(MAC_D)], prefixes=[V4_HELD, V4_NEW])],
    )
    if value == "withdraw-single-nlri":
        expect(
            check_state, leaf2, before, base + (MAC_B, MAC_C, MAC_D), held + [V4_NEW]
        )
    elif value == "withdraw-update":
        expect(check_state, leaf2, before, base + (MAC_B, MAC_C), [V4_CONTROL])
    elif value == "disable-safi":
        expect(check_disabled, leaf2, before, held + [V4_NEW])
    else:
        expect(check_session_reset, leaf2, before)


@pytest.mark.parametrize("value", VALUES)
def test_ipv4_without_attributes_with_malformed_unreach(value):
    """One UPDATE carries V4_HELD, held before, as IPv4 NLRI without the
    mandatory attributes ORIGIN, AS_PATH, NEXT_HOP and LOCAL_PREF, next
    to an MP_UNREACH_NLRI with a malformed EVPN route. bgpd ignores an
    IPv4 NLRI field without these attributes next to an MP_UNREACH_NLRI.
    Under withdraw-update the routes of that field are routes of the
    UPDATE all the same: V4_HELD is withdrawn, V4_CONTROL stays.

    Control: with a well-formed route in the MP_UNREACH_NLRI the IPv4
    NLRI field is ignored and V4_HELD stays."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, value)
    before = accepted_v4(tgen, [V4_CONTROL])
    base = (CONTROL, MAC_A)
    held = [V4_CONTROL, V4_HELD]

    send(tgen, before, [update(prefixes=[V4_HELD])])
    expect(check_state, leaf2, before, base, held)
    send(tgen, before, [update(unreach=[GOOD], prefixes=[V4_HELD], mandatory=False)])
    expect(check_state, leaf2, before, base, held)

    send(tgen, before, [update(unreach=[BAD], prefixes=[V4_HELD], mandatory=False)])
    if value == "withdraw-single-nlri":
        expect(check_state, leaf2, before, base, held)
    elif value == "withdraw-update":
        expect(check_state, leaf2, before, base, [V4_CONTROL])
    elif value == "disable-safi":
        expect(check_disabled, leaf2, before, held)
    else:
        expect(check_session_reset, leaf2, before)


def unreachability_family(leaf2, active):
    "The injector is a neighbor of leaf2 in IPv4 unreachability, or not."
    line = "neighbor %s activate" % INJ_IP
    config(
        leaf2,
        "configure terminal\nrouter bgp 65000\naddress-family ipv4 unreachability\n"
        + (line if active else "no " + line),
    )


@pytest.mark.parametrize("value", VALUES)
def test_unreachability_with_malformed_unreach(value):
    """One UPDATE announces UN_HELD, held before, in an MP_REACH_NLRI of
    IPv4 unreachability and carries a malformed EVPN route in its
    MP_UNREACH_NLRI. Under withdraw-update the announcement is a
    withdrawal: UN_HELD goes, UN_CONTROL stays. The other values leave
    the other address family alone.

    Control: with a well-formed route in the MP_UNREACH_NLRI leaf2 takes
    the announcement, UN_HELD stays."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, value)
    injector_peer(leaf2)
    unreachability_family(leaf2, True)
    try:
        before = accepted_v4(tgen, [V4_CONTROL])
        base = (CONTROL, MAC_A)
        both = [UN_CONTROL, UN_HELD]
        again = [unreachability_nlri(UN_HELD)]

        reach = [unreachability_nlri(p) for p in both]
        send(tgen, before, [update(reach=reach, family=UNREACHABILITY)])
        expect(check_unreachability, leaf2, both)
        send(
            tgen,
            before,
            [update(reach=again, family=UNREACHABILITY, unreach=[GOOD])],
        )
        expect(check_state, leaf2, before, base, [V4_CONTROL])
        expect(check_unreachability, leaf2, both)

        send(
            tgen,
            before,
            [update(reach=again, family=UNREACHABILITY, unreach=[BAD])],
        )
        if value == "withdraw-single-nlri":
            expect(check_state, leaf2, before, base, [V4_CONTROL])
            expect(check_unreachability, leaf2, both)
        elif value == "withdraw-update":
            expect(check_unreachability, leaf2, [UN_CONTROL])
            expect(check_state, leaf2, before, base, [V4_CONTROL])
        elif value == "disable-safi":
            expect(check_disabled, leaf2, before, [V4_CONTROL])
            expect(check_unreachability, leaf2, both)
        else:
            expect(check_session_reset, leaf2, before)
    finally:
        unreachability_family(leaf2, False)


# RFC 4271 5.1.6: ATOMIC_AGGREGATE, well-known discretionary, no value
ATOMIC_AGGREGATE = attribute(0x40, 6, b"")


def attribute_policy(leaf2, on):
    """leaf2 treats an UPDATE of the injector with ATOMIC_AGGREGATE as
    withdrawn (`neighbor path-attribute treat-as-withdraw`), or not."""
    line = "neighbor %s path-attribute treat-as-withdraw 6" % INJ_IP
    config(
        leaf2, "configure terminal\nrouter bgp 65000\n" + (line if on else "no " + line)
    )


def withdrawn_updates(leaf2):
    "The UPDATEs of the injector leaf2 treated as withdrawn so far."
    return session(leaf2)["prefixStats"]["withdrawn"]


def check_counts(leaf2, malformed, withdrawn):
    """leaf2 counted malformed malformed EVPN routes and withdrawn
    UPDATEs treated as withdrawn for the injector."""
    got = (malformed_count(leaf2), withdrawn_updates(leaf2))
    if got != (malformed, withdrawn):
        return (
            "leaf2 counted %d malformed routes and %d UPDATEs treated as "
            "withdrawn, expected %d and %d" % (got + (malformed, withdrawn))
        )
    return None


@pytest.mark.parametrize("value", VALUES)
def test_attribute_policy_with_type5_esi_and_gateway(value):
    """leaf2 treats an UPDATE with ATOMIC_AGGREGATE as withdrawn. Such an
    UPDATE carries a type-5 route with ESI and gateway IP both non-zero
    (RFC 9136 3.2). Both values stand in the NLRI: the route is malformed
    whatever the attributes did to the UPDATE, it is counted and the
    setting acts. The UPDATE counts once as treated as withdrawn, also
    under withdraw-update, which selects the same.

    Control: the same UPDATE with a well-formed type-5 route is treated
    as withdrawn and counts no malformed route."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, value)
    injector_peer(leaf2)
    attribute_policy(leaf2, True)
    try:
        before = accepted_v4(tgen, [V4_CONTROL])
        base = (CONTROL, MAC_A)
        malformed = malformed_count(leaf2)
        withdrawn = withdrawn_updates(leaf2)

        send(tgen, before, [update(reach=[type5_nlri()], extra=ATOMIC_AGGREGATE)])
        expect(check_state, leaf2, before, base, [V4_CONTROL])
        expect(check_counts, leaf2, malformed, withdrawn + 1)

        bad = type5_nlri(esi=ESI, gateway="192.0.2.1")
        send(tgen, before, [update(reach=[bad], extra=ATOMIC_AGGREGATE)])
        if value in ("withdraw-single-nlri", "withdraw-update"):
            expect(check_counts, leaf2, malformed + 1, withdrawn + 2)
            expect(check_state, leaf2, before, base, [V4_CONTROL])
        elif value == "disable-safi":
            expect(check_disabled, leaf2, before, [V4_CONTROL])
            expect(check_counts, leaf2, malformed + 1, withdrawn + 2)
        else:
            expect(check_session_reset, leaf2, before)
    finally:
        attribute_policy(leaf2, False)


def prefix_limit(leaf2, limit):
    "The most EVPN routes leaf2 takes from the injector, None for no limit."
    line = "neighbor %s maximum-prefix" % INJ_IP
    config(
        leaf2,
        "configure terminal\nrouter bgp 65000\naddress-family l2vpn evpn\n"
        + ("%s %d" % (line, limit) if limit else "no " + line),
    )


def check_prefix_limit_reset(leaf2, before):
    """leaf2 dropped the session of before because the injector passed
    its prefix limit."""
    now = session(leaf2)
    if now["connectionsDropped"] <= before["connectionsDropped"]:
        return "leaf2: the injector's session was not dropped"
    if not now.get("prefixesConfigExceedMax"):
        return "leaf2: the injector did not pass its prefix limit"
    return None


@pytest.mark.parametrize("value", VALUES[1:])
def test_at_prefix_limit(value):
    """The injector is at its prefix limit of two EVPN routes. One UPDATE
    carries MAC_C, well-formed, in front of a malformed route. Under
    withdraw-update, disable-safi and reset-session leaf2 takes no route
    of that UPDATE, so the limit is not passed: the session stays, or is
    reset for the malformed route with Error Code 3.

    Control: the same UPDATE with a well-formed route in the place of the
    malformed one passes the limit, leaf2 resets the session for it."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, value)
    before = accepted_v4(tgen, [V4_CONTROL])
    prefix_limit(leaf2, 2)
    try:
        send(tgen, before, [update(reach=[type2_nlri(MAC_C), BAD])])
        if value == "withdraw-update":
            expect(check_state, leaf2, before, (CONTROL, MAC_A), [V4_CONTROL])
        elif value == "disable-safi":
            expect(check_disabled, leaf2, before, [V4_CONTROL])
        else:
            expect(check_session_reset, leaf2, before)
        if value == "reset-session":
            return

        send(tgen, before, [update(reach=[type2_nlri(MAC_C), GOOD])])
        if value == "disable-safi":
            # the family is ignored: nothing is counted against the limit
            expect(check_disabled, leaf2, before, [V4_CONTROL])
        else:
            expect(check_prefix_limit_reset, leaf2, before)
    finally:
        # a session reset for the limit stays down until it is cleared
        prefix_limit(leaf2, None)
        leaf2.vtysh_cmd("clear bgp %s" % INJ_IP)


def test_every_malformed_route_counts():
    """Two malformed routes in one UPDATE under withdraw-update, MAC_C
    between them: leaf2 counts two malformed routes and one UPDATE
    treated as withdrawn (`prefixStats.withdrawn` of the neighbor, BMP
    statistic 11 of RFC 7854 4.8), and withdraws MAC_C, held before.

    Control: the same UPDATE with well-formed routes in their places is
    taken and counts none of either."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, "withdraw-update")
    before = accepted_v4(tgen, [V4_CONTROL])
    base = (CONTROL, MAC_A)
    counted = malformed_count(leaf2)
    withdrawn = withdrawn_updates(leaf2)

    reach = [GOOD, type2_nlri(MAC_C), type2_nlri(MAC_D)]
    send(tgen, before, [update(reach=reach)])
    expect(check_state, leaf2, before, base + (MAC_B, MAC_C, MAC_D), [V4_CONTROL])
    assert malformed_count(leaf2) == counted
    assert withdrawn_updates(leaf2) == withdrawn

    reach = [BAD, type2_nlri(MAC_C), type2_nlri(MAC_D, mac_len=0)]
    send(tgen, before, [update(reach=reach)])
    expect(check_state, leaf2, before, base + (MAC_B, MAC_D), [V4_CONTROL])
    assert malformed_count(leaf2) == counted + 2
    assert withdrawn_updates(leaf2) == withdrawn + 1


@pytest.mark.parametrize("value", [None] + VALUES)
def test_malformed_route_before_overrun_resets(value):
    """RFC 7606 5.3 and 3 (j), as test_nlri_past_the_attribute_resets of
    test_irb_receive_malformed.py: an NLRI whose length runs past the
    attribute resets the session under every value. Here a malformed
    route stands in front of it in the same MP_REACH_NLRI: the reset is
    the same, and no malformed route is counted in an attribute bgpd
    cannot walk to its end.

    Control: with a well-formed route in the place of the overrun the
    session stays under the default (test_three_routes of
    test_irb_receive_malformed_default.py)."""
    tgen = _tgen()
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, value)
    before = accepted_v4(tgen, [V4_CONTROL])
    counted = malformed_count(leaf2)
    send_raw(tgen, [update(reach=[BAD, overrun_nlri()])])
    expect(check_session_reset, leaf2, before)
    assert malformed_count(leaf2) == counted
    set_handling(leaf2, None)
