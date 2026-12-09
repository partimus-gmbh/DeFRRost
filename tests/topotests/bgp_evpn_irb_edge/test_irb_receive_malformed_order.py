#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
An attribute that makes the UPDATE a withdrawal, in front of and behind
the MP_REACH_NLRI and MP_UNREACH_NLRI.

RFC 7606 section 5.1 has a receiver handle the two attributes at any
place of the attribute list, and section 2 withdraws "all contained
routes". So an attribute that selects treat-as-withdraw does not end the
walk over the attributes: bgpd finds both fields behind it too, checks
their EVPN routes and withdraws by their keys. The count of malformed
routes and the setting act the same in both orders.

Two attributes select the withdrawal: ATOMIC_AGGREGATE under `neighbor
path-attribute treat-as-withdraw`, and an ORIGIN with an undefined value
(RFC 7606 7.1). A third case is the MP_REACH_NLRI itself, with a next
hop bgpd does not take.

An UPDATE with the undefined ORIGIN always carries an MP_REACH_NLRI: RFC
7606 section 5.2 has a session reset for an attribute error in an UPDATE
without reachable NLRI, so treat-as-withdraw is the expected outcome
only with one. The withdrawal by policy has a valid attribute and is
also sent with an MP_UNREACH_NLRI alone.

leaf2 holds a type-5 route before each UPDATE. Each case first sends its
control, the same UPDATE with a well-formed route: the held route is
withdrawn and no malformed route is counted. The order "behind" is the
control of the order "front".
"""

import os
import struct
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib.topogen import get_topogen
from irb_edge_common import ROOT, check_vteps, config, edit_ok, expect, std_services
from irb_receive_common import (
    INJ_IP,
    _tgen,
    injector_peer,
    setup_module,  # pylint: disable=unused-import
    teardown_module,  # pylint: disable=unused-import
)
from irb_receive_malformed_common import (
    ESI,
    MAC_B,
    VALUES,
    accepted,
    attribute,
    check_more_updates,
    check_routes_deleted,
    check_routes_kept,
    check_session_reset,
    malformed_count,
    send_raw,
    session,
    set_handling,
    type2_nlri,
    type5_nlri,
    update,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.mgmtd,
    pytest.mark.skip(
        reason="not converted to the model yet: the EVPN files of leaf1, leaf2 and spine, and the run-time text of the modules"
    ),
]

# RFC 4271 5.1.6: ATOMIC_AGGREGATE, well-known discretionary, no value
ATOMIC_AGGREGATE = attribute(0x40, 6, b"")

# RFC 4271 5.1.1: ORIGIN has the values 0, 1 and 2. With AS_PATH and
# LOCAL_PREF these are the mandatory attributes of an iBGP UPDATE.
ORIGIN_UNDEFINED = (
    attribute(0x40, 1, b"\x03")
    + attribute(0x40, 2, b"")
    + attribute(0x40, 5, struct.pack("!I", 100))
)

HELD = type5_nlri()
# a well-formed route leaf2 does not hold, with another key than HELD
OTHER = type5_nlri(prefix_len=25)
# RFC 9136 3.2: ESI and gateway IP address both non-zero, the key of HELD
ESI_AND_GATEWAY = type5_nlri(esi=ESI, gateway="192.0.2.1")
# RFC 7432 7.2: a MAC Address Length other than 48, a route without key
MAC_LENGTH_40 = type2_nlri(MAC_B, mac_len=40)

HOWS = ["policy", "origin"]
ORDERS = ["front", "behind"]
FIELDS = ["reach", "unreach"]


# its run-time configuration is classic BGP text
CLASSIC_BGPD = True


def tgen_of_module():
    """The topology, also behind a failed test: each test here starts
    from a new session of the injector and sets what it needs itself, so
    the failure of one says nothing about the next."""
    return get_topogen()


def test_evpn_convergence():
    "Both leaves see each other as remote VTEP and take the standard sets."
    tgen = _tgen()
    expect(check_vteps, tgen, count=60)
    for name in ("leaf1", "leaf2"):
        edit_ok(tgen.gears[name], "merge", ROOT, std_services(name))


def attribute_policy(leaf2, on):
    """leaf2 treats an UPDATE of the injector with ATOMIC_AGGREGATE as
    withdrawn (`neighbor path-attribute treat-as-withdraw`), or not."""
    line = "neighbor %s path-attribute treat-as-withdraw 6" % INJ_IP
    config(
        leaf2, "configure terminal\nrouter bgp 65000\n" + (line if on else "no " + line)
    )


def send(tgen, messages):
    "The injector sends messages, leaf2 has handled them when this returns."
    leaf2 = tgen.gears["leaf2"]
    mark = session(leaf2)
    send_raw(tgen, messages)
    expect(check_more_updates, leaf2, mark, len(messages))


def check_counts(leaf2, malformed, withdrawn):
    """leaf2 counted malformed malformed EVPN routes and withdrawn
    UPDATEs treated as withdrawn for the injector."""
    got = (malformed_count(leaf2), session(leaf2)["prefixStats"]["withdrawn"])
    if got != (malformed, withdrawn):
        return (
            "leaf2 counted %d malformed routes and %d UPDATEs treated as "
            "withdrawn, expected %d and %d" % (got + (malformed, withdrawn))
        )
    return None


def hold(tgen, before):
    "leaf2 takes HELD next to the two routes of the session of before."
    send(tgen, [update(reach=[HELD])])
    expect(check_routes_kept, tgen.gears["leaf2"], before, 3)


def run(tgen, value, good, bad):
    """leaf2 holds HELD. The UPDATE good is treated as withdrawn and
    carries well-formed routes: HELD goes, no malformed route is counted,
    whatever value is. The UPDATE bad is good with one malformed route:
    it is counted once, HELD goes under withdraw-single-nlri and
    withdraw-update, disable-safi and reset-session act."""
    leaf2 = tgen.gears["leaf2"]
    set_handling(leaf2, value)
    before = accepted(tgen)
    malformed = malformed_count(leaf2)
    withdrawn = session(leaf2)["prefixStats"]["withdrawn"]

    hold(tgen, before)
    send(tgen, [good])
    expect(check_routes_kept, leaf2, before, 2)
    expect(check_counts, leaf2, malformed, withdrawn + 1)

    hold(tgen, before)
    send(tgen, [bad])
    if value in ("withdraw-single-nlri", "withdraw-update"):
        expect(check_routes_kept, leaf2, before, 2)
        expect(check_counts, leaf2, malformed + 1, withdrawn + 2)
    elif value == "disable-safi":
        expect(check_routes_deleted, leaf2, before)
        expect(check_counts, leaf2, malformed + 1, withdrawn + 2)
    else:
        expect(check_session_reset, leaf2, before)


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("how", HOWS)
@pytest.mark.parametrize("value", VALUES)
def test_withdrawing_attribute(value, how, order, field):
    """An attribute makes the UPDATE a withdrawal, by the policy of the
    neighbor (how policy) or by RFC 7606 (how origin), in front of or
    behind (order) the field that names HELD: an MP_REACH_NLRI that
    announces it again or an MP_UNREACH_NLRI that withdraws it (field).
    In both orders leaf2 finds the field, withdraws HELD, counts a
    malformed route in the field and acts on it as the setting says.
    With how origin the UPDATE that withdraws HELD also announces OTHER,
    so that it has reachable NLRI."""
    tgen = tgen_of_module()
    leaf2 = tgen.gears["leaf2"]
    injector_peer(leaf2)
    attribute_policy(leaf2, how == "policy")
    place = {"front" if order == "front" else "extra": ATOMIC_AGGREGATE}
    if how == "origin":
        place = {
            "front" if order == "front" else "extra": ORIGIN_UNDEFINED,
            "mandatory": False,
        }
    try:
        if field == "reach":
            good = update(reach=[HELD], **place)
            bad = update(reach=[ESI_AND_GATEWAY], **place)
        else:
            reach = [OTHER] if how == "origin" else []
            good = update(reach=reach, unreach=[HELD], **place)
            bad = update(reach=reach, unreach=[HELD, MAC_LENGTH_40], **place)
        run(tgen, value, good, bad)
    finally:
        attribute_policy(leaf2, False)


@pytest.mark.parametrize("value", VALUES)
def test_next_hop_not_taken(value):
    """The MP_REACH_NLRI itself makes the UPDATE a withdrawal: its next
    hop is a loopback address, which bgpd does not take. The NLRI field
    stands behind the next hop, whose length is in order, so leaf2 finds
    it: HELD is withdrawn, a malformed route in the field is counted and
    the setting acts."""
    tgen = tgen_of_module()
    good = update(reach=[HELD], next_hop="127.0.0.1")
    bad = update(reach=[ESI_AND_GATEWAY], next_hop="127.0.0.1")
    run(tgen, value, good, bad)


def check_reset_for_attribute_list(leaf2, before):
    """leaf2 dropped the session of before with the NOTIFICATION Malformed
    Attribute List (RFC 4271 6.3, Error Code 3, Subcode 1)."""
    result = check_session_reset(leaf2, before)
    if result:
        return result
    code = session(leaf2).get("lastErrorCodeSubcode")
    return None if code == "0301" else "leaf2: NOTIFICATION %s, expected 0301" % code


def test_reset_behind_withdrawing_attribute_wins():
    """An attribute behind the one that made the UPDATE a withdrawal
    keeps its own severity. The UPDATE has an ATOMIC_AGGREGATE in front,
    a withdrawal by the policy of the neighbor, and behind its
    MP_UNREACH_NLRI a second MP_UNREACH_NLRI, a session reset (RFC 7606
    section 3, item g). The control is the same UPDATE without the second
    MP_UNREACH_NLRI: HELD is withdrawn and the session stays. With it
    the session is reset."""
    tgen = tgen_of_module()
    leaf2 = tgen.gears["leaf2"]
    injector_peer(leaf2)
    attribute_policy(leaf2, True)
    second = attribute(0x80, 15, struct.pack("!HB", 25, 70) + bytes.fromhex(HELD))
    try:
        set_handling(leaf2, "withdraw-single-nlri")
        before = accepted(tgen)
        hold(tgen, before)
        send(tgen, [update(unreach=[HELD], front=ATOMIC_AGGREGATE)])
        expect(check_routes_kept, leaf2, before, 2)

        hold(tgen, before)
        send_raw(tgen, [update(unreach=[HELD], front=ATOMIC_AGGREGATE, extra=second)])
        expect(check_reset_for_attribute_list, leaf2, before)
    finally:
        attribute_policy(leaf2, False)
