#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A segment changes its mode or port-mode-capability on sessions that are up: its routes
are sent again with what it says now, the other leaf hears it, and both elect by it.
See election_lab.py for the topology.
"""

import os
import sys

import pytest
from lib import evpn_wire as wire
from lib import topotest
from lib.evpn_df_election import AC_DF, MODULO, PORT_MODE, say
from lib.evpn_segment import segment_entry, segment_path
from lib.mgmt_edit import edits_ok

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

import election_lab as lab
from election_lab import LO, ONE, OTHER, PAIR, PREFERENCE

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn, pytest.mark.mgmtd]

# a link that the sign held has to come up, and a new forwarder waits 3 s
CHANGE = 30
# what a leaf says in each mode with modulo, and by the capability set to false
SAYS = {
    ("all-active", True): AC_DF,
    ("single-active", True): AC_DF,
    ("port-active", True): PORT_MODE,
    ("port-active", False): 0,
}
NAMES = {AC_DF: ["AC-DF"], PORT_MODE: ["port-mode"], 0: []}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    yield from lab.lab(request)


@pytest.fixture(name="leaves")
def fixture_leaves(tgen):
    "Both leaves elect, and have the entries of the start again behind the case."
    lab.start(tgen, limit=30)
    yield tgen
    for name in PAIR:
        lab.edit_segment(tgen.gears[name], ONE)


def configured(tgen, name, mode, capability=True):
    leaf = tgen.gears[name]
    body = segment_entry(ONE.port, ONE.esi, preference=PREFERENCE[ONE][name])
    entry = body["frr-services:ethernet-segment"][0]
    entry["mode"] = mode
    entry["df-election"]["algorithm"] = "modulo"
    if not capability:
        entry["df-election"]["port-mode-capability"] = False
    edits_ok(leaf, [("replace", segment_path(ONE.port), body)])
    return say(MODULO, SAYS[(mode, capability)])


def communities(tgen, name):
    """The octets of the DF Election community of the leaf's Ethernet Segment route and of
    the ESI Label of its Ethernet A-D route per ES, as its neighbor has them now."""
    out = []
    for route in tgen.exabgp.rib(LO[name]).values():
        if route.get("esi") != ONE.esi:
            continue
        if route["type"] == wire.ES or (
            route["type"] == wire.AD and route["etag"] == wire.MAX_ET
        ):
            octets = bytes(route["attrs"][16][1])
            each = [octets[at : at + 8] for at in range(0, len(octets), 8)]
            out += [one.hex() for one in each if one[:2] in (b"\x06\x06", b"\x06\x01")]
    return sorted(out)


def heard(tgen, name, other):
    "What bgpd of the leaf has of the other one, and whether it elects for the port."
    election = lab.bgp_segment(tgen.gears[name]).get("election", {})
    said = [
        (member["algorithm"], member["capabilities"])
        for member in election.get("members", [])
        if member["originator"] == LO[other]
    ]
    return said, election.get("portModeInUse")


def said_and_elected(tgen, mode, says, what):
    "leaf1 has mode, and says: {leaf: its DF Election community}."
    label = wire.esi_label_ec(single_active=mode != "all-active")
    topotest.expect_within(
        lambda: communities(tgen, "leaf1"),
        sorted([says["leaf1"].hex(), label.hex()]),
        lab.SOON,
        what + ": the octets of leaf1",
    )
    bits = {name: int.from_bytes(says[name][3:5], "big") for name in PAIR}
    port = all(value & PORT_MODE for value in bits.values())
    for name, other in (PAIR, PAIR[::-1]):
        topotest.expect_within(
            lambda name=name, other=other: heard(tgen, name, other),
            ([("modulo", NAMES[bits[other]])], port),
            lab.SOON,
            "%s: %s has heard it" % (what, name),
        )
    want = lab.elected({name: [says[name]] for name in PAIR})
    whole = [vlans for vlans in want.values() if vlans == lab.ALL]
    assert bool(whole) == port, want
    lab.opened(tgen, {**want, **OTHER}, what, CHANGE)


def test_a_leaf_becomes_port_active_and_back(leaves):
    "leaf2 is port-active all the time, so the word of leaf1 decides for both."
    says = {"leaf2": configured(leaves, "leaf2", "port-active")}
    for mode in ("single-active", "port-active", "single-active", "port-active"):
        says["leaf1"] = configured(leaves, "leaf1", mode)
        said_and_elected(leaves, mode, says, "leaf1 is " + mode)


def test_the_capability_off_and_on(leaves):
    says = {name: configured(leaves, name, "port-active") for name in PAIR}
    said_and_elected(leaves, "port-active", says, "both say it")
    for capability in (False, True):
        says["leaf1"] = configured(leaves, "leaf1", "port-active", capability)
        what = "the capability of leaf1 is %s" % capability
        said_and_elected(leaves, "port-active", says, what)


def test_both_leaves_from_all_active_and_back(leaves):
    "The ESI Label changes with it."
    for mode in ("all-active", "port-active", "all-active"):
        says = {name: configured(leaves, name, mode) for name in PAIR}
        said_and_elected(leaves, mode, says, "both are " + mode)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
