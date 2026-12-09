# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the commands that make a neighbor or a peer-group answer and change,
command by command: the exact bytes and the result code of every answer,
taken from bgpd's vty socket, and the complete change of bgpd's running
configuration (lib/vty_recorder.py).

The tables are built like the ones of test_bgp_core_api_neighbor.py, on
neighbor_tables.py: each is a list of steps (context, command), what is
due is the recorded table of the same name under vty_rows_lifecycle/, taken from
the code before the commands were touched (pytest option --vty-record).
Every table starts from the configuration r1 starts with and passes
alone. remote-as of an address is the table remote_as of the main module.

The neighbors and groups the tables make: 192.0.2.50 to 192.0.2.54 and
2001:db8::60, nl-eth1 to nl-eth4 (names of interfaces r1 does not have),
the groups NLG, NLT, NLM, NLZ and NLR (NLX is never made), and, for
listening, the ranges in 198.51.100.0/24, 203.0.113.0/24, 192.0.2.64/26,
2001:db8:1::/48, 2001:db8:2::/48 and ::/0. 192.0.2.1 and 2001:db8::1 are
addresses of r1 itself (r1-eth0), in the default VRF only. The tables of
part 2 (removal, listening, password) remove neighbors and groups of the
baseline too: the next table starts from the baseline again.

A table sees no call out of a command: no listening socket opened, no
session reset, no router advertisement. The probe of the calls
(tests/bgpd/test_bgp_neighbor_cli_lifecycle.c) counts those.
"""

import os
import sys

import pytest
from lib import vty_recorder
from lib.mgmt_edit import config_loads_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_tables import (
    DEF,
    RED,
    observe,
    table_differences,
    tables_with_another_start,
)

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: the recorded vty answers of the classic neighbor commands"
    ),
]

ROWS = os.path.join(CWD, "vty_rows_lifecycle")

# The configuration tree of bgpd when r1 had started.
STARTED = {}


def step(command, context=None):
    "The step that gives the command in the default instance or in context."
    return (context or DEF, command)


# remote-as of a name: a group, the neighbor on an interface, neither.
# Refusals: "% Create the peer-group or interface first" for a name that is
# neither (NLG before it is made, nosuch, PG in RED). 65536.1 gets the
# parser's own answer: the ASNUM token takes exactly what asn_str2asn()
# takes (lib/asn.c, the same parse; the partial forms the token sees are
# no match on execution), so no input reaches "% Invalid peer AS: <as>".
# The row pins the parser, not that text.
REMOTE_AS_NAME = [
    step("neighbor NLG remote-as 65060"),
    step("neighbor NLG peer-group"),
    step("neighbor NLG remote-as 65060"),
    step("neighbor NLG remote-as 65060"),
    step("neighbor NLG remote-as 65061"),
    step("neighbor NLG remote-as internal"),
    step("neighbor NLG remote-as external"),
    step("neighbor NLG remote-as auto"),
    step("neighbor NLG remote-as 1.10"),
    step("neighbor NLG remote-as 0"),
    step("neighbor NLG remote-as 65536.1"),
    # the group's member follows the group, unless it has its own AS
    step("neighbor PG remote-as 65004"),
    step("neighbor 192.0.2.3 remote-as 65005"),
    step("neighbor PG remote-as 65006"),
    step("neighbor PG remote-as 65003"),
    # the neighbor on an interface: changed, nothing else
    step("neighbor r1-eth0 remote-as internal"),
    step("neighbor r1-eth0 remote-as 65007"),
    step("neighbor r1-eth0 remote-as external"),
    step("neighbor nosuch remote-as 65008"),
    step("neighbor PG remote-as 65003", RED),
    step("neighbor NLR peer-group", RED),
    step("neighbor NLR remote-as 65009", RED),
]

# no neighbor WORD remote-as: kept, the AS given is not looked at.
# Refusals: "% Create the peer-group or interface first" for nosuch and
# for PG in RED.
NO_REMOTE_AS_NAME = [
    step("no neighbor nosuch remote-as 1"),
    step("no neighbor PG remote-as 1"),
    step("no neighbor PG remote-as 65003"),
    step("neighbor PG remote-as 65003"),
    step("no neighbor r1-eth0 remote-as 65000"),
    step("no neighbor r1-eth0 remote-as external"),
    step("neighbor r1-eth0 remote-as external"),
    step("no neighbor PG remote-as 1", RED),
]

# The interface forms. Refusals: "% Name conflict with peer-group " (a
# space before the end of the line) for PG. Kept: the form without v6only
# removes v6only, a WORD that looks like an address names an interface.
# The handler would give an AS that asn_str2asn() does not take as none,
# but no input reaches that: the ASNUM token takes exactly what
# asn_str2asn() takes, so the row with 65536.1 pins the parser's answer
# and nothing of the handler.
INTERFACE = [
    step("neighbor nl-eth1 interface"),
    step("neighbor nl-eth1 interface"),
    step("neighbor nl-eth1 interface v6only"),
    step("neighbor nl-eth1 interface v6only"),
    step("neighbor nl-eth1 interface"),
    step("neighbor nl-eth1 interface remote-as 65010"),
    step("neighbor nl-eth1 interface remote-as internal"),
    step("neighbor nl-eth1 interface v6only remote-as external"),
    step("neighbor nl-eth1 interface remote-as auto"),
    step("neighbor nl-eth1 interface remote-as 65536.1"),
    step("neighbor nl-eth2 interface v6only"),
    step("neighbor nl-eth3 interface v6only remote-as 65011"),
    step("neighbor nl-eth4 interface remote-as 1.10"),
    step("neighbor PG interface"),
    step("neighbor PG interface remote-as 65012"),
    step("neighbor r1-eth0 interface"),
    step("neighbor r1-eth0 interface v6only"),
    step("neighbor r1-eth0 interface"),
    step("neighbor 192.0.2.9 interface"),
    step("neighbor nl-eth1 interface", RED),
]

# The interface forms with a group. Refusals behind the making of the
# neighbor (kept): "% Configure the peer-group first" for NLG before it is
# made and for PG in RED, "% Cannot change the peer-group. Deconfigure
# first" for nl-eth1 into PG.
INTERFACE_PEER_GROUP = [
    step("neighbor nl-eth1 interface peer-group NLG"),
    step("neighbor NLG peer-group"),
    step("neighbor nl-eth1 interface peer-group NLG"),
    step("neighbor nl-eth1 interface peer-group NLG"),
    step("neighbor nl-eth1 interface peer-group PG"),
    step("neighbor nl-eth2 interface v6only peer-group PG"),
    step("neighbor nl-eth2 interface peer-group PG"),
    step("neighbor nl-eth3 interface remote-as 65013"),
    step("neighbor nl-eth3 interface peer-group PG"),
    step("neighbor nl-eth1 interface peer-group PG", RED),
]

# The group itself. Refusal: "% Name conflict with interface: " (a space
# before the end of the line) for r1-eth0 in the default instance. Kept:
# in RED, which has no r1-eth0, a group of that name is made, and a WORD
# that looks like an address names a group.
PEER_GROUP = [
    step("neighbor NLG peer-group"),
    step("neighbor NLG peer-group"),
    step("neighbor PG peer-group"),
    step("neighbor r1-eth0 peer-group"),
    step("neighbor 192.0.2.9 peer-group"),
    step("neighbor NLG peer-group", RED),
    step("neighbor r1-eth0 peer-group", RED),
]

# Binding a member. Refusals: "% Configure the peer-group first" (NLG
# before it is made, PG in RED, 192.0.2.1 in RED: the self check reads
# the interfaces of RED's VRF), "% Cannot change the peer-group.
# Deconfigure first", "% Can not configure the local system as neighbor"
# (192.0.2.1, 2001:db8::1), "% Malformed address or name: nosuch",
# "% ebgp-multihop and ttl-security cannot be configured together" (both
# directions), and for NLZ either "% Specify remote-as or peer-group
# remote AS first" or, if the AS 0 is refused before, that refusal.
SET_PEER_GROUP = [
    step("neighbor 192.0.2.50 peer-group NLG"),
    step("neighbor NLG peer-group"),
    step("neighbor 192.0.2.50 peer-group NLG"),
    step("neighbor 192.0.2.50 peer-group NLG"),
    step("neighbor 192.0.2.50 peer-group PG"),
    step("neighbor 192.0.2.51 peer-group PG"),
    step("neighbor 192.0.2.2 peer-group PG"),
    step("neighbor 192.0.2.4 peer-group NLG"),
    step("neighbor 192.0.2.3 peer-group PG"),
    step("neighbor 192.0.2.1 peer-group PG"),
    step("neighbor 2001:db8::1 peer-group PG"),
    step("neighbor nosuch peer-group PG"),
    step("neighbor r1-eth0 peer-group NLG"),
    step("neighbor r1-eth0 peer-group PG"),
    step("neighbor NLT peer-group"),
    step("neighbor NLT remote-as 65014"),
    step("neighbor NLT ttl-security hops 2"),
    step("neighbor 192.0.2.52 remote-as 65014"),
    step("neighbor 192.0.2.52 ebgp-multihop 3"),
    step("neighbor 192.0.2.52 peer-group NLT"),
    step("neighbor NLM peer-group"),
    step("neighbor NLM remote-as 65016"),
    step("neighbor NLM ebgp-multihop 3"),
    step("neighbor 192.0.2.53 remote-as 65016"),
    step("neighbor 192.0.2.53 ttl-security hops 2"),
    step("neighbor 192.0.2.53 peer-group NLM"),
    step("neighbor NLZ peer-group"),
    step("neighbor NLZ remote-as 0"),
    step("neighbor 192.0.2.54 peer-group NLZ"),
    step("neighbor 192.0.2.6 peer-group PG", RED),
    step("neighbor 192.0.2.1 peer-group PG", RED),
]

# classic_only: the defaults of the instance reach only the neighbors made
# after them (peer_new() and peer_create()). Each knob is set, a neighbor
# by its address, one on an interface and a member are made, the old ones
# (192.0.2.2, r1-eth0, 192.0.2.3) keep what they had. No refusal is due.
# The writer prints what a neighbor or a group holds where it differs from
# the default as it is now (bgpd.h, peer_default_flag_line()): while the
# instance does not enforce the first AS, the ones made before print
# "neighbor X enforce-first-as", and 192.0.2.53, made then, prints "no
# neighbor 192.0.2.53 enforce-first-as" once it enforces again. The table
# classic_only_new_neighbor_enforce_first_as of
# test_bgp_core_api_neighbor_sequences.py also sets and removes the neighbor's
# own setting.
CLASSIC_ONLY_NEW_NEIGHBOR_DEFAULTS = [
    step("bgp default shutdown"),
    step("neighbor 192.0.2.50 remote-as 65050"),
    step("neighbor nl-eth1 interface remote-as external"),
    step("neighbor 192.0.2.51 peer-group PG"),
    step("no bgp default shutdown"),
    step("bgp default ipv6-unicast"),
    step("neighbor 2001:db8::60 remote-as 65060"),
    step("neighbor nl-eth2 interface remote-as external"),
    step("neighbor 192.0.2.52 peer-group PG"),
    step("no bgp default ipv6-unicast"),
    step("no bgp enforce-first-as"),
    step("neighbor 192.0.2.53 remote-as 65053"),
    step("bgp enforce-first-as"),
    step("bgp default software-version-capability"),
    step("bgp default link-local-capability"),
    step("bgp default dynamic-capability"),
    step("neighbor 192.0.2.54 remote-as 65054"),
    step("neighbor nl-eth3 interface remote-as external"),
    step("no bgp default software-version-capability"),
    step("no bgp default link-local-capability"),
    step("no bgp default dynamic-capability"),
]

# Part 2: removing a neighbor, a group or a member, listening, the password.

# no neighbor with an address or a name. Kept: an address without a
# neighbor answers success, the AS given is not looked at, a name that is
# the neighbor on an interface removes it. Refusals: "% Create the
# peer-group first" for r1-eth0 once it is gone, nosuch and PG in RED,
# "%Peer-group PG is attached to 1 listen-range(s), delete them first" and
# the same with NLG and 2 (no space behind the "%", the count of the first
# address family with a range).
NO_NEIGHBOR = [
    step("no neighbor 192.0.2.50"),
    step("neighbor 192.0.2.50 remote-as 65050"),
    step("no neighbor 192.0.2.50 remote-as 65099"),
    step("neighbor 2001:db8::60 remote-as 65060"),
    step("no neighbor 2001:db8::60"),
    step("neighbor 192.0.2.51 remote-as 65051"),
    step("neighbor 192.0.2.51 capability extended-nexthop"),
    step("no neighbor 192.0.2.51"),
    step("no neighbor 192.0.2.3"),
    step("no neighbor 192.0.2.2 remote-as internal"),
    step("no neighbor r1-eth0"),
    step("no neighbor r1-eth0"),
    step("neighbor 192.0.2.52 peer-group PG"),
    step("no neighbor PG"),
    step("no bgp listen range 192.0.2.128/25 peer-group PG"),
    step("no neighbor PG"),
    step("no neighbor nosuch"),
    step("neighbor NLG peer-group"),
    step("neighbor NLG remote-as 65070"),
    step("bgp listen range 2001:db8:1::/48 peer-group NLG"),
    step("bgp listen range 2001:db8:2::/48 peer-group NLG"),
    step("no neighbor NLG"),
    step("no neighbor 192.0.2.6", RED),
    step("no neighbor 192.0.2.6", RED),
    step("no neighbor PG", RED),
]

# no neighbor WORD interface. Kept: v6only, the group and the AS given are
# not looked at. Refusals: "% Create the bgp interface first" for nl-eth1
# before it is made, PG, 192.0.2.2 (a WORD that looks like an address) and
# r1-eth0 in RED.
NO_NEIGHBOR_INTERFACE = [
    step("no neighbor nl-eth1 interface"),
    step("neighbor nl-eth1 interface v6only"),
    step("no neighbor nl-eth1 interface remote-as 65000"),
    step("neighbor nl-eth2 interface remote-as external"),
    step("no neighbor nl-eth2 interface v6only peer-group PG"),
    step("no neighbor r1-eth0 interface"),
    step("no neighbor PG interface"),
    step("no neighbor 192.0.2.2 interface"),
    step("no neighbor r1-eth0 interface", RED),
]

# no neighbor WORD peer-group. Refusals: "% Create the peer-group first"
# for NLG before it is made and after, r1-eth0 and NLR in RED at the end;
# "%Peer-group PG is attached to 1 listen-range(s), delete them first",
# then with 2. The group goes with its members.
NO_PEER_GROUP = [
    step("no neighbor NLG peer-group"),
    step("neighbor NLG peer-group"),
    step("no neighbor NLG peer-group"),
    step("neighbor NLG peer-group"),
    step("neighbor NLG remote-as 65070"),
    step("neighbor 192.0.2.50 peer-group NLG"),
    step("neighbor 192.0.2.51 remote-as 65051"),
    step("neighbor 192.0.2.51 peer-group NLG"),
    step("neighbor nl-eth1 interface peer-group NLG"),
    step("no neighbor NLG peer-group"),
    step("no neighbor NLG peer-group"),
    step("no neighbor PG peer-group"),
    step("bgp listen range 192.0.2.64/26 peer-group PG"),
    step("no neighbor PG peer-group"),
    step("no bgp listen range 192.0.2.64/26 peer-group PG"),
    step("no bgp listen range 192.0.2.128/25 peer-group PG"),
    step("no neighbor PG peer-group"),
    step("no neighbor r1-eth0 peer-group"),
    step("neighbor NLR peer-group", RED),
    step("no neighbor NLR peer-group", RED),
    step("no neighbor NLR peer-group", RED),
]

# no neighbor X peer-group G. Kept: X is deleted whatever group it is in,
# also in none, with the settings of its own. Refusals: "% Configure the
# peer-group first" for NLG before it is made and for PG in RED, "% Specify
# remote-as or peer-group commands first" for 192.0.2.50 once it is gone,
# "% Malformed address or name: nosuch" and "% Malformed address or name:
# PG" (a group is no neighbor).
NO_SET_PEER_GROUP = [
    step("no neighbor 192.0.2.3 peer-group PG"),
    step("neighbor 192.0.2.3 peer-group PG"),
    step("no neighbor 192.0.2.3 peer-group NLG"),
    step("neighbor NLG peer-group"),
    step("no neighbor 192.0.2.3 peer-group NLG"),
    step("no neighbor 192.0.2.2 peer-group PG"),
    step("neighbor 192.0.2.50 peer-group PG"),
    step("neighbor 192.0.2.50 description own"),
    step("neighbor 192.0.2.50 timers 10 30"),
    step("no neighbor 192.0.2.50 peer-group NLG"),
    step("no neighbor 192.0.2.50 peer-group PG"),
    step("no neighbor nosuch peer-group PG"),
    step("no neighbor PG peer-group PG"),
    step("no neighbor r1-eth0 peer-group PG"),
    step("no neighbor 192.0.2.6 peer-group PG", RED),
]

# bgp listen range. Refusals: "% Configure the peer-group first" (NLG
# before it is made, NLX, PG in RED), "% Specify remote-as or peer-group
# remote AS first" (NLG without an AS), "% Same listen range is attached to
# peer-group NLG" (for PG and for NLX, which is not looked up), "% Listen
# range overlaps with existing listen range" (198.51.100.128/25,
# 198.51.0.0/16, 0.0.0.0/0, 2001:db8:1::/48 under ::/0), "% Malformed
# listen range (link-local address)". Kept: the range in place, also as
# 198.51.100.7/24, answers success. A warning, with success: "% Listen
# range ::/0 of peer-group NLG accepts connections from any address without
# a password", not given once NLG has a password.
LISTEN_RANGE = [
    step("bgp listen range 198.51.100.0/24 peer-group NLG"),
    step("neighbor NLG peer-group"),
    step("bgp listen range 198.51.100.0/24 peer-group NLG"),
    step("neighbor NLG remote-as 65070"),
    step("bgp listen range 198.51.100.0/24 peer-group NLG"),
    step("bgp listen range 198.51.100.0/24 peer-group NLG"),
    step("bgp listen range 198.51.100.7/24 peer-group NLG"),
    step("bgp listen range 198.51.100.0/24 peer-group PG"),
    step("bgp listen range 198.51.100.0/24 peer-group NLX"),
    step("bgp listen range 198.51.100.128/25 peer-group NLG"),
    step("bgp listen range 198.51.0.0/16 peer-group NLX"),
    step("bgp listen range 203.0.113.0/24 peer-group NLX"),
    step("bgp listen range 192.0.2.128/25 peer-group PG"),
    step("bgp listen range fe80::/64 peer-group NLG"),
    step("bgp listen range ::/0 peer-group NLG"),
    step("bgp listen range 0.0.0.0/0 peer-group NLG"),
    step("bgp listen range 2001:db8:1::/48 peer-group PG"),
    step("no bgp listen range ::/0 peer-group NLG"),
    step("neighbor NLG password secret1"),
    step("bgp listen range ::/0 peer-group NLG"),
    step("bgp listen range 198.51.100.0/24 peer-group PG", RED),
    step("neighbor NLR peer-group", RED),
    step("neighbor NLR remote-as 65080", RED),
    step("bgp listen range 198.51.100.0/24 peer-group NLR", RED),
]

# no bgp listen range. Refusals: "% Peer-group does not exist" (NLG before
# it is made, NLX, PG in RED), "% Range specified cannot be deleted because
# it is not part of current config." (a range of another group, a range of
# no group), "% Malformed listen range (link-local address)". Kept: the
# range is found after the mask (198.51.100.9/24).
NO_LISTEN_RANGE = [
    step("no bgp listen range 198.51.100.0/24 peer-group NLG"),
    step("no bgp listen range 198.51.100.0/24 peer-group PG"),
    step("no bgp listen range 192.0.2.128/25 peer-group NLX"),
    step("neighbor NLG peer-group"),
    step("neighbor NLG remote-as 65070"),
    step("bgp listen range 198.51.100.0/24 peer-group NLG"),
    step("no bgp listen range 198.51.100.0/24 peer-group PG"),
    step("no bgp listen range 192.0.2.128/25 peer-group NLG"),
    step("no bgp listen range 198.51.100.9/24 peer-group NLG"),
    step("no bgp listen range 192.0.2.128/25 peer-group PG"),
    step("no bgp listen range 192.0.2.128/25 peer-group PG"),
    step("no bgp listen range fe80::/64 peer-group PG"),
    step("no bgp listen range 192.0.2.128/25 peer-group PG", RED),
]

# bgp listen limit, thin: the handlers stay. Kept: the removal does not
# look at the number given. 0 and 65536 are refused by the parser (its own
# answer, no handler runs). No other refusal is due.
LISTEN_LIMIT = [
    step("bgp listen limit 1"),
    step("bgp listen limit 65535"),
    step("bgp listen limit 100"),
    step("bgp listen limit 7"),
    step("bgp listen limit 0"),
    step("bgp listen limit 65536"),
    step("no bgp listen limit 9"),
    step("bgp listen limit 7"),
    step("no bgp listen limit"),
    step("no bgp listen limit"),
    step("bgp listen limit 5", RED),
]

# neighbor password and its removal. Refusals: "% Invalid value" (81
# characters), "% Specify remote-as or peer-group commands first"
# (192.0.2.99, nosuch, 192.0.2.2 in RED). Kept: the removal does not look at
# the password given; a member with a password of its own keeps it when the
# group's changes and inherits the group's when it is removed. A warning,
# with success, behind the removal of NLG's password: "% Listen range ::/0
# of peer-group NLG accepts connections from any address without a
# password". "% Error while applying TCP-Sig to session(s)" would be a
# refusal of the socket of r1: none is expected, the probe forces it.
PASSWORD = [
    step("neighbor 192.0.2.2 password secret1"),
    step("neighbor 192.0.2.2 password secret1"),
    step("neighbor 192.0.2.2 password secret2"),
    step("neighbor 192.0.2.2 password " + "a" * 81),
    step("neighbor 192.0.2.2 password " + "b" * 80),
    step("neighbor 192.0.2.2 password x"),
    step("no neighbor 192.0.2.2 password"),
    step("no neighbor 192.0.2.2 password"),
    step("neighbor PG password grp1"),
    step("neighbor 192.0.2.3 password own1"),
    step("neighbor PG password grp2"),
    step("no neighbor 192.0.2.3 password wrong"),
    step("no neighbor PG password"),
    step("neighbor r1-eth0 password if1"),
    step("no neighbor r1-eth0 password"),
    step("neighbor 192.0.2.99 password x"),
    step("neighbor nosuch password x"),
    step("no neighbor nosuch password"),
    step("neighbor NLG peer-group"),
    step("neighbor NLG remote-as 65070"),
    step("neighbor NLG password grp1"),
    step("bgp listen range ::/0 peer-group NLG"),
    step("no neighbor NLG password"),
    step("neighbor 192.0.2.6 password red1", RED),
    step("no neighbor 192.0.2.6 password", RED),
    step("neighbor 192.0.2.2 password x", RED),
]

TABLES = {
    "remote_as_name": REMOTE_AS_NAME,
    "no_remote_as_name": NO_REMOTE_AS_NAME,
    "interface": INTERFACE,
    "interface_peer_group": INTERFACE_PEER_GROUP,
    "peer_group": PEER_GROUP,
    "set_peer_group": SET_PEER_GROUP,
    "classic_only_new_neighbor_defaults": CLASSIC_ONLY_NEW_NEIGHBOR_DEFAULTS,
    "no_neighbor": NO_NEIGHBOR,
    "no_neighbor_interface": NO_NEIGHBOR_INTERFACE,
    "no_peer_group": NO_PEER_GROUP,
    "no_set_peer_group": NO_SET_PEER_GROUP,
    "listen_range": LISTEN_RANGE,
    "no_listen_range": NO_LISTEN_RANGE,
    "listen_limit": LISTEN_LIMIT,
    "password": PASSWORD,
}


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    config_loads_ok(tgen.gears["r1"])
    STARTED["tree"] = observe(tgen.gears["r1"])
    yield tgen
    tgen.stop_topology()


def test_tables_start_alike(tgen):
    """Every recorded table of this module starts from the configuration r1
    starts with."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    if vty_recorder.recording():
        pytest.skip("the tables are being recorded")
    other = tables_with_another_start(ROWS, set(TABLES), STARTED["tree"])
    assert not other, "tables with another start: %s" % other


@pytest.mark.parametrize("name", sorted(TABLES))
def test_table(tgen, name):
    "The steps of the table answer and change what its recorded table says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bad = table_differences(
        tgen.gears["r1"],
        STARTED["tree"],
        TABLES[name],
        ROWS,
        name,
        tgen.logdir,
    )
    assert not bad, "\n".join(bad)
