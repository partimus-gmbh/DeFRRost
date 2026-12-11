#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Dynamic neighbors of the model in l3vpn default, seen at r2 and r3
(bgpd --model), r1 configured through mgmtd only (dynamic_lib.py):

- acceptance with each kind of remote-as of the group (a number, external,
  auto, internal), over IPv4 and IPv6; the shows of r1;
- each change a commit makes to a live dynamic neighbor: a setting that
  acts on no session (it stays), one that resets it (one Cease, it comes
  back), a wider range of the same group (it stays), its range moved to
  another group that accepts its session (it stays, a member of the new
  group), a narrowed range (Cease "peer de-configured"), the group
  disabled (Cease "administrative shutdown");
- the limit: lowered below the count keeps the neighbors, refuses the next;
- a configured neighbor wins at the apply and at the accept, an interface
  neighbor at the address it derives as well;
- MD5 by the group's password;
- refusals of the rules through mgmtd;
- a restart of r1's bgpd: the ranges of its running tree come back.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from dynamic_lib import (
    ADMIN_SHUTDOWN,
    BGP,
    CONFIG_CHANGE,
    INSTANCE,
    MODULE,
    R1,
    R1_V6,
    R2,
    R2_V6,
    R3,
    UNCONFIGURED,
    at,
    backend,
    commit,
    dynamic,
    dynamic_count,
    established,
    group,
    loads_ok,
    neighbor,
    no_peer,
    peer_to,
    ranges,
    remove,
    replace_ranges,
    restart_bgpd,
    session,
    start,
    stays_down,
    stays_up,
    told,
    told_down,
    wait_for,
)
from lib.mgmt_edit import edit_refused, edits_ok

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

# The groups of the kinds of remote-as, and V6 for IPv6 unicast only.
GROUPS = [
    group("NUM", 65002),
    group("EXT", "external"),
    group("AUTO", "auto"),
    group("INT", "internal"),
    group(
        "V6",
        65002,
        **{
            "address-family": {
                "ipv4-unicast": {"admin-state": "disable"},
                "ipv6-unicast": {"admin-state": "enable"},
            }
        }
    ),
]


def member_of(r1, address, name):
    "A check: r1's peer at address is a member of the group name."

    def check():
        got = neighbor(r1, address).get("peerGroup")
        if got == name:
            return None
        return "r1: the peer %s is in %s, not %s" % (address, got, name)

    return check


def back_up(router, before):
    "A check: router's session to r1 is Established on a connection after before."

    def check():
        now = session(router, R1)
        if neighbor(router, R1).get("bgpState") != "Established":
            return "%s: the session to r1 is down" % router.name
        if now["connections"] <= before["connections"]:
            return "%s: no new session since %s" % (router.name, before)
        return None

    return check


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start(request)
    yield tgen
    tgen.stop_topology()


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_each_kind_of_remote_as_is_accepted(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    data = dict(INSTANCE)
    data["group"] = GROUPS
    data.update(ranges(("192.0.2.2/32", "NUM"), ("192.0.2.3/32", "INT")))
    commit(r1, data)
    peer_to(r2, 65002)
    peer_to(r3, 65001)
    wait_for(dynamic(r1, R2), "r2 as a dynamic neighbor of a number")
    wait_for(dynamic(r1, R3), "r3 as a dynamic neighbor of internal")
    wait_for(dynamic_count(r1, 2), "the count of r1")

    # the range moves to another group that accepts r2: the session stays;
    # r2's next session is accepted by that group
    for name in ("EXT", "AUTO", "NUM"):
        before = session(r2, R1)
        replace_ranges(r1, ("192.0.2.2/32", name), ("192.0.2.3/32", "INT"))
        wait_for(stays_up(r2, R1, before), "the move to %s touched r2's session" % name)
        wait_for(member_of(r1, R2, name), "r2 is no member of %s" % name)
        r2.vtysh_cmd("clear bgp %s" % R1)
        wait_for(back_up(r2, before), "r2's next session under %s" % name)
        wait_for(dynamic(r1, R2), "r2 as a dynamic neighbor of %s" % name)


def test_ipv6_is_accepted(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    replace_ranges(
        r1, ("192.0.2.2/32", "NUM"), ("192.0.2.3/32", "INT"), ("2001:db8::/64", "V6")
    )
    peer_to(r2, 65002, address=R1_V6)
    wait_for(dynamic(r1, R2_V6, afi="ipv6"), "r2 over IPv6 as a dynamic neighbor")
    wait_for(dynamic_count(r1, 3), "the count of r1")


def test_the_peer_group_shows_its_ranges_and_members(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    reply = json.loads(r1.vtysh_cmd("show bgp peer-group V6 json"))
    assert "V6" in reply, "no peer-group V6: %s" % reply
    shown = reply["V6"].get("dynamicRanges", {}).get("IPv6", {})
    assert shown.get("ranges") == ["2001:db8::/64"], "the ranges of V6: %s" % reply
    reply = json.loads(r1.vtysh_cmd("show bgp peer-group NUM json"))
    assert "NUM" in reply, "no peer-group NUM: %s" % reply
    shown = reply["NUM"].get("dynamicRanges", {}).get("IPv4", {})
    assert shown.get("ranges") == ["192.0.2.2/32"], "the ranges of NUM: %s" % reply
    assert R2 in reply["NUM"].get("members", {}), "the members of NUM: %s" % reply
    text = r1.vtysh_cmd("show bgp state-text")
    assert " bgp listen range 192.0.2.2/32 peer-group NUM" in text, text


def test_a_setting_that_acts_on_no_session_keeps_it(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    commit(r1, {"group": [group("NUM", 65002, description="dynamic")]})
    wait_for(stays_up(r2, R1, before), "r2's session after a description")


def test_a_setting_that_resets_resets_once(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    commit(
        r1,
        {"group": [group("NUM", 65002, **{"open-extended-optional-parameters": True})]},
    )
    wait_for(told(r2, R1, before, CONFIG_CHANGE), "r2 after a resetting setting")
    wait_for(dynamic(r1, R2), "r2 back as a dynamic neighbor")
    before = session(r2, R1)
    remove(r1, "/group[name='NUM']/open-extended-optional-parameters")
    wait_for(told(r2, R1, before, CONFIG_CHANGE), "r2 after the setting went")


def test_a_wider_range_of_the_same_group_keeps_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    wait_for(dynamic(r1, R2), "r2 as a dynamic neighbor")
    before = session(r2, R1)
    replace_ranges(
        r1, ("192.0.2.0/31", "NUM"), ("192.0.2.2/31", "NUM"), ("2001:db8::/64", "V6")
    )
    # r3 lies in 192.0.2.2/31 of NUM now: it comes back as a member of NUM
    wait_for(stays_up(r2, R1, before), "r2's session after a wider range")


def test_a_narrowed_range_removes_the_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    replace_ranges(r1, ("192.0.2.0/31", "NUM"), ("2001:db8::/64", "V6"))
    wait_for(told_down(r2, R1, before, UNCONFIGURED), "r2 after the range narrowed")
    wait_for(no_peer(r1, R2), "r1 after the range narrowed")
    stays_down(r2, R1)
    replace_ranges(
        r1, ("192.0.2.2/32", "NUM"), ("192.0.2.3/32", "INT"), ("2001:db8::/64", "V6")
    )
    wait_for(dynamic(r1, R2), "r2 back as a dynamic neighbor")
    wait_for(dynamic(r1, R3), "r3 back as a dynamic neighbor")


def test_a_disabled_group_shuts_its_neighbors_down(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    commit(r1, {"group": [group("NUM", 65002, **{"admin-state": "disable"})]})
    wait_for(told_down(r2, R1, before, ADMIN_SHUTDOWN), "r2 after the group's shutdown")
    stays_down(r2, R1)
    remove(r1, "/group[name='NUM']/admin-state")
    wait_for(dynamic(r1, R2), "r2 back as a dynamic neighbor")


def test_a_lowered_limit_keeps_the_neighbors_and_refuses_the_next(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    wait_for(dynamic_count(r1, 3), "the count of r1")
    before = session(r2, R1)
    commit(r1, {"dynamic-neighbors": {"maximum": 2}})
    wait_for(stays_up(r2, R1, before), "r2's session after the limit")
    wait_for(dynamic_count(r1, 3), "the count of r1 above its limit")
    # r3 resets its session: at 2 of 2 its next connection is refused
    commit(r3, {"neighbor": [{"address": R1, "admin-state": "disable"}]})
    wait_for(dynamic_count(r1, 2), "the count of r1 without r3")
    remove(r3, at(R1, "/admin-state"))
    stays_down(r3, R1)
    wait_for(no_peer(r1, R3), "r1 refused r3 at its limit")
    remove(r1, "/dynamic-neighbors/maximum")
    wait_for(dynamic(r1, R3), "r3 back under the default limit")


def test_a_configured_neighbor_wins_at_the_apply_and_at_the_accept(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    commit(
        r1,
        {
            "neighbor": [
                {"address": R2, "remote-as": 65002, "transport": {"passive-mode": True}}
            ]
        },
    )
    # removed at the apply, the reconnect finds the configured neighbor
    wait_for(told(r2, R1, before, UNCONFIGURED), "r2 after r1 configured it")
    wait_for(dynamic(r1, R2, is_dynamic=False), "r2 as a configured neighbor")
    before = session(r2, R1)
    remove(r1, "/neighbor[address='%s']" % R2)
    wait_for(told(r2, R1, before, UNCONFIGURED), "r2 after the neighbor went")
    wait_for(dynamic(r1, R2), "r2 back as a dynamic neighbor")


def test_an_interface_neighbor_wins_at_its_derived_address(tgen):
    "An interface neighbor added while a dynamic neighbor has its address."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.cmd_raises("ip address add 10.0.0.1/30 dev r1-eth0")
    r2.cmd_raises("ip address add 10.0.0.2/30 dev r2-eth0")
    replace_ranges(
        r1,
        ("192.0.2.2/32", "NUM"),
        ("192.0.2.3/32", "INT"),
        ("2001:db8::/64", "V6"),
        ("10.0.0.0/30", "NUM"),
    )
    peer_to(r2, 65002, address="10.0.0.1")
    wait_for(dynamic(r1, "10.0.0.2"), "r2 as a dynamic neighbor at 10.0.0.2")
    before = session(r2, "10.0.0.1")
    commit(
        r1,
        {
            "interface-neighbor": [
                {
                    "interface": "r1-eth0",
                    "remote-as": 65002,
                    "transport": {"passive-mode": True},
                }
            ]
        },
    )
    wait_for(
        told(r2, "10.0.0.1", before, UNCONFIGURED),
        "r2 after r1 configured the interface neighbor",
    )
    wait_for(dynamic(r1, "r1-eth0", is_dynamic=False), "r2 as r1's interface neighbor")
    wait_for(no_peer(r1, "10.0.0.2"), "r1 runs no dynamic neighbor at 10.0.0.2")

    remove(r1, "/interface-neighbor[interface='r1-eth0']")
    remove(r2, at("10.0.0.1"))
    replace_ranges(
        r1, ("192.0.2.2/32", "NUM"), ("192.0.2.3/32", "INT"), ("2001:db8::/64", "V6")
    )
    r1.cmd_raises("ip address del 10.0.0.1/30 dev r1-eth0")
    r2.cmd_raises("ip address del 10.0.0.2/30 dev r2-eth0")
    wait_for(dynamic(r1, R2), "r2 still a dynamic neighbor at its address")


def test_md5_by_the_password_of_the_group(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"group": [group("NUM", 65002, **{"tcp-md5-password": "dyn-secret"})]})
    wait_for(no_peer(r1, R2), "r2 without the key")
    stays_down(r2, R1)
    commit(r2, {"neighbor": [{"address": R1, "tcp-md5-password": "dyn-secret"}]})
    wait_for(established(r2, R1), "r2 with the key")
    wait_for(dynamic(r1, R2), "r2 as a dynamic neighbor with the key")
    remove(r2, at(R1, "/tcp-md5-password"))
    remove(r1, "/group[name='NUM']/tcp-md5-password")
    wait_for(dynamic(r1, R2), "r2 as a dynamic neighbor without the key")


def test_md5_on_ranges_of_every_address(tgen):
    "A password on 0.0.0.0/0 and ::/0 keeps out a neighbor without it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(
        r1,
        {
            "group": [
                group("NUM", 65002, **{"tcp-md5-password": "zero-secret"}),
                {"name": "V6", "tcp-md5-password": "zero-secret"},
            ]
        },
    )
    replace_ranges(r1, ("0.0.0.0/0", "NUM"), ("::/0", "V6"))
    wait_for(no_peer(r1, R2), "r2 without the key of 0.0.0.0/0")
    wait_for(no_peer(r1, R2_V6, afi="ipv6"), "r2 without the key of ::/0")
    stays_down(r2, R1)
    stays_down(r2, R1_V6)
    commit(
        r2,
        {
            "neighbor": [
                {"address": R1, "tcp-md5-password": "zero-secret"},
                {"address": R1_V6, "tcp-md5-password": "zero-secret"},
            ]
        },
    )
    wait_for(dynamic(r1, R2), "r2 with the key of 0.0.0.0/0")
    wait_for(dynamic(r1, R2_V6, afi="ipv6"), "r2 with the key of ::/0")
    edits_ok(
        r2,
        [
            ("remove", BGP + at(R1, "/tcp-md5-password"), None),
            ("remove", BGP + at(R1_V6, "/tcp-md5-password"), None),
        ],
    )
    remove(r1, "/group[name='NUM']/tcp-md5-password")
    remove(r1, "/group[name='V6']/tcp-md5-password")
    replace_ranges(
        r1, ("192.0.2.2/32", "NUM"), ("192.0.2.3/32", "INT"), ("2001:db8::/64", "V6")
    )
    wait_for(dynamic(r1, R2), "r2 back as a dynamic neighbor")
    wait_for(dynamic(r1, R2_V6, afi="ipv6"), "r2 back over IPv6")
    wait_for(dynamic(r1, R3), "r3 back as a dynamic neighbor")


# A range of a group without remote-as, ranges that overlap, a link-local range.
REFUSED = [
    (
        {
            "group": [{"name": "BARE"}],
            "dynamic-neighbors": {
                "range": [{"prefix": "198.51.100.0/24", "group": "BARE"}]
            },
        },
        "group BARE sets no remote-as: a dynamic neighbor takes its remote-as "
        "from the group of its range",
    ),
    (
        {"dynamic-neighbors": {"range": [{"prefix": "192.0.2.0/24", "group": "EXT"}]}},
        "the ranges of an instance do not overlap, so that an address has one group",
    ),
    (
        {"dynamic-neighbors": {"range": [{"prefix": "fe80::/64", "group": "V6"}]}},
        "lies in fe80::/10: a range takes no link-local addresses",
    ),
]


@pytest.mark.parametrize(
    "data,message", REFUSED, ids=["no-remote-as", "overlap", "link-local"]
)
def test_the_rules_refuse_through_mgmtd(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(r1, "merge", BGP, {MODULE: data}, message, BGP)


def test_a_restart_of_bgpd_brings_the_ranges_back(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    restart_bgpd(r1, peers=[(r2, R1), (r3, R1)])
    wait_for(dynamic(r1, R2), "r2 as a dynamic neighbor after the restart")
    wait_for(dynamic(r1, R3), "r3 as a dynamic neighbor after the restart")
    wait_for(dynamic(r1, R2_V6, afi="ipv6"), "r2 over IPv6 after the restart")
    text = r1.vtysh_cmd("show bgp state-text")
    assert " bgp listen range 2001:db8::/64 peer-group V6" in text, text


def test_edits_remove_every_range(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    edits_ok(r1, [("remove", BGP + "/dynamic-neighbors", None)])
    wait_for(told_down(r2, R1, before, UNCONFIGURED), "r2 after the ranges went")
    wait_for(dynamic_count(r1, 0), "the count of r1")
