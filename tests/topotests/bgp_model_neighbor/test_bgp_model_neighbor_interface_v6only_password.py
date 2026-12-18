#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The TCP MD5 key of an interface neighbor follows its derived address,
also from one family to the other. r1 (bgpd --model) has the passive
interface neighbor r1-eth1 on a /31 link with a password; r2 has
two address neighbors for r1 there, its IPv4 address 10.0.0.0 and its
IPv6 link-local address, both with the same key. r1 is passive: only the
key on r1's listening socket at r2's address lets r2 in.

- ipv6-only unset: r1 derives 10.0.0.1, its key is there, r2 comes in
  over IPv4.
- ipv6-only true: r1 derives r2's link-local address, the key moves there
  and r2 comes in over link-local.
- The key is gone from 10.0.0.1: r2's IPv4 neighbor without a key
  completes its TCP handshakes with r1 (r1's kernel counts them as passive
  opens; bgpd turns them away, it has no neighbor there).
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from interface_lib import (
    CONFIG_CHANGE,
    R1_V4,
    link_local,
    start_two_links,
    talks,
    told,
)
from neighbor_lib import (
    INSTANCE,
    backend,
    commit,
    loads_ok,
    not_established,
    peer_tree,
    remove,
    session,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

R1_IF = "r1-eth1"
KEY = "v6key1"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = start_two_links(request)
    yield tgen
    tgen.stop_topology()


def r1_link_local(r1):
    "r1's link-local address on r1-eth1, once it is usable."
    found = {}

    def check():
        found["addr"] = link_local(r1, R1_IF)
        return None if found["addr"] else "r1 has no link-local address yet"

    wait_for(check, "r1 has no link-local address on %s" % R1_IF)
    return found["addr"]


def passive_opens(router):
    """Tcp PassiveOpens of router's kernel (/proc/net/snmp): connections
    that completed their handshake at a listening socket."""
    lines = router.cmd_raises("cat /proc/net/snmp").splitlines()
    for names, values in zip(lines[::2], lines[1::2]):
        if names.startswith("Tcp:"):
            row = dict(zip(names.split()[1:], values.split()[1:]))
            return int(row["PassiveOpens"])
    raise AssertionError("%s: no Tcp line in /proc/net/snmp" % router.name)


def passive_opens_grow(router, since, by=2):
    "A check: router's PassiveOpens grew by by at least since the value since."

    def check():
        now = passive_opens(router)
        if now >= since + by:
            return None
        return "%s: PassiveOpens grew by %s" % (router.name, now - since)

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_unset_r2_comes_in_over_ipv4_with_the_key(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    lla = r1_link_local(r1)
    commit(
        r2,
        peer_tree(
            65002,
            {"address": R1_V4, "tcp-md5-password": KEY},
            tree={
                "neighbor": [
                    {
                        "address": lla,
                        "remote-as": 65001,
                        "transport": {"bind-interface": "r2-eth1"},
                        "timers": {"connect-retry": 1},
                        "tcp-md5-password": KEY,
                    }
                ]
            },
        ),
    )
    tree = dict(INSTANCE)
    tree["neighbor-defaults"] = {"timers": {"connect-retry": 1}}
    tree["interface-neighbor"] = [
        {
            "interface": R1_IF,
            "remote-as": 65002,
            "tcp-md5-password": KEY,
            "transport": {"passive-mode": True},
        }
    ]
    commit(r1, tree)
    wait_for(talks(r2, R1_V4, False), "r2 never came in over IPv4", count=90)
    wait_for(not_established(r2, lla), "r2 came in over link-local")


def test_true_the_key_moves_to_link_local(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    lla = r1_link_local(r1)
    before = session(r2, R1_V4)
    commit(r1, {"interface-neighbor": [{"interface": R1_IF, "ipv6-only": True}]})
    wait_for(told(r2, R1_V4, before, CONFIG_CHANGE), "r2 was not told once")
    wait_for(talks(r2, lla, True), "r2 never came in over link-local", count=90)
    wait_for(not_established(r2, R1_V4), "the IPv4 session came back")


def test_the_key_is_gone_from_the_ipv4_address(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r2, "/neighbor[address='%s']/tcp-md5-password" % R1_V4)
    since = passive_opens(r1)
    wait_for(
        passive_opens_grow(r1, since),
        "r1's kernel does not let r2's unsigned IPv4 connections in",
    )
