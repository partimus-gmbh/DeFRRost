#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A setting of a neighbor changes, and the routes that it decides on come or go: with
allow-own-as and allow-own-as-policy of labeled unicast, and of unicast beside it.
The neighbor is asked for its routes, or they are taken from the stored input. The
session stays.

A setting of a family that is disabled does nothing to the session of the other one,
also where the neighbor could give its routes again only in a new session.

settings_lib.py has the network.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from settings_lib import (
    BGP,
    SOURCES,
    absent,
    allowed,
    edit,
    established,
    families,
    feed,
    group,
    holds,
    policies,
    router,
    session_up,
    start,
    there,
    wait_for,
)

# pylint: disable=C0413
from lib.bgp_feed import announce
from lib.topogen import get_topogen

pytestmark = [pytest.mark.bgpd]

ALL_SOURCES = pytest.mark.parametrize("source", SOURCES, ids=str)
# keep-pre-policy-routes: the routes are stored, or the neighbor is asked for them
KEEP = pytest.mark.parametrize("keep", [None, False, True], ids=lambda k: "keep=%s" % k)
HOLDERS = pytest.mark.parametrize("by_group", [False, True], ids=["neighbor", "group"])


def setup_module(mod):
    start(mod)


def teardown_module(_mod):
    get_topogen().stop_topology()


def settings(source, by_group=False, allow=None, policy=None, keep=None):
    "The edits that give source these settings and no others."
    holders = [source.neighbor(), group()]
    edits = []
    for holder in holders if by_group else reversed(holders):
        mine = holder == holders[by_group]
        edits += families(
            holder,
            source,
            allow_own_as=allow if mine else None,
            allow_own_as_policy=[policy] if mine and policy else None,
            keep_pre_policy_routes=keep if mine else None,
        )
    return edits


@pytest.fixture(autouse=True)
def fixture_policies():
    edit(*policies())


@ALL_SOURCES
@KEEP
@HOLDERS
def test_list_of_the_policy_changes(source, keep, by_group):
    "Nothing but the list changes: the route that it lost goes, and comes with it."
    edit(allowed(source.own), *settings(source, by_group, 1, "OWN-AS", keep))
    session_up(source.address)
    wait_for(there(source.own), "it is in the list")
    wait_for(there(source.plain), "it needs no allowance")
    sessions = established(source.address)
    edit(allowed())
    wait_for(absent(source.own), "the list lost it")
    edit(allowed(source.own))
    wait_for(there(source.own), "the list has it again")
    assert there(source.plain)() is None
    assert established(source.address) == sessions


@ALL_SOURCES
@KEEP
@HOLDERS
def test_setting_changes(source, keep, by_group):
    "The number and the binding, each there, another one and unset."
    edit(*settings(source, by_group, keep=keep))
    session_up(source.address)
    wait_for(there(source.plain), "it needs no allowance")
    wait_for(absent(source.own), "allow-own-as is unset")
    sessions = established(source.address)
    edit(*settings(source, by_group, 1, keep=keep))
    wait_for(there(source.own), "allow-own-as 1")
    edit(*settings(source, by_group, 1, "OWN-AS", keep))
    wait_for(absent(source.own), "the policy accepts nothing")
    edit(*settings(source, by_group, 1, keep=keep))
    wait_for(there(source.own), "no policy")
    edit(*settings(source, by_group, 0, keep=keep))
    wait_for(absent(source.own), "allow-own-as 0")
    edit(*settings(source, by_group, 1, keep=keep))
    wait_for(there(source.own), "allow-own-as 1 again")
    edit(*settings(source, by_group, keep=keep))
    wait_for(absent(source.own), "allow-own-as unset again")
    assert established(source.address) == sessions


@pytest.mark.parametrize("ip", ["ipv4", "ipv6"])
def test_disabled_unicast_changes(ip):
    """A neighbor without ROUTE-REFRESH has labeled unicast, with settings of the
    disabled unicast beside it. They change and its session stays, one of labeled
    unicast changes and it goes."""
    address = "10.0.0.14"
    prefix = "10.14.0.0/24" if ip == "ipv4" else "2001:db8:14::/48"
    hop = address if ip == "ipv4" else "2001:db8::2"
    path = "%s/neighbor[address='%s']/address-family/%s-" % (BGP, address, ip)
    unicast, labeled = ip + "-unicast", ip + "-labeled-unicast"
    disabled = {"admin-state": "disable", "import-prefix-list": "ALLOWED"}

    def merge(family, leaves):
        name = path + family.split("-", 1)[1]
        return ("merge", name, {"frr-bgp:" + family: leaves})

    edit(merge(unicast, disabled))
    speaker = feed(14)
    try:
        speaker.send(announce(prefix, hop, label=1014, as_path=[65014]))
        wait_for(there(prefix), "the neighbor sent it")
        sessions = established(address)

        def stays():
            return None if established(address) == sessions else "another session"

        edit(allowed(prefix))
        holds(stays, "a list of the disabled unicast changed")
        edit(merge(unicast, {"weight": 7}))
        holds(stays, "the weight of the disabled unicast changed")
        edit(("remove", path + "unicast/import-prefix-list", None))
        holds(stays, "the disabled unicast has no list any more")
        assert there(prefix)() is None
        edit(merge(labeled, {"weight": 8}))
        wait_for(
            lambda: None if stays() else "it stays", "the weight of labeled unicast"
        )
    finally:
        speaker.stop()
        edit(
            ("remove", path + "unicast", None),
            ("remove", path + "labeled-unicast/weight", None),
        )


@ALL_SOURCES
def test_show_of_the_setting(source):
    "show bgp neighbors says allow-own-as in the family that has it."
    edit(*settings(source, allow=2, policy="OWN-AS"))
    show = "show bgp neighbors " + source.address
    out = router().vtysh_cmd(show + " json", isjson=True)
    shown = out[source.address]["addressFamilyInfo"][source.json_family]
    assert shown.get("allowAsInCount") == 2, shown
    assert shown.get("allowAsInRouteMap") == "OWN-AS", shown
    text = router().vtysh_cmd(show)
    assert "Local AS allowed in path, 2 occurrences" in text, text


@ALL_SOURCES
def test_show_of_the_paths_to_send(source):
    "show bgp neighbors says which paths a neighbor is sent in the family that has it."
    edit(*families(source.neighbor(), source, addpath={"send": "all"}))
    try:
        show = "show bgp neighbors " + source.address
        out = router().vtysh_cmd(show + " json", isjson=True)
        shown = out[source.address]["addressFamilyInfo"][source.json_family]
        assert shown.get("addpathTxAllPaths") is True, shown
        assert "Advertise all paths via addpath" in router().vtysh_cmd(show)
    finally:
        edit(*families(source.neighbor(), source, addpath=None))
        session_up(source.address)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
