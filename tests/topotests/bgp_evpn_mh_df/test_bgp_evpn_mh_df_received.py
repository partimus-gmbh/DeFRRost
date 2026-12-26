#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
leaf2 begins to serve an all-active Ethernet segment beside leaf1, the DF
(mh_df_common.py has the topology). It has received leaf1's routes when its 3 s are over,
and they do not count yet, since zebra has not answered about their next hop. The spine's
End-of-RIB is long there. leaf2 does not open, however long the answer takes, and is not
the DF at the end.
"""

import functools
import sys

import pytest

from lib import topotest
from lib.evpn_segment import no_segment_ok, segment_ok
from lib.mgmt_edit import edit_ok
from lib.topogen import get_topogen

from mh_df_common import ES_IF, PREF, running, start, stop
from irb_edge_common import holds
from mh_df_filters import (
    ES_LEAVES,
    ESI,
    OF_LONE_DF,
    SOON,
    START,
    filters_are,
    settled,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

DEFAULT_BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
# seconds, behind the 3 of the wait
HELD = 8

KINDS = {
    "[1]:[4294967295]:": "A-D per ES",
    "[1]:[0]:": "A-D per EVI",
    "[4]:": "ES",
}
ALL_KINDS = sorted(KINDS.values())


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, ES_LEAVES)
    out = get_topogen().gears["spine"].vtysh_cmd("no bgp test updates disable")
    if "Unknown command" in out:
        pytest.skip("bgpd is no development build")


def teardown_module(_mod):
    stop(get_topogen())


def _bgpd(leaf, command):
    "By bgpd alone: zebra can be stopped."
    return leaf.vtysh_cmd(
        "show bgp l2vpn evpn %s json" % command, isjson=True, daemon="bgpd"
    )


def _of_leaf1(leaf):
    "The kinds of leaf1's routes for the segment that leaf's bgpd has, valid or not."
    kinds = set()
    for kind in ("es", "ead"):
        for table in _bgpd(leaf, "route type %s" % kind).values():
            if not isinstance(table, dict):
                continue
            if table.get("rd", "").split(":")[0] != "10.0.0.1":
                continue
            for start_of_key, kind_of_key in KINDS.items():
                if any(key.startswith(start_of_key) for key in table):
                    kinds.add(kind_of_key)
    return sorted(kinds)


def _has(leaf, kinds, limit=SOON):
    topotest.expect_within(
        functools.partial(_of_leaf1, leaf),
        kinds,
        limit,
        "%s: the routes of leaf1" % leaf.name,
        wait=0.1,
    )


def _evi(leaf):
    "What leaf's bgpd says of its EVI of the segment."
    evis = leaf.vtysh_cmd(
        "show bgp l2vpn evpn es-evi json detail", isjson=True, daemon="bgpd"
    )
    found = [evi["election"] for evi in evis if evi["esi"] == ESI and "election" in evi]
    return found[0] if found else {}


def _wait(leaf):
    return _bgpd(leaf, "es %s" % ESI).get("election", {}).get("wait")


def _opens(leaf):
    said = _evi(leaf)
    return said if said.get("told") == "forwarder" else None


def _begins(leaf):
    "leaf serves the segment from now on, and its 3 s run."
    segment_ok(leaf, ES_IF, ESI, preference=PREF[leaf.name])
    topotest.expect_within(
        functools.partial(_wait, leaf),
        "runs",
        SOON,
        "%s: the beginning of the segment" % leaf.name,
        wait=0.1,
    )


@pytest.fixture(name="tgen")
def fixture_tgen():
    "leaf2 does not serve the segment."
    tgen = running(ES_LEAVES)
    settled(tgen)
    leaf1, leaf2 = (tgen.gears[name] for name in ES_LEAVES)
    no_segment_ok(leaf2, ES_IF)
    filters_are(leaf1, OF_LONE_DF)
    yield tgen
    segment_ok(leaf2, ES_IF, ESI, preference=PREF["leaf2"])
    settled(tgen)


def test_without_an_answer_about_the_next_hop(tgen):
    leaf1, leaf2 = (tgen.gears[name] for name in ES_LEAVES)
    spine = tgen.gears["spine"]
    zebra = "kill -%s $(cat /var/run/frr/zebra.pid)"
    updates = "bgp test updates disable neighbor 10.0.0.2"
    edit_ok(leaf1, "merge", DEFAULT_BGP, {"frr-bgp:bgp": {"admin-state": "disable"}})
    _has(leaf2, [])
    spine.vtysh_cmd(updates)
    try:
        edit_ok(leaf1, "remove", DEFAULT_BGP + "/admin-state")
        _has(spine, ALL_KINDS, START)
        _begins(leaf2)
        leaf2.cmd_raises(zebra % "STOP")
        try:
            spine.vtysh_cmd("no " + updates)
            _has(leaf2, ALL_KINDS)
            assert _wait(leaf2) == "runs", "the routes came behind the 3 s"
            holds(_opens, leaf2, seconds=3 + HELD)
        finally:
            leaf2.cmd_raises(zebra % "CONT")
        holds(_opens, leaf2, seconds=3)
    finally:
        spine.vtysh_cmd("no " + updates)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
