#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
Somebody else writes at the hooks of an all-active Ethernet segment
(mh_df_common.py has the topology). zebra repairs what is its own and says what
it cannot:

- A filter with another action is written anew. An action changed by its own
  number sends no event: the pass that is due anyhow finds it.
- Who takes a clear out again and again does not make zebra write as often, and
  no marker is left without the clear. When that ends the filters are back.
- A clsact with a shared block, and a plain ingress qdisc in its place: the state
  names them, and nothing of zebra's outlives the clsact.
- No frame from the overlay has a mark at the SVI.
"""

import json
import os
import subprocess
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.topogen import get_topogen

from mh_df_common import (
    BROADCAST,
    ES_IF,
    from_remote,
    running,
    start,
    stop,
    vtep,
)
from mh_df_filters import (
    BIAS_DROP,
    ENFORCED,
    ES_LEAVES,
    HANDLES,
    JUMP,
    JUMP_MISS,
    MARKER,
    NON_DF_DROP,
    OF_NON_DF,
    PEER_MARKER,
    PERIOD,
    SOON,
    SOON_CLSACT,
    es_filter,
    filters,
    filters_are,
    settled,
    state,
    state_is,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


def setup_module(mod):
    if not topotest.platform_has_evpn():
        pytest.skip("platform does not support EVPN")
    start(mod, ES_LEAVES)


def teardown_module(_mod):
    stop(get_topogen())


def _whole():
    "The topology, with each leaf's filters in force."
    tgen = running(ES_LEAVES)
    settled(tgen)
    for name in ES_LEAVES:
        state_is(tgen.gears[name], ENFORCED)
    return tgen


def _actions(leaf, key):
    "The actions of the filter at key: [(kind, what it does, its number)]."
    dev, hook, chain, pref = key
    raw = leaf.cmd_raises("tc -j filter show dev %s %s" % (dev, hook)).strip()
    return [
        (
            act["kind"],
            act.get("control_action", {}).get("type"),
            act["index"],
        )
        for entry in (json.loads(raw) if raw else [])
        if entry.get("options")
        and (entry.get("chain", 0), entry["pref"]) == (chain, pref)
        for act in entry["options"].get("actions", [])
    ]


def _does(leaf, key):
    return [act[:2] for act in _actions(leaf, key)]


@pytest.mark.parametrize("key", OF_NON_DF, ids=lambda f: "%s-%s-%d-%d" % f)
def test_another_action_at_a_place_of_zebras(key):
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    before = _does(leaf, key)
    # a flower filter keeps its match when its action is replaced
    kind = {
        BIAS_DROP: "fw",
        NON_DF_DROP: "fw",
        JUMP: "flower dst_mac 01:00:00:00:00:00/01:00:00:00:00:00",
        JUMP_MISS: "flower l2_miss 1",
        PEER_MARKER: "flower enc_src_ip %s" % vtep("leaf1"),
    }.get(key, "flower")
    leaf.cmd_raises(
        "tc filter replace dev %s %s chain %d pref %d protocol all handle %s %s"
        " action pass" % (*key, HANDLES[key], kind)
    )
    # the delete first, then the put: each of the two can be held
    topotest.expect_within(
        lambda: _does(leaf, key),
        before,
        SOON_CLSACT,
        "leaf2: the action of %s" % (key,),
    )
    filters_are(leaf, OF_NON_DF)
    state_is(leaf, ENFORCED)


def test_an_action_changed_by_its_number():
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    ((kind, does, number),) = _actions(leaf, NON_DF_DROP)
    assert (kind, does) == ("gact", "drop")
    leaf.cmd_raises("tc actions change action gact pass index %d" % number)
    topotest.expect_within(
        lambda: _does(leaf, NON_DF_DROP),
        [("gact", "drop")],
        PERIOD + SOON,
        "leaf2: the action of the drop",
    )
    state_is(leaf, ENFORCED)


# takes the clear at the bridge's ingress out for as long as standard input is open
RIVAL = (
    "while ! read -t 0.05 line; do"
    " tc filter del dev bridge ingress chain 0 pref 22 && echo gone; done 2>/dev/null"
)


def test_a_rival_that_takes_the_clear_out():
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    rival = leaf.popen(
        ["bash", "-c", RIVAL],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:

        def _said():
            now, why = state(leaf)
            why = why or ""
            return now, "the mark is not cleared on bridge" in why, "held until" in why

        topotest.expect_within(
            _said, ("not enforced", True, True), PERIOD, "leaf2: the state"
        )
        topotest.expect_within(
            lambda: {MARKER, PEER_MARKER} & set(filters(leaf)),
            set(),
            SOON,
            "leaf2: no marker without the clear",
        )
        # tries a second and more apart
        topotest.expect_within(
            lambda: [
                d["name"] for d in es_filter(leaf)["devices"] if d.get("heldUntil")
            ],
            ["bridge"],
            SOON,
            "leaf2: the hold of the bridge",
        )
    finally:
        out, _ = rival.communicate("end\n", timeout=30)
    times = out.count("gone")
    assert 1 <= times <= 15, "zebra put the clear back %d times" % times
    filters_are(leaf, OF_NON_DF, SOON_CLSACT)
    state_is(leaf, ENFORCED)


@pytest.mark.parametrize(
    "dev,qdisc,said",
    (
        (ES_IF, "egress_block 22 clsact", "shared block"),
        ("vxlan0", "ingress_block 22 clsact", "shared block"),
        (ES_IF, "ingress", "plain ingress qdisc"),
        ("bridge", "ingress", "plain ingress qdisc"),
    ),
    ids=("port-block", "vxlan-block", "port-ingress", "bridge-ingress"),
)
def test_another_qdisc_in_the_place(dev, qdisc, said):
    """zebra writes nothing there, the state names what is in the place, and the
    block has no filter of zebra's."""
    tgen = _whole()
    leaf = tgen.gears["leaf2"]
    # one tc for both, and again when zebra was faster with its clsact
    leaf.cmd_raises(
        "for i in 1 2 3 4 5; do printf 'qdisc del dev %s clsact\\nqdisc add dev %s"
        " %s\\n' | tc -batch - && exit 0; done; exit 1" % (dev, dev, qdisc)
    )
    try:

        def _said():
            now, why = state(leaf)
            return now, said in (why or "")

        topotest.expect_within(_said, ("not enforced", True), SOON, "leaf2: the state")
        assert not [f for f in filters(leaf) if f[0] == dev and f[1] != "ingress"]
        if "block" in qdisc:
            assert leaf.cmd_raises("tc -j filter show block 22").strip() in ("", "[]")
        else:
            assert not filters(leaf, [dev])
    finally:
        leaf.cmd_raises("tc qdisc del dev %s %s" % (dev, qdisc.split()[-1]))
    filters_are(leaf, OF_NON_DF, SOON_CLSACT)
    state_is(leaf, ENFORCED)


def test_no_mark_at_the_svi():
    """Broadcast from the overlay comes to the SVI of both leaves. A filter there
    counts the frames with a bit of the mark's byte: none."""
    tgen = _whole()
    leaves = [tgen.gears[name] for name in ES_LEAVES]

    def _count(leaf, pref):
        raw = leaf.cmd_raises("tc -s -j filter show dev vlan100 ingress")
        return sum(
            act["stats"]["packets"]
            for entry in json.loads(raw)
            if entry["pref"] == pref and entry.get("options")
            for act in entry["options"].get("actions", [])
        )

    for leaf in leaves:
        leaf.cmd_raises("tc qdisc add dev vlan100 clsact")
        leaf.cmd_raises(
            "tc filter add dev vlan100 ingress pref 1 protocol all"
            " flower dst_mac %s action continue" % BROADCAST
        )
        leaf.cmd_raises(
            "tc filter add dev vlan100 ingress pref 2 protocol all"
            " handle 0x80000000/0x80000000 fw action continue"
        )
    try:
        from_remote(tgen, ES_LEAVES, "broadcast")
        for leaf in leaves:
            assert _count(leaf, 1) >= 5, "%s: no broadcast at its SVI" % leaf.name
            assert _count(leaf, 2) == 0, "%s: a mark at its SVI" % leaf.name
    finally:
        for leaf in leaves:
            leaf.cmd_raises("tc qdisc del dev vlan100 clsact")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
