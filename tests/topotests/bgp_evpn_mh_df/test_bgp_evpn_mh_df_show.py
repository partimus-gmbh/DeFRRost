#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What zebra says of the tc filters of an all-active Ethernet segment
(mh_df_common.py has the topology), beside what the kernel has:

- bumFilter of show evpn es says "enforced" with what that stands on, and the
  passes go on.
- show evpn es-filter lists each filter of zebra's as the kernel has it, those
  of others, the devices under a hold and the indexes.
- A filter of somebody else at a hook makes the state "unknown", one that keeps
  a filter of zebra's out "not enforced". Both name it.
- A port in no bridge needs no filter, and has none. One in bypass has none
  either, and the state is "not enforced": its frames reach the VXLAN device.
- An interface with a segment's configuration that is no bond is named.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(CWD)

# pylint: disable=C0413
from lib import topotest
from lib.evpn_segment import no_segment_ok, segment_ok
from lib.mgmt_edit import config
from lib.topogen import get_topogen

from mh_df_common import (
    access_port,
    restore_prefs,
    running,
    set_pref,
    start,
    stop,
    vtep,
)
from mh_df_filters import (
    BIAS_DROP,
    ENFORCED,
    ES_IF,
    ES_LEAVES,
    ESI,
    OF_DF,
    OF_NON_DF,
    PEER_MARKER,
    PERIOD,
    ROWS,
    SOON,
    es_filter,
    evpn_zebra_es,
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


def _tgen():
    return running(ES_LEAVES)


def shown_filters(leaf):
    "The filters of zebra's own the show lists, as filters() names them."
    return {
        (dev["name"], f["hook"], f["chain"], f["preference"]): f
        for dev in es_filter(leaf).get("devices", [])
        for f in dev["filters"]
    }


@pytest.mark.parametrize("name", ES_LEAVES)
def test_enforced(name):
    "Both leaves say that the filters are in force, and what that stands on."
    tgen = _tgen()
    leaf = tgen.gears[name]
    settled(tgen)
    state_is(leaf, ENFORCED)
    found = evpn_zebra_es(leaf, ESI)["bumFilter"]
    other = vtep("leaf2" if name == "leaf1" else "leaf1")
    assert found["splitHorizonVteps"] == [{"vtep": other, "index": 1}]
    assert found["dfReason"] == "elected"
    assert found["backend"] == "tc"
    assert found["seenFrom"] <= found["seenTo"]
    devices = {d["name"]: d for d in found["devices"]}
    assert sorted(devices) == ["bridge", ES_IF, "vxlan0"]
    links = json.loads(leaf.cmd_raises("ip -j link show"))
    assert {n: d["ifindex"] for n, d in devices.items()} == {
        link["ifname"]: link["ifindex"] for link in links if link["ifname"] in devices
    }
    records = leaf.vtysh_cmd("show evpn device json", isjson=True)["devices"]
    assert {n: d["incarnation"] for n, d in devices.items()} == {
        r["name"]: r["incarnation"] for r in records if r["name"] in devices
    }


def test_the_passes_go_on():
    "With no change at all zebra looks again."
    tgen = _tgen()
    leaf = tgen.gears["leaf2"]
    settled(tgen)
    state_is(leaf, ENFORCED)
    before = evpn_zebra_es(leaf, ESI)["bumFilter"]["seenFrom"]
    topotest.expect_within(
        lambda: evpn_zebra_es(leaf, ESI)["bumFilter"]["seenFrom"] > before,
        True,
        PERIOD + 2,
        "another pass",
    )
    assert state(leaf) == ENFORCED


@pytest.mark.parametrize("name,want", (("leaf1", OF_DF), ("leaf2", OF_NON_DF)))
def test_the_list_of_filters(name, want):
    "The list has each filter the kernel has, by its purpose, and the indexes."
    tgen = _tgen()
    leaf = tgen.gears[name]
    settled(tgen)
    state_is(leaf, ENFORCED)
    shown = shown_filters(leaf)
    assert {key: f["purpose"] for key, f in shown.items()} == {
        key: ROWS[key] for key in want
    }
    assert all(f["asWritten"] for f in shown.values()), shown
    assert {key for key, f in shown.items() if f.get("index")} == {
        PEER_MARKER,
        BIAS_DROP,
    }
    found = es_filter(leaf)
    other = vtep("leaf2" if name == "leaf1" else "leaf1")
    assert [(i["index"], i["vtep"]) for i in found["indexes"]] == [(1, other)]
    assert found["start"] == "over"
    assert found["markersWithoutClear"] == []
    assert found["noSegment"] == []
    assert {d["name"]: (d["look"], d["qdisc"]) for d in found["devices"]} == {
        dev: ("good", "clsact") for dev in ("bridge", ES_IF, "vxlan0")
    }


@pytest.mark.parametrize(
    "dev,hook",
    (
        ("vxlan0", "ingress"),
        ("bridge", "ingress"),
        ("bridge", "egress"),
        (ES_IF, "egress"),
    ),
)
def test_a_filter_of_somebody_else(dev, hook):
    "It is named, and when it goes the filters are in force again."
    tgen = _tgen()
    leaf = tgen.gears["leaf2"]
    settled(tgen)
    state_is(leaf, ENFORCED)
    at = "dev %s %s chain 0 pref 40" % (dev, hook)
    leaf.cmd_raises("tc filter add %s protocol all flower action continue" % at)
    try:
        state_is(leaf, ("unknown", "a filter of another at preference 40 on %s" % dev))
        others = {
            d["name"]: [(f["hook"], f["chain"], f["preference"]) for f in d["others"]]
            for d in es_filter(leaf)["devices"]
        }
        want = {"bridge": [], ES_IF: [], "vxlan0": []}
        want[dev] = [(hook, 0, 40)]
        assert others == want
    finally:
        leaf.cmd_raises("tc filter del %s" % at)
    state_is(leaf, ENFORCED)


def test_a_filter_that_keeps_a_drop_out():
    """The place of the non-DF drop is taken when leaf1 loses the role: the
    kernel refuses the drop, and the state says that it is missing and why."""
    tgen = _tgen()
    leaf = tgen.gears["leaf1"]
    settled(tgen)
    at = "dev %s egress chain 17 pref 23" % ES_IF
    line = "BUM filter not enforced: preference 23 on %s is missing" % ES_IF
    before = leaf.net.getLog("log", "zebra").count(line)

    def _lines():
        return leaf.net.getLog("log", "zebra").count(line) - before

    leaf.cmd_raises("tc filter add %s protocol ip flower action continue" % at)
    try:
        state_is(
            leaf, ("unknown", "a filter of another at preference 23 on %s" % ES_IF)
        )
        set_pref(tgen, "leaf2", 60000)

        def _missing():
            now, why = state(leaf)
            parts = why.split("; ") if why else [""]
            return (
                now,
                parts[0].startswith(
                    "preference 23 on %s is missing: Invalid argument" % ES_IF
                ),
                parts[1:],
            )

        topotest.expect_within(
            _missing,
            (
                "not enforced",
                True,
                ["a filter of another at preference 23 on %s" % ES_IF],
            ),
            SOON,
            "leaf1: the drop that is kept out",
        )
        # after a few tries the port is under a hold, and the list says so
        topotest.expect_within(
            lambda: [
                d["name"] for d in es_filter(leaf)["devices"] if d.get("heldUntil")
            ],
            [ES_IF],
            SOON,
            "leaf1: the hold of the port",
        )
        # and the log has said so once, whatever was tried since
        topotest.expect_within(_lines, 1, SOON, "leaf1: the line in the log")
    finally:
        leaf.cmd_raises("tc filter del %s" % at)
        restore_prefs(tgen, ES_LEAVES)
    settled(tgen)
    state_is(leaf, ENFORCED)
    assert _lines() == 1, "leaf1: more than one line for one state"


def test_a_port_in_no_bridge():
    "Nothing is wanted, and zebra has taken its filters out."
    tgen = _tgen()
    leaf = tgen.gears["leaf2"]
    settled(tgen)
    leaf.cmd_raises("ip link set %s nomaster" % ES_IF)
    try:
        state_is(leaf, ("none", "not bridged"))
        filters_are(leaf, [])
    finally:
        access_port(leaf, ES_IF, 100)
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_a_port_in_bypass():
    "The port forwards all, and the state says why there is no filter."
    tgen = _tgen()
    leaf = tgen.gears["leaf2"]
    settled(tgen)
    text = "configure terminal\ninterface %s\n%s evpn mh bypass\n"
    config(leaf, text % (ES_IF, ""))
    try:
        state_is(leaf, ("not enforced", "bypass"))
        filters_are(leaf, [])
    finally:
        config(leaf, text % (ES_IF, " no"))
    settled(tgen)
    state_is(leaf, ENFORCED)


def test_an_interface_that_is_no_bond():
    "It has no segment. The list names it and says why."
    leaf = _tgen().gears["leaf2"]
    leaf.cmd_raises("ip link add nobond type dummy")
    segment_ok(leaf, "nobond", "03:44:38:39:ff:ff:09:00:00:09")
    try:
        topotest.expect_within(
            lambda: es_filter(leaf)["noSegment"],
            [{"interface": "nobond", "reason": "nobond is no bond"}],
            SOON,
            "leaf2: the interface without a segment",
        )
    finally:
        no_segment_ok(leaf, "nobond")
        leaf.cmd_raises("ip link del nobond")
    topotest.expect_within(
        lambda: es_filter(leaf)["noSegment"], [], SOON, "leaf2: no interface"
    )


def test_the_text():
    "The text says the same as the JSON."
    tgen = _tgen()
    leaf = tgen.gears["leaf2"]
    settled(tgen)
    state_is(leaf, ENFORCED)
    segment = leaf.vtysh_cmd("show evpn es %s" % ESI)
    assert " BUM filter: enforced\n" in segment, segment
    text = leaf.vtysh_cmd("show evpn es-filter")
    for word in (ES_IF, "bridge", "vxlan0", "non-df-drop", vtep("leaf1")):
        assert word in text, text


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
