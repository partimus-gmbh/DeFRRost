#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The values of community lists of the model reach bgpd as the tree has
them, not through a text that loses a part of them.

r1 runs bgpd in model mode (bgpd --model). What bgpd holds is read from
"show bgp extcommunity-list".

- The kind of an extended community: an AS of the 4-byte-AS kind below
  65536 is not the 2-byte-AS value of the same numbers.
- A color keeps its Color-Only bits: the same color with other bits is
  another value. The word color has none of them, the others are said by
  their octets.
"""

import os
import sys

import pytest
from lib.mgmt_edit import edit_ok, edit_refused, edits_ok
from lib.policy_statements import ROOT, at, listed, policy
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from model_lists import value_lists, wait_backend

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


KIND = "extended-community-list"


def test_the_kind_of_an_extended_community_is_kept(r1):
    assert wait_backend(r1) is None
    seven = [{"global-admin": 65000, "local-admin": 7}]
    eight = [{"global-admin": 65000, "local-admin": 8}]
    values = {
        "route-target": {"as2": seven, "as4": seven},
        "route-origin": {"as2": eight, "as4": eight},
    }
    edit_ok(r1, "merge", ROOT, policy(listed(KIND, "EK", **values)))
    kept = [
        "route-origin as2 65000:8",
        "route-origin as4 65000:8",
        "route-target as2 65000:7",
        "route-target as4 65000:7",
    ]
    assert sorted(value_lists(r1, KIND)["EK"]) == kept
    # the same value of the same kind once more is no other member
    again = {"route-target": {"as4": seven}}
    edit_ok(r1, "merge", ROOT, policy(listed(KIND, "EK", **again)))
    assert sorted(value_lists(r1, KIND)["EK"]) == kept
    # one of the two goes alone
    gone = "/route-target/as2[global-admin='65000'][local-admin='7']"
    edit_ok(r1, "delete", at(KIND, "EK") + gone)
    kept.remove("route-target as2 65000:7")
    assert sorted(value_lists(r1, KIND)["EK"]) == kept
    edit_ok(r1, "delete", at(KIND, "EK"))
    assert value_lists(r1, KIND) == {}


def octets(co_bits, value):
    "The last six octets of a color with these Color-Only bits."
    return "0x%04x%08x" % (co_bits << 14, value)


def raw_colors(*values):
    "The leaves of colors by their octets."
    return {"raw": [{"type": "0x03", "sub-type": "0x0b", "value": list(values)}]}


def shown_raw(value):
    return "raw 0x03 0x0b " + value


def test_a_color_is_kept_with_its_color_only_bits(r1):
    assert wait_backend(r1) is None
    colors = {"color": [100], **raw_colors(octets(1, 100), octets(3, 4294967295))}
    edit_ok(r1, "merge", ROOT, policy(listed(KIND, "EC", **colors)))
    kept = [
        "color 100",
        shown_raw(octets(1, 100)),
        shown_raw(octets(3, 4294967295)),
    ]
    assert sorted(value_lists(r1, KIND)["EC"]) == kept

    # the color by its word is the one with these octets: one member
    same = raw_colors(octets(0, 100))
    edit_ok(r1, "merge", ROOT, policy(listed(KIND, "EC", **same)))
    assert sorted(value_lists(r1, KIND)["EC"]) == kept
    raw = at(KIND, "EC") + "/raw[type='0x03'][sub-type='0x0b']/value[.='%s']"
    edit_ok(r1, "delete", raw % octets(0, 100))
    assert sorted(value_lists(r1, KIND)["EC"]) == kept

    # a color takes the place of another in one commit, the others stay
    other = policy(listed(KIND, "EC", **raw_colors(octets(2, 200))))
    edits_ok(
        r1,
        [
            ("merge", ROOT, other),
            ("delete", at(KIND, "EC") + "/color[.='100']", None),
        ],
    )
    kept = [
        shown_raw(octets(*color)) for color in ((1, 100), (2, 200), (3, 4294967295))
    ]
    assert sorted(value_lists(r1, KIND)["EC"]) == kept

    # the last member goes with its list alone
    for value in ((1, 100), (2, 200)):
        edit_ok(r1, "delete", raw % octets(*value))
    last = [shown_raw(octets(3, 4294967295))]
    edit_refused(
        r1,
        "delete",
        raw.partition("/value[")[0],
        None,
        "The list has no member.",
        ROOT,
        unchanged=lambda: value_lists(r1, KIND)["EC"] == last,
    )
    edit_ok(r1, "delete", at(KIND, "EC"))
    assert value_lists(r1, KIND) == {}
