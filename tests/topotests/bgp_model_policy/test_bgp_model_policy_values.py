#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The values of community lists of the model reach bgpd as the tree has
them, not through a text that loses a part of them.

r1 runs bgpd in model mode (bgpd --model). What bgpd holds is read from
"show bgp state-text", the state as the text of the classic commands.

- The kind of an extended community: an AS of the 4-byte-AS kind below
  65536 is not the 2-byte-AS value of the same numbers. The classic text
  of both is the same ("rt 65000:7"), so two entries that bgpd keeps both
  show that bgpd holds two different values: bgpd leaves out an entry
  whose value one in front of it has.
- A color keeps its Color-Only bits: the same color with other bits is
  another value.
- The sequence number: numbers above 2147483647 are kept, for the three
  kinds. On a 64-bit long a plain reading of the text keeps them too, so
  this part can fail only where long has 32 bits.
"""

import pytest
from lib.mgmt_edit import edit_ok, edit_refused, edits_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

POLICY = "/frr-bgp-policy:bgp-policy"
MODULE = "frr-bgp-policy:bgp-policy"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@retry(retry_timeout=30)
def wait_backend(router):
    out = router.vtysh_cmd("show mgmt backend-adapter all")
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


def lines(router, start):
    "The lines of bgpd's state that start with start, in bgpd's order."
    out = router.vtysh_cmd("show bgp state-text")
    return [line.strip() for line in out.splitlines() if line.strip().startswith(start)]


def state_is(router, start, want):
    """A check for edit_refused(): bgpd's lines that start with start are
    want, in bgpd's order. It asserts by itself."""

    def check():
        got = lines(router, start)
        assert got == want, "bgpd shows %s where %s was due" % (got, want)

    return check


def entry(sequence, action, **values):
    out = {"sequence": sequence, "action": action}
    out.update({name.replace("_", "-"): value for name, value in values.items()})
    return out


def community(high, low):
    return {"global-admin": high, "local-admin": low}


def large(one, two, three):
    return {"global-admin": one, "local-data-1": two, "local-data-2": three}


def ext_list(name, entries):
    return {
        MODULE: {
            "extended-community-list": [
                {"name": name, "type": "standard", "entry": entries}
            ]
        }
    }


def test_the_kind_of_an_extended_community_is_kept(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    start = "bgp extcommunity-list standard EK"
    here = POLICY + "/extended-community-list[name='EK']"
    edit_ok(
        r1,
        "merge",
        POLICY,
        ext_list(
            "EK",
            [
                entry(5, "permit", route_target={"as2": [community(65000, 7)]}),
                entry(10, "permit", route_target={"as4": [community(65000, 7)]}),
                entry(15, "permit", route_origin={"as2": [community(65000, 8)]}),
                entry(20, "permit", route_origin={"as4": [community(65000, 8)]}),
            ],
        ),
    )
    kept = [
        start + " seq 5 permit rt 65000:7",
        start + " seq 10 permit rt 65000:7",
        start + " seq 15 permit soo 65000:8",
        start + " seq 20 permit soo 65000:8",
    ]
    assert lines(r1, start) == kept
    # the same value of the same kind still repeats an entry in front of it
    edit_refused(
        r1,
        "merge",
        POLICY,
        ext_list(
            "EK", [entry(25, "permit", route_target={"as4": [community(65000, 7)]})]
        ),
        "entry 25: it repeats an entry in front of it",
        POLICY,
        unchanged=state_is(r1, start, kept),
    )
    edit_ok(r1, "delete", here)
    assert lines(r1, start) == []


def color(co_bits, value):
    return {"co-bits": co_bits, "value": value}


def test_a_color_is_kept_with_its_color_only_bits(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    start = "bgp extcommunity-list standard EC"
    here = POLICY + "/extended-community-list[name='EC']"
    edit_ok(
        r1,
        "merge",
        POLICY,
        ext_list(
            "EC",
            [
                entry(5, "permit", color=[color(0, 100)]),
                entry(10, "permit", color=[color(1, 100)]),
                entry(
                    15,
                    "deny",
                    route_target={"as2": [community(65000, 7)]},
                    color=[color(3, 4294967295)],
                ),
            ],
        ),
    )
    kept = [
        start + " seq 5 permit color 00:100",
        start + " seq 10 permit color 01:100",
        start + " seq 15 deny rt 65000:7 color 11:4294967295",
    ]
    assert lines(r1, start) == kept
    # the same color with the same bits repeats an entry in front of it
    edit_refused(
        r1,
        "merge",
        POLICY,
        ext_list("EC", [entry(20, "permit", color=[color(1, 100)])]),
        "entry 20: it repeats an entry in front of it",
        POLICY,
        unchanged=state_is(r1, start, kept),
    )
    # an expanded list holds no color
    edit_refused(
        r1,
        "merge",
        POLICY,
        {
            MODULE: {
                "extended-community-list": [
                    {
                        "name": "EX",
                        "type": "expanded",
                        "entry": [
                            entry(5, "permit", regex="^Color", color=[color(0, 1)])
                        ],
                    }
                ]
            }
        },
        "An expanded entry holds a regex and no values.",
        POLICY,
        unchanged=state_is(r1, "bgp extcommunity-list expanded EX", []),
    )
    # an entry keeps a value: its only color does not go alone
    edit_refused(
        r1,
        "delete",
        here + "/entry[sequence='5']/color[co-bits='0'][value='100']",
        None,
        "A standard entry holds at least one value and no regex.",
        POLICY,
        unchanged=state_is(r1, start, kept),
    )
    # a changed color replaces the old one, a removed one leaves the others
    edits_ok(
        r1,
        [
            (
                "merge",
                POLICY,
                ext_list("EC", [entry(5, "permit", color=[color(2, 200)])]),
            ),
            (
                "delete",
                here + "/entry[sequence='5']/color[co-bits='0'][value='100']",
                None,
            ),
        ],
    )
    kept[0] = start + " seq 5 permit color 10:200"
    assert lines(r1, start) == kept
    edit_ok(
        r1,
        "delete",
        here + "/entry[sequence='15']/color[co-bits='3'][value='4294967295']",
    )
    kept[2] = start + " seq 15 deny rt 65000:7"
    assert lines(r1, start) == kept
    edit_ok(r1, "delete", here)
    assert lines(r1, start) == []


# The three kinds: the list of the model, the start of the classic line, and
# two values of a standard entry with the text bgpd shows for them.
KINDS = [
    (
        "community-list",
        "bgp community-list standard SQ",
        ({"community": [community(65001, 1)]}, "65001:1"),
        ({"community": [community(65001, 2)]}, "65001:2"),
        ({"community": [community(65001, 3)]}, "65001:3"),
    ),
    (
        "large-community-list",
        "bgp large-community-list standard SQ",
        ({"large-community": [large(65001, 1, 1)]}, "65001:1:1"),
        ({"large-community": [large(65001, 2, 2)]}, "65001:2:2"),
        ({"large-community": [large(65001, 3, 3)]}, "65001:3:3"),
    ),
    (
        "extended-community-list",
        "bgp extcommunity-list standard SQ",
        ({"route-target": {"as2": [community(65001, 1)]}}, "rt 65001:1"),
        ({"route-target": {"as2": [community(65001, 2)]}}, "rt 65001:2"),
        ({"route-target": {"as2": [community(65001, 3)]}}, "rt 65001:3"),
    ),
]


@pytest.mark.parametrize("node,start,one,two,three", KINDS)
def test_a_sequence_number_above_31_bits_is_kept(tgen, node, start, one, two, three):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    here = "%s/%s[name='SQ']" % (POLICY, node)
    edit_ok(
        r1,
        "merge",
        POLICY,
        {
            MODULE: {
                node: [
                    {
                        "name": "SQ",
                        "type": "standard",
                        "entry": [
                            entry(2147483647, "permit", **one[0]),
                            entry(2147483648, "permit", **two[0]),
                            entry(4294967295, "deny", **three[0]),
                        ],
                    }
                ]
            }
        },
    )
    assert lines(r1, start) == [
        "%s seq 2147483647 permit %s" % (start, one[1]),
        "%s seq 2147483648 permit %s" % (start, two[1]),
        "%s seq 4294967295 deny %s" % (start, three[1]),
    ]
    edit_ok(r1, "delete", here)
    assert lines(r1, start) == []
