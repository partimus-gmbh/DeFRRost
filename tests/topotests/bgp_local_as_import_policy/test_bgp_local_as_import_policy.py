#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The import policy and a local-as that r1 puts in front of the AS path.

r1 (AS 65000) has the local-as 65100 toward r2 (AS 65200), which sends ten
routes with the same path, 65200 65300. The import policy of r1 has an entry for
each of nine of them: it changes the path of six and asks for that of three. The
policy sees the path as r2 sent it, and 65100 stands in front of what it left.

An entry that asks for the path gives its route the local preference 200.

r2 does not dial. With dual-as each refused OPEN changes the AS that r1 has in
use, so two of them, on two connections at once, change nothing.
"""

import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

NEIGHBOR = vrf_xpath("default", "/frr-bgp:bgp/neighbor[address='%s']")
FAMILY = NEIGHBOR % "192.0.2.2" + "/address-family/ipv4-unicast"
SENT = "65200 65300"

# what the import policy leaves of the path
LEFT = {
    "10.1.0.0/24": "65200 65300",
    # prepend 65400
    "10.2.0.0/24": "65400 65200 65300",
    # prepend last-as
    "10.3.0.0/24": "65200 65200 65300",
    # exclude 65100
    "10.4.0.0/24": "65200 65300",
    # exclude all
    "10.5.0.0/24": "",
    # replace 65100 with 65400
    "10.6.0.0/24": "65200 65300",
    # replace any with 65400
    "10.7.0.0/24": "65400 65400",
    "10.8.0.0/24": "65200 65300",
    "10.9.0.0/24": "65200 65300",
    "10.10.0.0/24": "65200 65300",
}

# max-length 2 and ^65200_ are true, ^65100_ (10.9.0.0/24) is not
MATCHED = ["10.8.0.0/24", "10.10.0.0/24"]


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def set_neighbor(local_as=None, keep=None):
    "The leaves of the local-as of r1 toward r2, and keep-pre-policy-routes."
    leaf = FAMILY + "/keep-pre-policy-routes"
    container = NEIGHBOR % "192.0.2.2" + "/local-as"
    edits = [("remove", container, None), ("remove", leaf, None)]
    if local_as is not None:
        edits.append(("merge", container, {"frr-bgp:local-as": local_as}))
    if keep is not None:
        edits.append(("merge", leaf, {"frr-bgp:keep-pre-policy-routes": keep}))
    edits_ok(get_topogen().gears["r1"], edits)


def routes():
    show = "show bgp ipv4 unicast json"
    return get_topogen().gears["r1"].vtysh_cmd(show, isjson=True).get("routes", {})


def expect(have, want):
    def check():
        found = have()
        return None if found == want else "have %s, want %s" % (found, want)

    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, result


def expect_paths(front, left=None):
    "r1 has every route, with front and then what the policy leaves."
    want = {p: [" ".join([front, a]).strip()] for p, a in (left or LEFT).items()}
    expect(lambda: {p: [e["path"] for e in r] for p, r in routes().items()}, want)


def expect_matched(want):
    "The entries that ask for the path were true for these routes."

    def matched():
        have = routes().items()
        return sorted(p for p, r in have if r[0].get("locPrf") == 200)

    expect(matched, sorted(want))


FORMS = pytest.mark.parametrize(
    "leaves, front",
    [
        ({}, "65100"),
        ({"prepend-on-receive": True}, "65100"),
        ({"prepend-on-receive": False}, ""),
    ],
    ids=["unset", "prepended", "not-prepended"],
)


def test_without_a_local_as():
    "The policy sees the path as it was sent, nothing stands in front."
    set_neighbor()
    expect_paths("")
    expect_matched(MATCHED)


@FORMS
def test_local_as(leaves, front):
    """What the policy asks for and what it changes is the path as it was sent.
    The local-as is in front of the result where it is prepended."""
    set_neighbor({"as-number": 65100, **leaves})
    expect_paths(front)
    expect_matched(MATCHED)


@pytest.mark.parametrize("keep", [None, True, False], ids=["unset", "kept", "asked"])
@FORMS
def test_policy_changes(keep, leaves, front):
    """The routes go through a changed policy again, from the stored input or by a
    route refresh: the local-as stands in front once. The stored input has what r2
    sent."""
    set_neighbor({"as-number": 65100, **leaves}, keep)
    expect_paths(front)
    if keep:
        show = "show bgp ipv4 unicast neighbors 192.0.2.2 received-routes json"
        out = get_topogen().gears["r1"].vtysh_cmd(show, isjson=True)
        have = {p: r["path"] for p, r in out["receivedRoutes"].items()}
        assert have == {prefix: SENT for prefix in LEFT}, have

    action = "/frr-policy:policy/policy-statement[name='IMPORT']/entry[name='PREPEND']"
    action += "/action/as-path/prepend/as-number"
    r1 = get_topogen().gears["r1"]
    try:
        edits_ok(r1, [("merge", action, {"frr-policy:as-number": 65500})])
        expect_paths(front, {**LEFT, "10.2.0.0/24": "65500 " + SENT})
    finally:
        edits_ok(r1, [("merge", action, {"frr-policy:as-number": 65400})])
    expect_paths(front)
    expect_matched(MATCHED)


def test_dual_as():
    """r2 wants the AS 65000 of r1 itself, and r1 falls back to it: no other AS
    stands between the two, and none is put in front. No route needs an
    allowance for the AS of r1."""
    r2 = get_topogen().gears["r2"]
    remote_as = NEIGHBOR % "192.0.2.1" + "/remote-as"
    try:
        edits_ok(r2, [("merge", remote_as, {"frr-bgp:remote-as": 65000})])
        set_neighbor({"as-number": 65100, "dual-as": True})
        expect_paths("")
        expect_matched(MATCHED)
        edits_ok(r2, [("merge", remote_as, {"frr-bgp:remote-as": 65100})])
        expect_paths("65100")
        expect_matched(MATCHED)
    finally:
        edits_ok(r2, [("merge", remote_as, {"frr-bgp:remote-as": "external"})])


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
