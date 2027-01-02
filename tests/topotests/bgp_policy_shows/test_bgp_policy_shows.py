#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What bgpd shows of the policies and lists of /policy that it applies.

r1 sends its routes to r2 and r3 by OUT, which makes one update group of the
two, and takes those of r2 by IN, which asks BASE. Nothing names SPARE.
"""

import os

import pytest
from lib.mgmt_edit import edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2", "r3"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_routes(router, expected):
    out = router.vtysh_cmd("show bgp ipv4 unicast json", isjson=True)
    got = sorted(out.get("routes", {}))
    return None if got == expected else "%s has %s" % (router.name, got)


def policies(r1, command="show route-map"):
    out = r1.vtysh_cmd(command + " json", isjson=True)
    assert "bgpd" in out, "%s: no answer of bgpd in %s" % (command, out)
    return out["bgpd"]


def test_uses(tgen, r1):
    "Each neighbor uses its policies, the update group of two of them does not."
    ours = ["10.1.1.0/24", "10.2.1.0/24", "10.9.1.0/24"]
    assert wait_routes(r1, ours) is None
    assert wait_routes(tgen.gears["r2"], ["10.1.1.0/24", "10.9.1.0/24"]) is None
    assert wait_routes(tgen.gears["r3"], ["10.1.1.0/24"]) is None

    shown = policies(r1)
    uses = {name: policy["useCount"] for name, policy in shown.items()}
    assert uses == {"BASE": 1, "IN": 1, "OUT": 2, "SPARE": 0}
    assert list(policies(r1, "show route-map-unused")) == ["SPARE"]

    known = shown["IN"]["rules"][0]
    assert known["matchClauses"] == ["policy BASE"], known
    assert known["setClauses"] == ["local-preference/set 150"], known
    assert known["invoked"], known
    assert shown["BASE"]["rules"][0]["matchClauses"] == ["as-path/list PATHS"]
    assert shown["OUT"]["rules"][0]["setClauses"] == ["community/add list TAGS"]


def test_uses_follow_the_neighbors(r1):
    "The group of the neighbor that stays has the policy, and is no use."
    neighbor = (
        "/frr-vrf:vrf[name='default']/frr-bgp:bgp/neighbor[address='198.51.100.3']"
        "/address-family/ipv4-unicast/export-policy[.='OUT']"
    )
    edit_ok(r1, "delete", neighbor)

    @retry(retry_timeout=30, retry_sleep=0.5)
    def wait_uses(count):
        uses = policies(r1)["OUT"]["useCount"]
        return None if uses == count else "OUT has %s uses" % uses

    assert wait_uses(1) is None


def test_as_path_lists(r1):
    entries = [
        {"sequenceNumber": 1, "name": "not-ours", "type": "deny", "regExp": "_65009_"},
        {"sequenceNumber": 2, "name": "rest", "type": "permit", "regExp": "^65002"},
    ]
    for command in (
        "show bgp as-path-access-list",
        "show bgp as-path-access-list PATHS",
        "show ip as-path-access-list PATHS",
    ):
        out = r1.vtysh_cmd(command + " json", isjson=True)
        assert out == {"PATHS": entries}, "%s: %s" % (command, out)
    text = r1.vtysh_cmd("show bgp as-path-access-list PATHS")
    assert text.splitlines() == [
        "AS path access list PATHS",
        "    deny, sequence 1, entry not-ours _65009_",
        "    permit, sequence 2, entry rest ^65002",
    ]
    assert r1.vtysh_cmd("show bgp as-path-access-list NOBODY json", isjson=True) == {}


def test_community_lists(r1):
    tags = [
        "community-list TAGS: 2 members",
        "    65001:7",
        "    no-export",
        "community-regex-list TAGS: 1 patterns",
        "    ^65001:",
    ]
    large = ["large-community-list LARGE: 1 members", "    65001:2:3"]
    targets = [
        "extended-community-list TARGETS: 1 members",
        "    route-target as2 65001:50",
    ]
    for word, name, lines in (
        ("community-list", "TAGS", tags),
        ("large-community-list", "LARGE", large),
        ("extcommunity-list", "TARGETS", targets),
    ):
        for command in (word, "%s %s detail" % (word, name)):
            text = r1.vtysh_cmd("show bgp " + command)
            assert text.splitlines() == lines, "%s: %s" % (command, text)
        text = r1.vtysh_cmd("show bgp %s NOBODY detail" % word)
        assert "Can't find" in text and "NOBODY" not in text, text


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("memory leak test disabled")
    tgen.report_memory_leaks()
