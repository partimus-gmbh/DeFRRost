#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The community aliases in classic bgpd (alias/r1.conf, alias/r2.conf): the
order of their lines, what a renamed alias does to the routes of a route-map
that matches it, and an alias of a large community in the JSON of a route.

r2 (AS 65001) sends 10.1.0.0/24 with no-export and the large community
65001:1:1, and 10.2.0.0/24 with the large communities 65001:1:1 65001:2:2.
r1 (AS 65000) takes them in through route-map IN, whose entry 10 matches the
alias CUSTOM of 65535:65281 (no-export) and sets the local preference 222.
Soft-reconfiguration inbound: a re-evaluation needs nothing of r2.
"""

import json
import os

import pytest
from lib.mgmt_edit import config
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.skip(
        reason="tests a classic BGP command that is gone: bgp community alias, the order of its lines and its refusals"
    ),
]

CWD = os.path.dirname(os.path.realpath(__file__))
ONE = "10.1.0.0/24"
TWO = "10.2.0.0/24"
ALIAS = "bgp community alias"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "alias", name + ".conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def route(router, prefix):
    "The first path of prefix in router's table, as JSON, None without one."
    try:
        out = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix))
    except ValueError:
        return None
    paths = out.get("paths") or []
    return paths[0] if paths else None


def alias_lines(router):
    "The alias lines of the running configuration, in their order."
    text = router.vtysh_cmd("show running-config")
    return [line for line in text.splitlines() if line.startswith(ALIAS)]


@retry(retry_timeout=60)
def wait_matched(router, matched):
    """ONE is there, with the local preference 222 of entry 10 where matched,
    without it where not."""
    got = route(router, ONE)
    if not got:
        return "no route"
    have = got.get("locPrf")
    if (have == 222) != matched:
        return "local preference %s where entry 10 matched: %s" % (have, matched)
    return None


@retry(retry_timeout=30)
def wait_large(router, prefix, string, names):
    "The large community of prefix shows as string and names in its JSON."
    got = route(router, prefix)
    have = got and got.get("largeCommunity")
    want = {"string": string, "list": names}
    return None if have == want else "largeCommunity %s where %s was due" % (have, want)


def test_alias_lines_follow_the_community_value(tgen):
    """The lines are sorted by the value of the community, whatever order
    they were given in and however the community is spelt, communities
    before large communities: 1:12 before 65535:65281 (given as no-export's
    number), 2:1 before 10:1, 1:1:2 before 65001:1:1."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    added = [
        "65001:1:1 L2",
        "10:1 TEN",
        "1:1:2 L1",
        "1:12 OTHER",
        "2:1 TWO",
    ]
    lines = "".join("%s %s\n" % (ALIAS, a) for a in added)
    config(r1, "configure terminal\n" + lines)
    want = [
        ALIAS + " 1:12 OTHER",
        ALIAS + " 2:1 TWO",
        ALIAS + " 10:1 TEN",
        ALIAS + " 65535:65281 CUSTOM",
        ALIAS + " 1:1:2 L1",
        ALIAS + " 65001:1:1 L2",
    ]
    assert alias_lines(r1) == want
    lines = "".join("no %s %s\n" % (ALIAS, a) for a in added)
    config(r1, "configure terminal\n" + lines)
    assert alias_lines(r1) == [ALIAS + " 65535:65281 CUSTOM"]


def test_renamed_alias_re_evaluates_the_route(tgen):
    """CUSTOM becomes NEW: entry 10 no longer matches and ONE loses 222.
    NEW becomes CUSTOM again: entry 10 matches and 222 comes back. No clear
    in between."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_matched(r1, True) is None
    config(
        r1,
        "configure terminal\n"
        "no bgp community alias 65535:65281 CUSTOM\n"
        "bgp community alias 65535:65281 NEW\n",
    )
    assert wait_matched(r1, False) is None
    config(
        r1,
        "configure terminal\n"
        "no bgp community alias 65535:65281 NEW\n"
        "bgp community alias 65535:65281 CUSTOM\n",
    )
    assert wait_matched(r1, True) is None


def test_long_alias_of_a_large_community_in_json(tgen):
    """An alias of 35 characters, the size of the buffer for one large
    community: the JSON string has all of it, as the list has. One of 67
    characters on the first of two large communities fills the buffer for
    two: the space between the two is kept."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    plain = ["65001:1:1", "65001:2:2"]
    assert wait_large(r1, TWO, " ".join(plain), plain) is None
    long35 = "a" * 35
    config(r1, "configure terminal\nbgp community alias 65001:1:1 %s\n" % long35)
    assert wait_large(r1, ONE, long35, [long35]) is None
    long67 = "b" * 67
    config(
        r1,
        "configure terminal\n"
        "no bgp community alias 65001:1:1 %s\n"
        "bgp community alias 65001:1:1 %s\n" % (long35, long67),
    )
    assert wait_large(r1, TWO, long67 + " 65001:2:2", [long67, "65001:2:2"]) is None
    config(r1, "configure terminal\nno bgp community alias 65001:1:1 %s\n" % long67)
