#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The name of a community alias in classic bgpd never reads as a community
(alias/r1.conf, r1 alone).

`match alias NAME` compares NAME with the alias of each community of a
route, and with the community's own text where it has no alias. An alias
named 1:12 would match a route with the community 1:12 as long as 1:12 has
no alias of its own: `bgp community alias 65000:9 1:12` is refused, as is an
alias named like a large community or a well-known community, and `match
alias 1:12`. A name that no community spells is a name: one with a letter,
digits without a colon, 1:2:3:4, a number out of range or with a leading
zero, the numbers of a well-known community (it spells itself by its
keyword).
"""

import os

import pytest
from lib.mgmt_edit import config
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))
ALIAS = "bgp community alias"
KEPT = [ALIAS + " 65535:65281 CUSTOM"]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "alias", "r1.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def alias_lines(router):
    "The alias lines of the running configuration, in their order."
    text = router.vtysh_cmd("show running-config")
    return [line for line in text.splitlines() if line.startswith(ALIAS)]


@pytest.mark.parametrize(
    "community,name",
    [
        ("65000:9", "1:12"),
        ("65000:9", "65001:1:1"),
        ("65000:9", "0:0"),
        ("65000:9", "no-export"),
        ("65000:9", "graceful-shutdown"),
        ("65000:9", "local-AS"),
        ("65000:1:1", "1:12"),
    ],
)
def test_a_name_that_reads_as_a_community_is_refused(tgen, community, name):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd("configure terminal\n%s %s %s\n" % (ALIAS, community, name))
    assert "The alias %s reads as a community" % name in out, out
    assert alias_lines(r1) == KEPT


@pytest.mark.parametrize(
    "name",
    [
        "A1:12",
        "12",
        "no-export2",
        "NO-EXPORT",
        "1:2:3:4",
        "65536:1",
        "01:12",
        "65535:65281",
    ],
)
def test_a_name_that_does_not_read_as_a_community_is_taken(tgen, name):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(r1, "configure terminal\n%s 65000:9 %s\n" % (ALIAS, name))
    assert alias_lines(r1) == [ALIAS + " 65000:9 " + name] + KEPT
    config(r1, "configure terminal\nno %s 65000:9 %s\n" % (ALIAS, name))
    assert alias_lines(r1) == KEPT


def match_alias_lines(router):
    "The match alias lines of the running configuration, sorted."
    text = router.vtysh_cmd("show running-config")
    return sorted(line.strip() for line in text.splitlines() if "match alias" in line)


@pytest.mark.parametrize("name", ["1:12", "65001:1:1", "no-export"])
def test_a_match_of_a_name_that_reads_as_a_community_is_refused(tgen, name):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    out = r1.vtysh_cmd(
        "configure terminal\nroute-map NAMES permit 10\nmatch alias %s\n" % name
    )
    assert "%% The alias %s reads as a community" % name in out, out
    assert match_alias_lines(r1) == ["match alias CUSTOM"]
    config(r1, "configure terminal\nno route-map NAMES\n")


def test_a_match_of_a_name_that_no_community_spells_is_taken(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(r1, "configure terminal\n%s 65000:9 1:2:3:4\n" % ALIAS)
    config(r1, "configure terminal\nroute-map NAMES permit 10\nmatch alias 1:2:3:4\n")
    assert match_alias_lines(r1) == ["match alias 1:2:3:4", "match alias CUSTOM"]
    config(r1, "configure terminal\nno route-map NAMES\n")
    config(r1, "configure terminal\nno %s 65000:9 1:2:3:4\n" % ALIAS)
    assert alias_lines(r1) == KEPT
