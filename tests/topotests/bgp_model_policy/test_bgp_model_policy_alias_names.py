#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The name of a community alias of the model never reads as a community.

r1 runs bgpd in model mode (bgpd --model). An alias of a community or of
a large community whose name is the text a community (1:12), a large
community (65001:1:1) or a well-known community (no-export) spells itself
with is refused at the commit, with the text of the classic command. A name
no community spells is taken. What bgpd holds is read from "show bgp
state-text".
"""

import pytest
from lib import policy_model
from lib.mgmt_edit import edit_ok, edit_refused
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

POLICY = policy_model.BGP_LISTS
START = "bgp community alias"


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


def shown(router):
    "bgpd's alias lines, sorted."
    out = router.vtysh_cmd("show bgp state-text")
    return sorted(
        line.strip() for line in out.splitlines() if line.strip().startswith(START)
    )


def pairs_are(router, want):
    "A check for edit_refused(): bgpd holds exactly the pairs of want."

    def check():
        got = shown(router)
        assert got == want, "bgpd shows %s where %s was due" % (got, want)

    return check


def alias_of(high, low, name):
    return {"global-admin": high, "local-admin": low, "alias": name}


def large_alias_of(one, two, three, name):
    return {
        "global-admin": one,
        "local-data-1": two,
        "local-data-2": three,
        "alias": name,
    }


def test_bgpd_is_a_backend(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    assert wait_backend(tgen.gears["r1"]) is None


@pytest.mark.parametrize(
    "kind,entry",
    [
        ("community-alias", alias_of(65000, 9, "1:12")),
        ("community-alias", alias_of(65000, 9, "65001:1:1")),
        ("community-alias", alias_of(65000, 9, "no-export")),
        ("community-alias", alias_of(65000, 9, "blackhole")),
        ("large-community-alias", large_alias_of(65000, 1, 1, "1:12")),
        ("large-community-alias", large_alias_of(65000, 1, 1, "accept-own")),
    ],
)
def test_a_name_that_reads_as_a_community_is_refused(tgen, kind, entry):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_refused(
        r1,
        "merge",
        POLICY,
        policy_model.of_kind(kind, entry),
        "The alias %s reads as a community" % entry["alias"],
        POLICY,
        unchanged=pairs_are(r1, []),
    )


def test_a_name_that_does_not_read_as_a_community_is_taken(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        POLICY,
        policy_model.bgp_lists(
            community_alias=[alias_of(65000, 9, "A1:12")],
            large_community_alias=[large_alias_of(65000, 1, 1, "12")],
        ),
    )
    assert shown(r1) == [START + " 65000:1:1 12", START + " 65000:9 A1:12"]
    edit_ok(r1, "delete", policy_model.at_every("community-alias"))
    edit_ok(r1, "delete", policy_model.at_every("large-community-alias"))
    assert shown(r1) == []


@pytest.mark.parametrize("name", ["1:2:3:4", "65535:65281", "01:12", "65536:1"])
def test_a_name_that_no_community_spells_is_taken(tgen, name):
    """No community spells itself so: 1:2:3:4 has four numbers, 65535:65281
    is no-export, 01:12 has a leading zero, 65536 is out of range."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(
        r1,
        "merge",
        POLICY,
        policy_model.bgp_lists(community_alias=[alias_of(65000, 9, name)]),
    )
    assert shown(r1) == [START + " 65000:9 " + name]
    edit_ok(r1, "delete", policy_model.at_every("community-alias"))
    assert shown(r1) == []
