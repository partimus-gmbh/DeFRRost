#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The rules of the match lists that read only the configuration are decided
by mgmtd, also while bgpd is away.

r1 runs bgpd in model mode (bgpd --model). bgpd is stopped and mgmtd
refuses what bgpd would refuse, with bgpd's texts, from the same code
(bgpd/bgp_model_rules.c). What it accepts, bgpd takes at its start in
full: mgmtd commits nothing that bgpd refuses, so no bgpd that starts
afterwards refuses the initial transfer. With bgpd back, the same edits are
refused with the same texts. What bgpd holds is read from "show bgp state-text".
"""

import pytest
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

POLICY = "/frr-bgp-policy:bgp-policy"
MODULE = "frr-bgp-policy:bgp-policy"

# mgmtd's warning on a refused initial transfer (mgmtd/mgmt_txn_cfg.c)
INIT_FAILED = "Initial config of 'bgpd' failed"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def adapters(router):
    return router.vtysh_cmd("show mgmt backend-adapter all")


@retry(retry_timeout=30)
def wait_backend(router):
    out = adapters(router)
    return None if "bgpd" in out else "bgpd is no backend of mgmtd: %s" % out


@retry(retry_timeout=30)
def wait_no_backend(router):
    out = adapters(router)
    return None if "bgpd" not in out else "bgpd is still a backend of mgmtd: %s" % out


def lines(router, start):
    "The lines of bgpd's state that start with start, in bgpd's order."
    out = router.vtysh_cmd("show bgp state-text")
    return [line.strip() for line in out.splitlines() if line.strip().startswith(start)]


@retry(retry_timeout=30)
def wait_lines(router, want):
    got = lines(router, "bgp ")
    return None if sorted(got) == sorted(want) else "bgpd shows %s" % got


def state_is(router, want):
    """A check for edit_refused(): bgpd's lines of lists and aliases are
    want. It asserts by itself."""

    def check():
        got = sorted(lines(router, "bgp "))
        assert got == sorted(want), "bgpd shows %s where %s was due" % (got, want)

    return check


def mgmtd_log(router):
    return router.run("cat %s/mgmtd.log" % router.gearlogdir)


def entry(sequence, action, **values):
    out = {"sequence": sequence, "action": action}
    out.update({name.replace("_", "-"): value for name, value in values.items()})
    return out


def community(high, low):
    return {"global-admin": high, "local-admin": low}


def large(one, two, three):
    return {"global-admin": one, "local-data-1": two, "local-data-2": three}


def expanded(node, name, entries):
    return {MODULE: {node: [{"name": name, "type": "expanded", "entry": entries}]}}


# What bgpd refuses of the lists and aliases: the data of a merge and the
# text of the rule. The texts are those of bgpd/bgp_model_rules.c.
REFUSED = [
    (
        {
            MODULE: {
                "as-path-list": [
                    {"name": "APR", "entry": [entry(5, "permit", regex="[")]}
                ]
            }
        },
        "can't compile regexp [",
    ),
    (
        {
            MODULE: {
                "as-path-list": [
                    {"name": "APR", "entry": [entry(5, "permit", regex="abc")]}
                ]
            }
        },
        "Invalid character in as-path access-list abc",
    ),
    (
        {
            MODULE: {
                "as-path-list": [
                    {
                        "name": "APR",
                        "entry": [
                            entry(5, "permit", regex="^65001_"),
                            entry(9, "permit", regex="^65001_"),
                        ],
                    }
                ]
            }
        },
        "as-path-list APR: entry 9 repeats entry 5",
    ),
    (
        expanded(
            "community-list",
            "CXR",
            [
                entry(7, "permit", regex="^65002:[0-9]+$"),
                entry(8, "permit", regex="^65002:[0-9]+$"),
            ],
        ),
        "community-list CXR entry 8: it repeats an entry in front of it",
    ),
    (
        expanded(
            "large-community-list",
            "LXR",
            [entry(7, "deny", regex="^65002:"), entry(8, "deny", regex="^65002:")],
        ),
        "large-community-list LXR entry 8: it repeats an entry in front of it",
    ),
    (
        expanded(
            "extended-community-list",
            "EXR",
            [
                entry(7, "permit", regex="^RT:65002"),
                entry(8, "permit", regex="^RT:65002"),
            ],
        ),
        "extended-community-list EXR entry 8: it repeats an entry in front of it",
    ),
    (
        expanded("community-list", "CXB", [entry(7, "permit", regex="[")]),
        "community-list CXB entry 7: its value is not one bgpd reads",
    ),
    # a well-known community is the numbered one of its value (RFC 1997)
    (
        {
            MODULE: {
                "community-list": [
                    {
                        "name": "CWR",
                        "type": "standard",
                        "entry": [
                            entry(5, "permit", **{"well-known": ["no-export"]}),
                            entry(6, "permit", community=[community(65535, 65281)]),
                        ],
                    }
                ]
            }
        },
        "community-list CWR entry 6: it repeats an entry in front of it",
    ),
    (
        {
            MODULE: {
                "community-alias": [dict(community(65001, 100), alias="PEER")],
                "large-community-alias": [dict(large(65001, 2, 2), alias="PEER")],
            }
        },
        "The alias PEER names a community and a large community",
    ),
]

IDS = [
    "regex-does-not-compile",
    "character-not-allowed",
    "as-path-entry-repeats",
    "community-entry-repeats",
    "large-community-entry-repeats",
    "extended-community-entry-repeats",
    "community-regex-does-not-compile",
    "well-known-is-its-number",
    "aliases-collide",
]

# What mgmtd accepts while bgpd is away, and the lines bgpd shows of it.
ACCEPTED = {
    "as-path-list": [{"name": "AP1", "entry": [entry(5, "permit", regex="^65001_")]}],
    "community-list": [
        {
            "name": "CX1",
            "type": "expanded",
            "entry": [entry(5, "permit", regex="^65002:[0-9]+$")],
        }
    ],
    # the 2-byte-AS and the 4-byte-AS route target are two values
    "extended-community-list": [
        {
            "name": "EK",
            "type": "standard",
            "entry": [
                entry(5, "permit", route_target={"as2": [community(65000, 7)]}),
                entry(10, "permit", route_target={"as4": [community(65000, 7)]}),
            ],
        }
    ],
    "community-alias": [dict(community(65001, 100), alias="CUST")],
}
HELD = [
    "bgp as-path access-list AP1 seq 5 permit ^65001_",
    "bgp community-list expanded CX1 seq 5 permit ^65002:[0-9]+$",
    "bgp extcommunity-list standard EK seq 5 permit rt 65000:7",
    "bgp extcommunity-list standard EK seq 10 permit rt 65000:7",
    "bgp community alias 65001:100 CUST",
]


def test_the_configuration_loads(tgen):
    "vtysh -f /etc/frr/frr.conf exits 0 on the model-mode router."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])


def test_bgpd_stops(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    assert wait_lines(r1, []) is None
    r1.net.killRouterDaemons(["bgpd"])
    assert wait_no_backend(r1) is None


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_mgmtd_refuses_while_bgpd_is_away(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" not in adapters(r1)
    edit_refused(r1, "merge", POLICY, data, message, POLICY)


def test_mgmtd_accepts_while_bgpd_is_away(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert "bgpd" not in adapters(r1)
    edit_ok(r1, "merge", POLICY, {MODULE: ACCEPTED})


def test_bgpd_takes_the_configuration_at_its_start(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = len(mgmtd_log(r1))
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    assert wait_backend(r1) is None
    assert wait_lines(r1, HELD) is None
    failed = [
        line for line in mgmtd_log(r1)[before:].splitlines() if INIT_FAILED in line
    ]
    assert failed == [], failed


@pytest.mark.parametrize("data,message", REFUSED, ids=IDS)
def test_the_same_refusals_with_bgpd(tgen, data, message):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_backend(r1) is None
    edit_refused(
        r1, "merge", POLICY, data, message, POLICY, unchanged=state_is(r1, HELD)
    )
