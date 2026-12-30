#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The rules of the match lists are decided by mgmtd alone, also while bgpd is
away.

r1 runs bgpd in model mode (bgpd --model). bgpd is stopped and mgmtd refuses
what it refuses with bgpd there, with the same texts. What it accepts, bgpd
takes at its start in full: no bgpd that starts afterwards refuses the
initial transfer. What bgpd holds is read from its shows.
"""

import os
import sys

import pytest
from lib.mgmt_edit import config_loads_ok, edit_ok, edit_refused
from lib.policy_statements import (
    ROOT,
    as_path_list,
    communities,
    large_communities,
    listed,
    policy,
    regex_list,
)
from lib.topogen import Topogen
from munet.testing.util import retry

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from model_lists import is_held, wait_backend, wait_held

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


# mgmtd's warning on a refused initial transfer (mgmtd/mgmt_txn_cfg.c)
INIT_FAILED = "Initial config of 'bgpd' failed"


def adapters(router):
    return router.vtysh_cmd("show mgmt backend-adapter all")


@retry(retry_timeout=30)
def wait_no_backend(router):
    out = adapters(router)
    return None if "bgpd" not in out else "bgpd is still a backend of mgmtd: %s" % out


def mgmtd_log(router):
    return router.run("cat %s/mgmtd.log" % router.gearlogdir)


def alias(value, name):
    return listed("community-alias", name, value=communities(value))


# What is refused of the lists and aliases: the data of a merge and the text
# of the rule.
REFUSED = {
    "regex-does-not-compile": (
        policy(as_path_list("APR", (5, "permit", "["))),
        'as-path-list "APR": can\'t compile regexp [',
    ),
    "character-not-allowed": (
        policy(as_path_list("APR", (5, "permit", "abc"))),
        'as-path-list "APR": Invalid character in as-path access-list abc',
    ),
    "community-regex-does-not-compile": (
        policy(regex_list("community-regex-list", "CXB", "[")),
        'community-regex-list "CXB": can\'t compile regexp [',
    ),
    "large-community-regex-does-not-compile": (
        policy(regex_list("large-community-regex-list", "LXB", "[")),
        'large-community-regex-list "LXB": can\'t compile regexp [',
    ),
    "extended-community-regex-does-not-compile": (
        policy(regex_list("extended-community-regex-list", "EXB", "[")),
        'extended-community-regex-list "EXB": can\'t compile regexp [',
    ),
    "alias-of-two-values": (
        policy(alias("65001:100 no-export", "PEER")),
        "An alias stands for exactly one value.",
    ),
    "aliases-collide": (
        policy(
            alias("65001:300", "PEER"),
            listed(
                "large-community-alias", "PEER", value=large_communities("65001:2:2")
            ),
        ),
        "The alias PEER names a community and a large community",
    ),
}

# What mgmtd accepts while bgpd is away, and what bgpd shows of it. The
# 2-byte-AS and the 4-byte-AS route target are two values, a well-known
# community and its number (RFC 1997) are one.
SEVEN = [{"global-admin": 65000, "local-admin": 7}]
ACCEPTED = policy(
    as_path_list("AP1", (5, "permit", "^65001_")),
    listed("community-list", "CW", **communities("no-export 65535:65281")),
    regex_list("community-regex-list", "CX1", "^65002:[0-9]+$"),
    listed(
        "extended-community-list",
        "EK",
        **{"route-target": {"as2": SEVEN, "as4": SEVEN}}
    ),
    alias("65001:100", "CUST"),
)
HELD = {
    "as-path-list": {"AP1": [("5", "permit", "^65001_")]},
    "community-list": {"CW": ["no-export"]},
    "community-regex-list": {"CX1": ["^65002:[0-9]+$"]},
    "extended-community-list": {
        "EK": ["route-target as2 65000:7", "route-target as4 65000:7"]
    },
    "alias": {"65001:100": "CUST"},
}


def test_the_configuration_loads(r1):
    "vtysh -f /etc/frr/frr.conf exits 0 on the model-mode router."
    config_loads_ok(r1)


def test_bgpd_stops(r1):
    assert wait_backend(r1) is None
    assert wait_held(r1, {}) is None
    r1.net.killRouterDaemons(["bgpd"])
    assert wait_no_backend(r1) is None


@pytest.mark.parametrize("case", REFUSED)
def test_mgmtd_refuses_while_bgpd_is_away(r1, case):
    data, message = REFUSED[case]
    assert "bgpd" not in adapters(r1)
    edit_refused(r1, "merge", ROOT, data, message, ROOT)


def test_mgmtd_accepts_while_bgpd_is_away(r1):
    assert "bgpd" not in adapters(r1)
    edit_ok(r1, "merge", ROOT, ACCEPTED)


def test_bgpd_takes_the_configuration_at_its_start(r1):
    before = len(mgmtd_log(r1))
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    assert wait_backend(r1) is None
    assert wait_held(r1, HELD) is None
    failed = [
        line for line in mgmtd_log(r1)[before:].splitlines() if INIT_FAILED in line
    ]
    assert failed == [], failed


@pytest.mark.parametrize("case", REFUSED)
def test_the_same_refusals_with_bgpd(r1, case):
    data, message = REFUSED[case]
    assert wait_backend(r1) is None
    edit_refused(r1, "merge", ROOT, data, message, ROOT, unchanged=is_held(r1, HELD))
