# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the match list commands of bgpd answer and change, command by
command: AS path lists and the three kinds of community lists. The exact
bytes and the result code of every answer are taken from bgpd's vty
socket, with the complete change of bgpd's running configuration
(lib/vty_recorder.py).

The tests pin today's behaviour, the odd parts included, so that a change
of the code behind the commands shows here. Each table is a list of steps
(context, command): the command is given in a session of its own after
the lines of the context. What is due is not written here. It is the
recorded table of the same name under vty_rows/ (pytest option
--vty-record), never written by a comparing run. A changed answer shows as
a difference to the recorded table.

A row does not see what the configuration does not print: which
route-map entries wait for an AS path list that is not there, and what a
list matches.
"""

import os

import pytest
from lib import vty_recorder
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))

CFG = []
RM = ["route-map RM1 permit 10"]

AS_PATH = [
    (CFG, "no bgp as-path access-list AP1"),
    (CFG, "no bgp as-path access-list AP1 permit ^65001_"),
    (CFG, "bgp as-path access-list AP1 permit ^65001_"),
    (CFG, "bgp as-path access-list AP1 permit ^65001_"),
    (CFG, "bgp as-path access-list AP1 deny ^65001_"),
    (CFG, "bgp as-path access-list AP1 seq 3 deny _65002$"),
    (CFG, "bgp as-path access-list AP1 seq 3 permit _65003$"),
    (CFG, "bgp as-path access-list AP1 seq 3 deny _65002$"),
    (CFG, "bgp as-path access-list AP1 permit ^65001 65002$"),
    (CFG, "bgp as-path access-list AP1 permit ^(65001|65002)_[0-9]+$"),
    (CFG, "bgp as-path access-list AP1 permit ["),
    (CFG, "bgp as-path access-list AP1 permit abc"),
    (CFG, "bgp as-path access-list AP1 permit [abc"),
    (CFG, "no bgp as-path access-list AP9 permit ^1"),
    (CFG, "no bgp as-path access-list AP1 permit ^9"),
    (CFG, "no bgp as-path access-list AP1 permit abc"),
    (CFG, "no bgp as-path access-list AP1 permit ["),
    (CFG, "no bgp as-path access-list AP1 deny _65003$"),
    (CFG, "no bgp as-path access-list AP1 seq 3 permit _65003$"),
    (CFG, "no bgp as-path access-list AP1 seq 99 permit ^65001_"),
    (CFG, "no bgp as-path access-list AP1 permit ^65001_"),
    (CFG, "no bgp as-path access-list AP1"),
    (CFG, "no bgp as-path access-list AP1"),
    (CFG, "bgp as-path access-list AP2 seq 0 permit ^65001_"),
    (CFG, "bgp as-path access-list AP2 seq 4294967295 permit ^65002_"),
    (CFG, "bgp as-path access-list AP2 permit ^65003_"),
    (CFG, "no bgp as-path access-list AP2 seq 0 permit ^65001_"),
    (CFG, "no bgp as-path access-list AP2 permit ^65002_"),
    (CFG, "no bgp as-path access-list AP2 permit ^65003_"),
    (CFG, "no bgp as-path access-list AP2"),
]

# An AS path list that a route-map names before it is there, and that goes
# while the route-map names it.
AS_PATH_USED = [
    (RM, "set as-path exclude as-path-access-list APX"),
    (RM, "match as-path APM"),
    (CFG, "bgp as-path access-list APX permit ^65009_"),
    (CFG, "bgp as-path access-list APX permit _65008_"),
    (CFG, "bgp as-path access-list APM permit ^65007_"),
    (CFG, "no bgp as-path access-list APX permit ^65009_"),
    (CFG, "no bgp as-path access-list APX permit _65008_"),
    (CFG, "bgp as-path access-list APX permit ^65009_"),
    (CFG, "no bgp as-path access-list APX"),
    (CFG, "no bgp as-path access-list APM"),
    (CFG, "bgp as-path access-list APX permit ^65009_"),
    (RM, "no set as-path exclude as-path-access-list APX"),
    (RM, "no match as-path APM"),
    (CFG, "no bgp as-path access-list APX"),
]

COMMUNITY = [
    (CFG, "no bgp community-list standard CL1"),
    (CFG, "no bgp community-list standard CL1 permit 65001:100"),
    (CFG, "bgp community-list standard CL1 permit 65001:100"),
    (CFG, "bgp community-list standard CL1 permit 65001:100"),
    (CFG, "bgp community-list standard CL1 deny 65001:100"),
    (CFG, "bgp community-list standard CL1 seq 3 deny 65001:200 no-export"),
    (CFG, "bgp community-list standard CL1 seq 3 permit 65001:300"),
    (CFG, "bgp community-list standard CL1 permit internet local-AS"),
    (CFG, "bgp community-list standard CL1 permit foo"),
    (CFG, "bgp community-list standard CL1 permit 65001:100 65536:1"),
    (CFG, "bgp community-list expanded CL1 permit 65001:.*"),
    (CFG, "bgp community-list expanded CL2 permit 65001:.*"),
    (CFG, "bgp community-list expanded CL2 seq 7 deny ^65002:[0-9]+$"),
    (CFG, "bgp community-list expanded CL2 permit ["),
    (CFG, "bgp community-list standard CL2 permit 65001:100"),
    (CFG, "bgp community-list 5 permit 65001:5"),
    (CFG, "bgp community-list 5 permit foo"),
    (CFG, "bgp community-list 150 permit 65001:.*"),
    (CFG, "no bgp community-list standard CL1 permit 65001:999"),
    (CFG, "no bgp community-list standard CL1 permit foo"),
    (CFG, "no bgp community-list expanded CL1 permit 65001:.*"),
    (CFG, "no bgp community-list standard CL1 seq 3 deny 65001:200 no-export"),
    (CFG, "no bgp community-list standard CL1 seq 99 permit 65001:100"),
    (CFG, "no bgp community-list standard CL1 permit 65001:100"),
    (CFG, "no bgp community-list expanded CL1"),
    (CFG, "no bgp community-list standard CL1"),
    (CFG, "no bgp community-list standard CL2"),
    (CFG, "no bgp community-list expanded CL2 seq 7 deny ^65002:[0-9]+$"),
    (CFG, "no bgp community-list expanded CL2"),
    (CFG, "no bgp community-list 5"),
    (CFG, "no bgp community-list 150 permit 65001:.*"),
    (CFG, "no bgp community-list 150"),
]

LARGE_COMMUNITY = [
    (CFG, "no bgp large-community-list standard LC1"),
    (CFG, "no bgp large-community-list standard LC1 permit 65001:1:1"),
    (CFG, "bgp large-community-list standard LC1 permit 65001:1:1"),
    (CFG, "bgp large-community-list standard LC1 permit 65001:1:1"),
    (CFG, "bgp large-community-list standard LC1 seq 3 deny 65001:2:2 65001:3:3"),
    (CFG, "bgp large-community-list standard LC1 seq 3 permit 65001:4:4"),
    (CFG, "bgp large-community-list standard LC1 permit foo"),
    (CFG, "bgp large-community-list standard LC1 permit 65001:1"),
    (CFG, "bgp large-community-list standard 123 permit 65001:1:1"),
    (CFG, "bgp large-community-list expanded 123 permit 65001:.*"),
    (CFG, "bgp large-community-list expanded LC1 permit 65001:.*"),
    (CFG, "bgp large-community-list expanded LC2 permit 65001:.*:.*"),
    (CFG, "bgp large-community-list expanded LC2 seq 7 deny ^65002:[0-9]+:1$"),
    (CFG, "bgp large-community-list expanded LC2 permit ["),
    (CFG, "bgp large-community-list standard LC2 permit 65001:1:1"),
    (CFG, "bgp large-community-list 7 permit 65001:7:7"),
    (CFG, "bgp large-community-list 107 permit 65001:.*"),
    (CFG, "no bgp large-community-list standard LC1 permit 65001:9:9"),
    (CFG, "no bgp large-community-list standard LC1 seq 3 deny 65001:2:2 65001:3:3"),
    (CFG, "no bgp large-community-list standard LC1 permit 65001:1:1"),
    (CFG, "no bgp large-community-list expanded LC1"),
    (CFG, "no bgp large-community-list standard LC1"),
    (CFG, "no bgp large-community-list expanded LC2 seq 7 deny ^65002:[0-9]+:1$"),
    (CFG, "no bgp large-community-list LC2"),
    (CFG, "no bgp large-community-list 7 permit 65001:7:7"),
    (CFG, "no bgp large-community-list 7"),
    (CFG, "no bgp large-community-list 107 permit 65001:.*"),
    (CFG, "no bgp large-community-list 107"),
]

EXT_COMMUNITY = [
    (CFG, "no bgp extcommunity-list standard EC1"),
    (CFG, "no bgp extcommunity-list standard EC1 permit rt 65001:1"),
    (CFG, "bgp extcommunity-list standard EC1 permit rt 65001:1"),
    (CFG, "bgp extcommunity-list standard EC1 permit rt 65001:1"),
    (CFG, "bgp extcommunity-list standard EC1 seq 3 deny soo 65001:2 rt 10.0.0.1:3"),
    (CFG, "bgp extcommunity-list standard EC1 seq 3 permit rt 65001:4"),
    (CFG, "bgp extcommunity-list standard EC1 permit foo"),
    (CFG, "bgp extcommunity-list standard EC1 permit rt foo"),
    (CFG, "bgp extcommunity-list expanded EC1 permit 65001:.*"),
    (CFG, "bgp extcommunity-list expanded EC2 permit 65001:.*"),
    (CFG, "bgp extcommunity-list expanded EC2 seq 7 deny ^RT:65002:[0-9]+$"),
    (CFG, "bgp extcommunity-list expanded EC2 permit ["),
    (CFG, "bgp extcommunity-list standard EC2 permit rt 65001:1"),
    (CFG, "bgp extcommunity-list 8 permit rt 65001:8"),
    (CFG, "bgp extcommunity-list 108 permit 65001:.*"),
    (CFG, "no bgp extcommunity-list standard EC1 permit rt 65001:9"),
    (CFG, "no bgp extcommunity-list standard EC1 seq 3 deny soo 65001:2 rt 10.0.0.1:3"),
    (CFG, "no bgp extcommunity-list standard EC1 permit rt 65001:1"),
    (CFG, "no bgp extcommunity-list expanded EC1"),
    (CFG, "no bgp extcommunity-list standard EC1"),
    (CFG, "no bgp extcommunity-list expanded EC2 seq 7 deny ^RT:65002:[0-9]+$"),
    (CFG, "no bgp extcommunity-list expanded EC2"),
    (CFG, "no bgp extcommunity-list 8"),
    (CFG, "no bgp extcommunity-list 108 permit 65001:.*"),
    (CFG, "no bgp extcommunity-list 108"),
]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def check(tgen, name, steps):
    "The steps answer and change what the recorded table of name says."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    bad = vty_recorder.check_table(
        tgen.gears["r1"],
        steps,
        os.path.join(CWD, "vty_rows", name + ".json"),
        tgen.logdir,
        vty_recorder.recording(),
    )
    assert not bad, "\n".join(bad)


def test_as_path_list(tgen):
    check(tgen, "as_path", AS_PATH)


def test_as_path_list_a_route_map_names(tgen):
    check(tgen, "as_path_used", AS_PATH_USED)


def test_community_list(tgen):
    check(tgen, "community", COMMUNITY)


def test_large_community_list(tgen):
    check(tgen, "large_community", LARGE_COMMUNITY)


def test_extcommunity_list(tgen):
    check(tgen, "ext_community", EXT_COMMUNITY)
