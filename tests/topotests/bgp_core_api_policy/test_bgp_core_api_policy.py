# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the match list commands of bgpd answer and change, command by
command: AS path lists. The exact
bytes and the result code of every answer are taken from bgpd's vty
socket, with the complete change of bgpd's running configuration
(lib/vty_recorder.py).

The tests pin today's behaviour, the odd parts included, so that a change
of the code behind the commands shows here. Each table is a list of steps
(context, command): the command is given in a session of its own after
the lines of the context. What is due is not written here. It is the
recorded table of the same name under vty_rows/, taken from the code
before the commands were touched (pytest option --vty-record) and never
written by a comparing run.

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
