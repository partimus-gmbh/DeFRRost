#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The help of `match alias` lists the alias names in the order of the lines
of the configuration, also when a prefix filters them (alias/r1.conf, r1
alone).

bgpd gives the names sorted by the value of their community
(bgp_community_alias_cmd_completion()). The filter by the prefix that was
typed (cmd_variable_complete(), lib/command.c) keeps that order: AX of 1:1
before AY of 2:1 for `match alias A?`.
"""

import os

import pytest
from lib.md_cli import terminal
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "alias", "r1.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def completion_lines(out):
    "The lines of a help output that hold the names AX or AY, as word lists."
    return [
        line.split()
        for line in out.splitlines()
        if "AX" in line.split() or "AY" in line.split()
    ]


def test_completion_of_a_prefix_keeps_the_order(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    res = terminal(
        r1,
        [
            {"send": "configure terminal"},
            {"send": "bgp community alias 2:1 AY"},
            {"send": "bgp community alias 1:1 AX"},
            {"send": "route-map COMPLETE permit 10"},
            {"send": "match alias ?", "end": "", "until": "AY"},
            {"send": "\x15match alias A?", "end": "", "until": "AY"},
            {"send": "\x15exit"},
            {"send": "no route-map COMPLETE"},
            {"send": "no bgp community alias 2:1 AY"},
            {"send": "no bgp community alias 1:1 AX"},
            {"send": "end"},
        ],
    )
    got = completion_lines(res[4])
    assert got == [["AX", "AY", "CUSTOM"]], "the help without a prefix: %s" % res[4]
    got = completion_lines(res[5])
    assert got == [["AX", "AY"]], "the help of the prefix A: %s" % res[5]
