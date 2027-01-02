#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
keepalived beside a group of /vrrp: who is the master with equal priorities, and the
advertisement intervals that both have, from 10 ms to 1 s. With VRRP version 2 and 3, IPv6,
and IPv4 over IPv6.
"""

import os
import statistics
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))
sys.path.append(os.path.join(CWD, "../vrrp_group"))
sys.path.append(CWD)

# pylint: disable=C0413
from keepalived_group_common import (
    CASES,
    HIGHER,
    KINDS,
    LOWER,
    Speaker,
    begin,
    end,
    families,
    frr,
    keepalived,
    nobody_is_left,
    one_speaks,
    roles,
)
from vrrp_group_config import (
    is_not_all,
    node_of,
    until,
)

pytestmark = [pytest.mark.vrrpd]


def setup_module(mod):
    begin(mod)


def teardown_module(mod):
    end()


@pytest.fixture(autouse=True)
def nobody():
    "Each case begins and ends without a virtual router."
    yield
    nobody_is_left()


@pytest.mark.parametrize("first", ["frr-first", "keepalived-first"])
@pytest.mark.parametrize("case", CASES)
def test_equal_priorities(case, first):
    """The one that is master stays: a backup takes over from a lower priority alone. Two
    masters that meet go by the address, so it is one of them at the end in any case."""
    interval = max(CASES[case][2], 10)
    if first == "frr-first":
        frr(case, interval, priority=LOWER)
        until(is_not_all, node_of("r1"), KINDS, "master", "serving", families(case))
        keepalived(case, interval, LOWER)
        roles(case, "master", "BACKUP")
        one_speaks(case, "r1")
        return
    keepalived(case, interval, LOWER)
    for link in KINDS:
        Speaker.one.wait_state(link, "MASTER")
    frr(case, interval, priority=LOWER)
    roles(case, "backup", "MASTER")
    one_speaks(case, "r2")


@pytest.mark.parametrize("master", ["frr", "keepalived"])
@pytest.mark.parametrize(
    "case,interval",
    [(c, i) for c in CASES for i in (1, 5, 100) if i >= CASES[c][2]],
)
def test_interval(case, interval, master):
    "10 ms up to 1 s. The backup learns the interval from the master and stays a backup."
    name = "r1" if master == "frr" else "r2"
    if master == "frr":
        frr(case, interval)
        keepalived(case, interval, LOWER)
        roles(case, "master", "BACKUP")
    else:
        keepalived(case, interval, HIGHER)
        frr(case, interval)
        roles(case, "backup", "MASTER")
    for link, adverts in one_speaks(case, name, count=100 // interval + 3).items():
        assert {a.interval for a in adverts} == {interval}, link
        steps = [b.time - a.time for a, b in zip(adverts, adverts[1:])]
        step = statistics.median(steps)
        assert 0.005 * interval < step < 0.02 * interval, (link, interval, step)
    roles(
        case,
        "master" if master == "frr" else "backup",
        ["BACKUP", "MASTER"][name == "r2"],
    )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", os.path.abspath(__file__)]))
