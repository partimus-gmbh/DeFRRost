#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
pimd and pim6d get their policies, prefix lists and access lists from
mgmtd.

r1 joins 225.0.0.1, 225.0.0.2, ff05::1 and ff05::2 on r1-eth1 and sends
the joins to r2, the RP. r2's join filters JF and JF6 accept the groups
of the prefix lists PL and PL6, the first group of each family. The
boundary of r2-eth0 is the prefix list BND, which has every group.

    r1 --- s1 --- r2 (RP)
    |
    s2
"""

import os

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok, native_edit_ok
from lib.policy_statements import (
    ROOT,
    at_prefix_list,
    at_statement,
    entry,
    policy,
    prefix_list,
    statement,
    written,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.pimd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

V4 = ("pimd", "show ip pim join json", "225.0.0.1", "225.0.0.2")
V6 = ("pim6d", "show ipv6 pim join json", "ff05::1", "ff05::2")


def join_filter(name, groups):
    "The policy name that accepts the groups of the prefix list groups."
    return statement(name, entry(10, {"multicast": {"group-prefix-list": groups}}))


@pytest.fixture(scope="module")
def tgen(request):
    if not topotest.platform_has_pimv6():
        pytest.skip("platform does not support PIMv6")
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def joins(router, command):
    """The groups of the (*,G) joins router holds on r2-eth0. Fails on a
    show that is not a JSON object."""
    out = router.vtysh_cmd(command, isjson=True)
    assert isinstance(out, dict), "%s: %s answered %s" % (router.name, command, out)
    return {
        g
        for g, sources in out.get("r2-eth0", {}).items()
        if isinstance(sources, dict) and "*" in sources
    }


@retry(retry_timeout=90, retry_sleep=1)
def wait_joins(router, family, present, absent):
    "router holds the joins of present and none of absent."
    got = joins(router, family[1])
    missing = [g for g in present if g not in got]
    unwanted = [g for g in absent if g in got]
    if missing or unwanted:
        return "%s holds %s: missing %s, unwanted %s" % (
            router.name,
            sorted(got),
            missing,
            unwanted,
        )
    return None


def test_converged(tgen):
    "r2 holds the joins its join filters permit, the first group of each family."
    r2 = tgen.gears["r2"]
    for family in (V4, V6):
        assert wait_joins(r2, family, [family[2]], [family[3]]) is None


def test_list_edit_changes_joins(tgen):
    "An entry added to PL and PL6 through mgmtd: r2 holds the second groups too."
    r2 = tgen.gears["r2"]
    native_edit_ok(
        r2,
        "merge",
        ROOT,
        policy(prefix_list("PL", V4[3] + "/32"), prefix_list("PL6", V6[3] + "/128")),
    )
    for family in (V4, V6):
        assert wait_joins(r2, family, family[2:], []) is None
    native_edit_ok(r2, "remove", at_prefix_list("PL", V4[3] + "/32"))
    native_edit_ok(r2, "remove", at_prefix_list("PL6", V6[3] + "/128"))
    for family in (V4, V6):
        assert wait_joins(r2, family, [family[2]], [family[3]]) is None


def test_bound_policy_removed_rejects(tgen):
    """JF and JF6 removed while bound: r2 holds no join. Both back: r2
    holds the first groups again."""
    r2 = tgen.gears["r2"]
    native_edit_ok(r2, "remove", at_statement("JF"))
    native_edit_ok(r2, "remove", at_statement("JF6"))
    for family in (V4, V6):
        assert wait_joins(r2, family, [], family[2:]) is None
    native_edit_ok(
        r2,
        "merge",
        ROOT,
        policy(join_filter("JF", "PL"), join_filter("JF6", "PL6")),
    )
    for family in (V4, V6):
        assert wait_joins(r2, family, [family[2]], [family[3]]) is None


def test_bound_boundary_list_removed_denies(tgen):
    """BND, the boundary of r2-eth0, removed while bound: r2 takes no join
    of any group on r2-eth0. Back: r2 holds 225.0.0.1 again."""
    r2 = tgen.gears["r2"]
    native_edit_ok(r2, "remove", at_prefix_list("BND"))
    assert wait_joins(r2, V4, [], V4[2:]) is None
    native_edit_ok(r2, *written(prefix_list("BND", ("224.0.0.0/4", "orlonger"))))
    assert wait_joins(r2, V4, [V4[2]], [V4[3]]) is None


def test_pimd_restarted_alone(tgen):
    """pimd and pim6d restarted alone on r2: each gets the same objects
    from mgmtd, and r2 holds the same joins."""
    r2 = tgen.gears["r2"]
    for daemon in ("pimd", "pim6d"):
        r2.net.killRouterDaemons([daemon])
        error = r2.net.startRouterDaemons([daemon])
        assert error == "", "r2: starting %s: %s" % (daemon, error)
        config_loads_ok(r2)
    for family in (V4, V6):
        assert wait_joins(r2, family, [family[2]], [family[3]]) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
