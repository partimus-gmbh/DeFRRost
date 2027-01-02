#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
isisd gets its policies, prefix lists and access lists from mgmtd.

r1 redistributes static routes into level 2 by the policy RS, which takes
those of the prefix list PL. r2 observes.

    r1 --- s1 --- r2
"""

import os

import pytest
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

pytestmark = [pytest.mark.isisd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

A, B, C = "10.1.1.0/24", "10.1.2.0/24", "10.1.3.0/24"
RS = statement("RS", entry(10, {"prefix-list": "PL"}, {"metric": {"set": 77}}))


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.gears["r2"].load_frr_config(
        os.path.join(CWD, "r2/frr.conf"),
        ["zebra", "mgmtd", "staticd", "isisd"],
    )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def isis_routes(router):
    """The IS-IS routes of router's RIB. Fails on a show that is not a
    RIB."""
    out = router.vtysh_cmd("show ip route isis json", isjson=True)
    assert isinstance(out, dict), "%s: no RIB in %s" % (router.name, out)
    return set(out)


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_routes(router, present, absent):
    got = isis_routes(router)
    missing = [p for p in present if p not in got]
    there = [p for p in absent if p in got]
    if missing or there:
        return "%s has %s: missing %s, unwanted %s" % (
            router.name,
            sorted(got),
            missing,
            there,
        )
    return None


def list_edit_changes_routes(tgen):
    "A prefix added to PL through mgmtd and removed again: r2 follows."
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "merge", ROOT, policy(prefix_list("PL", B)))
    assert wait_routes(r2, [A, B, C], []) is None
    native_edit_ok(r1, "remove", at_prefix_list("PL", B))
    assert wait_routes(r2, [A, C], [B]) is None


def test_converged(tgen):
    assert wait_routes(tgen.gears["r2"], [A, C], [B]) is None


def test_list_edit_changes_routes(tgen):
    list_edit_changes_routes(tgen)


def test_bound_policy_removed_rejects(tgen):
    """RS removed while bound: r2 gets none of the static routes. Back:
    r2 gets the same routes again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    native_edit_ok(r1, "remove", at_statement("RS"))
    assert wait_routes(r2, [], [A, B, C]) is None
    native_edit_ok(r1, *written(RS))
    assert wait_routes(r2, [A, C], [B]) is None


def test_isisd_restarted_alone(tgen):
    """isisd restarted alone on r1 gets the same objects, r2 the same routes.
    The new process follows the next edit."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    r1.net.killRouterDaemons(["isisd"])
    error = r1.net.startRouterDaemons(["isisd"])
    assert error == "", "starting isisd: %s" % error
    config_loads_ok(r1)
    assert wait_routes(r2, [A, C], [B]) is None
    list_edit_changes_routes(tgen)


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
