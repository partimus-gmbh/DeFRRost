#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two instances of ospfd, each a backend of mgmtd for the policies and
lists.

r1 runs ospfd -n 1 towards r2 and ospfd -n 2 towards r3, both
redistributing static routes by the policy RS. r2 and r3 observe the
AS-external LSAs of each instance.

    r2 --- s1 --- r1 --- s2 --- r3
"""

import os

import pytest
from lib.mgmt_edit import native_edit_ok, native_edit_refused
from lib.policy_statements import (
    ROOT,
    entry,
    policy,
    prefix_list,
    statement,
    written,
)
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.ospfd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

A, B, Z = "10.0.1.0", "10.0.2.0", "10.0.5.0"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2", "r3"):
        tgen.gears[name].load_frr_config(os.path.join(CWD, "%s/frr.conf" % name))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def externals(router, router_id):
    """The live AS-external LSAs of router_id in router's database. Fails on
    a show that is not that router's database."""
    out = router.vtysh_cmd("show ip ospf database external json", isjson=True)
    assert "routerId" in out, "no database: %s" % out
    return [
        lsa["linkStateId"]
        for lsa in out.get("asExternalLinkStates", [])
        if lsa.get("advertisingRouter") == router_id and lsa.get("lsaAge", 0) < 3600
    ]


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_externals(router, router_id, present, absent):
    got = externals(router, router_id)
    missing = [p for p in present if p not in got]
    there = [p for p in absent if p in got]
    if missing or there:
        return "%s has %s of %s: missing %s, unwanted %s" % (
            router.name,
            got,
            router_id,
            missing,
            there,
        )
    return None


def test_both_instances_follow_mgmtd(tgen):
    """Each instance gets RS from mgmtd: its routes reach its observer.
    One edit of the list RS names reaches both."""
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    assert wait_externals(r2, "1.1.1.1", [A], [B, Z]) is None
    assert wait_externals(r3, "1.1.1.2", [A], [B, Z]) is None

    native_edit_ok(r1, *written(prefix_list("PL", "10.0.2.0/24")))
    assert wait_externals(r2, "1.1.1.1", [B], [A, Z]) is None
    assert wait_externals(r3, "1.1.1.2", [B], [A, Z]) is None


def test_an_instance_refuses_what_ospf_can_not_apply(tgen):
    """The source address of zebra's filter in RS: a refusal names the place
    of an instance, and neither of them redistributes by the new entry."""
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    foreign = entry(5, {"prefix-list": "Z"}, {"source-address": "10.9.1.1"})
    native_edit_refused(
        r1,
        "merge",
        ROOT,
        policy(statement("RS", foreign)),
        ', redistribute static route-map "RS", entry "5": ospfd changes the metric, ',
        [ROOT],
    )
    assert wait_externals(r2, "1.1.1.1", [B], [A, Z]) is None
    assert wait_externals(r3, "1.1.1.2", [B], [A, Z]) is None


def test_a_show_names_each_instance(tgen):
    "vtysh holds what the instances show of RS apart, in text and in JSON."
    r1 = tgen.gears["r1"]
    shown = r1.vtysh_cmd("show route-map RS", daemon="ospfd")
    assert shown.count("route-map: RS") == 2, shown
    shown = r1.vtysh_cmd("show route-map RS json", isjson=True, daemon="ospfd")
    assert sorted(shown) == ["ospfd-1", "ospfd-2"], shown
    for process in ("ospfd-1", "ospfd-2"):
        rules = shown[process]["RS"]["rules"]
        assert [rule["name"] for rule in rules] == ["10"], (process, rules)


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("memory leak test disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
