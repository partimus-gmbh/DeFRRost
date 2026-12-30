#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Two instances of ospfd, each a backend of mgmtd for the route-maps and
lists.

r1 runs ospfd -n 1 towards r2 and ospfd -n 2 towards r3, both
redistributing static routes through the route-map RS. The test gives it an
entry with zebra's set src, which no ospfd applies. r2 and r3 observe the
AS-external LSAs of each instance.

    r2 --- s1 --- r1 --- s2 --- r3
"""

import os

import pytest
from lib import policy_model
from lib.mgmt_edit import native_edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.ospfd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

A, B, Z = "10.0.1.0", "10.0.2.0", "10.0.5.0"
INACTIVE = policy_model.action_name("src-address") + ": not applied by this daemon"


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


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_inactive(router, count):
    shown = router.vtysh_cmd("show route-map RS", daemon="ospfd").count(INACTIVE)
    return None if shown == count else "%d inactive clauses, not %d" % (shown, count)


def logged(router, instance, text):
    with open(router.net.file_logs["ospfd-%d" % instance]) as log:
        return sum(1 for line in log if text in line)


def test_both_instances_follow_mgmtd(tgen):
    """Each instance gets RS from mgmtd: its routes reach its observer.
    One edit of the list RS names reaches both. The entry with zebra's
    clause is inactive in both, each instance logged it under its own name
    and shows it, in text and in vtysh's collated JSON."""
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    assert wait_externals(r2, "1.1.1.1", [A], [B, Z]) is None
    assert wait_externals(r3, "1.1.1.2", [A], [B, Z]) is None

    native_edit_ok(
        r1,
        "merge",
        "/",
        policy_model.filters(
            prefix_lists=[
                policy_model.prefix_list(
                    "ipv4", "PL", policy_model.prefix(5, "permit", "10.0.2.0/24")
                )
            ]
        ),
    )
    assert wait_externals(r2, "1.1.1.1", [B], [A, Z]) is None
    assert wait_externals(r3, "1.1.1.2", [B], [A, Z]) is None

    foreign = policy_model.entry(
        5,
        "permit",
        matches=[policy_model.match("ipv4-prefix-list", "Z")],
        actions=[policy_model.action("src-address", "10.9.1.1")],
    )
    native_edit_ok(
        r1,
        "merge",
        "/",
        policy_model.route_maps(policy_model.route_map("RS", foreign)),
    )
    assert wait_inactive(r1, 2) is None
    assert wait_externals(r2, "1.1.1.1", [B], [A, Z]) is None
    assert wait_externals(r3, "1.1.1.2", [B], [A, Z]) is None

    for instance in (1, 2):
        warning = (
            "route-map RS sequence 5: frr-zebra-route-map:src-address is not "
            "applied by OSPF[%d]," % instance
        )
        assert logged(r1, instance, warning) == 1, "ospfd -n %d" % instance
    shown = r1.vtysh_cmd("show route-map RS", daemon="ospfd")
    assert "route-map: RS" in shown, shown
    assert shown.count(INACTIVE) == 2, shown

    # the collated JSON holds each instance under its own name
    shown = r1.vtysh_cmd("show route-map RS json", isjson=True, daemon="ospfd")
    assert sorted(shown) == ["ospfd-1", "ospfd-2"], shown
    for process in ("ospfd-1", "ospfd-2"):
        rules = {rule["sequenceNumber"]: rule for rule in shown[process]["RS"]["rules"]}
        assert rules[5].get("inactiveClauses") == [
            {
                "clause": policy_model.action_name("src-address"),
                "reason": "not applied by this daemon",
            }
        ], (process, rules)
        assert "inactiveClauses" not in rules[10], (process, rules)


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("memory leak test disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
