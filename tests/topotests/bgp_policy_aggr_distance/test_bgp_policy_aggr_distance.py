#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policy of an aggregate.

r3 (AS 65003) sends the contributors 10.10.1.0/24 and 10.10.2.0/24 and four
prefixes outside of the aggregate to r1 (AS 65001). r2 (AS 65002) observes
what r1 advertises.

r1 has the aggregate 10.10.0.0/16, summary-only, with the policy AGG. AGG
rejects with its entry 10 and accepts with entry 20, which sets the community
65001:99. A rejecting policy must withdraw the summary (from r2 and from r1's
zebra) and give the contributors back; accepting again brings the summary
back and suppresses the contributors again. The file starts in the rejecting
state, so the first case is the cold start the live edit is compared with.
"""

import os
import sys
import json
import functools

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.policy_statements import (
    at_statement,
    communities,
    entry,
    statement,
    written,
)
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.staticd,
]

SUMMARY = "10.10.0.0/16"
CONTRIBUTORS = ["10.10.1.0/24", "10.10.2.0/24"]


def build_topo(tgen):
    for routern in range(1, 4):
        tgen.add_router("r{}".format(routern))

    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])

    switch = tgen.add_switch("s2")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r3"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for router in tgen.routers().values():
        router.load_frr_config()

    tgen.start_router()


def teardown_module(mod):
    tgen = get_topogen()
    tgen.stop_topology()


def _skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def _r2_routes(r2):
    output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast json"))
    return output.get("routes", {})


def _check_summary_denied(r1, r2):
    """The summary is nowhere, the contributors are back at r2."""
    routes = _r2_routes(r2)
    if SUMMARY in routes:
        return "r2 still has the summary {}: {}".format(SUMMARY, routes[SUMMARY])
    missing = [p for p in CONTRIBUTORS if p not in routes]
    if missing:
        return "r2 lacks the contributors {}".format(missing)
    rib = json.loads(r1.vtysh_cmd("show ip route {} json".format(SUMMARY)))
    if SUMMARY in rib:
        return "r1's zebra still has the summary: {}".format(rib[SUMMARY])
    return None


def _check_summary_permitted(r1, r2):
    """The summary is at r2 with the map's community, the contributors are not."""
    routes = _r2_routes(r2)
    present = [p for p in CONTRIBUTORS if p in routes]
    if present:
        return "r2 still has the suppressed contributors {}".format(present)
    if SUMMARY not in routes:
        return "r2 lacks the summary {}".format(SUMMARY)
    output = json.loads(r2.vtysh_cmd("show bgp ipv4 unicast {} json".format(SUMMARY)))
    expected = {"paths": [{"community": {"string": "65001:99"}}]}
    result = topotest.json_cmp(output, expected)
    if result is not None:
        return "summary at r2 without the map's community: {}".format(result)
    rib = json.loads(r1.vtysh_cmd("show ip route {} json".format(SUMMARY)))
    expected = {SUMMARY: [{"protocol": "bgp", "selected": True}]}
    result = topotest.json_cmp(rib, expected)
    if result is not None:
        return "r1's zebra lacks the summary: {}".format(result)
    return None


def _expect(func, message, count=30):
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(message, result)


def test_converge():
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]

    def _sessions():
        output = json.loads(r1.vtysh_cmd("show bgp summary json"))
        expected = {
            "ipv4Unicast": {
                "peers": {
                    "192.168.12.2": {"state": "Established"},
                    "192.168.13.3": {"state": "Established"},
                }
            },
            "ipv6Unicast": {"peers": {"2001:db8:13::3": {"state": "Established"}}},
        }
        return topotest.json_cmp(output, expected)

    _expect(_sessions, "r1's sessions not established", count=60)


def test_aggregate_cold_start_denied():
    """Started with AGG denying: no summary, the contributors reach r2."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    _expect(
        functools.partial(_check_summary_denied, r1, r2),
        "cold start with the denying map",
    )


def test_aggregate_permit():
    """AGG permits: the summary reaches r2 with 65001:99, contributors suppressed."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    edit_ok(r1, "delete", at_statement("AGG", 10))
    _expect(
        functools.partial(_check_summary_permitted, r1, r2),
        "map edited to permit",
    )


def test_aggregate_deny_live():
    """
    AGG denies again: the old summary leaves r2 and r1's zebra, the
    contributors come back. The same state as the cold start.
    """
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # a merge would put entry 10 behind entry 20
    marked = {"community": {"set": communities("65001:99")}}
    edit_ok(
        r1,
        *written(statement("AGG", entry(10, {}, "reject"), entry(20, {}, marked))),
    )
    _expect(
        functools.partial(_check_summary_denied, r1, r2),
        "map edited to deny",
    )


def test_aggregate_permit_again():
    """Permitting again suppresses the contributors again."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    edit_ok(r1, "delete", at_statement("AGG", 10))
    _expect(
        functools.partial(_check_summary_permitted, r1, r2),
        "map edited to permit again",
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
