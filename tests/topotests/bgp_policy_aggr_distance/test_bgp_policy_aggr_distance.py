#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Classic bgpd.

r3 (AS 65003) sends the contributors 10.10.1.0/24 and 10.10.2.0/24 and the
prefixes 10.30.1.0/24, 10.30.2.0/24, 2001:db8:30:1::/64 and
2001:db8:30:2::/64 to r1 (AS 65001). r2 (AS 65002) observes what r1
advertises.

The aggregate: r1 has `aggregate-address 10.10.0.0/16 summary-only route-map AGG`.
AGG denies with its entry 10 and permits with entry 20, which sets the
community 65001:99. A denying map must withdraw the summary (from r2 and from
r1's zebra) and give the contributors back; permitting again brings the
summary back and suppresses the contributors again. The file starts in the
denying state, so the first case is the cold start the live edit is compared
with.

The distance: r1 gives the routes of 192.168.13.3 the distance 150 where the
access-list DIST permits them (2001:db8:13::3 with the IPv6 list DIST6). An
edit of the list alone, without a BGP command, changes the distance in r1's
zebra; a deleted list gives the ordinary eBGP distance 20 (intended classic
behaviour of a missing list, kept).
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
from lib.topogen import Topogen, get_topogen
from lib.mgmt_edit import edit_ok, edits_ok

pytestmark = [
    pytest.mark.bgpd,
    pytest.mark.staticd,
    pytest.mark.skip(
        reason="needs a form the model refuses by decision: the route-map delay timer, and distance with an access-list, which the model has not built"
    ),
]

SUMMARY = "10.10.0.0/16"
CONTRIBUTORS = ["10.10.1.0/24", "10.10.2.0/24"]
EBGP_DISTANCE = 20
ACL_DISTANCE = 150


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


def _check_distance(r1, family, distances):
    """distances: prefix -> the distance of its BGP route in r1's zebra."""
    for prefix, distance in distances.items():
        output = json.loads(
            r1.vtysh_cmd("show {} route {} json".format(family, prefix))
        )
        expected = {prefix: [{"protocol": "bgp", "distance": distance}]}
        result = topotest.json_cmp(output, expected)
        if result is not None:
            return "{}: distance {} expected: {}".format(prefix, distance, result)
    return None


def _expect(func, message, count=30):
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, "{}: {}".format(message, result)


def _expect_distances(r1, v4, v6, message):
    _expect(functools.partial(_check_distance, r1, "ip", v4), message)
    _expect(functools.partial(_check_distance, r1, "ipv6", v6), message)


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

    edit_ok(
        r1, "delete", "/frr-route-map:lib/route-map[name='AGG']/entry[sequence='10']"
    )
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

    edit_ok(
        r1,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {"name": "AGG", "entry": [{"sequence": 10, "action": "deny"}]}
                ]
            }
        },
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

    edit_ok(
        r1, "delete", "/frr-route-map:lib/route-map[name='AGG']/entry[sequence='10']"
    )
    _expect(
        functools.partial(_check_summary_permitted, r1, r2),
        "map edited to permit again",
    )


def test_distance_start():
    """From the file: DIST permits 10.30.1.0/24 and DIST6 2001:db8:30:1::/64."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]

    _expect_distances(
        r1,
        {"10.30.1.0/24": ACL_DISTANCE, "10.30.2.0/24": EBGP_DISTANCE},
        {"2001:db8:30:1::/64": ACL_DISTANCE, "2001:db8:30:2::/64": EBGP_DISTANCE},
        "distances at start",
    )


def test_distance_entry_added():
    """An entry added to the lists: the newly permitted prefixes get 150."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]

    edit_ok(
        r1,
        "merge",
        "/frr-filter:lib",
        {
            "frr-filter:lib": {
                "access-list": [
                    {
                        "type": "ipv4",
                        "name": "DIST",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "ipv4-prefix": "10.30.2.0/24",
                            }
                        ],
                    },
                    {
                        "type": "ipv6",
                        "name": "DIST6",
                        "entry": [
                            {
                                "sequence": 10,
                                "action": "permit",
                                "ipv6-prefix": "2001:db8:30:2::/64",
                            }
                        ],
                    },
                ]
            }
        },
    )
    _expect_distances(
        r1,
        {"10.30.1.0/24": ACL_DISTANCE, "10.30.2.0/24": ACL_DISTANCE},
        {"2001:db8:30:1::/64": ACL_DISTANCE, "2001:db8:30:2::/64": ACL_DISTANCE},
        "entries added to the access-lists",
    )


def test_distance_entry_removed():
    """An entry removed: its prefix goes back to the eBGP distance."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]

    edits_ok(
        r1,
        [
            (
                "delete",
                "/frr-filter:lib/access-list[type='ipv6'][name='DIST6']/entry[sequence='5']",
                None,
            ),
            (
                "delete",
                "/frr-filter:lib/access-list[type='ipv4'][name='DIST']/entry[sequence='5']",
                None,
            ),
        ],
    )
    _expect_distances(
        r1,
        {"10.30.1.0/24": EBGP_DISTANCE, "10.30.2.0/24": ACL_DISTANCE},
        {"2001:db8:30:1::/64": EBGP_DISTANCE, "2001:db8:30:2::/64": ACL_DISTANCE},
        "entries removed from the access-lists",
    )


def test_distance_list_deleted():
    """The lists deleted: the ordinary distance for every prefix (kept classic)."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]

    edits_ok(
        r1,
        [
            ("delete", "/frr-filter:lib/access-list[type='ipv6'][name='DIST6']", None),
            ("delete", "/frr-filter:lib/access-list[type='ipv4'][name='DIST']", None),
        ],
    )
    _expect_distances(
        r1,
        {"10.30.1.0/24": EBGP_DISTANCE, "10.30.2.0/24": EBGP_DISTANCE},
        {"2001:db8:30:1::/64": EBGP_DISTANCE, "2001:db8:30:2::/64": EBGP_DISTANCE},
        "access-lists deleted",
    )


def test_distance_list_made_again():
    """The lists made again after their references: the distance follows."""
    tgen = _skip_on_failure()
    r1 = tgen.gears["r1"]

    edit_ok(
        r1,
        "merge",
        "/frr-filter:lib",
        {
            "frr-filter:lib": {
                "access-list": [
                    {
                        "type": "ipv4",
                        "name": "DIST",
                        "entry": [
                            {
                                "sequence": 5,
                                "action": "permit",
                                "ipv4-prefix": "10.30.1.0/24",
                            }
                        ],
                    },
                    {
                        "type": "ipv6",
                        "name": "DIST6",
                        "entry": [
                            {
                                "sequence": 5,
                                "action": "permit",
                                "ipv6-prefix": "2001:db8:30:1::/64",
                            }
                        ],
                    },
                ]
            }
        },
    )
    _expect_distances(
        r1,
        {"10.30.1.0/24": ACL_DISTANCE, "10.30.2.0/24": EBGP_DISTANCE},
        {"2001:db8:30:1::/64": ACL_DISTANCE, "2001:db8:30:2::/64": EBGP_DISTANCE},
        "access-lists made again",
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
