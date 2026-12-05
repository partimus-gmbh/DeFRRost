# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_af_cli_filters.c adds to the program, in the order the
# program prints them.
class TestBgpAfCliFilters(frrtest.TestMultiOut):
    program = "./test_bgp_af_cli"


CASES = []
for name, directed in [
    ("distribute-list", True),
    ("prefix-list", True),
    ("filter-list", True),
    ("route-map", True),
    ("unsuppress-map", False),
]:
    forms = [" out", " in"] if directed else [""]
    CASES += [
        "%s%s on 192.0.2.2" % (name, forms[0]),
        "%s%s removed on 192.0.2.2" % (name, forms[0]),
    ]
    if directed:
        CASES += [
            "%s in on 192.0.2.2" % name,
            "%s in removed on 192.0.2.2" % name,
        ]
    CASES += [
        "%s%s on PG" % (name, forms[0]),
        "%s%s removed on PG" % (name, forms[0]),
    ]
CASES += [
    "distribute-list beside a prefix-list",
    "prefix-list beside a distribute-list",
    "distribute-list on a member beside its group's prefix-list",
    "prefix-list on PG beside its distribute-list",
    "prefix-list on PG beside a member's own distribute-list",
    "route-map of the name in place again",
    "advertise-map on 192.0.2.2",
    "advertise-map removed on 192.0.2.2 by other names",
    "advertise-map removed on 192.0.2.2 without one",
    "advertise-map on PG",
    "advertise-map removed on PG",
    "advertise-map removed on a member whose group has none",
    "advertise-map removed on a member takes its group's condition",
    "weight on a session",
    "weight again on a session",
    "weight removed on a session",
    "weight removed without one on a session",
    "allowas-in on a session",
    "allowas-in removed on a session",
    "soo on a session",
    "soo again on a session",
    "soo of another value on a session",
    "soo removed on a session",
    "soo on PG with its member on a session",
    "soo malformed on a session",
    "default-originate on PG keeps its members' route-map",
]
for case in CASES:
    TestBgpAfCliFilters.okfail("filters, %s" % case)
