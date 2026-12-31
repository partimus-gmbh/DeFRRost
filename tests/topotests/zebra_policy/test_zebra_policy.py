#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
The policies that zebra asks: the install filter with the source address that it
gives, the next hop filter and the policies of a kernel table import. Each one is
set, taken away and left unset, with a list whose second policy decides, and one
commit changes the policies that a binding keeps.

r1 has static routes via a host of its one subnet and, where a test wants them, two
routes in the kernel's table 10. FIRST takes ONE with the source 198.51.100.1,
SECOND takes TWO with the source 198.51.100.2 and rejects the rest. Each test
begins without a filter and without an import.
"""

import functools
import json
import os
import sys

import pytest
from lib import topotest
from lib.common_config import start_router_daemons, kill_router_daemons
from lib.mgmt_edit import edit_ok, edit_refused, edits_ok
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

ONE, TWO, OTHER = "203.0.113.0/26", "203.0.113.64/26", "203.0.113.128/26"
STATICS = (ONE, TWO, OTHER)
IMPORTED = ("10.1.0.0/16", "10.2.0.0/16")
HOST = "192.0.2.2"
FROM_FIRST, FROM_SECOND = "198.51.100.1", "198.51.100.2"

POLICY = "/frr-policy:policy"
STATEMENT = POLICY + "/policy-statement[name='%s']"
SYSTEM = "/frr-system:system"
RIB = "/frr-router:router/rib"
IMPORT = RIB + "/kernel-table-import[afi-safi='ipv4-unicast'][table-id='10']"
VRF_ROUTER = "/frr-vrf:vrf[name='default']/frr-router:router"
INSTALL = VRF_ROUTER + "/install-filter"
TRACKING = VRF_ROUTER + "/next-hop-tracking"


def statement(name, *entries, default=None):
    "The data of a policy: entries of (name, conditions, action)."
    data = {
        "name": name,
        "entry": [
            dict(
                {"name": entry, "action": action},
                **({"from": conditions} if conditions else {})
            )
            for entry, conditions, action in entries
        ],
    }
    if default:
        data["default-action"] = {"type": default}
    return data


def write_policy(name, *entries, default=None):
    "The edit that writes the policy anew."
    return (
        "replace",
        STATEMENT % name,
        {"frr-policy:policy-statement": [statement(name, *entries, default=default)]},
    )


def prefix_list(name, *prefixes):
    "The edit that writes the prefix list anew."
    return (
        "replace",
        POLICY + "/prefix-list[name='%s']" % name,
        {
            "frr-policy:prefix-list": [
                {
                    "name": name,
                    "prefix": [{"ip-prefix": p, "type": "exact"} for p in prefixes],
                }
            ]
        },
    )


def router_part(part):
    "The edit that adds part to the router of the default VRF."
    return ("merge", VRF_ROUTER, {"frr-router:router": part})


def install(filters, family="ipv4"):
    return router_part({"install-filter": {family: filters}})


def tracking(filters, family="ipv4"):
    return router_part({"next-hop-tracking": {family + "-filter": filters}})


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    r1 = tgen.gears["r1"]
    # with them the address is on the interface, which the kernel's routes need
    expect(statics, r1, {prefix: None for prefix in STATICS})
    for prefix in IMPORTED:
        r1.cmd_raises("ip route add %s via %s table 10" % (prefix, HOST))
    yield tgen
    tgen.stop_topology()


@pytest.fixture
def r1(tgen):
    "The router without a filter and without an import, before and behind each test."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    router = tgen.gears["r1"]
    expect(statics, router, {prefix: None for prefix in STATICS})
    yield router
    edits_ok(
        router,
        [("remove", INSTALL, None), ("remove", TRACKING, None), ("remove", IMPORT, None)],
    )
    expect(statics, router, {prefix: None for prefix in STATICS})
    expect(imported, router, [])


def expect(check, *args):
    "check(*args) comes to say None."
    _, result = topotest.run_and_expect(
        functools.partial(check, *args), None, count=60, wait=0.5
    )
    assert result is None, result


def kernel_routes(router, family="-4"):
    "The routes of the kernel's main table by prefix."
    return {
        route["dst"]: route
        for route in json.loads(router.cmd("ip %s -j route show table main" % family))
    }


def statics(router, want):
    "The static routes in the kernel are those of want, with the source that it says."
    routes = kernel_routes(router)
    have = {
        prefix: routes[prefix].get("prefsrc") for prefix in STATICS if prefix in routes
    }
    return None if have == want else "static routes %s, not %s" % (have, want)


def imported(router, want):
    "The imported routes in the kernel are those of want."
    routes = kernel_routes(router)
    have = [prefix for prefix in IMPORTED if prefix in routes]
    return None if have == want else "imported routes %s, not %s" % (have, want)


def shown(router, command, protocol):
    "The policies that a show command names for the protocol."
    for line in router.vtysh_cmd(command).splitlines():
        words = line.split()
        if words[:2] == [protocol, ":"]:
            return words[2:]
    return None


def test_install_filter_list(r1):
    "The list of all protocols, asked in order, and what goes with it"
    edit_ok(r1, *install({"all-protocols": ["FIRST", "SECOND"]}))
    expect(statics, r1, {ONE: FROM_FIRST, TWO: FROM_SECOND})
    assert shown(r1, "show ip protocol", "any") == ["FIRST", "SECOND"]
    assert shown(r1, "show ip protocol", "static") == ["none"]

    # without its second policy the first one is a chain that decides not every route
    edit_refused(
        r1,
        "delete",
        INSTALL + "/ipv4/all-protocols[.='SECOND']",
        None,
        "FIRST",
        INSTALL,
    )

    edit_ok(r1, "delete", INSTALL + "/ipv4/all-protocols[.='FIRST']")
    expect(statics, r1, {TWO: FROM_SECOND})
    edit_ok(r1, "delete", INSTALL)
    expect(statics, r1, {prefix: None for prefix in STATICS})
    assert shown(r1, "show ip protocol", "any") == ["none"]


def test_install_filter_order(r1):
    "The same names in another order are another filter"
    both = {ONE: FROM_FIRST, TWO: FROM_SECOND}
    all_of_it = write_policy(
        "ALL", ("all", None, {"type": "accept", "source-address": FROM_SECOND})
    )
    edits_ok(r1, [all_of_it, install({"all-protocols": ["FIRST", "ALL"]})])
    expect(statics, r1, dict(both, **{OTHER: FROM_SECOND}))
    edits_ok(
        r1,
        [
            ("delete", INSTALL, None),
            install({"all-protocols": ["ALL", "FIRST"]}),
        ],
    )
    expect(statics, r1, {prefix: FROM_SECOND for prefix in STATICS})
    assert shown(r1, "show ip protocol", "any") == ["ALL", "FIRST"]


def test_install_filter_of_a_protocol(r1):
    "The list of a protocol is asked in place of that of all protocols"
    edit_ok(
        r1,
        *install(
            {
                "all-protocols": ["SECOND"],
                "protocol": [{"name": "static", "policy": ["FIRST", "SECOND"]}],
            }
        )
    )
    expect(statics, r1, {ONE: FROM_FIRST, TWO: FROM_SECOND})
    assert shown(r1, "show ip protocol", "static") == ["FIRST", "SECOND"]
    edit_ok(r1, "delete", INSTALL + "/ipv4/protocol[name='static']")
    expect(statics, r1, {TWO: FROM_SECOND})


def test_install_filter_policy_changes(r1):
    "The binding stays, and a commit changes a policy and a list that it asks"
    edit_ok(r1, *install({"all-protocols": ["FIRST", "SECOND"]}))
    expect(statics, r1, {ONE: FROM_FIRST, TWO: FROM_SECOND})
    edit_ok(r1, *prefix_list("TWO", OTHER))
    expect(statics, r1, {ONE: FROM_FIRST, OTHER: FROM_SECOND})
    edit_ok(
        r1,
        "delete",
        STATEMENT % "FIRST" + "/entry[name='one']/action/source-address",
    )
    expect(statics, r1, {ONE: None, OTHER: FROM_SECOND})
    edits_ok(
        r1,
        [
            prefix_list("TWO", TWO),
            (
                "merge",
                STATEMENT % "FIRST" + "/entry[name='one']/action",
                {"frr-policy:action": {"source-address": FROM_FIRST}},
            ),
        ],
    )
    expect(statics, r1, {ONE: FROM_FIRST, TWO: FROM_SECOND})


def test_install_filter_ipv6(r1):
    "The filter of IPv6 is another one, and gives a source of IPv6"

    def route6(want):
        route = kernel_routes(r1, "-6").get("2001:db8:2::/64")
        have = route.get("prefsrc", "none") if route else None
        return None if have == want else "the route has the source %s" % have

    expect(route6, "none")
    source = write_policy(
        "SIX", ("all", None, {"type": "accept", "source-address": "2001:db8:100::1"})
    )
    edits_ok(r1, [source, install({"all-protocols": ["SIX"]}, "ipv6")])
    expect(route6, "2001:db8:100::1")
    edit_ok(r1, *write_policy("SIX", default="reject"))
    expect(route6, None)
    edit_ok(r1, "delete", INSTALL)
    expect(route6, "none")


def test_next_hop_filter(r1):
    "A rejected route resolves no next hop of the protocol, unset and off every one does"
    # each one takes what the other leaves open: the connected subnet and the rest
    subnet = prefix_list("SUBNET", "192.0.2.0/24")
    no_subnet = write_policy(
        "NO-SUBNET", ("subnet", {"prefix-list": "SUBNET"}, {"type": "reject"})
    )
    rest = write_policy("REST", default="accept")
    edits_ok(r1, [subnet, no_subnet, rest])
    edit_ok(r1, *tracking({"all-protocols": ["REST"]}))
    assert shown(r1, "show ip nht route-map", "any") == ["REST"]
    expect(statics, r1, {prefix: None for prefix in STATICS})

    edit_ok(
        r1, *tracking({"protocol": [{"name": "static", "policy": ["NO-SUBNET", "REST"]}]})
    )
    expect(statics, r1, {})
    show = r1.vtysh_cmd("show ip nht route-map json", isjson=True)
    protocols = show["vrfs"]["default"]["protocols"]
    assert (protocols["static"], protocols["any"]) == ("NO-SUBNET REST", "REST")

    # the binding stays, its first policy changes
    edit_ok(r1, *write_policy("NO-SUBNET"))
    expect(statics, r1, {prefix: None for prefix in STATICS})
    edit_ok(r1, *no_subnet)
    expect(statics, r1, {})
    edit_ok(r1, "delete", TRACKING + "/ipv4-filter/protocol[name='static']")
    expect(statics, r1, {prefix: None for prefix in STATICS})
    edit_ok(r1, "delete", TRACKING)
    assert shown(r1, "show ip nht route-map", "any") == ["none"]


def table_import(*policies):
    "The edit that imports the kernel's table 10."
    entry = {"afi-safi": "ipv4-unicast", "table-id": 10}
    if policies:
        entry["policy"] = list(policies)
    return ("merge", RIB, {"frr-router:rib": {"kernel-table-import": [entry]}})


def test_table_import(r1):
    "Unset an import takes every route, with policies those that they accept"
    edit_ok(r1, *table_import())
    expect(imported, r1, list(IMPORTED))
    edits_ok(
        r1,
        [
            prefix_list("OF-TABLE", IMPORTED[0]),
            write_policy(
                "TABLE", ("one", {"prefix-list": "OF-TABLE"}, {"type": "accept"})
            ),
            write_policy("NO", default="reject"),
            table_import("TABLE", "NO"),
        ],
    )
    expect(imported, r1, [IMPORTED[0]])

    # one commit changes the policy of the import: a route comes in and one goes
    edit_ok(r1, *prefix_list("OF-TABLE", IMPORTED[1]))
    expect(imported, r1, [IMPORTED[1]])
    # and the second policy of the list
    edit_ok(r1, *write_policy("NO", default="accept"))
    expect(imported, r1, list(IMPORTED))

    # a new route of the table is asked as well
    edit_ok(r1, *write_policy("NO", default="reject"))
    expect(imported, r1, [IMPORTED[1]])
    r1.cmd_raises("ip route del %s table 10" % IMPORTED[1])
    expect(imported, r1, [])
    r1.cmd_raises("ip route add %s via %s table 10" % (IMPORTED[1], HOST))
    expect(imported, r1, [IMPORTED[1]])

    edits_ok(
        r1,
        [
            ("delete", IMPORT + "/policy[.='%s']" % name, None)
            for name in ("TABLE", "NO")
        ],
    )
    expect(imported, r1, list(IMPORTED))
    edit_ok(r1, "delete", IMPORT)
    expect(imported, r1, [])


def test_source_address_of_a_reserved_range(r1):
    "127.0.0.0/8 is no source, unless the router allows the reserved ranges"
    source = write_policy(
        "LOOPBACK", ("all", None, {"type": "accept", "source-address": "127.0.0.1"})
    )
    allow = ("merge", SYSTEM, {"frr-system:system": {"allow-reserved-ranges": True}})
    edit_refused(r1, *source, "no packet can have the source address 127.0.0.1", POLICY)
    edits_ok(r1, [allow, source, install({"all-protocols": ["LOOPBACK"]})])
    expect(statics, r1, {prefix: "127.0.0.1" for prefix in STATICS})
    # the setting stays while a policy needs it
    edit_refused(
        r1,
        "delete",
        SYSTEM + "/allow-reserved-ranges",
        None,
        "no packet can have the source address 127.0.0.1",
        SYSTEM,
    )
    edits_ok(
        r1,
        [
            ("delete", INSTALL, None),
            ("delete", STATEMENT % "LOOPBACK", None),
            ("delete", SYSTEM + "/allow-reserved-ranges", None),
        ],
    )
    expect(statics, r1, {prefix: None for prefix in STATICS})
    edit_refused(r1, *source, "no packet can have the source address 127.0.0.1", POLICY)


def test_zebra_comes_back(tgen, r1):
    "A new zebra has the filters and the import of the configuration"
    edits_ok(
        r1,
        [
            prefix_list("OF-TABLE", IMPORTED[0]),
            write_policy(
                "TABLE", ("one", {"prefix-list": "OF-TABLE"}, {"type": "accept"})
            ),
            write_policy("REST", default="accept"),
            write_policy("NO", default="reject"),
            install(
                {
                    "all-protocols": ["REST"],
                    "protocol": [{"name": "static", "policy": ["FIRST", "SECOND"]}],
                }
            ),
            table_import("TABLE", "NO"),
        ],
    )
    expect(statics, r1, {ONE: FROM_FIRST, TWO: FROM_SECOND})
    expect(imported, r1, [IMPORTED[0]])
    kill_router_daemons(tgen, "r1", ["zebra"])
    start_router_daemons(tgen, "r1", ["zebra"])
    expect(statics, r1, {ONE: FROM_FIRST, TWO: FROM_SECOND})
    expect(imported, r1, [IMPORTED[0]])
    assert shown(r1, "show ip protocol", "static") == ["FIRST", "SECOND"]


def test_memory_leak(tgen):
    "Run the memory leak test and report results."
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
