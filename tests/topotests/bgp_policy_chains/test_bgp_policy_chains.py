#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The policies of /policy at the places of bgpd, seen by the routers beside it.

    r2 (AS 65002) --- r1 (AS 65001) --- r3 (AS 65003)

r1 has the policies: chains of two names on the way in, at a redistribution and
at an export into the VPN, one policy that both neighbors name and that asks to
which of them the route goes (sent-to), and one each at a network, a default
route, an aggregate (unsuppress-policy), a conditional advertisement, the EVPN
family and the import of BLUE from RED. What a place does not decide is
rejected. Each case that changes a policy leaves its place as it was.
"""

import functools
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, edit_refused, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

POLICY = "/frr-policy:policy"
ENTRY = POLICY + "/policy-statement[name='%s']/entry[name='%s']"
BGP = vrf_xpath("default", "/frr-bgp:bgp")
AT_R2 = BGP + "/neighbor[address='192.0.2.2']/address-family/ipv4-unicast"
RD = "65002:7"
FROM_LIST = "/from/prefix-list"
LIST = "frr-policy:prefix-list"


def build_topo(tgen):
    "r1 between r2 and r3."
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    for name in ("r2", "r3"):
        switch = tgen.add_switch("s" + name)
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears[name])


def setup_module(mod):
    "Set up the topology, with the devices of the two VRFs of r1."
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, table in (("RED", 1001), ("BLUE", 1002)):
        tgen.gears["r1"].cmd_raises(
            "ip link add %s type vrf table %u && ip link set %s up"
            % (name, table, name)
        )
    for name, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % name))
    tgen.start_router()


def teardown_module():
    "Tear the topology down."
    get_topogen().stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure():
    "A router that failed ends the module."
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


def routes(router, command="show bgp ipv4 unicast json"):
    "The prefixes of a table with the metric and the local preference of the best path."
    table = get_topogen().gears[router].vtysh_cmd(command, isjson=True)
    found = {}
    for prefix, paths in table.get("routes", {}).items():
        best = [path for path in paths if path.get("bestpath")]
        if best:
            found[prefix] = (best[0].get("metric"), best[0].get("locPrf"))
    return found


def expect(read, want, what):
    """read() has each prefix of want: with these values, or (None) not at all.
    What want does not name is not looked at."""

    def differs():
        have = read()
        wrong = {
            prefix: have.get(prefix)
            for prefix, value in want.items()
            if have.get(prefix) != value
        }
        return wrong or None

    _, result = topotest.run_and_expect(differs, None, count=60, wait=1)
    assert result is None, "%s: has %s, want %s" % (what, result, want)


def metrics(router):
    "The metric of each route."
    return {prefix: value[0] for prefix, value in routes(router).items()}


def expect_metrics(router, want, what):
    "The routes of router have these metrics, None for no route."
    expect(functools.partial(metrics, router), want, "%s at %s" % (what, router))


def evpn_routes(router):
    "The prefixes of the ip-prefix routes under the RD of r2, with their metric."
    table = (
        get_topogen()
        .gears[router]
        .vtysh_cmd("show bgp l2vpn evpn route type prefix json", isjson=True)
    )
    found = {}
    for route in table.get(RD, {}).values():
        if not isinstance(route, dict):
            continue
        for path in route.get("paths", []):
            path = path[0] if isinstance(path, list) else path
            found["%s/%s" % (path.get("ip"), path.get("ipLen"))] = path.get("metric")
    return found


def set_metric(value):
    "The data of an action that accepts with a metric."
    return {"frr-policy:action": {"type": "accept", "metric": {"set": value}}}


def test_import_chain():
    "The first policy changes a route and passes it on, the second one decides."
    expect(
        lambda: {prefix: value[1] for prefix, value in routes("r1").items()},
        {"10.20.0.0/24": 220, "10.21.0.0/24": None},
        "import-policy IN-FIRST IN-SECOND",
    )
    expect_metrics("r1", {"10.22.0.0/24": 0}, "the rest is accepted")


def test_import_policy_changes():
    "The second policy of the chain changes, then the list that it names."
    r1 = get_topogen().gears["r1"]
    where = ENTRY % ("IN-SECOND", "refused") + FROM_LIST
    edit_ok(r1, "replace", where, {LIST: "P20"})
    expect_metrics("r1", {"10.21.0.0/24": 0, "10.20.0.0/24": None}, "P20 is refused")
    member = POLICY + "/prefix-list[name='P20']/prefix[ip-prefix='10.21.0.0/24']"
    member += "[type='exact']"
    entry = {"ip-prefix": "10.21.0.0/24", "type": "exact"}
    edit_ok(r1, "merge", member, {"frr-policy:prefix": [entry]})
    expect_metrics("r1", {"10.21.0.0/24": None}, "P20 has both")
    edits_ok(r1, [("delete", member, None), ("replace", where, {LIST: "P21"})])
    expect_metrics("r1", {"10.20.0.0/24": 0, "10.21.0.0/24": None}, "as before")


def test_network_and_redistribute():
    "A policy at a network, a chain at a redistribution."
    expect_metrics(
        "r1",
        {"10.1.0.0/24": 11, "10.2.0.0/24": 12, "10.3.0.0/24": None},
        "network and redistribute",
    )


def test_community_alias():
    "The show names a community by its alias of now."
    r1 = get_topogen().gears["r1"]
    alias = POLICY + "/community-alias[name='%s']"
    value = {"community": [{"global-admin": 65001, "local-admin": 7}]}

    def shown():
        "The communities of the network."
        path = r1.vtysh_cmd("show bgp ipv4 unicast 10.1.0.0/24 json", isjson=True)
        return path["paths"][0].get("community", {})

    expect(shown, {"string": "SEVEN"}, "the alias")
    entry = {"name": "SIETE", "value": value}
    edits_ok(
        r1,
        [
            ("delete", alias % "SEVEN", None),
            ("replace", alias % "SIETE", {"frr-policy:community-alias": [entry]}),
        ],
    )
    expect(shown, {"string": "SIETE"}, "another alias")
    edit_refused(
        r1,
        "replace",
        alias % "EMPTY",
        {"frr-policy:community-alias": [{"name": "EMPTY"}]},
        "An alias stands for exactly one value",
        POLICY,
    )


def test_export_sent_to():
    "Both neighbors name the policy OUT, which has a word for each of them."
    r1 = get_topogen().gears["r1"]
    expect_metrics("r2", {"10.1.0.0/24": 22}, "OUT")
    expect_metrics("r3", {"10.1.0.0/24": None, "10.2.0.0/24": 12}, "OUT")

    # the policy changes while it runs: the two change their parts
    first, second = ENTRY % ("OUT", "first"), ENTRY % ("OUT", "second")
    data = "frr-policy:address"
    edits_ok(
        r1,
        [
            ("replace", first + "/from/sent-to/address", {data: "198.51.100.3"}),
            ("replace", second + "/from/sent-to/address", {data: "192.0.2.2"}),
        ],
    )
    expect_metrics("r2", {"10.1.0.0/24": None}, "the parts changed")
    expect_metrics("r3", {"10.1.0.0/24": 22}, "the parts changed")

    # the policy asks for no neighbor any more
    edits_ok(r1, [("delete", first + "/from/sent-to", None), ("delete", second, None)])
    expect_metrics("r2", {"10.1.0.0/24": 22}, "nobody is asked for")
    expect_metrics("r3", {"10.1.0.0/24": 22}, "nobody is asked for")

    # and asks again, while r2 has an update group of its own for another reason
    back = BGP + "/neighbor[address='192.0.2.2']/advertise-routes-back"
    edit_ok(r1, "replace", back, {"frr-bgp:advertise-routes-back": False})
    expect_metrics("r2", {"10.1.0.0/24": 22}, "a group of its own")
    sent_to = {"prefix-list": "P1", "sent-to": {"address": "192.0.2.2"}}
    other = {
        "name": "second",
        "from": {"prefix-list": "P1", "sent-to": {"address": "198.51.100.3"}},
        "action": {"type": "reject"},
    }
    edits_ok(
        r1,
        [
            ("replace", first + "/from", {"frr-policy:from": sent_to}),
            ("replace", second, {"frr-policy:entry": [other]}),
        ],
    )
    expect_metrics("r2", {"10.1.0.0/24": 22}, "OUT again")
    expect_metrics("r3", {"10.1.0.0/24": None}, "OUT again")
    edit_ok(r1, "delete", back)
    expect_metrics("r2", {"10.1.0.0/24": 22}, "a group by OUT alone")


def test_default_originate():
    "The default route goes to r2 while the policy accepts a route of the table."
    r1 = get_topogen().gears["r1"]
    expect_metrics("r2", {"0.0.0.0/0": 33}, "default-originate")
    expect_metrics("r3", {"0.0.0.0/0": None}, "no default-originate")
    where = ENTRY % ("DEFAULT", "while") + FROM_LIST
    edit_ok(r1, "replace", where, {LIST: "P21"})
    expect_metrics("r2", {"0.0.0.0/0": None}, "no route of the table is accepted")
    edit_ok(r1, "replace", where, {LIST: "P20"})
    expect_metrics("r2", {"0.0.0.0/0": 33}, "default-originate again")


def test_unsuppress():
    "r3 has one of the suppressed routes, with what the policy sets."
    expect_metrics("r3", {"10.4.1.0/24": 44, "10.4.2.0/24": None}, "unsuppress-policy")
    expect_metrics("r2", {"10.4.1.0/24": None, "10.4.2.0/24": None}, "suppressed")
    for router in ("r2", "r3"):
        expect(
            lambda name=router: {prefix: True for prefix in routes(name)},
            {"10.4.0.0/16": True},
            "the summary at " + router,
        )


def test_conditional_advertisement():
    "The advertise-policy decides while the condition-policy accepts a route."
    r1 = get_topogen().gears["r1"]
    expect_metrics("r3", {"10.1.5.0/24": 55}, "the condition is met")
    where = ENTRY % ("IN-SECOND", "refused") + FROM_LIST
    edit_ok(r1, "replace", where, {LIST: "P22"})
    expect_metrics("r3", {"10.1.5.0/24": None}, "the condition is not met")
    edit_ok(r1, "replace", where, {LIST: "P21"})
    expect_metrics("r3", {"10.1.5.0/24": 55}, "the condition is met again")


def test_evpn_import_and_export():
    "The policies of the EVPN family of a neighbor."
    r1 = get_topogen().gears["r1"]
    expect(
        lambda: {prefix: True for prefix in evpn_routes("r1")},
        {"10.40.0.0/24": True, "10.41.0.0/24": None, "10.42.0.0/24": True},
        "import-policy of EVPN",
    )
    at_r3 = functools.partial(evpn_routes, "r3")
    want = {"10.40.0.0/24": 66, "10.41.0.0/24": None, "10.42.0.0/24": None}
    expect(at_r3, want, "export-policy of EVPN")
    where = ENTRY % ("EVPN-OUT", "rest") + "/action"
    edit_ok(r1, "replace", where, set_metric(67))
    expect(at_r3, {"10.40.0.0/24": 67}, "the policy of EVPN changes")
    edit_ok(r1, "replace", where, set_metric(66))
    expect(at_r3, want, "the policy of EVPN as before")


def test_leak_between_vrfs():
    "Two policies on the way out of RED, one on the way into BLUE."
    r1 = get_topogen().gears["r1"]
    blue = functools.partial(routes, "r1", "show bgp vrf BLUE ipv4 unicast json")
    want = {"10.50.0.0/24": (77, 88), "10.51.0.0/24": None, "10.52.0.0/24": None}
    expect(blue, want, "the leak from RED into BLUE")
    export = ENTRY % ("EXPORT-SECOND", "refused") + FROM_LIST
    into = ENTRY % ("IMPORT", "refused") + FROM_LIST
    edit_ok(r1, "replace", export, {LIST: "P52"})
    expect(blue, {"10.51.0.0/24": (77, 88), "10.52.0.0/24": None}, "the export changes")
    edit_ok(r1, "replace", into, {LIST: "P51"})
    expect(blue, {"10.51.0.0/24": None, "10.52.0.0/24": None}, "the import changes")
    edits_ok(r1, [("replace", export, {LIST: "P51"}), ("replace", into, {LIST: "P52"})])
    expect(blue, want, "both as before")
    # the export needs a route target of its own, whatever a policy gives
    leaking = "/address-family/ipv4-unicast/vpn-leaking"
    edit_refused(
        r1,
        "delete",
        vrf_xpath("RED", "/frr-bgp:bgp") + leaking + "/export-route-target",
        None,
        "VPN export needs a route target to export with",
        vrf_xpath("RED"),
    )


def test_chain_changes():
    "A neighbor names another chain, and none."
    r1 = get_topogen().gears["r1"]
    chain = AT_R2 + "/import-policy"
    edit_ok(r1, "delete", chain + "[.='IN-SECOND']")
    expect_metrics(
        "r1",
        {"10.20.0.0/24": None, "10.22.0.0/24": None},
        "a chain in which nobody decides rejects",
    )
    edit_ok(r1, "delete", chain + "[.='IN-FIRST']")
    expect_metrics(
        "r1",
        {"10.20.0.0/24": 0, "10.21.0.0/24": 0, "10.22.0.0/24": 0},
        "without a policy every route is accepted",
    )


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
