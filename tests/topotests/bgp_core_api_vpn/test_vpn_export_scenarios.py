# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the VPN export configuration of bgpd does to an exported route.

A scenario is an operation, the decision that is due, the complete
configuration after it (every line with its stanza, in order, so a doubled
or a moved line counts as a change), and the routing effect as the prefixes
per RD of the IPv4 VPN table (JSON). The
operation goes through a front end adapter, classic() is the one for the
classic CLI. A scenario named classic_only pins an effect that only the
classic command has and goes away with the command.

VRF RED originates 10.9.9.0/24 and exports it to the VPN table.
"""

import difflib
import functools
import json

import pytest
from lib import topotest
from lib.mgmt_edit import config_answer
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd]

RED = "router bgp 65001 vrf RED"
RED4 = (RED, "address-family ipv4 unicast")
PREFIX = "10.9.9.0/24"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"

    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    r1.net.cmd_raises("ip link add RED type vrf table 1001")
    r1.net.cmd_raises("ip link set RED up")
    for router in tgen.routers().values():
        router.load_frr_config()
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def classic(r1, stanza, command):
    "Front end adapter of the classic CLI: the command must be accepted in silence."
    config_answer(r1, "\n".join(("configure terminal",) + stanza + (command,)), 0, [])


def config_tree(r1):
    """The running configuration as a list of (stanza, line): stanza is the
    tuple of the lines a line is nested in, by its indentation."""
    out = r1.vtysh_cmd("show running-config")
    assert RED in out, out
    pairs = []
    stanza = []
    for raw in out.splitlines():
        line = raw.strip()
        if not line or line == "!":
            continue
        depth = len(raw) - len(raw.lstrip(" "))
        del stanza[depth:]
        pairs.append((tuple(stanza), line))
        stanza.append(line)
    return pairs


def replaced(tree, old, new):
    "The configuration tree with its one entry old replaced by new, in place."
    assert tree.count(old) == 1, (old, tree)
    return [new if pair == old else pair for pair in tree]


def config_is(r1, want):
    "The running configuration is exactly want: every line, its stanza, the order."
    got = config_tree(r1)
    diff = "\n".join(difflib.unified_diff(*[[repr(p) for p in t] for t in (want, got)]))
    assert got == want, "the configuration is not the expected one:\n" + diff


def vpn_table(reply):
    """The prefixes per RD in a reply of `show bgp ipv4 vpn json`, without the
    RDs that have none. A reply that is not the table of the default instance
    (a warning, another shape) is no observation: it comes back as a string,
    which equals no expected table."""
    try:
        out = json.loads(reply)
    except ValueError:
        return "no JSON: %r" % reply
    routes = out.get("routes") if isinstance(out, dict) else None
    rds = routes.get("routeDistinguishers") if isinstance(routes, dict) else None
    if (
        not isinstance(rds, dict)
        or "warning" in out
        or out.get("vrfName") != "default"
        or not isinstance(out.get("totalRoutes"), int)
    ):
        return "not the VPN table: %r" % reply
    return {rd: sorted(prefixes) for rd, prefixes in rds.items() if prefixes}


def vpn_prefixes(r1):
    "The prefixes per RD in the IPv4 VPN table of the running bgpd."
    return vpn_table(r1.vtysh_cmd("show bgp ipv4 vpn json"))


def vpn_table_is(r1, want):
    "The IPv4 VPN table comes to hold exactly want."
    _, got = topotest.run_and_expect(
        functools.partial(vpn_prefixes, r1), want, count=30, wait=1
    )
    return got


def export_under(r1, rd):
    """RED exports its prefix under rd, from whatever the state is. The RD
    is removed first: giving the configured RD again would not export."""
    if (RED4, "network " + PREFIX) not in config_tree(r1):
        classic(r1, (RED,), "no bgp network import-check")
        classic(r1, RED4, "network " + PREFIX)
        classic(r1, RED4, "rt vpn export 65001:100")
        classic(r1, RED4, "export vpn")
    classic(r1, RED4, "no rd vpn export " + rd)
    classic(r1, RED4, "rd vpn export " + rd)
    want = {rd: [PREFIX]}
    got = vpn_table_is(r1, want)
    assert got == want, "the prefix is not exported under the RD: %s" % got


NO_ROUTE = """{"vrfId": 0, "vrfName": "default", "tableVersion": 2,
 "routerId": "10.0.0.1", "defaultLocPrf": 100, "localAS": 65001,
 "routes": {"routeDistinguishers": {"65001:10": {}, "65001:30": {}}},
 "totalRoutes": 0, "totalPaths": 0, "numRoutes": 0}"""


def test_only_a_reply_with_the_table_counts_as_no_route():
    "A recorded reply without routes is an empty table, a warning is not."
    assert vpn_table(NO_ROUTE) == {}
    one = NO_ROUTE.replace('"65001:30": {}', '"65001:30": {"%s": [{}]}' % PREFIX)
    assert vpn_table(one) == {"65001:30": [PREFIX]}
    for reply in (
        '{"warning":"Default BGP instance not found"}',
        "{}",
        "",
        NO_ROUTE.replace('"default"', '"RED"'),
        NO_ROUTE.replace('"routes"', '"other"'),
    ):
        assert vpn_table(reply) != {}, reply


def test_a_doubled_or_a_moved_line_is_a_change():
    "The comparison of whole trees sees what a membership test misses."
    rd10, rd20 = (RED4, "rd vpn export 65001:10"), (RED4, "rd vpn export 65001:20")
    tree = [((), RED), ((RED,), RED4[1]), (RED4, "network " + PREFIX), rd10]
    assert replaced(tree, rd10, rd20) == tree[:3] + [rd20]
    assert tree + [rd10] != tree
    assert [tree[0], tree[1], tree[3], tree[2]] != tree
    with pytest.raises(AssertionError):
        replaced(tree + [rd10], rd10, rd20)


def test_rd_change_moves_the_exported_prefix(tgen):
    "Another RD: the exported prefix leaves the old RD and is under the new one."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    export_under(r1, "65001:10")

    before = config_tree(r1)
    classic(r1, RED4, "rd vpn export 65001:20")
    config_is(
        r1,
        replaced(
            before, (RED4, "rd vpn export 65001:10"), (RED4, "rd vpn export 65001:20")
        ),
    )

    want = {"65001:20": [PREFIX]}
    got = vpn_table_is(r1, want)
    assert got == want, "the prefix did not move to the new RD: %s" % got


def test_classic_only_repeated_rd_withdraws_the_export(tgen):
    """The configured RD given again: the classic command takes the exported
    prefix out of the VPN table and leaves the RD configured."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    export_under(r1, "65001:30")

    before = config_tree(r1)
    classic(r1, RED4, "rd vpn export 65001:30")
    got = vpn_table_is(r1, {})
    assert got == {}, "the repeated RD left the prefix exported: %s" % got

    assert before.count((RED4, "rd vpn export 65001:30")) == 1, before
    config_is(r1, before)
