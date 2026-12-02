# -*- coding: utf-8 eval: (blacken-mode 1) -*-
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the VPN export configuration of bgpd does to an exported route.

A scenario is an operation, the decision that is due, the complete change
of the configuration with the stanza of every changed line, and the
routing effect as the prefixes per RD of the IPv4 VPN table (JSON). The
operation goes through a front end adapter, classic() is the one for the
classic CLI. A scenario named classic_only pins an effect that only the
classic command has and goes away with the command.

VRF RED originates 10.9.9.0/24 and exports it to the VPN table.
"""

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


def config_delta(before, after):
    "What a step added to and removed from the configuration, as (stanza, line) lists."
    added = [pair for pair in after if pair not in before]
    removed = [pair for pair in before if pair not in after]
    return added, removed


def vpn_prefixes(r1):
    "The prefixes per RD in the IPv4 VPN table, without the RDs that have none."
    out = json.loads(r1.vtysh_cmd("show bgp ipv4 vpn json"))
    rds = out.get("routes", {}).get("routeDistinguishers", {})
    return {rd: sorted(prefixes) for rd, prefixes in rds.items() if prefixes}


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


def test_rd_change_moves_the_exported_prefix(tgen):
    "Another RD: the exported prefix leaves the old RD and is under the new one."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    export_under(r1, "65001:10")

    before = config_tree(r1)
    classic(r1, RED4, "rd vpn export 65001:20")
    delta = config_delta(before, config_tree(r1))
    assert delta == (
        [(RED4, "rd vpn export 65001:20")],
        [(RED4, "rd vpn export 65001:10")],
    ), delta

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

    after = config_tree(r1)
    assert config_delta(before, after) == ([], []), config_delta(before, after)
    assert (RED4, "rd vpn export 65001:30") in after, after
