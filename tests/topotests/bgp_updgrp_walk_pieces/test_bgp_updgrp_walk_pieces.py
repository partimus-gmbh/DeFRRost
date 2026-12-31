#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# r1 has a table from one neighbor and 50 more neighbors. Each has an export policy of its
# own, but for the last two, which share one: r1 sends the table to 49 update groups.
# - All 50 sessions come up at once. While the tables go out r1 answers a terminal, and a
#   route that changes at the first neighbor reaches the 50 others among the routes of the
#   table, not behind them.
# - A neighbor asks for all routes again, and once more in the middle of the answer. The
#   end of the refresh is behind the last route.
# - The last two are sent some routes only while r1 has another one (conditional
#   advertisement). That one goes, and comes back, while all ask for the table again and
#   again: the two move to another update group in the middle of a table, one behind the
#   other. When the refresh is over they have what belongs to them and no more.

import os
import sys
import json
import subprocess
import time
import pytest

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import mgmt_edit
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.common_config import step

ROUTES = 20000
FEEDER = "192.168.1.2"
RECEIVERS = ["192.168.2.%d" % n for n in range(1, 51)]
# silence for the walks of all groups is many times as long
LONGEST_ANSWER = 4.0
CONDITIONED = RECEIVERS[-2:]
# the route that is the condition, 10.128.0.0/24, and what depends on it: at the start and
# at the end of the table, the number of the first route, how many, and the prefix
CONDITION = 0x8000
DEPENDENT = [(0, 4, "10.0.0.0/22"), (ROUTES - 4, 4, "10.78.28.0/22")]


class Peers:
    def __init__(self, host):
        self.process = host.popen(
            [sys.executable, os.path.join(CWD, "peers.py"), "192.168.0.1", "65002"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def ask(self, *words):
        self.process.stdin.write(" ".join(str(w) for w in words) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        assert line, "the neighbors are gone: %s" % self.process.stderr.read()
        return json.loads(line)


@pytest.fixture(name="peers", scope="module")
def fixture_peers():
    host = get_topogen().gears["h1"]
    for address in RECEIVERS:
        host.cmd_raises("ip address add %s/16 dev h1-eth0" % address)
    peers = Peers(host)
    yield peers
    peers.process.kill()
    peers.process.wait()


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_host("h1", FEEDER + "/16", "via 192.168.0.1")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["h1"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _receivers_configured():
    policies = [
        {
            "name": "to-%d" % n,
            "default-action": {
                "type": "accept",
                "community": {
                    "add": {
                        "community": [{"global-admin": 65001, "local-admin": n + 1}]
                    }
                },
            },
        }
        for n in range(len(RECEIVERS))
    ]
    neighbors = [
        {
            "address": address,
            "remote-as": "external",
            "address-family": {
                "ipv4-unicast": {
                    "export-policy": ["to-%d" % min(n, len(RECEIVERS) - 2)]
                }
            },
        }
        for n, address in enumerate(RECEIVERS)
    ]
    edits = []
    # a line of the terminal has an end
    for at in range(0, len(RECEIVERS), 10):
        edits.append(
            (
                "merge",
                "/frr-policy:policy",
                {"frr-policy:policy": {"policy-statement": policies[at : at + 10]}},
            )
        )
        edits.append(
            (
                "merge",
                mgmt_edit.vrf_xpath("default"),
                {
                    "frr-vrf:vrf": [
                        {
                            "name": "default",
                            "frr-bgp:bgp": {"neighbor": neighbors[at : at + 10]},
                        }
                    ]
                },
            )
        )
    mgmt_edit.edits_ok(get_topogen().gears["r1"], edits)


def _table_size():
    reply = json.loads(
        get_topogen().gears["r1"].vtysh_cmd("show bgp ipv4 unicast summary json")
    )
    return reply.get("ribCount", 0)


@pytest.fixture(name="tables", scope="module")
def fixture_tables(peers):
    """All 50 have the table: how long the terminal waited at most, and what each
    neighbor says."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]

    step("r1 has the table")
    peers.ask("open", FEEDER)
    _, result = topotest.run_and_expect(
        lambda: peers.ask("stat")[FEEDER]["up"], True, count=60, wait=1
    )
    assert result is True, "the first session does not come up"
    peers.ask("feed", FEEDER, ROUTES)
    _, result = topotest.run_and_expect(_table_size, ROUTES, count=120, wait=1)
    assert result == ROUTES, "r1 has {} routes".format(result)
    _receivers_configured()

    step("All others come up, and r1 is asked until each has its table")
    for address in RECEIVERS:
        peers.ask("open", address)
    longest, changed, end = 0, False, time.monotonic() + 600
    while time.monotonic() < end:
        before = time.monotonic()
        r1.vtysh_cmd("show bgp ipv4 unicast summary json")
        longest = max(longest, time.monotonic() - before)
        stat = peers.ask("stat")
        if not changed and any(stat[a]["routes"] for a in RECEIVERS):
            peers.ask("change", FEEDER, 0)
            changed = True
        if all(stat[a]["eor"] and stat[a]["changed"] is not None for a in RECEIVERS):
            break
    return longest, stat


def test_change_among_the_routes_of_the_table(tables):
    _, stat = tables
    missing = {
        a: stat[a]
        for a in RECEIVERS
        if stat[a]["routes"] != ROUTES or stat[a]["changed"] is None
    }
    assert not missing, "not the whole table: {}".format(missing)
    late = {a: stat[a]["changed"] for a in RECEIVERS if stat[a]["changed"] >= ROUTES}
    assert not late, "the change came behind the table: {}".format(late)


def test_terminal_during_the_tables(tables):
    longest, _ = tables
    assert longest < LONGEST_ANSWER, "r1 gave no answer for {:.1f} s".format(longest)


def _refreshes_end(peers, addresses):
    "None when nothing is left of the refreshes of addresses, else what they say."
    stat = peers.ask("stat")
    missing = {
        a: stat[a]
        for a in addresses
        if stat[a]["asked"] or stat[a]["named"] is not None
    }
    return missing or None


@pytest.mark.usefixtures("tables")
def test_refresh_ends_behind_the_table(peers):
    address = RECEIVERS[0]

    step("A neighbor asks for all routes, and again when it has a quarter of them")
    peers.ask("refresh", address, ROUTES // 4, 1)
    _, result = topotest.run_and_expect(
        lambda: _refreshes_end(peers, [address]), None, count=240, wait=0.5
    )
    stat = peers.ask("stat")[address]
    assert result is None, "the refreshes do not end: {}".format(stat)
    assert stat["begun"] == 2, "it asked once: {}".format(stat)
    # one end for both, or the second one was not asked for in the middle
    assert stat["over"] == [ROUTES], "the ends came behind: {}".format(stat["over"])
    assert stat["routes"] == ROUTES, "routes are lost: {}".format(stat)


def _dependent(peers, address):
    return [peers.ask("has", address, first, count) for first, count, _ in DEPENDENT]


def _tables_are(peers, met):
    """None when all have what belongs to them, met: the condition route is there. Else
    those that do not."""
    stat = peers.ask("stat")
    due = {a: ROUTES + (1 if met else 0) for a in RECEIVERS}
    if not met:
        for address in CONDITIONED:
            due[address] -= sum(count for _, count, _ in DEPENDENT)
    wrong = {a: stat[a] for a in RECEIVERS if stat[a]["routes"] != due[a]}
    for address in CONDITIONED:
        has = _dependent(peers, address)
        if has != [count if met else 0 for _, count, _ in DEPENDENT]:
            wrong[address] = {"dependent": has}
    return wrong or None


def _statement(name, prefix_list):
    return {
        "name": name,
        "entry": [
            {
                "name": "10",
                "from": {"prefix-list": prefix_list},
                "action": {"type": "accept"},
            }
        ],
        "default-action": {"type": "reject"},
    }


@pytest.fixture(name="condition", scope="module")
def fixture_condition(peers, tables):
    "The last two have the dependent routes while r1 has the condition, and it does."
    assert tables
    peers.ask("route", FEEDER, CONDITION)
    lists = {
        "condition": [{"ip-prefix": "10.128.0.0/24", "type": "exact"}],
        "dependent": [{"ip-prefix": p, "type": "longer"} for _, _, p in DEPENDENT],
    }
    policy = {
        "prefix-list": [{"name": n, "prefix": p} for n, p in lists.items()],
        "policy-statement": [_statement(name, name) for name in lists],
    }
    conditional = {
        "advertise-policy": ["dependent"],
        "condition": "exist",
        "condition-policy": ["condition"],
    }
    bgp = {
        "conditional-advertisement-interval": 5,
        "neighbor": [
            {
                "address": address,
                "address-family": {
                    "ipv4-unicast": {"conditional-advertisement": conditional}
                },
            }
            for address in CONDITIONED
        ],
    }
    vrf = {"frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": bgp}]}
    mgmt_edit.edits_ok(
        get_topogen().gears["r1"],
        [
            ("merge", "/frr-policy:policy", {"frr-policy:policy": policy}),
            ("merge", mgmt_edit.vrf_xpath("default"), vrf),
        ],
    )
    _, result = topotest.run_and_expect(
        lambda: _tables_are(peers, True), None, count=60, wait=1
    )
    assert result is None, "the condition is met: {}".format(result)


@pytest.mark.usefixtures("condition")
@pytest.mark.parametrize("met", [False, True], ids=["goes", "comes"])
def test_condition_changes_in_the_middle(peers, met):
    before = peers.ask("stat")
    _, result = topotest.run_and_expect(
        lambda: _tables_are(peers, not met), None, count=60, wait=1
    )
    assert result is None, "the tables before: {}".format(result)

    step("All ask for the table again and again, and the condition changes")
    for address in RECEIVERS:
        peers.ask("refresh", address, ROUTES // 4, 1000)
    _, result = topotest.run_and_expect(
        lambda: all(peers.ask("stat")[a]["named"] for a in CONDITIONED),
        True,
        count=240,
        wait=0.25,
    )
    assert result is True, "no refresh begins"
    peers.ask("route" if met else "withdraw", FEEDER, CONDITION)
    want = [n if met else 0 for _, n, _ in DEPENDENT]
    _, result = topotest.run_and_expect(
        lambda: [_dependent(peers, address) for address in CONDITIONED],
        [want] * len(CONDITIONED),
        count=600,
        wait=0.2,
    )
    during = {a: peers.ask("stat")[a] for a in CONDITIONED}
    assert result == [want] * len(CONDITIONED), "the dependent routes: {}, {}".format(
        result, during
    )
    assert all(
        during[a]["named"] is not None and during[a]["over"] == before[a]["over"]
        for a in CONDITIONED
    ), "the refresh was over among the routes: {}".format(during)

    step("They ask no more, and the refresh ends")
    for address in RECEIVERS:
        peers.ask("enough", address)
    _, result = topotest.run_and_expect(
        lambda: _refreshes_end(peers, RECEIVERS),
        None,
        count=240,
        wait=1,
    )
    assert result is None, "the refresh does not end: {}".format(result)
    _, result = topotest.run_and_expect(
        lambda: _tables_are(peers, met), None, count=120, wait=1
    )
    assert result is None, "the tables behind the change: {}".format(result)
    stat = peers.ask("stat")
    for address in CONDITIONED:
        over = stat[address]["over"][len(before[address]["over"]) :]
        assert over == [stat[address]["routes"]], "the ends came behind: {}".format(
            over
        )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
