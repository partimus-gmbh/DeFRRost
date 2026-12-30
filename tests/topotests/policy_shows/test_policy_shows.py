#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the commands for route-maps and prefix lists say of /policy.

r1 has three static routes. zebra asks RIB about them for the kernel, ospfd
asks OSPF for the redistribution, and nothing names UNUSED. Every daemon has
all three policies and shows them as it applies them itself: zebra gives no
route a metric, so an entry of OSPF never matches there.
"""

import os

import pytest
from lib.mgmt_edit import native_edit_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.ospfd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
OSPF = "/frr-policy:policy/policy-statement[name='OSPF']"
DAEMONS = ("ospfd", "zebra")


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    assert wait_asked(tgen.gears["r1"]) is None
    yield tgen
    tgen.stop_topology()


@pytest.fixture(name="r1")
def fixture_r1(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen.gears["r1"]


def shown(r1, command):
    "What each daemon says, by its name."
    out = r1.vtysh_cmd(command + " json", isjson=True)
    assert isinstance(out, dict), "%s: %s" % (command, out)
    missing = [daemon for daemon in DAEMONS if daemon not in out]
    assert not missing, "%s: no answer of %s in %s" % (command, missing, out)
    return out


def hits(policy):
    "How many routes each entry was asked about, the default action as None."
    found = {rule["name"]: rule["invoked"] for rule in policy["rules"]}
    if "defaultAction" in policy:
        found[None] = policy["defaultAction"]["invoked"]
    return found


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_asked(r1):
    "Both daemons asked their policy about all three routes."
    out = shown(r1, "show route-map")
    if "OSPF" not in out["ospfd"] or "RIB" not in out["zebra"]:
        return "no policies in %s" % out
    ospf, rib = hits(out["ospfd"]["OSPF"]), hits(out["zebra"]["RIB"])
    if ospf["one"] < 3 or ospf[None] < 2 or rib["two"] < 3 or rib["rest"] < 3:
        return "ospfd counts %s, zebra %s" % (ospf, rib)
    return None


def test_each_daemon_shows_what_it_applies(r1):
    out = shown(r1, "show route-map")
    for daemon in DAEMONS:
        assert sorted(out[daemon]) == ["OSPF", "RIB", "UNUSED"], out[daemon]
    uses = {
        daemon: {name: policy["useCount"] for name, policy in out[daemon].items()}
        for daemon in DAEMONS
    }
    assert uses == {
        "ospfd": {"OSPF": 1, "RIB": 0, "UNUSED": 0},
        "zebra": {"OSPF": 0, "RIB": 1, "UNUSED": 0},
    }

    one, tagged = out["ospfd"]["OSPF"]["rules"]
    assert (one["sequenceNumber"], one["type"]) == (1, "accept"), one
    assert one["matchClauses"] == ["prefix-list ONE"], one
    assert one["setClauses"] == ["metric/set 7"], one
    assert "inactiveClauses" not in one, one
    assert (tagged["sequenceNumber"], tagged["name"]) == (2, "tagged"), tagged
    assert tagged["matchClauses"] == ["tag 9"], tagged
    assert out["ospfd"]["OSPF"]["defaultAction"]["type"] == "reject"

    one = out["zebra"]["OSPF"]["rules"][0]
    assert one["inactiveClauses"] == [
        {"clause": "metric/set", "reason": "not applied by this daemon"}
    ], one
    two = out["zebra"]["RIB"]["rules"][0]
    assert (two["name"], two["type"]) == ("two", "next-entry"), two


def test_the_text_names_each_daemon(r1):
    text = r1.vtysh_cmd("show route-map OSPF")
    assert text.count("route-map: OSPF Invoked: ") == 2, text
    assert text.count(" accept, sequence 1, entry one Invoked ") == 2, text
    assert text.count(" default-action reject Invoked ") == 2, text


def test_unused(r1):
    out = shown(r1, "show route-map-unused")
    assert sorted(out["ospfd"]) == ["RIB", "UNUSED"], out
    assert sorted(out["zebra"]) == ["OSPF", "UNUSED"], out


def test_prefix_lists_by_family(r1):
    out = shown(r1, "show ip prefix-list")
    for daemon in DAEMONS:
        assert sorted(out[daemon]) == ["ONE", "TWO"], out[daemon]
        entries = out[daemon]["TWO"]["entries"]
        used = entries[0].pop("hitCount")
        assert bool(used) == (daemon == "zebra"), "%s counts %s" % (daemon, used)
        assert entries == [
            {
                "prefix": "203.0.113.64/26",
                "type": "range",
                "minimumPrefixLength": 26,
                "maximumPrefixLength": 28,
            }
        ]
    six = r1.vtysh_cmd("show ipv6 prefix-list json", isjson=True)["zebra"]
    assert {name: held["count"] for name, held in six.items()} == {"SIX": 1, "TWO": 1}

    text = r1.vtysh_cmd("show ip prefix-list TWO")
    line = "   203.0.113.64/26 range min-length 26 max-length 28 (hit count: "
    assert text.count("ip prefix-list TWO: 1 entries") == 2, text
    assert text.count(line) == 2, text


def test_an_entry_keeps_its_counter_where_it_moves(r1):
    before = shown(r1, "show route-map OSPF")["ospfd"]["OSPF"]
    held = [
        {"name": "first", "from": {"tag": 5}, "action": {"type": "reject"}},
        {
            "name": "one",
            "from": {"prefix-list": "ONE"},
            "action": {"type": "accept", "metric": {"set": 8}},
        },
    ]
    policy = {
        "name": "OSPF",
        "entry": held,
        "default-action": {"type": "reject"},
    }
    data = {"frr-policy:policy-statement": [policy]}
    native_edit_ok(r1, "replace", OSPF, data)

    @retry(retry_timeout=30, retry_sleep=0.5)
    def wait_moved():
        after = shown(r1, "show route-map OSPF")["ospfd"]["OSPF"]
        rules = [
            (r["sequenceNumber"], r["name"], r["setClauses"]) for r in after["rules"]
        ]
        if rules != [(1, "first", []), (2, "one", ["metric/set 8"])]:
            return "ospfd has %s" % rules
        if not hits(before)["one"] < hits(after)["one"] > hits(after)["first"] > 0:
            return "before %s, now %s" % (hits(before), hits(after))
        return None

    assert wait_moved() is None


def test_clear(r1):
    "vtysh clears the counters of every daemon, those of one name or all."
    r1.vtysh_cmd("clear route-map counters OSPF")
    out = shown(r1, "show route-map")
    assert not any(hits(out["ospfd"]["OSPF"]).values()), out["ospfd"]
    assert hits(out["zebra"]["RIB"])["rest"], out["zebra"]
    r1.vtysh_cmd("clear route-map counters")
    out = shown(r1, "show route-map")
    for daemon in DAEMONS:
        for name, policy in out[daemon].items():
            assert not any(hits(policy).values()), "%s: %s" % (daemon, policy)

    r1.vtysh_cmd("clear ip prefix-list TWO")
    out = shown(r1, "show ip prefix-list TWO")
    assert out["zebra"]["TWO"]["entries"][0]["hitCount"] == 0, out


def test_a_name_that_goes(r1):
    native_edit_ok(r1, "delete", "/frr-policy:policy/policy-statement[name='UNUSED']")

    @retry(retry_timeout=30, retry_sleep=0.5)
    def wait_gone():
        out = shown(r1, "show route-map UNUSED")
        left = [daemon for daemon in DAEMONS if out[daemon]]
        return "%s has it" % left if left else None

    assert wait_gone() is None
    text = r1.vtysh_cmd("show route-map UNUSED")
    assert text.count("'route-map UNUSED' not found") >= 2, text


def test_the_longest_name(r1):
    "vtysh sends a name of 128 characters as it is."
    name = "N" + 126 * "x" + "E"
    held = {
        "prefix-list": [
            {"name": name, "prefix": [{"ip-prefix": "10.0.0.0/8", "type": "exact"}]}
        ],
        "policy-statement": [{"name": name, "default-action": {"type": "accept"}}],
    }
    native_edit_ok(r1, "merge", "/frr-policy:policy", {"frr-policy:policy": held})

    @retry(retry_timeout=30, retry_sleep=0.5)
    def wait_there(command):
        out = shown(r1, "%s %s" % (command, name))
        missing = [daemon for daemon in DAEMONS if list(out[daemon]) != [name]]
        return "%s: missing in %s" % (command, missing) if missing else None

    for command in (
        "show route-map",
        "show ip prefix-list",
        "show ip prefix-list summary",
        "show ip prefix-list detail",
    ):
        assert wait_there(command) is None


def test_debug(r1):
    "The detail says what each entry says, without it a route has one line."

    def logged(entry_line):
        text = r1.cmd("cat ospfd.log")
        return [line for line in text.splitlines() if entry_line in line]

    @retry(retry_timeout=30, retry_sleep=0.5)
    def wait_logged(before, what):
        found = logged(what)
        return None if len(found) > before else "no new line of %s" % what

    def change(metric):
        native_edit_ok(
            r1,
            "merge",
            OSPF + "/entry[name='one']/action/metric",
            {"frr-policy:metric": {"set": metric}},
        )

    entry = "route-map: OSPF, entry first, prefix: 203.0.113.0/26, no match"
    verdict = "route-map: OSPF, entry one, prefix: 203.0.113.0/26, accept"
    assert not logged(verdict)
    r1.vtysh_cmd("debug route-map detail")
    change(11)
    assert wait_logged(0, entry) is None
    assert wait_logged(0, verdict) is None

    r1.vtysh_cmd("no debug route-map detail\ndebug route-map")
    entries, verdicts = len(logged(entry)), len(logged(verdict))
    change(12)
    assert wait_logged(verdicts, verdict) is None
    assert len(logged(entry)) == entries
    r1.vtysh_cmd("no debug route-map")


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("memory leak test disabled")
    tgen.report_memory_leaks()
