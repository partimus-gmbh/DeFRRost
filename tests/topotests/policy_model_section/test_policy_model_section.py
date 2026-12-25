#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
Route-maps, access-lists and prefix-lists are model-driven: they live in
the YANG section of the configuration file, the MD-CLI and mgmtd's native
front end edit them, and no text command writes or prints them.

r1 and r2 hold in their frr.conf the interfaces, the OSPF instance with
the text binding "redistribute connected route-map RM" and the section.
The section holds the prefix-list PL,
the route-map RM (match PL, set metric 77) and the route-map BM with a BGP
clause. r3 is an OSPF neighbor of both and observes their AS-external
LSAs.

    r1 --- s1 --- r3 --- s2 --- r2
"""

import json
import os
import re

import pytest
from lib import topotest
from lib.mgmt_edit import config_loads_ok, config_refused, native_edit_ok
from lib.policy_model import FILTER, ROUTE_MAP, running
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.ospfd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

DIVIDER = "yang-config json"
RELOAD = "/usr/lib/frr/frr-reload.py"
ROUTER_IDS = {"r1": "1.1.1.1", "r2": "2.2.2.2", "r3": "3.3.3.3"}
# the file of each router that holds the section after write memory
SAVED = {"r1": "/etc/frr/frr.conf", "r2": "/etc/frr/frr.conf"}
# a line of the text part that prints a route-map or a list
POLICY_LINE = re.compile(
    r"^(route-map|access-list|(ip|ipv6|mac) (prefix-list|access-list))\b"
)


def first(router):
    "The prefix of router's connected routes that PL permits at the start."
    return "10.%s.1.0" % router.name[1]


def second(router):
    "The prefix of router's other connected route on lo."
    return "10.%s.2.0" % router.name[1]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r3"), "s2": ("r2", "r3")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.gears["r2"].load_frr_config(os.path.join(CWD, "r2/frr.conf"))
    tgen.gears["r3"].load_frr_config(os.path.join(CWD, "r3/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def externals(r3, router):
    """The live AS-external LSAs of router in r3's database: link state ID
    to metric. Fails on a show that is not r3's database."""
    out = r3.vtysh_cmd("show ip ospf database external json", isjson=True)
    assert out.get("routerId") == ROUTER_IDS["r3"], "no database of r3: %s" % out
    got = {}
    for lsa in out.get("asExternalLinkStates", []):
        if lsa.get("advertisingRouter") != ROUTER_IDS[router.name]:
            continue
        if lsa.get("lsaAge", 0) >= 3600:
            continue
        assert "metric" in lsa, "an external LSA without its metric: %s" % lsa
        got[lsa["linkStateId"]] = lsa["metric"]
    return got


@retry(retry_timeout=90, retry_sleep=1)
def wait_externals(r3, router, expected):
    got = externals(r3, router)
    assert got == expected, "r3 has from %s %s, not %s" % (router.name, got, expected)


@retry(retry_timeout=30, retry_sleep=1)
def wait_ospfd_sets(router, name, expected):
    "ospfd's own route-map name has expected as the set clauses of each entry."
    out = router.vtysh_cmd("show route-map %s json" % name, isjson=True, daemon="ospfd")
    rules = out.get("ospfd", out).get(name, {}).get("rules")
    assert rules, "ospfd has no route-map %s: %s" % (name, out)
    got = [rule["setClauses"] for rule in rules]
    assert all(sets == expected for sets in got), "ospfd sets %s in %s" % (got, name)


def names(node, module, kind):
    "The names of the objects of kind (route-map, prefix-list) in running."
    return sorted(obj["name"] for obj in running(node, module).get(kind, []))


def policy_in_running(node):
    return names(node, ROUTE_MAP, "route-map"), names(node, FILTER, "prefix-list")


def running_config(node):
    """show running-config: its text part and the parsed section, None
    when there is none."""
    out = node.vtysh_cmd("show running-config")
    text, divider, section = out.partition("\n%s\n" % DIVIDER)
    return text, json.loads(section) if divider else None


def restart(router):
    "Stop and start every daemon of router."
    router.stop()
    router.start()


def converged(tgen, metric=77, extra=None):
    """r3 sees from r1 and r2 the prefixes their RM permits with metric:
    the first of each, and those of extra ({router name: [prefix]})."""
    r3 = tgen.gears["r3"]
    extra = extra or {}
    for name in ("r1", "r2"):
        router = tgen.gears[name]
        expected = {first(router): metric}
        for prefix in extra.get(name, []):
            expected[prefix] = metric
        wait_externals(r3, router, expected)


def holds_policy(tgen):
    for name in ("r1", "r2"):
        node = tgen.gears[name]
        assert policy_in_running(node) == (
            ["BM", "RM"],
            ["PL"],
        ), "%s: mgmtd runs %s" % (name, policy_in_running(node))


def test_started(tgen):
    """After the start r3 sees what RM permits, with RM's metric, and
    mgmtd's running holds both modules."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2"):
        config_loads_ok(tgen.gears[name])
    config_loads_ok(tgen.gears["r3"])
    converged(tgen)
    holds_policy(tgen)


def test_no_policy_text(tgen):
    """show running-config prints no route-map and no list as text, its
    section holds frr-route-map:lib and frr-filter:lib."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2"):
        text, section = running_config(tgen.gears[name])
        lines = [line for line in text.splitlines() if POLICY_LINE.match(line)]
        assert not lines, "%s prints policy as text: %s" % (name, lines)
        assert " redistribute connected route-map RM" in text.splitlines(), text
        assert section is not None, "%s: no section\n%s" % (name, text)
        assert ROUTE_MAP in section and FILTER in section, "%s: %s" % (name, section)


def test_text_command_refused(tgen):
    """A route-map command through vtysh is unknown and creates nothing."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2"):
        node = tgen.gears[name]
        config_refused(
            node,
            [("", "configure terminal"), ("(config)", "route-map RX permit 10")],
            "% Unknown command: route-map RX permit 10",
        )
        assert policy_in_running(node) == (["BM", "RM"], ["PL"])


def pl_entry(prefix, sequence=10):
    return {
        FILTER: {
            "prefix-list": [
                {
                    "type": "ipv4",
                    "name": "PL",
                    "entry": [
                        {
                            "sequence": sequence,
                            "action": "permit",
                            "ipv4-prefix": prefix + "/24",
                        }
                    ],
                }
            ]
        }
    }


PL_ENTRY_10 = "/frr-filter:lib/prefix-list[type='ipv4'][name='PL']/entry[sequence='10']"


def test_native_edit(tgen):
    """A native edit of PL changes what r3 sees, an entry added and taken
    away again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2"):
        node = tgen.gears[name]
        native_edit_ok(node, "merge", "/" + FILTER, pl_entry(second(node)))
    converged(tgen, extra={name: [second(tgen.gears[name])] for name in ("r1", "r2")})
    for name in ("r1", "r2"):
        native_edit_ok(tgen.gears[name], "delete", PL_ENTRY_10)
    converged(tgen)


def test_write_memory_and_restart(tgen):
    """write memory saves the section, and after every daemon restarted
    the state of the start is back."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for name in ("r1", "r2"):
        node = tgen.gears[name]
        out = node.vtysh_cmd("write memory")
        assert "[OK]" in out, "%s: %s" % (name, out)
        saved = node.cmd_raises("cat " + SAVED[name])
        _, divider, section = saved.partition("\n%s\n" % DIVIDER)
        assert divider, "%s: no section in %s\n%s" % (name, SAVED[name], saved)
        section = json.loads(section)
        assert ROUTE_MAP in section and FILTER in section, section
    for name in ("r1", "r2"):
        restart(tgen.gears[name])
    for name in ("r1", "r2"):
        config_loads_ok(tgen.gears[name])
    converged(tgen)
    holds_policy(tgen)


def write_file(router, path, content):
    "Write a file in router that the daemons can read."
    fname = topotest.get_file(content)
    try:
        router.cmd_raises("cp %s %s" % (fname, path))
        router.cmd_raises("chown frr:frr %s && chmod 0644 %s" % (path, path))
    finally:
        os.unlink(fname)


def saved_file(router, path, section):
    """The text part of path and section (data) as the YANG section."""
    text = router.cmd_raises("sed '/^%s/,$d' %s" % (DIVIDER, path))
    if not text.endswith("\n"):
        text += "\n"
    return "%s%s\n%s\n" % (text, DIVIDER, json.dumps(section, indent=2))


def test_reload(tgen):
    """frr-reload of a changed frr.conf applies the changed section."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    conf = "/etc/frr/frr.conf"
    _, section = running_config(r2)
    entries = section[FILTER]["prefix-list"][0]["entry"]
    entries.append(pl_entry(second(r2))[FILTER]["prefix-list"][0]["entry"][0])
    changed = 0
    for rmap in section[ROUTE_MAP]["route-map"]:
        for entry in rmap["entry"]:
            for action in entry.get("set-action", []):
                # an identity of the leaf's own module prints without it
                if action["action"] in ("set-metric", "frr-route-map:set-metric"):
                    action["rmap-set-action"]["value"] = 88
                    changed += 1
    assert changed == 1, section[ROUTE_MAP]
    write_file(r2, conf, saved_file(r2, conf, section))
    r2.cmd_raises("%s --reload %s" % (RELOAD, conf))
    _, now = running_config(r2)
    assert now[FILTER] == section[FILTER] and now[ROUTE_MAP] == section[ROUTE_MAP], now
    wait_ospfd_sets(r2, "RM", ["metric 88"])
    wait_externals(tgen.gears["r3"], r2, {first(r2): 88, second(r2): 88})


def ospfd_descriptions(router, ifname):
    "The description lines of ifname in ospfd's own running."
    out = router.cmd_raises(
        "vtysh -d ospfd -c 'show running-config' | sed -n '/^interface %s$/,/^exit/p'"
        % ifname
    )
    return [line.strip() for line in out.splitlines() if "description" in line]


def reload_description(router, conf, description):
    "Reload conf with description as the only description of r2-eth0."
    router.cmd_raises("sed -i '/^ description /d' %s" % conf)
    router.cmd_raises(
        "sed -i '/^interface r2-eth0$/a\\ description %s' %s" % (description, conf)
    )
    router.cmd_raises("%s --reload %s" % (RELOAD, conf))


def test_reload_description_reaches_ospfd(tgen):
    """A line that mgmtd and ospfd both take, a description of an interface
    ospfd runs on, reaches ospfd's own running through a reload, also when
    it changes: mgmtd printing it is no proof that ospfd has it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    conf = "/etc/frr/frr.conf"
    reload_description(r2, conf, "uplink")
    assert ospfd_descriptions(r2, "r2-eth0") == ["description uplink"]
    reload_description(r2, conf, "core")
    assert ospfd_descriptions(r2, "r2-eth0") == ["description core"]


def test_reload_says_mgmtd_lines_not_reloaded(tgen):
    """mgmtd's own lines (a debug line) are not reloaded: the preview and
    the reload say so, and a reload that writes the file names the lines
    the written file no longer has."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    line = "debug mgmt transaction"
    other = "/etc/frr/reload-debug.conf"
    r2.cmd_raises("(echo '%s'; cat /etc/frr/frr.conf) > %s" % (line, other))
    r2.cmd_raises("chown frr:frr %s" % other)
    status, out, err = r2.net.cmd_status("%s --test %s" % (RELOAD, other), warn=False)
    assert status == 0 and "mgmtd's own lines" in out + err, (status, out, err)
    status, out, err = r2.net.cmd_status(
        "%s --reload --stdout %s" % (RELOAD, other), warn=False
    )
    said = out + err
    assert status == 0, (status, said)
    assert "mgmtd's own lines" in said and "no longer has" in said, said
    assert line in said.split("no longer has", 1)[1], said
    assert line not in r2.vtysh_cmd("show running-config"), "mgmtd ran %s" % line


def test_rejected_section(tgen):
    """A section mgmtd refuses (a prefix-list entry whose ge is below its
    prefix length) refuses mgmtd's share of the file whole, its text lines
    included: mgmtd runs no route-map, no list and no interface address,
    and no copy of the section is written next to the file. ospfd, whose
    lines are not mgmtd's, keeps the binding to the absent RM and
    redistributes nothing: a route-map that is not there denies every
    route."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r3 = tgen.gears["r3"]
    for name in ("r1", "r2"):
        node = tgen.gears[name]
        path = SAVED[name]
        _, section = running_config(node)
        entry = section[FILTER]["prefix-list"][0]["entry"][0]
        entry["ipv4-prefix-length-greater-or-equal"] = 16
        node.cmd("rm -f %s.yang-rejected" % path)
        write_file(node, path, saved_file(node, path, section))
        restart(node)
        loads, node.net.config_loads = node.net.config_loads, []
        assert loads and loads[-1][0] != 0, "the load was not refused: %s" % loads
        assert "load-answer refused" in loads[-1][1], loads[-1][1]
        rejected = node.cmd("ls %s.yang-rejected 2>&1" % path)
        assert "No such file" in rejected, rejected
        assert policy_in_running(node) == ([], []), policy_in_running(node)
        text, now = running_config(node)
        assert now is None or not (ROUTE_MAP in now or FILTER in now), now
        lines = text.splitlines()
        assert " redistribute connected route-map RM" in lines, text
        assert " ip address 10.%s.1.1/24" % name[1] not in lines, text
        wait_externals(r3, node, {})
