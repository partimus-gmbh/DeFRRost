#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A host reaches a prefix that is there, where two tenants with a domain id of D-PATH
import from each other:
when the prefix has come, behind a reset of the sessions of leaf1, and each time
that the prefix has come back. The last step takes the import of t from s away on
leaf1 and changes nothing else (fabric.py has the leaves and the pairs).
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen
from bgp_evpn_leak_dead_prefix import fabric

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

PAIRS = ("everywhere", "direct", "unset", "crossed", "everywhere-gateway-ip")
FABRIC = fabric.Fabric("mesh", PAIRS, ids="all")
STEPS = ("come", "reset", "again-1", "again-2", "again-3", "one-way")
SENDERS = ("leaf1", "leaf2")


def setup_module(mod):
    if not topotest.platform_has_vrf() or not topotest.platform_has_evpn():
        pytest.skip("platform does not support VRF or EVPN")
    tgen = Topogen(FABRIC.build, mod.__name__)
    tgen.start_topology()
    FABRIC.start(tgen)


def teardown_module(_mod):
    get_topogen().stop_topology()


def counters(tgen):
    "What the kernel of each leaf has counted of ICMP and of dropped packets."
    out = {}
    for leaf in fabric.LEAVES:
        rows = (
            tgen.gears[leaf]
            .cmd_raises("cat /proc/net/snmp /proc/net/snmp6")
            .split("\n")
        )
        found = {}
        for names, values in zip(rows, rows[1:]):
            if names.startswith(("Icmp:", "Ip:")) and values.split()[1:2]:
                if values.split()[1].lstrip("-").isdigit():
                    found.update(
                        zip(
                            [names.split(":")[0] + n for n in names.split()[1:]],
                            map(int, values.split()[1:]),
                        )
                    )
        for row in rows:
            if row.startswith(("Icmp6", "Ip6")) and len(row.split()) == 2:
                found[row.split()[0]] = int(row.split()[1])
        links = json.loads(tgen.gears[leaf].cmd_raises("ip -j -s link show"))
        for link in links:
            if link["ifname"][0] in "st" and link["ifname"][1:].isdigit():
                for way in ("rx", "tx"):
                    for what in ("packets", "errors", "dropped"):
                        name = "%s %s %s" % (link["ifname"], way, what)
                        found[name] = link["stats64"][way][what]
        out[leaf] = found
    return out


def sent(tgen, pair, family, leaf):
    "Whether the host behind leaf has an answer, and what the kernels counted for it."
    before, crossed = counters(tgen), fabric.carried(tgen, pair)
    got = fabric.reaches(tgen, pair, family, leaf)
    after = counters(tgen)
    return {
        "answer": got,
        "crossed": fabric.carried(tgen, pair) - crossed,
        "counted": {
            node: {
                n: v - before[node].get(n, 0)
                for n, v in rows.items()
                if v != before[node].get(n, 0)
            }
            for node, rows in after.items()
        },
    }


def ways(tgen, pair, family):
    "The paths and the kernel's route for the prefix and for the LAN of leaf1."
    n = fabric.prefix(pair, family)
    lan = fabric.lan(pair, "leaf1", family, 0)
    lan = lan + "/24" if family == "ipv4" else lan[:-1] + "/64"
    out = {}
    for leaf in fabric.LEAVES:
        for side in fabric.sides(pair, leaf):
            for what, prefix in (("prefix", n), ("lan1", lan)):
                name = fabric.vrf(pair, side)
                shown = fabric.show(
                    tgen.gears[leaf],
                    "bgp vrf %s %s unicast %s" % (name, family, prefix),
                )
                rows = tgen.gears[leaf].net.cmd_status(
                    "ip -%s -j route show vrf %s %s" % (family[-1], name, prefix),
                    warn=False,
                )[1]
                out["%s %s %s" % (leaf, side, what)] = {
                    "paths": shown.get("paths", []),
                    "kernel": json.loads(rows) if rows.strip() else [],
                }
    return out


def one_way(tgen):
    "leaf1 leaks from s to t alone: t is no source any more and has no RD for that."
    edits = []
    for pair in FABRIC.pairs:
        if "s" not in fabric.setting(pair, "imports").get("leaf1", "st"):
            continue
        for family in fabric.FAMILIES:
            path = "/frr-bgp:bgp/address-family/%s-unicast/vpn-leaking/" % family
            edits.append(
                (
                    "remove",
                    vrf_xpath(fabric.vrf(pair, "s"), path + "import-from-instance"),
                    None,
                )
            )
            edits.append(
                (
                    "remove",
                    vrf_xpath(
                        fabric.vrf(pair, "t"), path + "export-route-distinguisher"
                    ),
                    None,
                )
            )
    edits_ok(tgen.gears["leaf1"], edits)


@pytest.fixture(name="seen", scope="module")
def fixture_seen():
    tgen = get_topogen()
    seen = {}
    for step in STEPS:
        if step == "reset":
            tgen.gears["leaf1"].vtysh_cmd("clear bgp *")
        elif step.startswith("again"):
            FABRIC.withdraw(tgen)
            assert fabric.quiet(tgen, FABRIC), "updates go on"
            FABRIC.give_back(tgen)
        elif step == "one-way":
            one_way(tgen)
        seen[step] = {
            "lacking": fabric.all_there(tgen, FABRIC),
            "quiet": fabric.quiet(tgen, FABRIC),
        }
        for pair in FABRIC.pairs:
            for family in fabric.FAMILIES:
                seen[step]["%s %s" % (pair, family)] = {
                    "ways": ways(tgen, pair, family),
                    "sent": {leaf: sent(tgen, pair, family, leaf) for leaf in SENDERS},
                }
    path = os.path.join(tgen.gears["leaf1"].gearlogdir, "live.json")
    with open(path, "w", encoding="utf-8") as out:
        json.dump(seen, out)
    return seen


@pytest.mark.parametrize("family", fabric.FAMILIES)
@pytest.mark.parametrize("pair", FABRIC.pairs)
@pytest.mark.parametrize("step", STEPS)
def test_host_reaches_it(seen, step, pair, family):
    found = seen[step]["%s %s" % (pair, family)]["sent"]
    lost = [leaf for leaf in SENDERS if not found[leaf]["answer"]]
    assert not lost, "no answer for the host behind %s" % lost
