#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What the kernel sends zebra for device lifetimes. r1 runs zebra; a recorder
in its namespace keeps every link message of the link group and of a dump
asked with AF_PACKET, as zebra asks it, while the cases make, change, rename,
move and delete devices. Each case's messages go to CASE.json in the test's
log directory, the kernel's answers to the facts below to facts.json.

The facts: a NEWLINK of a port always carries its master, a bridge's delete
sends its port a NEWLINK without master before the bridge's DELLINK, a rename
of a device that is up is a NEWLINK of the same index, a move to another
namespace is a DELLINK here, the dump and the events carry AF_UNSPEC or
AF_BRIDGE and never AF_INET6, a VXLAN device's NEWLINK has no IFLA_LINK.
"""

import json
import os
import sys

import pytest
from lib.topogen import Topogen
from lib.topolog import get_test_logdir, logger

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from link_cases import CASES, run_case, start, stop

pytestmark = [pytest.mark.mgmtd]

AF_UNSPEC = 0
AF_BRIDGE = 7
AF_INET6 = 10

RECORDS = {}
FACTS = {}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(os.path.join(CWD, "r1/frr.conf"))
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(scope="module")
def logdir(pytestconfig):
    d = os.path.join(pytestconfig.option.rundir, get_test_logdir())
    os.makedirs(d, exist_ok=True)
    return d


def msgs_of(case, name=None, index=None):
    return [
        m
        for m in RECORDS[case]["messages"]
        if "type" in m
        and (name is None or m["name"] == name)
        and (index is None or m["ifindex"] == index)
    ]


def index_of(case, name):
    for m in RECORDS[case]["messages"]:
        if m.get("name") == name:
            return m["ifindex"]
    raise AssertionError("%s: no message of %s" % (case, name))


def fact(name, holds, evidence):
    FACTS[name] = {"holds": holds, "evidence": evidence}
    logger.info("kernel fact %s: %s (%s)", name, holds, json.dumps(evidence))
    return holds


def test_record_cases(tgen, logdir):
    r1 = tgen.gears["r1"]
    kernel = r1.cmd_raises("uname -r").strip()
    st = start(r1, logdir)
    try:
        for name, cmds in CASES:
            RECORDS[name] = run_case(st, name, cmds)
    finally:
        stop(st)
    FACTS["kernel"] = kernel
    logger.info("kernel %s, %d cases recorded", kernel, len(RECORDS))
    assert len(RECORDS) == len(CASES)
    assert any(m.get("dump") for m in RECORDS["dump"]["messages"])


def test_port_message_carries_master():
    br = index_of("port_mtu_down_up", "br1")
    seen = False
    bad = []
    for m in msgs_of("port_mtu_down_up", name="p1"):
        if m["family"] != AF_UNSPEC or m["type"] != "NEWLINK":
            continue
        if m["master"] == br:
            seen = True
        elif seen:
            bad.append(m)
    assert fact("portMessageCarriesMaster", seen and not bad, bad), bad


def test_bridge_delete_detaches_ports_first():
    br = index_of("bridge_delete", "br4")
    port = index_of("bridge_delete", "p4")
    msgs = msgs_of("bridge_delete")
    end = next(
        i for i, m in enumerate(msgs) if m["type"] == "DELLINK" and m["ifindex"] == br
    )
    enslaved = [
        i
        for i, m in enumerate(msgs)
        if m["ifindex"] == port and m["family"] == AF_UNSPEC and m["master"] == br
    ]
    detached = [
        m
        for i, m in enumerate(msgs[:end])
        if enslaved
        and i > enslaved[0]
        and m["ifindex"] == port
        and m["type"] == "NEWLINK"
        and m["family"] == AF_UNSPEC
        and m["master"] is None
    ]
    after = [m for m in msgs[end + 1 :] if m["ifindex"] == port]
    holds = fact(
        "bridgeDeleteDetachesPortsFirst",
        bool(enslaved) and bool(detached),
        {"detachedBefore": detached, "portAfter": after},
    )
    assert holds


def test_up_rename_keeps_index():
    renames = [
        c
        for c in RECORDS["renames"]["commands"]
        if " name " in c["cmd"] and c["cmd"].endswith(("vx10c", "br1c", "l1c"))
    ]
    result = {}
    for c in renames:
        old, new = c["cmd"].split()[3], c["cmd"].split()[5]
        if c["rc"]:
            result[new] = {"refused": c["rc"]}
            continue
        index = index_of("renames", old)
        mine = msgs_of("renames", index=index)
        renamed = [m for m in mine if m["type"] == "NEWLINK" and m["name"] == new]
        deleted = [m for m in mine if m["type"] == "DELLINK"]
        result[new] = {"newlinks": len(renamed), "dellinks": len(deleted)}
    holds = all(
        r.get("newlinks", 0) >= 1 and r.get("dellinks", 1) == 0 for r in result.values()
    )
    assert fact("upRenameKeepsIndex", holds, result), result


def test_move_to_other_namespace_deletes():
    index = index_of("move_to_other_ns", "m10")
    dels = [
        m for m in msgs_of("move_to_other_ns", index=index) if m["type"] == "DELLINK"
    ]
    assert fact("moveToOtherNamespaceDeletes", len(dels) >= 1, dels), dels


def test_families():
    dump = [m["family"] for m in RECORDS["dump"]["messages"] if m.get("dump")]
    events = sorted(
        {
            m["family"]
            for case in RECORDS.values()
            for m in case["messages"]
            if "type" in m and not m.get("dump")
        }
    )
    holds = set(dump) == {AF_UNSPEC} and set(events) <= {AF_UNSPEC, AF_BRIDGE}
    assert fact(
        "familiesUnspecOrBridge", holds, {"dump": sorted(set(dump)), "events": events}
    )


def test_vxlan_has_no_generic_link():
    vx = [
        m
        for m in msgs_of("renames")
        if m["type"] == "NEWLINK" and m["kind"] == "vxlan" and m["family"] == AF_UNSPEC
    ]
    other = [
        m
        for m in msgs_of("vxlan_link_other_ns", name="vx9")
        if m["type"] == "NEWLINK" and m["family"] == AF_UNSPEC
    ]
    links = sorted({str(m["link"]) for m in vx})
    fact(
        "vxlanLinkOtherNamespace",
        True,
        [
            {
                k: m[k]
                for k in ("link", "netnsid", "typedLink", "infoData", "vni", "flags")
            }
            for m in other
        ],
    )
    fact("ipShowKeys", True, RECORDS["vxlan_link_other_ns"]["ipShow"])
    assert vx and other
    assert fact("vxlanHasNoGenericLink", links == ["None"], links), links


def test_write_facts(logdir):
    with open(os.path.join(logdir, "facts.json"), "w") as f:
        json.dump(FACTS, f, indent=1)
    assert "kernel" in FACTS


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
