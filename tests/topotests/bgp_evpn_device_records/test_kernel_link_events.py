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
A NEWLINK of a VXLAN device, a bridge or a VLAN device always has its kind's
data with the mode and the port, the filtering or the VLAN id. A switch of the
filtering is told by a NEWLINK of the bridge. A VXLAN device's zero source or
remote is told by leaving the attribute out, its port in network order.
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


def news(case=None, name=None):
    """The NEWLINKs of AF_UNSPEC of one case or of all, the dumps included."""
    return [
        m
        for c in ([case] if case else RECORDS)
        for m in msgs_of(c, name=name)
        if m["type"] == "NEWLINK" and m["family"] == AF_UNSPEC
    ]


def test_filtering_switch_is_told():
    told = [m["raw"].get("vlanFiltering") for m in news("bridge_filtering", "br20")]
    switches = [v for i, v in enumerate(told) if i == 0 or v != told[i - 1]]
    made_on = {m["raw"].get("vlanFiltering") for m in news("bridge_filtering", "br21")}
    assert fact(
        "filteringSwitchIsTold",
        switches == ["00", "01", "00"] and made_on == {"01"},
        {"br20": told, "br21": sorted(made_on, key=str)},
    ), told


def test_kind_data_is_complete():
    counts = {"vxlan": 0, "bridge": 0, "vlan": 0}
    bad = []
    for m in news():
        if m["kind"] not in counts:
            continue
        counts[m["kind"]] += 1
        raw = m["raw"]
        if m["kind"] == "vxlan":
            whole = (
                m["collectMetadata"] in (0, 1)
                and m["vni"] is not None
                and len(raw.get("port") or "") == 4
            )
        elif m["kind"] == "bridge":
            whole = raw.get("vlanFiltering") in ("00", "01")
        else:
            whole = len(raw.get("vlanId") or "") == 4
        if not m["infoData"] or not whole or len(m["address"] or "") != 12:
            bad.append(m)
    assert all(counts.values()), counts
    assert fact("kindDataIsComplete", not bad, {"messages": counts, "bad": bad}), bad


def test_vlan_ids_are_told():
    want = {"l20.0": 0, "l20.4094": 4094}
    told = {
        name: {
            int.from_bytes(bytes.fromhex(m["raw"]["vlanId"]), sys.byteorder)
            for m in news("vlan_ids", name)
        }
        for name in want
    }
    evidence = {name: sorted(v) for name, v in told.items()}
    assert fact(
        "vlanIdsAreTold", told == {n: {v} for n, v in want.items()}, evidence
    ), evidence


def test_vxlan_data_forms():
    v4, v4b, v6 = "0a000001", "0a000002", "20010db8" + "0" * 23 + "1"
    # mode, VNI, port, local, local6, group, group6
    want = {
        "vx20": [(0, 20, 4789, v4) + (None,) * 3, (0, 20, 4789, v4b) + (None,) * 3],
        "vx21": [(0, 21, 14789) + (None,) * 4],
        "vx22": [(0, 22, 4789, None, v6, None, None)],
        "vx23": [(0, 23, 4789, v4, None, "0a000009", None)],
        "vx24": [(0, 24, 4789, None, None, "ef010101", None)],
        "vx25": [(0, 25, 4789, None, v6, None, v6[:-1] + "9")],
        # no port asked is the driver's own port, never 0
        "vx26": [(0, 26, 8472) + (None,) * 4],
        "vx27": [(0, 27, 4789) + (None,) * 4],
        "vx28": [(0, 0, 4790) + (None,) * 4],
        "svd20": [(1, 0, 4791, v4) + (None,) * 3],
        "svd21": [(1, 0, 4792) + (None,) * 4],
    }
    told = {}
    for name in want:
        forms = []
        for m in news("vxlan_data", name):
            raw = m["raw"]
            form = (
                m["collectMetadata"],
                m["vni"],
                int.from_bytes(bytes.fromhex(raw["port"]), "big"),
                raw["local"],
                raw["local6"],
                raw["group"],
                raw["group6"],
            )
            if not forms or forms[-1] != form:
                forms.append(form)
        told[name] = forms
    bad = {n: told[n] for n in want if told[n] != want[n]}
    assert fact("vxlanDataForms", not bad, told), bad


def test_write_facts(logdir):
    with open(os.path.join(logdir, "facts.json"), "w") as f:
        json.dump(FACTS, f, indent=1)
    assert "kernel" in FACTS


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
