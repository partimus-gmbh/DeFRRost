#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2027 Robin Christ for partimus GmbH
#
"""
isisd, ospfd and pathd each have two sessions to zebra, an ordinary one and one
to the label manager. Both end together and come back together, and behind that a
daemon has the same label ranges as before and every label of it forwards again.

Topology: h1 -- r1 == r2. The two links of r1 and r2 are one of IS-IS (isisd) and
one of OSPF (ospfd), each with segment routing, and r1 has a policy (pathd) with a
binding label. h1 knows no route, it puts the label onto its packets itself. So a
ping has an answer only where r1 forwards by that label.

On r1, for each of the daemons: a restart of zebra, and the end of each of its
sessions alone. Then the same with a label of its range in the hands of somebody
else when it asks again: the daemon stops using all its labels, tells its
neighbor, and starts again when it gets them.
"""

import functools
import json
import os
import re
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topotest import sysctl_assure
from lib.zapi_sessions import Stopped, end_zapi_sessions, sessions_new, zapi_sessions

pytestmark = [pytest.mark.isisd, pytest.mark.ospfd, pytest.mark.pathd]

DAEMONS = ["zebra", "isisd", "ospfd", "pathd"]

# Of each daemon, what a label of r1 is for: (label, an address behind it)
LABELS = {
    "isisd": {
        "the link to r2": (15000, "10.2.0.1"),
        "r2": (16020, "10.2.0.2"),
        "r1 itself": (16010, "10.1.0.1"),
    },
    "ospfd": {
        "the link to r2": (14001, "10.2.0.3"),
        "r2": (30020, "10.2.0.4"),
        "r1 itself": (30010, "10.1.0.2"),
    },
    "pathd": {"the policy to r2": (1111, "10.2.0.5")},
}
# and its ranges: (first, last)
RANGES = {
    "isisd": [(15000, 15999), (16000, 23999)],
    "ospfd": [(14000, 14999), (30000, 37999)],
    "pathd": [(1111, 1111)],
}
PROTOCOL = {"isisd": "isis", "ospfd": "ospf", "pathd": "srte"}


def setup_module(mod):
    "Start the routers, h1 puts a label onto each packet"

    def topo(tgen):
        for name in ("r1", "r2"):
            tgen.add_router(name)
        tgen.add_host("h1", "10.0.0.10/24", "via 10.0.0.1")
        for name, nodes in (
            ("s0", ("r1", "h1")),
            ("s1", ("r1", "r2")),
            ("s2", ("r1", "r2")),
        ):
            switch = tgen.add_switch(name)
            for node in nodes:
                switch.add_link(tgen.gears[node])

    tgen = Topogen(topo, mod.__name__)
    tgen.start_topology()
    for name, daemons in (("r1", DAEMONS), ("r2", DAEMONS[:3])):
        tgen.gears[name].load_frr_config(os.path.join(CWD, name, "frr.conf"), daemons)
    tgen.start_router()

    r1, r2, h1 = (tgen.gears[name] for name in ("r1", "r2", "h1"))
    # start_router() lets the kernel take labeled packets where pathd runs: on r1
    for interface in r2.links:
        sysctl_assure(r2, "net.mpls.conf.%s.input" % interface, 1, raises=True)
    r2.cmd_raises("ip route add 10.0.0.0/24 via 192.168.1.1")
    for labels in LABELS.values():
        for label, address in labels.values():
            owner = r2 if address.startswith("10.2.") else r1
            # no IGP announces it: both know the addresses of lo only
            owner.cmd_raises("ip link show dum0 || ip link add dum0 type dummy")
            owner.cmd_raises("ip link set dum0 up")
            owner.cmd_raises("ip address add %s/32 dev dum0" % address)
            h1.cmd_raises(
                "ip route add %s/32 encap mpls %d via 10.0.0.1" % (address, label)
            )


def teardown_module(_mod):
    "Stop the routers"
    get_topogen().stop_topology()


def wait_for(check, what, count=60, wait=1):
    "check() is None before count tries are over."
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def chunks(daemon):
    "zebra's label ranges of daemon on r1"
    out = json.loads(
        get_topogen()
        .gears["r1"]
        .vtysh_cmd("show debugging label-table json", daemon="zebra")
    )
    return sorted(
        (chunk["start"], chunk["end"])
        for chunk in out.get("chunks", [])
        if chunk["protocol"] == PROTOCOL[daemon]
    )


def mpls_table():
    "{label: its next hops} of r1, by what a daemon gives"
    out = json.loads(
        get_topogen().gears["r1"].vtysh_cmd("show mpls table json", daemon="zebra")
    )
    return {
        int(label): sorted(
            (
                hop.get("type"),
                str(hop.get("outLabelStack", hop.get("outLabel"))),
                hop.get("nexthop", hop.get("interface")),
                hop.get("installed", False),
            )
            for hop in entry.get("nexthops", [])
        )
        for label, entry in out.items()
    }


def labels_of(daemon, table):
    "The entries of table with a label of daemon's ranges"
    return {
        label: hops
        for label, hops in table.items()
        if any(first <= label <= last for first, last in RANGES[daemon])
    }


def answers(address):
    "Whether h1 hears from address"
    out = get_topogen().gears["h1"].cmd("ping -n -c 2 -i 0.2 -W 1 %s" % address)
    return " 0% packet loss" in out


def forwards(daemon, entries=None):
    """A check: zebra has daemon's ranges, and entries of them as before, and
    every label of daemon forwards."""

    def check():
        have = chunks(daemon)
        if have != RANGES[daemon]:
            return "ranges of %s: %s, not %s" % (daemon, have, RANGES[daemon])
        now = labels_of(daemon, mpls_table())
        if entries is not None and now != entries:
            return "labels of %s: %s, before %s" % (daemon, now, entries)
        for what, (label, address) in LABELS[daemon].items():
            if not answers(address):
                return "label %d of %s (%s) does not forward" % (label, daemon, what)
        return None

    return check


def no_label(daemon):
    "A check: zebra has no range and no entry of daemon, and none forwards."

    def check():
        have = chunks(daemon)
        now = labels_of(daemon, mpls_table())
        if have or now:
            return "%s still has ranges %s and labels %s" % (daemon, have, now)
        for what, (label, address) in LABELS[daemon].items():
            if answers(address):
                return "label %d of %s (%s) forwards" % (label, daemon, what)
        return None

    return check


def r2_hears(daemon, announced):
    "A check: r2 has from r1 that daemon's segment routing is there, or is not."

    def check():
        r2 = get_topogen().gears["r2"]
        if daemon == "isisd":
            out = r2.vtysh_cmd("show isis database detail 0000.0000.0001.00-00")
            # the router capability, the links, the node's own prefix
            found = [
                bool(re.search(word, out))
                for word in ("Global Block", "Adjacency-SID", "SR Prefix-SID")
            ]
        else:
            found = []
            for lsa, word in (
                ("7.0.0", "Prefix SID|Prefix-SID"),
                ("8.0.0", "Adj-SID|Adj-Sid"),
                ("4.0.0", "Segment Routing Global Range|Segment Routing Range"),
            ):
                out = r2.vtysh_cmd("show ip ospf database opaque-area")
                found.append(
                    any(
                        "Link State ID: %s." % lsa in part
                        and "Advertising Router: 1.1.1.1" in part
                        and "LS age: 3600" not in part
                        and re.search(word, part, re.I)
                        for part in re.split(r"\n(?=\s*LS age:)", out)
                    )
                )
        if found == [announced] * 3:
            return None
        return "r2 has of r1's %s: capability, links, prefix %s" % (daemon, found)

    return check


@pytest.fixture(autouse=True)
def ready(request):
    """The daemon of a case, or every one, forwards by every label before the case
    begins. A case that failed for another daemon hides none."""
    params = getattr(request.node, "callspec", None)
    daemon = params.params.get("daemon") if params else None
    for daemon in [daemon] if daemon else LABELS:
        wait_for(forwards(daemon), "%s at the begin" % daemon, count=90)


@pytest.mark.parametrize("daemon", list(LABELS))
def test_zebra_restarts(daemon):
    "zebra ends and another one starts: it gets every range and label again."
    r1 = get_topogen().gears["r1"]
    before = labels_of(daemon, mpls_table())
    sessions = zapi_sessions(r1, daemon)

    r1.net.killRouterDaemons(["zebra"])
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: %s" % error

    wait_for(sessions_new(r1, daemon, sessions), "the sessions of %s" % daemon)
    wait_for(forwards(daemon, before), "%s behind a restart of zebra" % daemon)


@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("daemon", list(LABELS))
def test_one_session_ends(daemon, which):
    "One session of a daemon ends: both are new, with the same ranges and labels."
    r1 = get_topogen().gears["r1"]
    before = labels_of(daemon, mpls_table())

    sessions = end_zapi_sessions(r1, daemon, which)
    assert len(sessions) == 2, "sessions of %s to zebra: %s" % (daemon, sessions)

    wait_for(sessions_new(r1, daemon, sessions), "the sessions of %s" % daemon)
    wait_for(forwards(daemon, before), "%s behind the end of a session" % daemon)


def policy(label):
    "A policy of r1 that wants label, and nothing else"
    return "segment-routing\ntraffic-eng\npolicy color 9 endpoint 9.9.9.9\n" + (
        "binding-sid %d" % label
    )


NO_POLICY = "segment-routing\ntraffic-eng\nno policy color 9 endpoint 9.9.9.9"

ISIS_BLOCK = "router isis 1\nsegment-routing global-block %d %d"

# daemon: who takes a label of its range meanwhile, how, and how it is given back
TAKEN = {
    "isisd": ("pathd", policy(16500), NO_POLICY),
    "ospfd": ("pathd", policy(30500), NO_POLICY),
    "pathd": ("mgmtd", ISIS_BLOCK % (1000, 8999), ISIS_BLOCK % (16000, 23999)),
}


def config(r1, daemon, lines):
    "The lines are taken by r1's daemon. vtysh asks no other one, which may stand still."
    out = r1.vtysh_multicmd("configure terminal\n%s\nend" % lines, daemon=daemon)
    refused = [
        line
        for line in out.splitlines()
        # "router isis 1" of an instance that is there changes nothing, and says so
        if "%" in line and "Configuration applied with notes" not in line
    ]
    assert not refused and "fail" not in out.lower(), "%s: %s" % (lines, out)


def taken_away(r1, daemon):
    "daemon loses its sessions, and before it asks somebody else has a label."
    with Stopped(r1, daemon):
        sessions = end_zapi_sessions(r1, daemon)
        wait_for(lambda: chunks(daemon) or None, "ranges of a closed session", wait=0.2)
        config(r1, TAKEN[daemon][0], TAKEN[daemon][1])
    wait_for(sessions_new(r1, daemon, sessions), "the sessions of %s" % daemon)


@pytest.mark.parametrize("daemon", ["isisd", "ospfd"])
def test_range_taken(daemon):
    """Somebody else has a label of a block when the daemon asks again: it uses no
    label of its blocks and tells its neighbor. At the next session it gets them."""
    r1 = get_topogen().gears["r1"]
    before = labels_of(daemon, mpls_table())
    running = r1.vtysh_cmd("show running-config")
    wait_for(r2_hears(daemon, True), "r2 before the end")

    taken_away(r1, daemon)
    other = {label: 1 for label in (16500, 30500)}

    def nothing_used():
        now = labels_of(daemon, mpls_table())
        mine = {label: hops for label, hops in now.items() if label not in other}
        if chunks(daemon) or mine:
            return "%s still has ranges %s, labels %s" % (daemon, chunks(daemon), mine)
        return None

    wait_for(nothing_used, "%s without its range" % daemon)
    wait_for(r2_hears(daemon, False), "r2 behind the refusal")
    for what, (label, address) in LABELS[daemon].items():
        assert not answers(address), "label %d (%s) forwards" % (label, what)

    config(r1, TAKEN[daemon][0], TAKEN[daemon][2])
    assert r1.vtysh_cmd("show running-config") == running, "%s: its configuration" % (
        daemon
    )

    sessions = end_zapi_sessions(r1, daemon)
    wait_for(sessions_new(r1, daemon, sessions), "the sessions of %s" % daemon)
    wait_for(forwards(daemon, before), "%s with its ranges again" % daemon)
    wait_for(r2_hears(daemon, True), "r2 at the end")


def test_range_taken_other_numbers():
    """isisd was refused and gets other numbers by configuration: it uses them at
    once, without another session."""
    r1 = get_topogen().gears["r1"]
    taken_away(r1, "isisd")
    wait_for(r2_hears("isisd", False), "r2 behind the refusal")
    sessions = zapi_sessions(r1, "isisd")

    config(r1, "mgmtd", ISIS_BLOCK % (40000, 47999))
    wait_for(r2_hears("isisd", True), "r2 with the other block")
    assert chunks("isisd") == [(15000, 15999), (40000, 47999)]
    table = functools.partial(lambda: None if 40020 in mpls_table() else "no 40020")
    wait_for(table, "the label of r2 in the other block")

    config(r1, TAKEN["isisd"][0], TAKEN["isisd"][2])
    config(r1, "mgmtd", ISIS_BLOCK % (16000, 23999))
    wait_for(forwards("isisd"), "isisd with its first block")
    assert zapi_sessions(r1, "isisd") == sessions, "isisd connected again"


def test_policy_label_taken():
    """Somebody else has the binding label of a policy when pathd asks again: the
    policy goes on without it. At the next session it has it again."""
    r1 = get_topogen().gears["r1"]
    before = labels_of("pathd", mpls_table())
    # the policy's own segment is a label of the block that isisd gives up for it
    config(
        r1,
        "pathd",
        "segment-routing\ntraffic-eng\nsegment-list r2\nindex 10 mpls label 30020",
    )
    config(r1, "mgmtd", ISIS_BLOCK % (40000, 47999))
    wait_for(
        lambda: None if answers("10.2.0.5") else "no answer", "the policy over ospfd"
    )

    with Stopped(r1, "pathd"):
        sessions = end_zapi_sessions(r1, "pathd")
        wait_for(
            lambda: chunks("pathd") or None, "ranges of a closed session", wait=0.2
        )
        config(r1, TAKEN["pathd"][0], TAKEN["pathd"][1])
    wait_for(sessions_new(r1, "pathd", sessions), "the sessions of pathd")

    def without_label():
        out = r1.vtysh_cmd("show sr-te policy detail")
        if chunks("pathd") or answers("10.2.0.5"):
            return "ranges %s, and the label forwards" % chunks("pathd")
        if not re.search(r"Endpoint: 2\.2\.2\.2.*Status: Active", out, re.S):
            return out
        return None

    wait_for(without_label, "the policy without its label")

    config(r1, TAKEN["pathd"][0], TAKEN["pathd"][2])
    config(
        r1,
        "pathd",
        "segment-routing\ntraffic-eng\nsegment-list r2\nindex 10 mpls label 16020",
    )
    sessions = end_zapi_sessions(r1, "pathd")
    wait_for(sessions_new(r1, "pathd", sessions), "the sessions of pathd")
    wait_for(forwards("pathd", before), "pathd with its label again")


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
