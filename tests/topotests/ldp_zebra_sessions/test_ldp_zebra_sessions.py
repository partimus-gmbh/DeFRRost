#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
ldpd's two sessions to zebra share fate: the parent's ordinary session and
the label manager session of lde, one run of ldpd. zebra closes both when
one closes and takes ldpd's label chunks back.

Topology: r1 -- r2 -- r3 in a line (s1: 10.0.12.0/24, s2: 10.0.23.0/24),
loopbacks 1.1.1.1, 2.2.2.2 and 3.3.3.3, kernel routes to the other
loopbacks, LDP on every link. r2 gives 1.1.1.1/32 and 3.3.3.3/32 labels of
its chunks, r1 and r3 forward to them.

On r2, the end of its ordinary session, of its label manager session, and
a restart of zebra: both sessions come back, every local label of r2 lies
in a chunk zebra lists for ldpd and is the in-label of an installed MPLS
entry that swaps to the label the next hop advertises, zebra has no LDP
entry of another label, r1 and r3 heard label withdraws from r2 and hold
r2's current labels, and their own MPLS entries swap to them.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen

pytestmark = [pytest.mark.ldpd]

IMPLICIT_NULL = 3

# router: {prefix: (the LSR downstream, the next hop to it)}
FECS = {
    "r1": {
        "2.2.2.2/32": ("2.2.2.2", "10.0.12.2"),
        "3.3.3.3/32": ("2.2.2.2", "10.0.12.2"),
    },
    "r2": {
        "1.1.1.1/32": ("1.1.1.1", "10.0.12.1"),
        "3.3.3.3/32": ("3.3.3.3", "10.0.23.3"),
    },
    "r3": {
        "1.1.1.1/32": ("2.2.2.2", "10.0.23.2"),
        "2.2.2.2/32": ("2.2.2.2", "10.0.23.2"),
    },
}
LSR = {"r1": "1.1.1.1", "r2": "2.2.2.2", "r3": "3.3.3.3"}
ROUTES = {
    "r1": ("2.2.2.2/32 via 10.0.12.2", "3.3.3.3/32 via 10.0.12.2"),
    "r2": ("1.1.1.1/32 via 10.0.12.1", "3.3.3.3/32 via 10.0.23.3"),
    "r3": ("1.1.1.1/32 via 10.0.23.2", "2.2.2.2/32 via 10.0.23.2"),
}


def build_topo(tgen):
    for name in ("r1", "r2", "r3"):
        tgen.add_router(name)
    tgen.add_switch("s1").add_link(tgen.gears["r1"])
    tgen.gears["s1"].add_link(tgen.gears["r2"])
    tgen.add_switch("s2").add_link(tgen.gears["r2"])
    tgen.gears["s2"].add_link(tgen.gears["r3"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_config(
            TopoRouter.RD_ZEBRA, os.path.join(CWD, "%s/zebra.conf" % name)
        )
        router.load_config(TopoRouter.RD_LDP, os.path.join(CWD, "%s/ldpd.conf" % name))
    tgen.start_router()
    if tgen.routers_have_failure():
        return
    for name, routes in ROUTES.items():
        for route in routes:
            tgen.gears[name].cmd_raises("ip route add %s" % route)


def teardown_module():
    get_topogen().stop_topology()


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart. Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def show(router, command):
    "The JSON object command prints, None where the show failed or printed none."
    return router.vtysh_json(command)


def ldp_chunks(router):
    """The label chunks zebra lists for ldpd, as (start, end), None where
    zebra did not answer with its chunks."""
    out = show(router, "show debugging label-table json")
    if out is None or not isinstance(out.get("chunks"), list):
        return None
    return [
        (chunk["start"], chunk["end"])
        for chunk in out["chunks"]
        if chunk.get("protocol") == "ldp"
    ]


def label_value(text):
    "The label of ldpd's text: imp-null as 3, None for none ('-')."
    if text == "imp-null":
        return IMPLICIT_NULL
    try:
        return int(text)
    except (TypeError, ValueError):
        return None


def bindings(router):
    """A router's LIB: ({prefix: local label}, {(prefix, LSR): remote
    label}), None where ldpd did not answer with its bindings."""
    out = show(router, "show mpls ldp binding json")
    if out is None or not isinstance(out.get("bindings"), list):
        return None
    local, remote = {}, {}
    for entry in out["bindings"]:
        prefix = entry.get("prefix")
        local[prefix] = label_value(entry.get("localLabel"))
        label = label_value(entry.get("remoteLabel"))
        if label is not None:
            remote[(prefix, entry.get("neighborId"))] = label
    return local, remote


def ldp_entries(router):
    """zebra's MPLS entries of LDP: {in-label: [(out-label, next hop,
    installed)]}, None where zebra did not answer."""
    out = show(router, "show mpls table json")
    if out is None:
        return None
    entries = {}
    for lsp in out.values():
        if not isinstance(lsp, dict):
            return None
        hops = [
            (hop.get("outLabel"), hop.get("nexthop"), bool(hop.get("installed")))
            for hop in lsp.get("nexthops", [])
            if hop.get("type") == "LDP"
        ]
        if hops:
            entries[lsp.get("inLabel")] = (bool(lsp.get("installed")), hops)
    return entries


def received(router, lsr, kind):
    """How many messages of kind (labelWithdraw, labelMapping) router
    received from lsr, None where ldpd did not answer with the neighbor."""
    out = show(router, "show mpls ldp neighbor detail json")
    if out is None or not isinstance(out.get(lsr), dict):
        return None
    for counter in out[lsr].get("receivedMessages", []):
        if kind in counter:
            return counter[kind]
    return None


def consistent(tgen):
    """A check: on every router each FEC has a local label, one of a chunk
    zebra lists for ldpd where it is not implicit null; the remote label
    from the LSR downstream is that LSR's local label; zebra has an
    installed LDP entry from the local label to that remote label through
    the next hop, and no LDP entry of another in-label."""
    libs = {}
    for name in FECS:
        lib = bindings(tgen.gears[name])
        if lib is None:
            return "%s: ldpd did not answer with its bindings" % name
        libs[name] = lib
    by_lsr = {LSR[name]: name for name in LSR}
    for name, fecs in FECS.items():
        router = tgen.gears[name]
        chunks = ldp_chunks(router)
        if not chunks:
            return "%s: zebra lists no label chunk of ldpd: %s" % (name, chunks)
        entries = ldp_entries(router)
        if entries is None:
            return "%s: zebra did not answer with its MPLS table" % name
        local, remote = libs[name]
        held = set()
        for prefix, (lsr, nexthop) in fecs.items():
            label = local.get(prefix)
            if label is None or label <= 15:
                return "%s: %s has the local label %s" % (name, prefix, label)
            if not any(start <= label <= end for start, end in chunks):
                return "%s: the label %s of %s lies in no chunk of ldpd %s" % (
                    name,
                    label,
                    prefix,
                    chunks,
                )
            held.add(label)
            advertised = libs[by_lsr[lsr]][0].get(prefix)
            if advertised is None or remote.get((prefix, lsr)) != advertised:
                return "%s: %s from %s: remote label %s, %s advertises %s" % (
                    name,
                    prefix,
                    lsr,
                    remote.get((prefix, lsr)),
                    by_lsr[lsr],
                    advertised,
                )
            installed, hops = entries.get(label, (False, []))
            if not installed or (advertised, nexthop, True) not in hops:
                return "%s: zebra's entry of %s (%s): %s, %s, not to %s via %s" % (
                    name,
                    label,
                    prefix,
                    installed,
                    hops,
                    advertised,
                    nexthop,
                )
        stale = sorted(set(entries) - held)
        if stale:
            return "%s: zebra has LDP entries of the labels %s, ldpd holds %s" % (
                name,
                stale,
                sorted(held),
            )
    return None


def connect_age(text):
    "Seconds since a session connected from zebra's HH:MM:SS, None past a day."
    try:
        hours, minutes, seconds = (int(part) for part in text.split(":"))
    except (AttributeError, ValueError):
        return None
    return hours * 3600 + minutes * 60 + seconds


def ldp_sessions(router):
    """ldpd's sessions zebra has: [(session id, asynchronous, seconds since
    it connected)], None where zebra did not answer with its clients."""
    out = show(router, "show zebra client json")
    if out is None or not isinstance(out.get("ldp", []), list):
        return None
    return sorted(
        (
            session.get("sessionId"),
            session.get("asynchronous"),
            connect_age(session.get("connectTime")),
        )
        for session in out.get("ldp", [])
        if isinstance(session, dict)
    )


def both_sessions(router, since=None, older=None):
    """A check: zebra has ldpd's ordinary session (id 0) and its label
    manager session (id 1), one of each, both connected after the monotonic
    time since, or more than older seconds ago (when given)."""

    def check():
        sessions = ldp_sessions(router)
        if sessions is None:
            return "zebra did not answer with its clients"
        if [(sid, asynchronous) for sid, asynchronous, _ in sessions] != [
            (0, True),
            (1, False),
        ]:
            return "zebra has the sessions of ldpd %s" % sessions
        for sid, _, age in sessions:
            if age is None:
                return "session %s has no connect time: %s" % (sid, sessions)
            if older is not None and age <= older:
                return "session %s connected %s s ago" % (sid, age)
            if since is not None and age > time.monotonic() - since:
                return "session %s connected %s s ago, before the end" % (sid, age)
        return None

    return check


def withdraws_from_r2(tgen):
    "The label withdraws r1 and r3 received from r2: [r1's, r3's]."
    counts = [
        received(tgen.gears[name], "2.2.2.2", "labelWithdraw") for name in ("r1", "r3")
    ]
    assert None not in counts, (
        "r1 or r3 did not answer with r2 as neighbor: %s" % counts
    )
    return counts


def heard_withdraws(tgen, before):
    "A check: r1 and r3 received more label withdraws from r2 than before."

    def check():
        now = [
            received(tgen.gears[name], "2.2.2.2", "labelWithdraw")
            for name in ("r1", "r3")
        ]
        if None in now or not all(n > b for n, b in zip(now, before)):
            return "label withdraws from r2 at r1 and r3: %s, before %s" % (now, before)
        return None

    return check


def end_and_return(tgen, end):
    """r2's sessions, steady and older than 2 s, end through end(); then
    both come back, r1 and r3 heard label withdraws, and the labels are
    consistent everywhere."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    wait_for(lambda: consistent(tgen), "the labels before the end", count=90)
    # a new session is then told from an old one by its age
    wait_for(both_sessions(r2, older=2), "r2's sessions older than 2 s")
    before = withdraws_from_r2(tgen)
    since = time.monotonic()
    end(r2)
    wait_for(both_sessions(r2, since=since), "r2's sessions after the end", count=90)
    wait_for(heard_withdraws(tgen, before), "r1 and r3 heard no label withdraw")
    wait_for(lambda: consistent(tgen), "the labels after the end", count=90)


def end_session(which):
    def end(r2):
        out = r2.vtysh_cmd("test mpls ldp zebra session-end %s" % which)
        assert "%" not in out, "r2: ending the %s session: %s" % (which, out)

    return end


def restart_zebra(r2):
    r2.net.killRouterDaemons(["zebra"])
    error = r2.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r2: starting zebra: %s" % error


def test_ordinary_session_end():
    "The parent's session ends: lde's ends with it, both come back."
    end_and_return(get_topogen(), end_session("ordinary"))


def test_label_manager_session_end():
    "lde's label manager session ends: the parent's ends with it, both come back."
    end_and_return(get_topogen(), end_session("label-manager"))


def test_zebra_restart():
    "zebra restarts: both sessions come back to the new zebra."
    end_and_return(get_topogen(), restart_zebra)


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
