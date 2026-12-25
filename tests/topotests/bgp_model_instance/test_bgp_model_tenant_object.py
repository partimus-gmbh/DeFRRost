#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The plumbing of the tenants: bgpd takes the
vrf entries from mgmtd, each entry is an object of bgpd,
and a commit is applied once, by the first finish of its transaction,
whatever objects it touches.

r1 runs bgpd in model mode (bgpd --model). What bgpd applied is read from
its debug log (bgpd/bgp_model.c, bgp_model_commit_apply()):

  BGP model: transaction T is applied once, by the finish of PATH
  BGP model: transaction T is applied already, the finish of PATH adds nothing
  BGP model: the commit applied in N us, ...

and what it runs from `show bgp state-text`. No tenant's BGP is built:
the tenants here have no BGP, only the entry and its vrf leaf.

bgpd writes its log at its next wait for events, so the lines of a
commit are read up to a later commit of the vrf entry SYNC, whose finish line
comes after all of them.
"""

import json
import re

import pytest
from lib import topotest
from lib.mgmt_edit import (
    config_loads_ok,
    edit_ok,
    vrf_xpath,
    vtysh_lines,
    vtysh_ok,
)
from lib.topogen import Topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

L3VPN = "/frr-vrf:vrf[name='%s']"
# the object of the base instance: the vrf entry default, its BGP below it
DEFAULT = L3VPN % "default"
BGP = DEFAULT + "/frr-bgp:bgp"

ONCE = re.compile(
    r"BGP model: transaction (\d+) is applied once, by the finish of (\S+)"
)
ALREADY = re.compile(
    r"BGP model: transaction (\d+) is applied already, the finish of (\S+) adds nothing"
)
APPLIED = re.compile(r"BGP model: the commit applied in \d+ us")

# the vrf of the vrf entry SYNC, a new one at each sync
syncs = [0]


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart (topotest.run_and_expect()). Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def backend(router, present=True):
    "A check: bgpd is (present) or is not a backend of router's mgmtd."

    def check():
        out = router.vtysh_cmd("show mgmt backend-adapter all")
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd: %s" % (
            "is not" if present else "is still",
            out,
        )

    return check


def log_length(router):
    "The length of bgpd's log of router, to read what comes after."
    return len(router.run("cat %s/bgpd.log" % router.gearlogdir))


def events(router, at):
    """The apply lines of bgpd's log from the length at on, in order:
    ("once", T, PATH), ("already", T, PATH) and ("applied",)."""
    found = []
    for line in router.run("cat %s/bgpd.log" % router.gearlogdir)[at:].splitlines():
        match = ONCE.search(line)
        if match:
            found.append(("once", int(match.group(1)), match.group(2)))
            continue
        match = ALREADY.search(line)
        if match:
            found.append(("already", int(match.group(1)), match.group(2)))
            continue
        if APPLIED.search(line):
            found.append(("applied",))
    return found


def one_commit(router, edits):
    """The edits (op, xpath, data) in one commit of the MD-CLI: it must
    succeed."""
    lines = ["/!md-cli", "edit-config exclusive"]
    for op, xpath, data in edits:
        line = "edit %s %s" % (op, xpath)
        if data is not None:
            line += " " + json.dumps(data, separators=(",", ":"))
        lines.append(line)
    lines += ["commit", "quit-config"]
    status, out = vtysh_lines(router, lines)
    vtysh_ok(router, "commit of %s" % (edits,), status, out)
    assert "error" not in out.lower(), out


def vrf_entry(name, vrf=None):
    "The merge data of the vrf entry name, with its linux-vrf where vrf is given."
    entry = {"name": name}
    if vrf is not None:
        entry["linux-vrf"] = vrf
    return {"frr-vrf:vrf": [entry]}


def until_sync(router, at):
    """bgpd's apply lines from the log length at on up to the finish line of
    a commit of the vrf entry SYNC made now: every line written before it. That
    line is the first of its transaction, which is not the first transaction
    read (the one of the commit before, where SYNC may have a finish too)."""
    syncs[0] += 1
    edit_ok(router, "merge", vrf_xpath("SYNC"), vrf_entry("SYNC", "sync%d" % syncs[0]))
    sync = L3VPN % "SYNC"
    got = []

    def check():
        got[:] = events(router, at)
        first = got[0][1] if got and len(got[0]) > 1 else None
        for index, event in enumerate(got):
            if event[0] == "once" and event[2] == sync and event[1] != first:
                del got[index:]
                return None
        return "no finish of %s yet in a transaction of its own: %s" % (sync, got)

    wait_for(check, "bgpd did not apply the sync commit")
    return got


def applied(router, edits):
    "Commit the edits in one transaction and return bgpd's apply lines of it."
    at = log_length(router)
    one_commit(router, edits)
    return until_sync(router, at)


def state(router):
    "bgpd's state text: what it runs."
    return router.vtysh_cmd("show bgp state-text")


def one_apply(got, paths):
    """The apply lines got are of one transaction, applied once by the first
    finish, the others of paths finding it applied."""
    assert got, "bgpd applied nothing"
    assert got[0][0] == "once", got
    number = got[0][1]
    finishes = [event for event in got if event[0] != "applied"]
    assert all(event[1] == number for event in finishes), got
    assert [event[0] for event in finishes].count("once") == 1, got
    assert sorted(event[2] for event in finishes) == sorted(paths), got
    assert got.count(("applied",)) == 1, got


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    config_loads_ok(tgen.gears["r1"])
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_a_vrf_leaf_alone_reaches_bgpd(tgen):
    "The vrf entry and its vrf leaf, nothing of frr-bgp: bgpd applies the commit."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    red = L3VPN % "RED"
    one_apply(
        applied(r1, [("merge", vrf_xpath("RED"), vrf_entry("RED", "red"))]), [red]
    )
    one_apply(
        applied(r1, [("merge", vrf_xpath("RED"), vrf_entry("RED", "red2"))]), [red]
    )
    one_apply(applied(r1, [("remove", red + "/linux-vrf", None)]), [red])


def test_one_apply_for_the_base_and_a_tenant(tgen):
    "The base instance and a vrf entry in one commit: one apply, two finishes."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    got = applied(
        r1,
        [
            ("merge", BGP, {"frr-bgp:bgp": {"autonomous-system": 65001}}),
            ("merge", vrf_xpath("BLUE"), vrf_entry("BLUE", "blue")),
        ],
    )
    one_apply(got, [DEFAULT, L3VPN % "BLUE"])
    assert "router bgp 65001" in state(r1)


def test_a_tenant_commit_leaves_the_base_alone(tgen):
    """A commit of only a vrf entry, its vrf changed, then the vrf entry removed:
    the deleted object's finish applies the tree being committed (it has
    the base), so the base runs on as it was."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    blue = L3VPN % "BLUE"
    before = state(r1)
    assert "router bgp 65001" in before, before
    one_apply(
        applied(r1, [("merge", vrf_xpath("BLUE"), vrf_entry("BLUE", "blue2"))]), [blue]
    )
    assert state(r1) == before
    one_apply(applied(r1, [("remove", blue, None)]), [blue])
    assert state(r1) == before


def test_bgpd_takes_the_l3vpn_entries_at_its_start(tgen):
    """A bgpd that starts takes the base and the vrf entries in its first
    transaction: one apply, a finish of each, and it runs what it ran."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    edit_ok(r1, "merge", vrf_xpath("GREEN"), vrf_entry("GREEN", "green"))
    before = state(r1)
    at = log_length(r1)
    r1.net.killRouterDaemons(["bgpd"])
    wait_for(backend(r1, present=False), "bgpd did not stop")
    r1.net.startRouterDaemons(["bgpd"])
    config_loads_ok(r1)
    wait_for(backend(r1), "bgpd did not come back")
    # RED has no vrf leaf any more: the entry alone is sent, and is an object
    one_apply(
        until_sync(r1, at),
        [DEFAULT, L3VPN % "GREEN", L3VPN % "RED", L3VPN % "SYNC"],
    )
    assert state(r1) == before


def test_the_base_and_a_tenant_removed_in_one_commit(tgen):
    "Both objects deleted in one commit: one apply, the base ends."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    got = applied(r1, [("remove", BGP, None), ("remove", L3VPN % "GREEN", None)])
    one_apply(got, [DEFAULT, L3VPN % "GREEN"])
    assert "router bgp" not in state(r1)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
