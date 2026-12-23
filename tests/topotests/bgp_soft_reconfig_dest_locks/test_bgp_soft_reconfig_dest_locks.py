#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

r"""
An inbound soft reconfiguration keeps no destination: once the route it
replayed is gone, bgpd holds as many BGP nodes and BGP tables as before
the route came.

    r1 --- s1 --- r2

r1 has the eBGP peer r2 in IPv4 unicast with inbound soft
reconfiguration and the inbound route-map LP, which sets the local
preference. The commit that changes a route-map replays the routes it
decides, so a replay that is asked for shows in the time of the path's last
update.

- A route of r2 (its network 10.8.8.0/24), the only route of r1's IPv4
  unicast table, comes in with LP's local preference 111. LP is changed
  to set 222 and the route has 222. An inbound soft reconfiguration then
  replays it once more. Then the route is withdrawn.
"""

import functools
import json
import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, rejections, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

R2 = "192.168.1.2"
R2_PREFIX = "10.8.8.0/24"
MEMTYPES = ("BGP table", "BGP node")


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    for rname in ["r1", "r2"]:
        tgen.add_router(rname)
        switch.add_link(tgen.gears[rname])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for rname, router in tgen.routers().items():
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def expect(check, what, count=60):
    _, result = topotest.run_and_expect(check, None, count=count, wait=1)
    assert result is None, "{}: {}".format(what, result)


def show_json(router, cmd):
    """The JSON object of a show at router; None where the reply is no JSON
    object (no output, "% bgpd unavailable"): no answer is no empty table."""
    try:
        out = json.loads(router.vtysh_cmd(cmd))
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def has_route(router, cmd, prefix):
    """Whether the unicast table that cmd shows at router holds prefix; None
    where bgpd did not answer with the table."""
    out = show_json(router, cmd)
    if out is None or not isinstance(out.get("routes"), dict):
        return None
    return prefix in out["routes"]


def check_route(router, cmd, prefix, present):
    "A check: the table that cmd shows at router holds prefix, or does not."
    got = has_route(router, cmd, prefix)
    if got is None:
        return "{} did not answer `{}`".format(router.name, cmd)
    if got == present:
        return None
    return "{} {} {}".format(router.name, "lacks" if present else "holds", prefix)


def local_pref(router, prefix):
    """The local preference of the first path of prefix in router's IPv4
    unicast table; None where bgpd did not answer with a path of it."""
    out = show_json(router, "show bgp ipv4 unicast {} json".format(prefix))
    paths = out.get("paths") if out is not None else None
    if not isinstance(paths, list) or not paths or not isinstance(paths[0], dict):
        return None
    return paths[0].get("locPrf")


def check_local_pref(router, prefix, want):
    "A check: the path of prefix at router has the local preference want."
    got = local_pref(router, prefix)
    if got == want:
        return None
    return "{}'s path of {} has the local preference {}".format(
        router.name, prefix, got
    )


def last_update(router, prefix):
    """When the first path of prefix in router's IPv4 unicast table came in or
    was replayed last, in seconds since the epoch, one more or less. None where
    bgpd did not answer with a path of it."""
    out = show_json(router, "show bgp ipv4 unicast {} json".format(prefix))
    paths = (out or {}).get("paths")
    return paths[0]["lastUpdate"]["epoch"] if paths else None


def check_replayed(router, prefix, before):
    "A check: the path of prefix at router was updated after the time before."
    got = last_update(router, prefix)
    if got is not None and got >= before + 2:
        return None
    return "last update of {} at {}, before {}".format(prefix, got, before)


def check_clock(limit):
    "A check: the clock is at limit."
    return None if time.time() >= limit else "too early"


def memory_counts(router):
    """How many objects of the memory types "BGP table" and "BGP node"
    router's bgpd holds (show memory bgpd json: {"bgpd": {"bgpd": [...],
    "libfrr": [...]}}); None where bgpd did not answer with both."""
    memory = show_json(router, "show memory bgpd json")
    groups = (memory or {}).get("bgpd")
    memtypes = groups.get("bgpd") if isinstance(groups, dict) else None
    if not isinstance(memtypes, list):
        return None
    counts = {}
    for memtype in memtypes:
        if isinstance(memtype, dict) and memtype.get("name") in MEMTYPES:
            counts[memtype["name"]] = memtype.get("currentAllocations")
    if sorted(counts) != sorted(MEMTYPES) or not all(counts.values()):
        return None
    return counts


def settled_counts(router):
    """memory_counts() once three reads in a row, a second apart, agree:
    what a change made or freed is counted."""
    reads = []

    def check():
        reads.append(memory_counts(router))
        last = reads[-3:]
        if len(last) == 3 and last[0] == last[1] == last[2] and last[0] is not None:
            return None
        return "the counts move: {}".format(last)

    expect(check, "r1's tables and nodes do not settle")
    return reads[-1]


def counts_are(router, want):
    "A check: router's bgpd holds as many BGP tables and BGP nodes as want."

    def check():
        got = memory_counts(router)
        if got is None:
            return "{} did not answer with both counts".format(router.name)
        return None if got == want else "bgpd holds {}, not {}".format(got, want)

    return check


def check_established(router, peer):
    out = show_json(router, "show bgp neighbors {} json".format(peer))
    state = (out or {}).get(peer, {}).get("bgpState")
    if state == "Established":
        return None
    return "{} to {}: {}".format(router.name, peer, state)


def test_converge():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    expect(functools.partial(check_established, r1, R2), "no session")


def test_soft_reconfig_keeps_no_destination():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    show = "show bgp ipv4 unicast json"
    unicast = "/frr-bgp:bgp/address-family/ipv4-unicast"

    expect(functools.partial(check_route, r1, show, R2_PREFIX, False), "r2's route")
    before = settled_counts(r1)

    family = {"network": [{"prefix": R2_PREFIX}]}
    entry = {
        "name": "default",
        "frr-bgp:bgp": {"address-family": {"ipv4-unicast": family}},
    }
    edit_ok(r2, "merge", vrf_xpath("default"), {"frr-vrf:vrf": [entry]})
    expect(functools.partial(check_route, r1, show, R2_PREFIX, True), "no route")
    expect(functools.partial(check_local_pref, r1, R2_PREFIX, 111), "LP not applied")

    edit_ok(
        r1,
        "merge",
        "/frr-route-map:lib",
        {
            "frr-route-map:lib": {
                "route-map": [
                    {
                        "name": "LP",
                        "entry": [
                            {
                                "sequence": 10,
                                "set-action": [
                                    {
                                        "action": "frr-bgp-route-map:set-local-preference",
                                        "rmap-set-action": {
                                            "frr-bgp-route-map:local-pref": "222"
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        },
    )
    expect(functools.partial(check_local_pref, r1, R2_PREFIX, 222), "LP not changed")

    # far enough from the last update to tell the next one from it
    updated = last_update(r1, R2_PREFIX)
    assert updated is not None, "r1 lost the route"
    expect(functools.partial(check_clock, updated + 3), "the clock stands")
    assert last_update(r1, R2_PREFIX) < updated + 2, "a replay nobody asked for"
    out = r1.vtysh_cmd("clear bgp ipv4 unicast {} soft in".format(R2))
    assert not rejections(out), "r1 refused the soft reconfiguration: {}".format(out)
    expect(
        functools.partial(check_replayed, r1, R2_PREFIX, updated),
        "the soft reconfiguration did not replay the route",
    )
    expect(functools.partial(check_local_pref, r1, R2_PREFIX, 222), "LP went")
    expect(functools.partial(check_established, r1, R2), "the session went")
    expect(functools.partial(check_route, r1, show, R2_PREFIX, True), "route went")

    network = "{}/network[prefix='{}']".format(unicast, R2_PREFIX)
    edit_ok(r2, "delete", vrf_xpath("default", network))
    expect(functools.partial(check_route, r1, show, R2_PREFIX, False), "route stays")
    expect(counts_are(r1, before), "the tables and nodes after the route went")


def test_memory_leaks():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
