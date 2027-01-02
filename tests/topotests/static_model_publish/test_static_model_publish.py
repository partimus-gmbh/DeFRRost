#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
What zebra holds of frr-static's routes after commits that change one
destination from two sides, moves of next hops between the paths of one
destination, events right after a commit, and a restart of zebra.

r1 and r2 share s1 (10.0.1.0/24, 2001:db8:1::/64) and s2 (10.0.2.0/24).
r2 answers as the gateway. r1 runs zebra and staticd, its kernel VRFs are
made by the test that needs them.
"""

import os
import re

import pytest
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import datastore, edit_ok, edits_ok, vrf_entries, vrf_list_edits
from lib.static_model import rib_static, zebra_route_messages
from lib.topogen import Topogen

pytestmark = [pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

VRF = "/frr-vrf:vrf"
GW1 = "10.0.1.2"
GW2 = "10.0.2.2"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % name),
            daemons=["zebra", "staticd"] if name == "r1" else ["zebra"],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


#
# helpers
#


def vrf_entry(name, routes, vrf=None):
    "A vrf entry with the static routes routes, none when routes is empty."
    entry = {"name": name}
    if routes:
        entry["frr-static:static-routes"] = {"route": list(routes)}
    if vrf:
        entry["linux-vrf"] = vrf
    return entry


def put(node, *entries):
    "The vrf list becomes entries, in one commit."
    edits_ok(node, vrf_list_edits(vrf_entries(node), list(entries)))


def clear(node):
    if datastore(node, "running", VRF):
        edits_ok(node, vrf_list_edits(vrf_entries(node), []))


def blackhole(prefix, distance=None, action=None):
    bh = {}
    if distance is not None:
        bh["distance"] = distance
    if action:
        bh["action"] = action
    return {"prefix": prefix, "blackhole": bh}


def gateways(prefix, *gws):
    "A route over the gateways gws, each (address, distance) or an address."
    out = []
    for gw in gws:
        address, distance = gw if isinstance(gw, tuple) else (gw, None)
        out.append(
            dict(address=address, **({"distance": distance} if distance else {}))
        )
    return {"prefix": prefix, "gateway": out}


def expect(what, func, want):
    "Poll func until it answers want."

    def test():
        got = func()
        # in a tuple: an answer None is not the None of a test that passes
        return None if got == want else (got,)

    _, result = topotest.run_and_expect(test, None, count=40, wait=0.5)
    assert result is None, "%s: zebra holds %r, want %r" % (what, result, want)


def make_vrf(node, name, table):
    node.cmd_raises(
        "ip link add %s type vrf table %d && ip link set %s up" % (name, table, name)
    )


def del_vrf(node, name):
    node.run("ip link del %s" % name)


def monitor_deletes(node, prefix, change, done):
    """The kernel's deletes of prefix that ip monitor sees while change()
    runs, until done() holds. Mark routes added before and after show that
    the monitor runs and has seen everything up to done()."""
    name = "monitor_%s.log" % re.sub(r"\W", "_", prefix)
    log = os.path.join(node.gearlogdir, name)
    proc = node.popen(
        ["sh", "-c", "exec ip -o monitor route > /tmp/gearlogdir/" + name]
    )

    def mark(n):
        node.run(
            "ip route add 192.0.2.%d/32 dev lo && ip route del 192.0.2.%d/32 dev lo"
            % (n, n)
        )
        expect(
            "the monitor saw mark %d" % n,
            lambda: os.path.exists(log) and "192.0.2.%d " % n in open(log).read(),
            True,
        )

    try:
        mark(201)
        change()
        expect("the change", done, True)
        mark(202)
    finally:
        proc.terminate()
        proc.wait()
    with open(log) as f:
        return [l for l in f if prefix in l and l.startswith("Deleted")]


def never_loses(node, prefix, change, want):
    """change moves next hops between the paths of prefix: zebra ends with
    want, gets no delete of prefix before its first add, and the kernel's
    route of prefix is never deleted on the way."""
    node.vtysh_cmd("debug zebra packet recv")
    since = len(node.net.getLog("log", "zebra") or "")
    deletes = monitor_deletes(
        node, prefix, change, lambda: rib_static(node, prefix) == want
    )
    got = zebra_route_messages(node, prefix, since)
    node.vtysh_cmd("no debug zebra packet recv")
    assert not deletes, "the kernel lost %s on the way: %s" % (prefix, deletes)
    assert got and got[0] == "add", "zebra got a delete of %s first: %s" % (
        prefix,
        got,
    )


#
# tests
#


def test_two_vrf_entries_exchange_their_vrfs(tgen):
    """Two vrf entries with a route of one prefix exchange their VRFs in one
    commit: each VRF ends with the route of the vrf entry now in it."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.40.0.0/16"
    make_vrf(r1, "va", 10)
    make_vrf(r1, "vb", 20)
    try:
        put(
            r1,
            vrf_entry("A", [blackhole(p)], vrf="va"),
            vrf_entry("B", [blackhole(p, action="reject")], vrf="vb"),
        )
        expect("va before", lambda: rib_static(r1, p, "va"), [(1, ["blackhole"])])
        expect("vb before", lambda: rib_static(r1, p, "vb"), [(1, ["reject"])])
        put(
            r1,
            vrf_entry("A", [blackhole(p)], vrf="vb"),
            vrf_entry("B", [blackhole(p, action="reject")], vrf="va"),
        )
        expect("va after", lambda: rib_static(r1, p, "va"), [(1, ["reject"])])
        expect("vb after", lambda: rib_static(r1, p, "vb"), [(1, ["blackhole"])])
    finally:
        clear(r1)
        del_vrf(r1, "va")
        del_vrf(r1, "vb")


def test_exchange_with_a_distance_move(tgen):
    """Two vrf entries exchange their VRFs in one commit while the route of one
    moves to another distance: each VRF ends with exactly the paths now
    configured in it."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.41.0.0/16"
    make_vrf(r1, "va", 10)
    make_vrf(r1, "vb", 20)
    try:
        put(
            r1,
            vrf_entry("A", [blackhole(p, distance=10)], vrf="va"),
            vrf_entry("B", [blackhole(p, distance=20, action="reject")], vrf="vb"),
        )
        expect("va before", lambda: rib_static(r1, p, "va"), [(10, ["blackhole"])])
        expect("vb before", lambda: rib_static(r1, p, "vb"), [(20, ["reject"])])
        put(
            r1,
            vrf_entry("A", [blackhole(p, distance=30)], vrf="vb"),
            vrf_entry("B", [blackhole(p, distance=20, action="reject")], vrf="va"),
        )
        expect("va after", lambda: rib_static(r1, p, "va"), [(20, ["reject"])])
        expect("vb after", lambda: rib_static(r1, p, "vb"), [(30, ["blackhole"])])
    finally:
        clear(r1)
        del_vrf(r1, "va")
        del_vrf(r1, "vb")


def test_two_next_hops_exchange_their_paths(tgen):
    """Distance 10 over GW1 and 20 over GW2 become 10 over GW2 and 20 over
    GW1 in one commit: the prefix keeps a route throughout."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.42.0.0/16"
    put(r1, vrf_entry("default", [gateways(p, (GW1, 10), (GW2, 20))]))
    expect("before", lambda: rib_static(r1, p), [(10, [GW1]), (20, [GW2])])
    want = [(10, [GW2]), (20, [GW1])]
    never_loses(
        r1,
        p,
        lambda: put(r1, vrf_entry("default", [gateways(p, (GW2, 10), (GW1, 20))])),
        want,
    )
    expect("after", lambda: rib_static(r1, p), want)
    clear(r1)


def test_a_chain_of_moves(tgen):
    """Distance 10 over GW1 and 20 over GW2 become 20 over GW1 and 30 over
    GW2 in one commit: the prefix keeps a route throughout."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.43.0.0/16"
    put(r1, vrf_entry("default", [gateways(p, (GW1, 10), (GW2, 20))]))
    expect("before", lambda: rib_static(r1, p), [(10, [GW1]), (20, [GW2])])
    want = [(20, [GW1]), (30, [GW2])]
    never_loses(
        r1,
        p,
        lambda: put(r1, vrf_entry("default", [gateways(p, (GW1, 20), (GW2, 30))])),
        want,
    )
    expect("after", lambda: rib_static(r1, p), want)
    clear(r1)


def test_gateway_lost_and_back_right_after_a_commit(tgen):
    """A commit adds a second gateway, and right after it the first one's
    link loses its address and gets it back: the route ends with both."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.44.0.0/16"
    put(r1, vrf_entry("default", [gateways(p, GW1)]))
    expect("before", lambda: rib_static(r1, p), [(1, [GW1])])
    put(r1, vrf_entry("default", [gateways(p, GW1, GW2)]))
    r1.cmd_raises(
        "ip addr del 10.0.1.1/24 dev r1-eth0 && ip addr add 10.0.1.1/24 dev r1-eth0"
    )
    expect("after", lambda: rib_static(r1, p), [(1, [GW1, GW2])])
    clear(r1)


def test_interface_down_and_up_right_after_a_commit(tgen):
    """A route over r1-eth1 gets a gateway at a second distance in one
    commit, and right after it r1-eth1 goes down and up: the route ends
    with both paths."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.45.0.0/16"
    put(r1, vrf_entry("default", [{"prefix": p, "interface": [{"name": "r1-eth1"}]}]))
    expect("before", lambda: rib_static(r1, p), [(1, ["r1-eth1"])])
    put(
        r1,
        vrf_entry(
            "default",
            [
                {
                    "prefix": p,
                    "interface": [{"name": "r1-eth1"}],
                    "gateway": [{"address": GW1, "distance": 5}],
                }
            ],
        ),
    )
    r1.cmd_raises("ip link set r1-eth1 down && ip link set r1-eth1 up")
    expect("after", lambda: rib_static(r1, p), [(1, ["r1-eth1"]), (5, [GW1])])
    clear(r1)


def test_vrf_made_again_right_after_a_commit(tgen):
    """A route of a vrf entry in VRF red changes in one commit, and right
    after it red is deleted and made again: the route ends as configured
    in the new red."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.46.0.0/16"
    make_vrf(r1, "red", 10)
    try:
        put(r1, vrf_entry("T", [blackhole(p, distance=10)], vrf="red"))
        expect("before", lambda: rib_static(r1, p, "red"), [(10, ["blackhole"])])
        put(
            r1,
            vrf_entry(
                "T",
                [
                    {
                        "prefix": p,
                        "blackhole": {"distance": 20, "action": "reject"},
                    }
                ],
                vrf="red",
            ),
        )
        del_vrf(r1, "red")
        make_vrf(r1, "red", 10)
        expect("after", lambda: rib_static(r1, p, "red"), [(20, ["reject"])])
    finally:
        clear(r1)
        del_vrf(r1, "red")


def test_zebra_restarted(tgen):
    """zebra is killed and started again while staticd runs on: every
    route is in zebra again, each as configured."""
    r1 = tgen.gears["r1"]
    clear(r1)
    make_vrf(r1, "red", 10)
    try:
        put(
            r1,
            vrf_entry(
                "default",
                [
                    gateways("10.47.0.0/16", GW1, (GW2, 20)),
                    {"prefix": "10.48.0.0/16", "interface": [{"name": "r1-eth1"}]},
                    blackhole("10.49.0.0/16", action="reject"),
                    gateways("2001:db8:47::/48", "2001:db8:1::2"),
                ],
            ),
            vrf_entry("T", [blackhole("10.50.0.0/16", distance=15)], vrf="red"),
        )
        want = {
            ("10.47.0.0/16", None): [(1, [GW1]), (20, [GW2])],
            ("10.48.0.0/16", None): [(1, ["r1-eth1"])],
            ("10.49.0.0/16", None): [(1, ["reject"])],
            ("2001:db8:47::/48", None): [(1, ["2001:db8:1::2"])],
            ("10.50.0.0/16", "red"): [(15, ["blackhole"])],
        }

        def check():
            got = {k: rib_static(r1, k[0], k[1]) for k in want}
            return {k: v for k, v in got.items() if v != want[k]} or None

        _, result = topotest.run_and_expect(check, None, count=40, wait=0.5)
        assert result is None, "before the restart, zebra differs at %s" % result

        kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
        start_router_daemons(tgen, "r1", ["zebra"])

        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, "after the restart, zebra differs at %s" % result
    finally:
        clear(r1)
        del_vrf(r1, "red")


def red_with_r1_eth1(node):
    "VRF red (table 10) made, r1-eth1 in it with its address."
    make_vrf(node, "red", 10)
    node.cmd_raises(
        "ip link set r1-eth1 master red && ip addr replace 10.0.2.1/24 dev r1-eth1"
    )


def red_gone(node):
    node.run(
        "ip link set r1-eth1 nomaster; ip link del red; "
        "ip addr replace 10.0.2.1/24 dev r1-eth1"
    )


def test_leak_into_a_vrf_made_again_right_after_a_commit(tgen):
    """A route of the vrf entry default over a gateway of vrf T in VRF red
    moves to distance 5 in one commit, and right after it red is deleted
    and made again with r1-eth1: the route ends at distance 5 over the
    gateway in the new red."""
    r1 = tgen.gears["r1"]
    clear(r1)
    p = "10.51.0.0/16"
    red_with_r1_eth1(r1)
    try:
        leak = {"address": GW2, "vrf": "T"}
        put(
            r1,
            vrf_entry("default", [{"prefix": p, "gateway": [leak]}]),
            vrf_entry("T", [], vrf="red"),
        )
        expect("before", lambda: rib_static(r1, p), [(1, [GW2])])
        put(
            r1,
            vrf_entry("default", [{"prefix": p, "gateway": [dict(leak, distance=5)]}]),
            vrf_entry("T", [], vrf="red"),
        )
        red_gone(r1)
        red_with_r1_eth1(r1)
        expect("after", lambda: rib_static(r1, p), [(5, [GW2])])
    finally:
        clear(r1)
        red_gone(r1)


def test_zebra_restarted_with_a_table_and_a_leak(tgen):
    """zebra is killed and started again while staticd runs on: a route of
    the kernel table 100 and a route over a gateway of another vrf entry's
    VRF are in zebra again, each as configured."""
    r1 = tgen.gears["r1"]
    clear(r1)
    red_with_r1_eth1(r1)
    try:
        default = vrf_entry(
            "default",
            [{"prefix": "10.52.0.0/16", "gateway": [{"address": GW2, "vrf": "T"}]}],
        )
        default["frr-static:static-routes"]["table"] = [
            {"id": 100, "route": [blackhole("10.53.0.0/16", distance=7)]}
        ]
        put(r1, default, vrf_entry("T", [], vrf="red"))

        def check():
            got = {
                "leak": rib_static(r1, "10.52.0.0/16"),
                "table": rib_static(r1, "10.53.0.0/16", table=100),
            }
            want = {"leak": [(1, [GW2])], "table": [(7, ["blackhole"])]}
            return None if got == want else got

        _, result = topotest.run_and_expect(check, None, count=40, wait=0.5)
        assert result is None, "before the restart, zebra holds %s" % result

        kill_router_daemons(tgen, "r1", ["zebra"], save_config=False)
        start_router_daemons(tgen, "r1", ["zebra"])

        _, result = topotest.run_and_expect(check, None, count=60, wait=1)
        assert result is None, "after the restart, zebra holds %s" % result
    finally:
        clear(r1)
        red_gone(r1)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
