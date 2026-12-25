#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
bgpd tracks the address of a neighbor as a next hop. A single-hop eBGP
neighbor needs a connected route to it, any other neighbor takes any route.
Another user of the address does not change that, a changed rule counts at
once, and each change of what is known reaches the session.

    r2 (AS 65002) ---- 10.0.1.0/24 ---- r1 (AS 65001) ---- 10.0.2.0/24 ---- r3 (AS 65003)
    10.0.1.2, loopback 10.0.0.2         under test    ---- 10.0.3.0/24 ---- r4 (AS 65001)

r2, r3 and r4 are passive: r1 opens each session. r2 has one neighbor, r1,
and accepts it at both of its addresses. Each case configures r2 on r1 as it
needs it, with a connect timer of 120 seconds: a session that comes up well
before that was started by what the case did. A kernel route reaches the
loopback of r2, which is a route but not a connected one. Where the route
turns into a blackhole it is a static one too: zebra reports a kernel route
that is replaced as lost first, a static one goes over in one step.

r3 and r4 set the next hop of 172.16.1.0/24 to the loopback of r2.

A second link joins r1 and r2, for a session on the interface.

The settings, each with its states:
- the neighbor's connected-check: unset, set and unset on a session that is
  up, set by the group, set while the neighbor waits
- the instance's ebgp-next-hop-connected-check: true, switched off while a
  neighbor waits and while one is up, also beside the neighbor's own check,
  switched on while one is up with and without fast-convergence
- ebgp-multihop: unset, set at the start, set while the neighbor waits
- fast-convergence and ttl-security-hops: off and on, each with the other
- remote-as auto: learned as internal, also over two hops, and as external
- local-as with dual-as: the neighbor expects either AS
"""

import json
import os
import sys
from contextlib import contextmanager
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

BGP = vrf_xpath("default", "/frr-bgp:bgp")
STATIC = vrf_xpath("default", "/frr-static:static-routes")
R2 = "10.0.1.2"
R2_LOOPBACK = "10.0.0.2"
R3 = "10.0.2.3"
R4 = "10.0.3.4"
R4_V6 = "2001:db8:3::4"
LOOPBACK_ROUTE = R2_LOOPBACK + "/32"
VIA_R2 = "172.16.1.0/24"
# no connect timer runs out within this many seconds
SOON = 30


def setup_module(mod):
    links = {
        "s1": ("r1", "r2"),
        "s2": ("r1", "r3"),
        "s3": ("r1", "r4"),
        "s4": ("r1", "r2"),
    }
    tgen = Topogen(links, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


@pytest.fixture(name="r1")
def fixture_r1():
    """r1 with the sessions to r3 and r4, without r2. A failed case does not
    skip the next one: each takes back what it sets up."""
    tgen = get_topogen()
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)
    r1 = tgen.gears["r1"]
    expect(partial(session, r1, R3))
    expect(partial(session, r1, R4))
    return r1


def expect(func, count=60):
    "Poll func until it returns None, fail with its last answer."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, result


#
# What the routers show
#


def shown(router, address):
    out = json.loads(router.vtysh_cmd("show bgp neighbors {} json".format(address)))
    return out.get(address, {})


def session(router, address, up=True):
    "None when the session with address is up, or is not."
    found = shown(router, address)
    if (found.get("bgpState") == "Established") == up:
        return None
    return "{}: {}, last reset: {}".format(
        address, found.get("bgpState"), found.get("lastResetDueTo")
    )


def drops(r1, address):
    return shown(r1, address)["connectionsDropped"]


def registrations(r1, address):
    "bgpd's registrations of address in zebra: whether each needs connected."
    ip, family = ("ipv6", "ipv6") if ":" in address else ("ip", "ipv4")
    entry = json.loads(r1.vtysh_cmd("show {} nht json".format(ip)))["default"][family]
    return sorted(
        client["nhtConnected"]
        for resolution in entry.get(address, {}).get("resolutions", [])
        for client in resolution["clientList"]
        if client["protocol"] == "bgp"
    )


def registered(r1, address, *wanted):
    found = registrations(r1, address)
    if found == sorted(wanted):
        return None
    return "{}: registered as connected {}, wanted {}".format(address, found, wanted)


def next_hops(r1, family):
    return json.loads(r1.vtysh_cmd("show bgp nexthop json")).get(family, {})


def tracked(r1, address, valid):
    """None when bgpd's one next hop of address is valid, or not, or None for no
    next hop. The key says behind the address what else tells next hops apart."""
    found = {
        key: entry
        for key, entry in next_hops(r1, "ipv4").items()
        if key.split(" ")[0] == address
    }
    wanted = [] if valid is None else [valid]
    if [entry["valid"] for entry in found.values()] == wanted:
        return None
    return "{}: {}, wanted valid {}".format(address, found, valid)


def route_is(r1, prefix, valid):
    "None when the one path of prefix is valid, or not, None for no path."
    out = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast {} json".format(prefix)))
    found = [bool(path.get("valid")) for path in out.get("paths", [])]
    if found == ([] if valid is None else [valid]):
        return None
    return "{}: valid {}, wanted {}".format(prefix, found, valid)


#
# What the cases change
#


def merge(router, data):
    edit_ok(router, "merge", BGP, {"frr-bgp:bgp": data})


def is_gone(router, address):
    return None if not shown(router, address) else address + " is there"


def r2_ends():
    "r2 ends its session, also one that r1 could not tell it about."
    r2 = get_topogen().gears["r2"]
    r2.vtysh_cmd("clear bgp 10.0.1.1")
    expect(partial(session, r2, "10.0.1.1", False))


@contextmanager
def neighbor(r1, address, leaves=None):
    "r2 is a neighbor of r1 at address, with leaves beside its AS."
    entry = {
        "address": address,
        "remote-as": 65002,
        "timers": {"connect-retry": 120},
    }
    merge(r1, {"neighbor": [dict(entry, **(leaves or {}))]})
    try:
        yield
    finally:
        edit_ok(r1, "delete", BGP + "/neighbor[address='{}']".format(address))
        expect(partial(is_gone, r1, address))
        r2_ends()


def neighbor_leaf(r1, address, leaf, value):
    "Set a leaf of a neighbor, None to unset it."
    if value is None:
        path = "/neighbor[address='{}']/{}".format(address, leaf)
        edit_ok(r1, "remove", BGP + path)
    else:
        merge(r1, {"neighbor": [{"address": address, leaf: value}]})


@contextmanager
def instance_leaf(r1, leaf, value):
    merge(r1, {leaf: value})
    try:
        yield
    finally:
        edit_ok(r1, "remove", BGP + "/" + leaf)


@contextmanager
def r2_leaves(leaves, unset):
    "r2's neighbor r1 has leaves, and the paths of unset are removed after."
    r2 = get_topogen().gears["r2"]
    entry = BGP + "/neighbor[address='10.0.1.1']"
    merge(r2, {"neighbor": [dict({"address": "10.0.1.1"}, **leaves)]})
    try:
        yield r2
    finally:
        for path in unset:
            edit_ok(r2, "remove", entry + path)
        merge(
            r2,
            {
                "neighbor": [
                    {"address": "10.0.1.1", "transport": {"passive-mode": True}}
                ]
            },
        )
        r2_ends()


def loopback_route(r1, route, protocol="kernel"):
    """r1 reaches the loopback of r2 by route: "via" it, a "blackhole", or
    None for no route. zebra shows it."""

    def seen():
        routes = json.loads(r1.vtysh_cmd("show ip route json")).get(LOOPBACK_ROUTE, [])
        hops = [
            "blackhole" if hop.get("blackhole") else "via"
            for entry in routes
            if entry.get("selected")
            for hop in entry["nexthops"]
        ]
        return None if hops == ([route] if route else []) else hops

    if protocol == "static":
        hop = {"via": {"gateway": [{"address": R2}]}, "blackhole": {"blackhole": {}}}
        entries = [dict({"prefix": LOOPBACK_ROUTE}, **hop[route])] if route else []
        edit_ok(r1, "replace", STATIC, {"frr-static:static-routes": {"route": entries}})
    elif route is None:
        r1.run("ip route del " + LOOPBACK_ROUTE)
    elif route == "blackhole":
        r1.cmd_raises("ip route replace blackhole " + LOOPBACK_ROUTE)
    else:
        r1.cmd_raises("ip route replace {} via {}".format(LOOPBACK_ROUTE, R2))
    expect(seen)


@contextmanager
def loopback_reached(r1, route="via", protocol="kernel"):
    loopback_route(r1, route, protocol)
    try:
        yield
    finally:
        loopback_route(r1, None, protocol)


@contextmanager
def announced(r1, name, prefix, valid):
    "The router name announces prefix, and r1 has its path, valid or not."
    router = get_topogen().gears[name]
    network = "/address-family/ipv4-unicast/network[prefix='{}']".format(prefix)
    merge(
        router,
        {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}},
    )
    try:
        expect(partial(route_is, r1, prefix, valid), count=20)
        yield
    finally:
        edit_ok(router, "delete", BGP + network)
        expect(partial(route_is, r1, prefix, None))


def settle(r1, name="r4"):
    """Return when bgpd has the answers to all it has asked zebra so far: here
    is the answer to a question that bgpd asks after them, for a route of the
    router name."""
    with announced(r1, name, "172.16.6.0/24", True):
        pass


MULTIHOP = {"ebgp-multihop": 5}


#
# Two users of one address
#


def test_multihop_session_beside_route_of_single_hop_neighbor(r1):
    """r3 is a single-hop neighbor: its route through the loopback of r2 needs
    a connected route and is refused. The multihop session with r2 there
    does not, and stays."""
    with instance_leaf(r1, "fast-convergence", True), loopback_reached(r1):
        with neighbor(r1, R2_LOOPBACK, MULTIHOP):
            expect(partial(session, r1, R2_LOOPBACK))
            before = drops(r1, R2_LOOPBACK)
            with announced(r1, "r3", VIA_R2, False):
                settle(r1)
                assert drops(r1, R2_LOOPBACK) == before
                assert session(r1, R2_LOOPBACK) is None


def test_multihop_start_beside_route_of_single_hop_neighbor(r1):
    "The route of r3 stays refused when the multihop neighbor starts."
    with loopback_reached(r1), announced(r1, "r3", VIA_R2, False):
        with neighbor(r1, R2_LOOPBACK, MULTIHOP):
            expect(partial(session, r1, R2_LOOPBACK))
            settle(r1)
            assert route_is(r1, VIA_R2, False) is None


def test_internal_route_beside_single_hop_neighbor(r1):
    """r2 as a single-hop neighbor at its loopback waits for a connected route.
    The internal route of r4 through the same address takes any."""
    with loopback_reached(r1), neighbor(r1, R2_LOOPBACK):
        expect(partial(registered, r1, R2_LOOPBACK, True))
        with announced(r1, "r4", VIA_R2, True):
            assert session(r1, R2_LOOPBACK, False) is None


#
# The rule of a neighbor changes
#


@pytest.mark.parametrize("address, connected", [(R4, False), (R3, True)])
def test_learned_as_decides_the_question(r1, address, connected):
    """A neighbor with remote-as auto is asked for as external until its OPEN
    comes. r4 turns out internal and takes any route from then on, r3 is
    external and needs a connected one."""
    edit_ok(r1, "delete", BGP + "/neighbor[address='{}']".format(address))
    expect(partial(is_gone, r1, address))
    merge(
        r1,
        {
            "neighbor": [
                {
                    "address": address,
                    "remote-as": "auto",
                    "timers": {"connect-retry": 1},
                }
            ]
        },
    )
    expect(partial(session, r1, address))
    settle(r1)
    assert registered(r1, address, connected) is None
    assert drops(r1, address) == 0


@pytest.mark.parametrize(
    "ip, r3_net, r4_net, length",
    [
        ("ip", "10.0.2.", "10.0.3.", "0/24"),
        ("ip -6", "2001:db8:2::", "2001:db8:3::", "/64"),
    ],
    ids=["ipv4", "ipv6"],
)
def test_learned_internal_over_two_hops(r1, ip, r3_net, r4_net, length):
    """r4 takes any AS from r3, two hops away over r1. Until the OPEN of r3
    says that it is internal, r4 sends with a hop limit of one."""
    r3, r4 = (get_topogen().gears[name] for name in ("r3", "r4"))
    dials = {
        "address": r4_net + "4",
        "remote-as": 65001,
        "local-as": {"as-number": 65001},
        "timers": {"connect-retry": 1},
    }
    waits = {"address": r3_net + "3", "remote-as": "auto"}
    sides = [(r3, r3_net, r4_net, dials), (r4, r4_net, r3_net, waits)]
    try:
        for router, own, other, entry in sides:
            router.cmd_raises(
                "{} route add {}{} via {}1".format(ip, other, length, own)
            )
            merge(router, {"neighbor": [entry]})
        for router, _, _, entry in sides:
            expect(partial(session, router, entry["address"]))
    finally:
        for router, _, other, entry in sides:
            path = "/neighbor[address='{}']".format(entry["address"])
            edit_ok(router, "remove", BGP + path)
            expect(partial(is_gone, router, entry["address"]))
            router.run("{} route del {}{}".format(ip, other, length))


@contextmanager
def connected_route_gone(r1):
    """r1 reaches r4 by a route of the kernel alone: its address has no subnet
    any more. The session keeps its address."""

    def selected(prefix):
        # wait for one route before the other goes: between them zebra has none
        routes = json.loads(r1.vtysh_cmd("show ip route json")).get(prefix, [])
        return None if any(entry.get("selected") for entry in routes) else routes

    r1.cmd_raises("ip addr add 10.0.3.1/32 dev r1-eth2")
    r1.cmd_raises("ip route add 10.0.3.4/32 dev r1-eth2")
    expect(partial(selected, "10.0.3.4/32"))
    r1.cmd_raises("ip addr del 10.0.3.1/24 dev r1-eth2")
    try:
        yield
    finally:
        r1.run("ip addr add 10.0.3.1/24 dev r1-eth2")
        expect(partial(selected, "10.0.3.0/24"))
        r1.run("ip route del 10.0.3.4/32 dev r1-eth2")
        r1.run("ip addr del 10.0.3.1/32 dev r1-eth2")


def r4_expects(r1_address, as_number):
    "r4 has r1 as a neighbor of this AS, and waits for its connection."
    merge(
        get_topogen().gears["r4"],
        {
            "neighbor": [
                {
                    "address": r1_address,
                    "remote-as": as_number,
                    "transport": {"passive-mode": True},
                }
            ]
        },
    )


@pytest.mark.parametrize("address", [R4, R4_V6], ids=["ipv4", "ipv6"])
def test_either_local_as(r1, address):
    """r1 presents AS 65009 to r4, or its own 65001 where r4 refuses the other
    one. The session is internal with 65001 and takes any route, external with
    65009 and needs a connected one."""
    r4 = get_topogen().gears["r4"]
    own = address[:-1] + "1"
    if address == R4:
        edit_ok(r1, "delete", BGP + "/neighbor[address='{}']".format(address))
        expect(partial(is_gone, r1, address))
    try:
        r4_expects(own, 65001)
        with instance_leaf(r1, "fast-convergence", True):
            merge(
                r1,
                {
                    "neighbor": [
                        {
                            "address": address,
                            "remote-as": 65001,
                            "local-as": {"as-number": 65009, "dual-as": True},
                            "timers": {"connect-retry": 1},
                        }
                    ]
                },
            )
            expect(partial(session, r1, address))
            expect(partial(registered, r1, address, False))
            if address == R4:
                before = drops(r1, address)
                with connected_route_gone(r1):
                    # r4's routes have our own AS in front, as its local AS
                    settle(r1, "r3")
                    assert session(r1, address) is None
                assert drops(r1, address) == before

            r4_expects(own, 65009)
            expect(partial(session, r1, address, False))
            expect(partial(session, r1, address))
            expect(partial(registered, r1, address, True))
            if address == R4:
                with connected_route_gone(r1):
                    expect(partial(session, r1, address, False), count=15)
                expect(partial(session, r1, address))
    finally:
        edit_ok(r1, "delete", BGP + "/neighbor[address='{}']".format(address))
        expect(partial(is_gone, r1, address))
        if address == R4:
            r4_expects(own, 65001)
            merge(
                r1,
                {
                    "neighbor": [
                        {
                            "address": address,
                            "remote-as": "auto",
                            "timers": {"connect-retry": 1},
                        }
                    ]
                },
            )
        else:
            edit_ok(r4, "delete", BGP + "/neighbor[address='{}']".format(own))


def instance_check_off(r1):
    return instance_leaf(r1, "ebgp-next-hop-connected-check", False)


@contextmanager
def leaf_set(r1, leaf, value):
    neighbor_leaf(r1, R2_LOOPBACK, leaf, value)
    yield


@pytest.mark.parametrize(
    "change",
    [
        instance_check_off,
        partial(leaf_set, leaf="connected-check", value=False),
        partial(leaf_set, leaf="ebgp-multihop", value=5),
    ],
    ids=["instance", "neighbor", "multihop"],
)
def test_waiting_neighbor_starts_when_any_route_will_do(r1, change):
    """r2 at its loopback waits for a connected route. A setting that lets it
    take any route starts it."""
    with loopback_reached(r1), neighbor(r1, R2_LOOPBACK):
        expect(partial(registered, r1, R2_LOOPBACK, True))
        settle(r1)
        assert session(r1, R2_LOOPBACK, False) is None
        with change(r1):
            expect(partial(session, r1, R2_LOOPBACK), count=SOON)


@pytest.mark.parametrize("own", [None, False])
def test_instance_check_off_while_up(r1, own):
    """The instance's check ends on a session that is up: the neighbor takes
    any route from then on, as it does already with its own check off. The
    session stays."""
    leaves = {} if own is None else {"connected-check": own}
    with neighbor(r1, R2, leaves):
        expect(partial(session, r1, R2))
        assert registered(r1, R2, own is None) is None
        with instance_check_off(r1):
            settle(r1)
            assert drops(r1, R2) == 0
            assert session(r1, R2) is None
            assert registered(r1, R2, False) is None


@pytest.mark.parametrize("fast", [False, True])
def test_instance_check_on_while_up(r1, fast):
    """The instance's check begins on a session over a route that is not
    connected: with fast-convergence the session goes, else it stays."""
    with loopback_reached(r1), instance_leaf(r1, "fast-convergence", fast):
        with instance_check_off(r1):
            with neighbor(r1, R2_LOOPBACK):
                expect(partial(session, r1, R2_LOOPBACK))
                merge(r1, {"ebgp-next-hop-connected-check": True})
                expect(partial(registered, r1, R2_LOOPBACK, True))
                settle(r1)
                if fast:
                    expect(partial(session, r1, R2_LOOPBACK, False), count=15)
                else:
                    assert drops(r1, R2_LOOPBACK) == 0
                    assert session(r1, R2_LOOPBACK) is None


@pytest.mark.parametrize("before, after", [(None, False), (False, None)])
def test_connected_check_changes_on_a_session(r1, before, after):
    """The neighbor's connected-check set and unset on a session that is up,
    over a connected route: the session starts again without its connect
    timer."""
    leaves = {} if before is None else {"connected-check": before}
    with neighbor(r1, R2, leaves):
        expect(partial(session, r1, R2), count=SOON)
        neighbor_leaf(r1, R2, "connected-check", after)
        expect(partial(registered, r1, R2, after is None))
        expect(partial(session, r1, R2), count=SOON)


def test_connected_check_of_the_group_changes_on_a_session(r1):
    "The same, set at the neighbor's group."
    merge(r1, {"group": [{"name": "G"}]})
    try:
        with neighbor(r1, R2, {"group": "G"}):
            expect(partial(session, r1, R2), count=SOON)
            merge(r1, {"group": [{"name": "G", "connected-check": False}]})
            expect(partial(registered, r1, R2, False))
            expect(partial(session, r1, R2), count=SOON)
    finally:
        edit_ok(r1, "delete", BGP + "/group[name='G']")


#
# Which changes reach the session
#


@pytest.mark.parametrize("protocol", ["static", "kernel"])
def test_route_turns_into_blackhole(r1, protocol):
    """The route to a neighbor turns into a blackhole: with fast-convergence
    the session goes at once. It comes back with the next hop."""
    with instance_leaf(r1, "fast-convergence", True):
        with loopback_reached(r1, protocol=protocol):
            with neighbor(r1, R2_LOOPBACK, MULTIHOP):
                expect(partial(session, r1, R2_LOOPBACK))
                loopback_route(r1, "blackhole", protocol)
                expect(partial(session, r1, R2_LOOPBACK, False), count=15)
                r2_ends()
                loopback_route(r1, "via", protocol)
                expect(partial(session, r1, R2_LOOPBACK), count=SOON)


@pytest.mark.parametrize("protocol", ["static", "kernel"])
def test_start_behind_blackhole(r1, protocol):
    """A neighbor behind a blackhole waits, and starts when the route has a
    next hop."""
    with loopback_reached(r1, "blackhole", protocol):
        with neighbor(r1, R2_LOOPBACK, MULTIHOP):
            expect(partial(registered, r1, R2_LOOPBACK, False))
            settle(r1)
            assert session(r1, R2_LOOPBACK, False) is None
            loopback_route(r1, "via", protocol)
            expect(partial(session, r1, R2_LOOPBACK), count=SOON)


@pytest.mark.parametrize("fast", [False, True])
@pytest.mark.parametrize("security", [False, True])
def test_loss_on_a_session(r1, fast, security):
    """The route to a neighbor goes. The session goes at once with
    fast-convergence or with TTL security of one hop, else it stays."""
    hops = {"ttl-security-hops": 1}
    with r2_leaves(hops if security else {}, ["/ttl-security-hops"]):
        with instance_leaf(r1, "fast-convergence", fast), loopback_reached(r1):
            with neighbor(r1, R2_LOOPBACK, hops if security else MULTIHOP):
                expect(partial(session, r1, R2_LOOPBACK))
                loopback_route(r1, None)
                expect(partial(tracked, r1, R2_LOOPBACK, False), count=15)
                if fast or security:
                    expect(partial(session, r1, R2_LOOPBACK, False), count=15)
                    r2_ends()
                    loopback_route(r1, "via")
                    expect(partial(session, r1, R2_LOOPBACK), count=SOON)
                else:
                    settle(r1)
                    assert session(r1, R2_LOOPBACK) is None


#
# No entry stays
#


def test_dynamic_neighbor_ends(r1):
    "r2 opens the session, r1 accepts it from a range. Its end takes the entry."
    group = {
        "name": "DYN",
        "remote-as": "external",
        "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
    }
    dialing = {"transport": {"passive-mode": False}}
    merge(r1, {"group": [group]})
    merge(
        r1,
        {"dynamic-neighbors": {"range": [{"prefix": "10.0.1.0/24", "group": "DYN"}]}},
    )
    try:
        with r2_leaves(dialing, []):
            expect(partial(session, r1, R2))
            expect(partial(tracked, r1, R2, True))
        expect(partial(is_gone, r1, R2))
        expect(partial(tracked, r1, R2, None), count=15)
        assert registered(r1, R2) is None
    finally:
        edit_ok(r1, "delete", BGP + "/dynamic-neighbors/range[prefix='10.0.1.0/24']")
        edit_ok(r1, "delete", BGP + "/group[name='DYN']")


def test_next_hop_comes_while_the_open_is_delayed(r1):
    """r2 dials from its loopback, which r1 reaches by a route that is not
    connected, and both delay their OPEN. The route turns into one that counts
    as connected meanwhile. r1 has a socket already: it does not dial, and the
    session comes up on the connection it accepted."""
    delay = 20
    group = {
        "name": "DYN",
        "remote-as": "external",
        "timers": {"delay-open": delay},
        "address-family": {"ipv4-unicast": {"admin-state": "enable"}},
    }
    dialing = {
        "transport": {"passive-mode": False, "source-address": "10.0.0.2"},
        "timers": {"delay-open": delay},
    }
    dynamic = BGP + "/dynamic-neighbors/range[prefix='10.0.0.0/24']"

    def waits():
        found = shown(r1, R2_LOOPBACK).get("bgpState")
        return None if found == "Active" else found

    merge(r1, {"group": [group]})
    merge(
        r1,
        {"dynamic-neighbors": {"range": [{"prefix": "10.0.0.0/24", "group": "DYN"}]}},
    )
    try:
        with loopback_reached(r1):
            unset = ["/transport/source-address", "/timers/delay-open"]
            with r2_leaves(dialing, unset):
                expect(waits)
                expect(partial(tracked, r1, R2_LOOPBACK, False), count=15)
                loopback_route(r1, None)
                with loopback_reached(r1, "via", "static"):
                    expect(partial(tracked, r1, R2_LOOPBACK, True), count=15)
                    assert waits() is None, "the delay ended before the route came"
                    expect(partial(session, r1, R2_LOOPBACK))
                    assert drops(r1, R2_LOOPBACK) == 0
            expect(partial(is_gone, r1, R2_LOOPBACK))
    finally:
        edit_ok(r1, "delete", dynamic)
        edit_ok(r1, "delete", BGP + "/group[name='DYN']")


def test_refused_connection_leaves_no_entry(r1):
    """r1 is passive and refuses the AS of r2, which opens again and again.
    When the neighbor goes, so does the entry of its address."""

    def refused(r2):
        count = shown(r2, "10.0.1.1")["messageStats"]["notificationsRecv"]
        return None if count > before else "no connection was refused"

    dialing = {"transport": {"passive-mode": False}}
    passive = {"remote-as": 65099, "transport": {"passive-mode": True}}
    r2 = get_topogen().gears["r2"]
    before = shown(r2, "10.0.1.1")["messageStats"]["notificationsRecv"]
    with neighbor(r1, R2, passive), r2_leaves(dialing, []):
        expect(partial(refused, r2))
    expect(partial(tracked, r1, R2, None), count=15)
    assert registered(r1, R2) is None


def link_local(r1, present):
    "None when bgpd tracks a link-local neighbor, or none."
    entries = next_hops(r1, "ipv6")
    return None if bool(entries) == present else "tracked: {}".format(entries)


@contextmanager
def interface_neighbor(r1):
    "r2 is a neighbor of r1 on the interface of the second link."
    entry = {"interface": "r1-eth3", "remote-as": "external"}
    merge(r1, {"interface-neighbor": [entry]})
    try:
        yield
    finally:
        edit_ok(r1, "delete", BGP + "/interface-neighbor[interface='r1-eth3']")


def test_unnumbered_neighbor_deleted_after_link_down(r1):
    "The address of the neighbor is gone when it is deleted, its entry goes too."
    try:
        with interface_neighbor(r1):
            expect(partial(session, r1, "r1-eth3"))
            expect(partial(link_local, r1, True))
            r1.cmd_raises("ip link set r1-eth3 down")
            expect(partial(session, r1, "r1-eth3", False))
    finally:
        r1.cmd_raises("ip link set r1-eth3 up")
    expect(partial(link_local, r1, False), count=15)


#
# A second connection of a neighbor that is up
#


def second_connection(r1, address):
    "r2 connects to r1 at address, has the OPEN of r1 and closes."
    code = (
        "import socket; s = socket.create_connection(('{}', 179), 10); "
        "s.settimeout(10); assert s.recv(19); s.close()"
    )
    get_topogen().gears["r2"].cmd_raises('python3 -c "{}"'.format(code.format(address)))
    settle(r1)


def test_second_connection_of_neighbor_ends(r1):
    "The neighbor stays tracked, by its session's entry."
    with neighbor(r1, R2):
        expect(partial(session, r1, R2))
        assert tracked(r1, R2, True) is None
        second_connection(r1, "10.0.1.1")
        assert session(r1, R2) is None
        assert tracked(r1, R2, True) is None


def test_second_connection_of_unnumbered_neighbor_ends(r1):
    "The same for a neighbor on an interface."
    with interface_neighbor(r1):
        expect(partial(session, r1, "r1-eth3"))
        expect(partial(link_local, r1, True))
        addresses = json.loads(r1.cmd("ip -j -6 address show dev r1-eth3 scope link"))
        local = addresses[0]["addr_info"][0]["local"]
        second_connection(r1, local + "%r2-eth1")
        assert session(r1, "r1-eth3") is None
        assert link_local(r1, True) is None


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
