#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
bgpd tracks one address for several users, and each asks zebra a question of
its own: a single-hop eBGP neighbor needs a connected route, the next hop of
an iBGP route takes any route but the default one, the import check of a
network takes the default route as well. zebra holds a registration per
question, answers each by its own rule and through the route-map for BGP's
next hops, and one that goes leaves the others.

    r2 (AS 65002) ---- 10.0.1.0/24 ---- r1 (AS 65001) ---- 10.0.2.0/24 ---- r3
    10.0.1.2, sends no route            under test        iBGP, 10.0.2.3

r3 sets the next hop of each prefix it announces, the tests announce them:

    172.16.1.0/24       10.9.9.9    reached by a default route only
    172.16.2.0/24       10.8.8.8    reached by a host route of the kernel
    172.16.3.0/24       10.0.1.2    the address of the neighbor r2
    172.16.4.0/24       10.7.7.7    a host route a route-map denies
    172.16.5.0/24       10.7.7.7    the same
    172.16.6.0/24       10.0.2.4    in the connected subnet, for settle()

A colored route has a next hop entry of its own in bgpd, with the question
of a colorless one.

The settings, each with its states:
- zebra's resolve-via-default false (r1's file) and true, beside a network
- network-requires-rib-route true (r1's file) and false
- the neighbor's connected-check unset, false and true
- the instance's ebgp-next-hop-connected-check unset, false and true, also
  with the neighbor's connected-check false
- the route-map for BGP's next hops: unset, denying and permitting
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
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

BGP = vrf_xpath("default", "/frr-bgp:bgp")
NHT = vrf_xpath("default", "/frr-router:router/next-hop-tracking")
FILTER = NHT + "/ipv4-filter/protocol[name='bgp']"

NEIGHBOR = "10.0.1.2"
VIA_DEFAULT = "10.9.9.9"
VIA_HOST_ROUTE = "10.8.8.8"
FILTERED = "10.7.7.7"

DEFAULT_ROUTE = "0.0.0.0/0"


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, mod.__name__)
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
    """r1 with both sessions up. A failed case does not skip the next one:
    each case sets up what it needs and takes it back."""
    tgen = get_topogen()
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)
    r1 = tgen.gears["r1"]
    expect(partial(sessions_up, r1))
    return r1


def expect(func, count=60):
    "Poll func until it returns None, fail with its last answer."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, result


def sessions_up(r1):
    peers = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast summary json"))["peers"]
    states = {address: peer["state"] for address, peer in peers.items()}
    wanted = {NEIGHBOR: "Established", "10.0.2.3": "Established"}
    return None if states == wanted else "sessions of r1: {}".format(states)


#
# What r1 shows
#


def question(connected, via_default, resolved, filtered=False):
    "A registration as registrations() gives it."
    return (connected, via_default, resolved, filtered)


def connected_only(resolved, **kwargs):
    return question(True, False, resolved, **kwargs)


def any_route(resolved, **kwargs):
    return question(False, False, resolved, **kwargs)


def import_check(resolved, **kwargs):
    return question(False, True, resolved, **kwargs)


def registrations(r1, address):
    """zebra's registrations of address by bgpd: connected, resolve via
    default, the prefix that resolves it (None without one), filtered."""
    nht = json.loads(r1.vtysh_cmd("show ip nht json"))
    entry = nht["default"]["ipv4"].get(address, {})
    return [
        question(
            client["nhtConnected"],
            client["nhtResolveViaDefault"],
            resolution.get("prefix"),
            client["filtered"],
        )
        for resolution in entry.get("resolutions", [])
        for client in resolution["clientList"]
        if client["protocol"] == "bgp"
    ]


def registered(r1, address, *wanted):
    "None when bgpd's registrations of address are exactly the wanted ones."
    found = registrations(r1, address)
    if sorted(found, key=str) == sorted(wanted, key=str):
        return None
    return "{}: registered {}, wanted {}".format(address, found, list(wanted))


def entries(r1, table="nexthop"):
    "bgpd's IPv4 entries: of next hops, or of the import-check-table."
    return json.loads(r1.vtysh_cmd("show bgp {} json".format(table))).get("ipv4", {})


def entry_like(r1, key, wanted, table="nexthop"):
    "None when bgpd's entry key has what wanted has, or is absent for None."
    return topotest.json_cmp(entries(r1, table), {key: wanted})


def paths(r1, prefix):
    out = json.loads(r1.vtysh_cmd("show bgp ipv4 unicast {} json".format(prefix)))
    return out.get("paths", [])


def has_path(r1, prefix, present=True):
    if bool(paths(r1, prefix)) == present:
        return None
    return "{}: paths {}".format(prefix, paths(r1, prefix))


def validity(r1, *prefixes):
    "Whether the one path of each of prefixes is valid."
    found = {}
    for prefix in prefixes:
        path = paths(r1, prefix)
        found[prefix] = bool(path[0].get("valid")) if len(path) == 1 else path
    return found


def all_valid(r1, valid, *prefixes):
    found = validity(r1, *prefixes)
    if found == {prefix: valid for prefix in prefixes}:
        return None
    return "valid: {}, wanted {}".format(found, valid)


#
# What the cases change
#


def edit_network(router, prefix, present, route_map=None):
    network = BGP + "/address-family/ipv4-unicast/network[prefix='{}']".format(prefix)
    if not present:
        edit_ok(router, "delete", network)
        return
    entry = {"prefix": prefix}
    if route_map:
        entry["policy"] = [route_map]
    edit_ok(
        router,
        "merge",
        BGP,
        {"frr-bgp:bgp": {"address-family": {"ipv4-unicast": {"network": [entry]}}}},
    )


@contextmanager
def announced(r1, prefix, color=False):
    "r3 announces prefix and r1 has its path."
    r3 = get_topogen().gears["r3"]
    edit_network(r3, prefix, True, "color" if color else None)
    try:
        expect(partial(has_path, r1, prefix))
        yield
    finally:
        edit_network(r3, prefix, False)
        expect(partial(has_path, r1, prefix, False))


@contextmanager
def network(r1, address):
    "r1 has a network of the host address."
    edit_network(r1, address + "/32", True)
    try:
        expect(partial(has_path, r1, address + "/32"))
        yield
    finally:
        edit_network(r1, address + "/32", False)
        expect(partial(has_path, r1, address + "/32", False))


@contextmanager
def kernel_route(r1, route):
    "The kernel of r1 has route, and zebra shows it."
    prefix = route.split()[0]
    shown = DEFAULT_ROUTE if prefix == "default" else prefix

    def installed(present):
        routes = json.loads(r1.vtysh_cmd("show ip route json"))
        return None if (shown in routes) == present else shown

    r1.cmd_raises("ip route add " + route)
    try:
        expect(partial(installed, True))
        yield
    finally:
        r1.run("ip route del " + route)
        expect(partial(installed, False))


def settle(r1):
    """Return when bgpd has the answers to all it has asked zebra so far:
    zebra answers in the order it is asked, and here is the answer to a
    question that bgpd asks after them."""
    with announced(r1, "172.16.6.0/24"):
        expect(partial(all_valid, r1, True, "172.16.6.0/24"))


def resolve_via_default(r1, value):
    edit_ok(
        r1,
        "merge",
        NHT,
        {"frr-router:next-hop-tracking": {"ipv4-resolve-via-default": value}},
    )


def network_check(r1, value):
    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": {"network-requires-rib-route": value}})


def neighbor_check(r1, value):
    "The neighbor's connected-check, None to unset it. The session starts again."
    if value is None:
        path = BGP + "/neighbor[address='{}']/connected-check".format(NEIGHBOR)
        edit_ok(r1, "remove", path)
        return
    neighbor = {"address": NEIGHBOR, "connected-check": value}
    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": {"neighbor": [neighbor]}})


def instance_check(r1, value):
    """The instance's ebgp-next-hop-connected-check, None to unset it. A
    neighbor that sent no route asks again when its session starts again."""
    if value is None:
        edit_ok(r1, "remove", BGP + "/ebgp-next-hop-connected-check")
    else:
        edit_ok(
            r1, "merge", BGP, {"frr-bgp:bgp": {"ebgp-next-hop-connected-check": value}}
        )
    r1.vtysh_cmd("clear bgp " + NEIGHBOR)


def next_hop_filter(r1, route_map):
    "The route-map for BGP's IPv4 next hops, None to remove it."
    if route_map is None:
        edit_ok(r1, "remove", FILTER)
        return
    entry = {"name": "bgp", "policy": [route_map]}
    data = {"frr-router:next-hop-tracking": {"ipv4-filter": {"protocol": [entry]}}}
    edits_ok(r1, [("remove", FILTER, None), ("merge", NHT, data)])


#
# A next hop and a network of its address
#


@contextmanager
def next_hop_and_network(r1):
    """A default route, a route of r3 with a next hop only that reaches, and a
    network of the next hop's address."""
    with kernel_route(r1, "default via 10.0.2.3"), announced(r1, "172.16.1.0/24"):
        expect(partial(registered, r1, VIA_DEFAULT, any_route(None)))
        assert validity(r1, "172.16.1.0/24") == {"172.16.1.0/24": False}
        with network(r1, VIA_DEFAULT):
            yield


def test_network_leaves_next_hop_unresolved(r1):
    """With resolve-via-default false a next hop that only the default route
    reaches stays unresolved when a network of its address asks for the
    default route as well."""
    with next_hop_and_network(r1):
        settle(r1)
        assert validity(r1, "172.16.1.0/24") == {"172.16.1.0/24": False}
        assert (
            registered(r1, VIA_DEFAULT, any_route(None), import_check(DEFAULT_ROUTE))
            is None
        )


def test_resolve_via_default_beside_network(r1):
    """The next hop follows zebra's resolve-via-default, true and false, with
    a network of its address there. The network's question resolves through
    the default route in both."""
    with next_hop_and_network(r1):
        try:
            resolve_via_default(r1, True)
            expect(partial(all_valid, r1, True, "172.16.1.0/24"))
        finally:
            resolve_via_default(r1, False)
        expect(partial(all_valid, r1, False, "172.16.1.0/24"), count=20)
        expect(
            partial(
                registered,
                r1,
                VIA_DEFAULT,
                any_route(None),
                import_check(DEFAULT_ROUTE),
            )
        )


def test_network_goes_next_hop_question_stays(r1):
    "A network removed takes its own registration, the next hop's stays."
    with kernel_route(r1, "default via 10.0.2.3"), announced(r1, "172.16.1.0/24"):
        with network(r1, VIA_DEFAULT):
            settle(r1)
        expect(partial(registered, r1, VIA_DEFAULT, any_route(None)), count=20)
        assert validity(r1, "172.16.1.0/24") == {"172.16.1.0/24": False}


def test_network_without_import_check(r1):
    """With network-requires-rib-route false a network asks nothing: the next
    hop's registration is the only one, before, beside and after it."""
    network_check(r1, False)
    try:
        with kernel_route(r1, "default via 10.0.2.3"), announced(r1, "172.16.1.0/24"):
            with network(r1, VIA_DEFAULT):
                expect(partial(all_valid, r1, True, VIA_DEFAULT + "/32"))
                settle(r1)
                assert registered(r1, VIA_DEFAULT, any_route(None)) is None
                assert validity(r1, "172.16.1.0/24") == {"172.16.1.0/24": False}
            settle(r1)
            assert registered(r1, VIA_DEFAULT, any_route(None)) is None
            assert validity(r1, "172.16.1.0/24") == {"172.16.1.0/24": False}
    finally:
        network_check(r1, True)


#
# A colored next hop and a network of its address
#


@contextmanager
def colored_after_network(r1):
    """A colored route of r3 whose next hop a host route resolves, tracked
    there while a network of the next hop's address came and went."""
    key = VIA_HOST_ROUTE + " color 100"
    with announced(r1, "172.16.2.0/24", color=True):
        expect(partial(all_valid, r1, True, "172.16.2.0/24"))
        expect(partial(entry_like, r1, key, {"valid": True, "pathCount": 1}))
        with network(r1, VIA_HOST_ROUTE):
            expect(partial(all_valid, r1, True, VIA_HOST_ROUTE + "/32"))
        expect(partial(entry_like, r1, VIA_HOST_ROUTE, None, "import-check-table"))
        settle(r1)
        yield


def test_network_goes_colored_next_hop_stays_registered(r1):
    "The network's registration goes with it, the colored next hop's stays."
    route = VIA_HOST_ROUTE + "/32"
    with kernel_route(r1, route + " dev r1-eth1"), colored_after_network(r1):
        assert registered(r1, VIA_HOST_ROUTE, any_route(route)) is None


def test_colored_next_hop_follows_its_route_after_network(r1):
    """The colored route is invalid when the route that resolves its next hop
    goes, also after a network of the next hop's address went."""
    with kernel_route(r1, VIA_HOST_ROUTE + "/32 dev r1-eth1"):
        with colored_after_network(r1):
            r1.cmd_raises("ip route del {}/32 dev r1-eth1".format(VIA_HOST_ROUTE))
            expect(partial(all_valid, r1, False, "172.16.2.0/24"), count=20)


#
# A neighbor and a next hop of its address
#

SUBNET = "10.0.1.0/24"
HOST_ROUTE = NEIGHBOR + "/32"
TWO_QUESTIONS = (connected_only(SUBNET), any_route(HOST_ROUTE))
ONE_QUESTION = (any_route(HOST_ROUTE),)


@contextmanager
def neighbor_and_next_hop(r1):
    """A host route of the kernel to the neighbor, beside the connected
    subnet, and a colored route of r3 with the neighbor as next hop."""
    with kernel_route(r1, HOST_ROUTE + " dev r1-eth0"):
        with announced(r1, "172.16.3.0/24", color=True):
            expect(partial(all_valid, r1, True, "172.16.3.0/24"))
            yield


def questions_of_neighbor(r1, wanted):
    """zebra has the wanted registrations, bgpd's entries of the neighbor and
    of the next hop show what resolves them, and the colored route is
    valid."""
    expect(partial(registered, r1, NEIGHBOR, *wanted), count=30)
    shared = wanted is ONE_QUESTION
    entry = {
        "valid": True,
        "peer": NEIGHBOR,
        "resolvedPrefix": HOST_ROUTE if shared else SUBNET,
    }
    colored = {"valid": True, "pathCount": 1, "resolvedPrefix": HOST_ROUTE}
    # an entry that must be connected is one of its own, and says so in its key
    keys = [NEIGHBOR, NEIGHBOR + " connected"]
    held, other = keys if shared else reversed(keys)
    expect(partial(entry_like, r1, held, entry))
    expect(partial(entry_like, r1, other, None))
    expect(partial(entry_like, r1, NEIGHBOR + " color 100", colored))
    expect(partial(all_valid, r1, True, "172.16.3.0/24"))


def test_neighbor_and_next_hop_apart(r1):
    """The neighbor needs a connected route and the next hop of its address
    takes any: with the check unset each is resolved by its own rule."""
    with neighbor_and_next_hop(r1):
        questions_of_neighbor(r1, TWO_QUESTIONS)


def test_neighbor_connected_check(r1):
    """The neighbor's connected-check false: it asks what the next hop asks,
    and one registration serves both. True: two."""
    with neighbor_and_next_hop(r1):
        try:
            neighbor_check(r1, False)
            questions_of_neighbor(r1, ONE_QUESTION)
            neighbor_check(r1, True)
            questions_of_neighbor(r1, TWO_QUESTIONS)
        finally:
            neighbor_check(r1, None)


def test_instance_connected_check(r1):
    """The instance's check false: the neighbor asks for any route, whatever
    its own connected-check says. True: a connected one again, unless the
    neighbor's own check is false."""
    with neighbor_and_next_hop(r1):
        try:
            instance_check(r1, False)
            questions_of_neighbor(r1, ONE_QUESTION)
            neighbor_check(r1, False)
            questions_of_neighbor(r1, ONE_QUESTION)
            instance_check(r1, True)
            questions_of_neighbor(r1, ONE_QUESTION)
            neighbor_check(r1, True)
            questions_of_neighbor(r1, TWO_QUESTIONS)
            instance_check(r1, False)
            questions_of_neighbor(r1, ONE_QUESTION)
        finally:
            neighbor_check(r1, None)
            instance_check(r1, None)


#
# The route-map for BGP's next hops
#

FILTERED_ROUTE = FILTERED + "/32"


@contextmanager
def denied_next_hop(r1):
    "The route-map denies the host route to the next hop of a route of r3."
    next_hop_filter(r1, "deny-filtered")
    try:
        with kernel_route(r1, FILTERED_ROUTE + " dev r1-eth1"):
            with announced(r1, "172.16.4.0/24"):
                wanted = any_route(FILTERED_ROUTE, filtered=True)
                expect(partial(registered, r1, FILTERED, wanted))
                assert validity(r1, "172.16.4.0/24") == {"172.16.4.0/24": False}
                yield
    finally:
        next_hop_filter(r1, None)


def test_question_asked_again_is_filtered(r1):
    """A colored route asks again what the colorless one has asked: the answer
    passes the route-map too, and both stay invalid."""
    with denied_next_hop(r1), announced(r1, "172.16.5.0/24", color=True):
        settle(r1)
        assert validity(r1, "172.16.4.0/24", "172.16.5.0/24") == {
            "172.16.4.0/24": False,
            "172.16.5.0/24": False,
        }
        wanted = any_route(FILTERED_ROUTE, filtered=True)
        assert registered(r1, FILTERED, wanted) is None


def test_network_beside_denied_next_hop(r1):
    """A network of the denied address is another question, filtered as the
    next hop's is, and leaves that one filtered when it goes."""
    next_hop = any_route(FILTERED_ROUTE, filtered=True)
    with denied_next_hop(r1):
        with network(r1, FILTERED):
            settle(r1)
            assert validity(r1, "172.16.4.0/24", FILTERED_ROUTE) == {
                "172.16.4.0/24": False,
                FILTERED_ROUTE: False,
            }
            assert (
                registered(
                    r1, FILTERED, next_hop, import_check(FILTERED_ROUTE, filtered=True)
                )
                is None
            )
        expect(partial(registered, r1, FILTERED, next_hop), count=20)
        settle(r1)
        assert validity(r1, "172.16.4.0/24") == {"172.16.4.0/24": False}


def test_next_hop_filter_changes(r1):
    """The route-map unset, denying, unset, permitting and denying again: the
    colorless route, the colored one and the network follow it."""
    users = ("172.16.4.0/24", "172.16.5.0/24", FILTERED_ROUTE)
    try:
        with kernel_route(r1, FILTERED_ROUTE + " dev r1-eth1"), announced(
            r1, "172.16.4.0/24"
        ), announced(r1, "172.16.5.0/24", color=True), network(r1, FILTERED):
            expect(partial(all_valid, r1, True, *users))
            for route_map, valid in (
                ("deny-filtered", False),
                (None, True),
                ("permit-all", True),
                ("deny-filtered", False),
            ):
                next_hop_filter(r1, route_map)
                settle(r1)
                expect(partial(all_valid, r1, valid, *users))
                filtered = {entry[3] for entry in registrations(r1, FILTERED)}
                assert filtered == {not valid}, route_map
    finally:
        next_hop_filter(r1, None)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
