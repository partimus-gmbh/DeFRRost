#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a path of bgpd asks of next-hop tracking, and whether the answer is good
enough, depends on more than its attribute. Each case changes one of these
other inputs while the route stays as it was received, and expects the result
that a route received after the change gets.

    r2 ---- r1-eth0 (blue)      10.0.1.0/24, announces 10.9.9.9/32 with that
                                address as its next hop, multihop
    r3 ---- r1-eth1 (blue)      10.0.2.0/24, announces 203.0.113.3/32 with a
                                next hop beyond the subnet, single-hop
    r4 ---- r1-eth2             10.0.3.0/24, routes of the VPN, single-hop
    r5 ==== uplink, r1-eth4     2001:db8:5::/64 (blue), r5 bridges both links,
                                uplink is a VLAN on r1-eth3, multihop
    r6 ---- r1-eth5 (blue)      unnumbered

r1 is under test. red imports from blue, pink imports r4's routes.

The settings, each switched both ways:
- network-requires-rib-route of the instance of the route, of the VPN table
  and of the importing instance
- ebgp-next-hop-connected-check of an instance, connected-check of a neighbor
  the latter also while the neighbor restarts gracefully, and the former when
  its session is back and its routes are not
- the link-local next hop capability of a neighbor, on a running session
And the interface of r1 that the next hops of a session are reached over, with
the session up and while the neighbor restarts.
"""

import json
import os
import subprocess
import sys
from contextlib import contextmanager
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.common_config import kill_router_daemons, start_router_daemons
from lib.mgmt_edit import edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

BGP = "/frr-bgp:bgp"
UNICAST = "/address-family/ipv4-unicast"

ITSELF = "10.9.9.9/32"
FAR, FAR_PREFIX = "10.9.9.8", "203.0.113.3/32"
VPN_ITSELF, VPN_PREFIX = "10.0.3.4/32", "203.0.113.4/32"
LINK_ROUTE = "2001:db8:113::5/128"
UNNUMBERED_ROUTE = "2001:db8:113::6/128"

VRFS = {"blue": 11, "red": 12, "pink": 13}


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    links = ("r2", "r3", "r4", "r5", "r5", "r6")
    tgen = Topogen(
        {"s%d" % (i + 1): ("r1", name) for i, name in enumerate(links)}, mod.__name__
    )
    tgen.start_topology()
    r1, r4, r5 = (tgen.gears[name] for name in ("r1", "r4", "r5"))
    for vrf, table in VRFS.items():
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
        r1.cmd_raises("ip link set %s up" % vrf)
    for number in (0, 1, 4, 5):
        r1.cmd_raises("ip link set r1-eth%d master blue" % number)
    # an address stays when its interface goes down
    r1.cmd_raises("sysctl -w net.ipv6.conf.all.keep_addr_on_down=1")
    make_uplink(r1)
    r4.cmd_raises("ip link add cust type vrf table 11")
    r4.cmd_raises("ip link set cust up")
    r5.cmd_raises("ip link add br0 type bridge")
    r5.cmd_raises("ip link add link r5-eth0 name r5-eth0.10 type vlan id 10")
    for port in ("r5-eth0.10", "r5-eth1"):
        r5.cmd_raises("ip link set %s master br0" % port)
        r5.cmd_raises("ip link set %s up" % port)
    r5.cmd_raises("ip link set br0 up")
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


SESSIONS = {
    "blue": {"10.0.1.2", "10.0.2.3", "2001:db8:5::5", "r1-eth5"},
    "default": {"10.0.3.4"},
}


@pytest.fixture(name="r1")
def fixture_r1():
    """r1 with its sessions up. A failed case does not skip the next one: each
    case sets up what it needs and takes it back."""
    tgen = get_topogen()
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)
    r1 = tgen.gears["r1"]
    expect(partial(sessions_up, r1), count=90)
    r1.cmd_raises("ip route replace %s vrf blue via 10.0.1.2" % ITSELF)
    r1.cmd_raises("ip route replace %s/32 vrf blue via 10.0.2.3" % FAR)
    return r1


def expect(func, count=60):
    "Poll func until it returns None, fail with its last answer."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, result


#
# What a router shows
#


def show(router, command):
    return json.loads(router.vtysh_cmd(command))


def family(prefix):
    return "ipv6" if ":" in prefix else "ipv4"


def paths(router, vrf, prefix):
    "The paths of prefix in the unicast table of vrf, or in the VPN table."
    if vrf != "vpn":
        command = "show bgp vrf %s %s unicast %s json"
        out = show(router, command % (vrf, family(prefix), prefix))
        return out.get("paths", [])
    out = show(router, "show bgp %s vpn json" % family(prefix))
    rds = out.get("routes", {}).get("routeDistinguishers", {})
    return [path for routes in rds.values() for path in routes.get(prefix, [])]


def validity(router, prefix, *vrfs):
    "Whether the path of prefix is valid, per VRF, None without a path."
    found = {}
    for vrf in vrfs:
        have = paths(router, vrf, prefix)
        found[vrf] = bool(have[0].get("valid")) if have else None
    return found


def all_valid(router, prefix, *vrfs):
    found = validity(router, prefix, *vrfs)
    if all(found.values()):
        return None
    return "{}: valid {}, wanted everywhere".format(prefix, found)


def usable(router, prefix, vrf, wanted):
    "None when vrf has a valid path of prefix, or has none, as wanted says."
    found = validity(router, prefix, vrf)[vrf]
    if bool(found) == wanted:
        return None
    return "{} in {}: valid {}, wanted {}".format(prefix, vrf, found, wanted)


def same(what, wanted):
    "None when what() gives wanted."
    found = what()
    return None if found == wanted else "found {}, wanted {}".format(found, wanted)


def summary(r1, vrf):
    "The neighbors of vrf over all families, by name."
    out = show(r1, "show bgp vrf %s summary json" % vrf)
    return {
        name: peer
        for table in out.values()
        for name, peer in table.get("peers", {}).items()
    }


def sessions_up(r1):
    for vrf, wanted in SESSIONS.items():
        peers = summary(r1, vrf)
        up = {name for name, peer in peers.items() if peer["state"] == "Established"}
        if up != wanted:
            return "sessions of {}: {}, wanted {}".format(vrf, up, wanted)
    return None


def session_starts(r1, neighbor):
    "How often the session of a neighbor in blue came up."
    out = show(r1, "show bgp vrf blue neighbors %s json" % neighbor)
    return out[neighbor]["connectionsEstablished"]


def asked_by(r1, prefix, vrf="blue"):
    "The keys of the entries of blue that a path of prefix in vrf is on."
    out = show(r1, "show bgp vrf blue nexthop detail json")
    return [
        key
        for table in ("ipv4", "ipv6")
        for key, entry in out.get(table, {}).items()
        for path in entry.get("paths", [])
        if (path["vrf"], path["prefix"]) == (vrf, prefix)
    ]


#
# What the cases change
#


def set_leaf(router, vrf, path, value):
    "The leaf at path below BGP in vrf, None to unset it."
    *parents, leaf = path.split("/")
    bgp = vrf_xpath(vrf, BGP)
    if value is None:
        edit_ok(router, "remove", bgp + "/" + path)
    else:
        content = {leaf: value}
        for parent in reversed(parents):
            content = {parent: content}
        edit_ok(router, "merge", bgp, {"frr-bgp:bgp": content})


@contextmanager
def announced(r1, name, prefix, where, vrf="default"):
    "The router name announces prefix. r1 has it in its table where."
    router = get_topogen().gears[name]
    bgp = vrf_xpath(vrf, BGP)
    content = {"address-family": {"ipv4-unicast": {"network": [{"prefix": prefix}]}}}
    edit_ok(router, "merge", bgp, {"frr-bgp:bgp": content})
    try:
        expect(lambda: None if paths(r1, where, prefix) else "no path of " + prefix)
        yield
    finally:
        edit_ok(router, "remove", bgp + UNICAST + "/network[prefix='%s']" % prefix)
        expect(partial(same, partial(paths, r1, where, prefix), []))


#
# A route that is its own next hop
#

CHECK = "network-requires-rib-route"


@contextmanager
def checks(r1, **values):
    "network-requires-rib-route per instance."
    try:
        for vrf, value in values.items():
            set_leaf(r1, vrf, CHECK, value)
        yield
    finally:
        for vrf in values:
            set_leaf(r1, vrf, CHECK, None)


def test_own_next_hop_without_the_check(r1):
    "Without the check in all three instances the route is valid in all tables."
    with checks(r1, blue=False, default=False, red=False):
        with announced(r1, "r2", ITSELF, "blue"):
            expect(partial(all_valid, r1, ITSELF, "blue", "vpn", "red"))


@pytest.mark.parametrize(
    "instance, tables",
    [("blue", ("blue", "red")), ("default", ("vpn",)), ("red", ("red",))],
    ids=["source", "vpn", "importer"],
)
@pytest.mark.parametrize("value", [False, True])
def test_own_next_hop_check_switched(r1, instance, tables, value):
    """An instance with the check refuses a route that is its own next hop,
    received or copied. The check of one instance is switched, the others have
    it off. The import asks by its own instance, whatever the VPN table says
    of the copy there."""
    before = {"blue": False, "default": False, "red": False, instance: not value}
    with checks(r1, **before), announced(r1, "r2", ITSELF, "blue"):
        if value:
            expect(partial(all_valid, r1, ITSELF, "blue", "vpn", "red"))
        else:
            for where in tables:
                expect(partial(usable, r1, ITSELF, where, False))
        set_leaf(r1, instance, CHECK, value)
        for where in tables:
            expect(partial(usable, r1, ITSELF, where, not value), count=15)


@pytest.mark.parametrize("value", [False, True])
def test_own_next_hop_checks_switched_together(r1, value):
    "The checks of all three instances change in one commit."
    vrfs = ("blue", "default", "red")
    with checks(r1, **{vrf: not value for vrf in vrfs}):
        with announced(r1, "r2", ITSELF, "blue"):
            if value:
                expect(partial(all_valid, r1, ITSELF, "blue", "vpn", "red"))
            else:
                expect(partial(usable, r1, ITSELF, "blue", False))
            content = {"frr-bgp:bgp": {CHECK: value}}
            edits_ok(r1, [("merge", vrf_xpath(vrf, BGP), content) for vrf in vrfs])
            for where in ("blue", "vpn", "red"):
                expect(partial(usable, r1, ITSELF, where, not value), count=15)


@pytest.mark.parametrize("value", [False, True])
def test_own_next_hop_check_switched_for_the_vpn(r1, value):
    "The same for a received route of the VPN, by the check of its instance."
    with checks(r1, default=not value):
        with announced(r1, "r4", VPN_ITSELF, "vpn", vrf="cust"):
            expect(partial(usable, r1, VPN_ITSELF, "vpn", value))
            set_leaf(r1, "default", CHECK, value)
            expect(partial(usable, r1, VPN_ITSELF, "vpn", not value), count=15)


#
# The connected check
#

INSTANCE_CHECK = "ebgp-next-hop-connected-check"


@pytest.mark.parametrize("value", [False, True])
def test_connected_check_of_the_instance_switched(r1, value):
    """The next hop of a single-hop neighbor's route has to be on a connected
    subnet while the instance checks that."""
    set_leaf(r1, "blue", INSTANCE_CHECK, not value)
    try:
        with announced(r1, "r3", FAR_PREFIX, "blue"):
            expect(partial(usable, r1, FAR_PREFIX, "red", value))
            starts = session_starts(r1, "10.0.2.3")
            set_leaf(r1, "blue", INSTANCE_CHECK, value)
            for vrf in ("blue", "red"):
                expect(partial(usable, r1, FAR_PREFIX, vrf, not value), count=15)
            assert session_starts(r1, "10.0.2.3") == starts
    finally:
        set_leaf(r1, "blue", INSTANCE_CHECK, None)


def set_neighbor_check(r1, value):
    path = "/neighbor[address='10.0.2.3']"
    bgp = vrf_xpath("blue", BGP)
    if value is None:
        edit_ok(r1, "remove", bgp + path + "/connected-check")
        return
    neighbor = {"address": "10.0.2.3", "connected-check": value}
    edit_ok(r1, "merge", bgp, {"frr-bgp:bgp": {"neighbor": [neighbor]}})


def kept(r1, prefix=FAR_PREFIX):
    "r1 has the route of a neighbor as one whose session is gone."
    have = paths(r1, "blue", prefix)
    return None if have and have[0].get("stale") else "not kept: {}".format(have)


def restarted(r1, starts):
    "The session of r3 came up again and has its End-of-RIB."
    peer = show(r1, "show bgp vrf blue neighbors 10.0.2.3 json")["10.0.2.3"]
    if peer["connectionsEstablished"] <= starts or peer["bgpState"] != "Established":
        return "the session did not start again"
    stale = [path for path in paths(r1, "blue", FAR_PREFIX) if path.get("stale")]
    return "still stale: {}".format(stale) if stale else None


@contextmanager
def neighbor_check_switched(r1, value):
    "connected-check of r3 has the other value until the case sets value."
    try:
        set_neighbor_check(r1, not value)
        expect(partial(sessions_up, r1), count=90)
        with announced(r1, "r3", FAR_PREFIX, "blue"):
            expect(partial(usable, r1, FAR_PREFIX, "red", value))
            starts = session_starts(r1, "10.0.2.3")
            yield
            expect(partial(restarted, r1, starts), count=90)
            for vrf in ("blue", "red"):
                expect(partial(usable, r1, FAR_PREFIX, vrf, not value), count=15)
    finally:
        set_neighbor_check(r1, None)


@pytest.mark.parametrize("value", [False, True])
def test_connected_check_of_the_neighbor_switched(r1, value):
    "The same by the setting of the neighbor, which starts the session again."
    with neighbor_check_switched(r1, value):
        set_neighbor_check(r1, value)


@pytest.mark.parametrize("value", [False, True])
def test_connected_check_switched_while_the_neighbor_restarts(r1, value):
    """The same while bgpd of the neighbor restarts gracefully. The setting
    counts for the route that r1 keeps meanwhile, and for the one it receives
    again as it was."""
    tgen = get_topogen()
    with neighbor_check_switched(r1, value):
        kill_router_daemons(tgen, "r3", ["bgpd"])
        try:
            expect(partial(kept, r1), count=30)
            set_neighbor_check(r1, value)
            for vrf in ("blue", "red"):
                expect(partial(usable, r1, FAR_PREFIX, vrf, not value), count=15)
            if not value:
                assert kept(r1) is None
        finally:
            start_router_daemons(tgen, "r3", ["bgpd"])


@contextmanager
def replaced(name, address, asn, mode):
    """bgpd of the router name ends without a word, and peer.py takes the
    connections to its address meanwhile: gives its process, which the case
    can end."""
    tgen = get_topogen()
    peer = tgen.gears[name].popen(
        ["python3", os.path.join(CWD, "peer.py"), address, str(asn), mode],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        encoding="utf-8",
    )
    try:
        assert peer.stdout.readline() == "waiting\n"
        kill_router_daemons(tgen, name, ["bgpd"])
        assert peer.stdout.readline() == "listening\n"
        yield peer
    finally:
        peer.stdin.close()
        peer.wait(timeout=10)
        start_router_daemons(tgen, name, ["bgpd"])


def in_state(r1, neighbor, state):
    found = summary(r1, "blue")[neighbor]["state"]
    return None if found == state else "{} is {}".format(neighbor, found)


def test_kept_route_refused_before_it_is_sent_again(r1):
    """The session is back and the neighbor has not sent the kept route again.
    The check refuses it now: it goes, and does not come back with the setting.
    Only the neighbor can bring it."""
    set_leaf(r1, "blue", INSTANCE_CHECK, False)
    try:
        with announced(r1, "r3", FAR_PREFIX, "blue"):
            expect(partial(usable, r1, FAR_PREFIX, "red", True))
            starts = session_starts(r1, "10.0.2.3")
            with replaced("r3", "10.0.2.3", 65003, "open"):
                expect(partial(kept, r1), count=30)
                expect(partial(in_state, r1, "10.0.2.3", "Established"), count=30)
                assert kept(r1) is None
                set_leaf(r1, "blue", INSTANCE_CHECK, True)
                gone = partial(same, partial(paths, r1, "blue", FAR_PREFIX), [])
                expect(gone, count=15)
                set_leaf(r1, "blue", INSTANCE_CHECK, False)
                expect(partial(same, partial(paths, r1, "red", FAR_PREFIX), []))
                assert gone() is None
            expect(partial(restarted, r1, starts), count=90)
            expect(partial(usable, r1, FAR_PREFIX, "red", True))
    finally:
        set_leaf(r1, "blue", INSTANCE_CHECK, None)


@pytest.mark.parametrize("value", [False, True])
def test_labels_over_a_connected_neighbor(r1, value):
    """A route of the VPN is usable without a label for its next hop when that
    is a single-hop neighbor on an interface with MPLS. The instance of the
    neighbor says whether it is one, the import is in another."""
    set_leaf(r1, "default", INSTANCE_CHECK, not value)
    try:
        with announced(r1, "r4", VPN_PREFIX, "vpn", vrf="cust"):
            expect(partial(usable, r1, VPN_PREFIX, "pink", not value))
            set_leaf(r1, "default", INSTANCE_CHECK, value)
            expect(partial(usable, r1, VPN_PREFIX, "pink", value), count=15)
    finally:
        set_leaf(r1, "default", INSTANCE_CHECK, None)


#
# The interface of a session's next hops
#

ADDRESS = "2001:db8:5::1/64"


def make_uplink(r1):
    r1.cmd_raises("ip link add link r1-eth3 name uplink type vlan id 10")
    r1.cmd_raises("ip link set uplink master blue")
    r1.cmd_raises("ip link set uplink up")
    r1.cmd_raises("ip -6 addr add %s dev uplink nodad" % ADDRESS)


def route_over(r1, interface):
    "The route is valid in blue and red, and asks for its next hop there."
    found = asked_by(r1, LINK_ROUTE)
    over = [key.split(" interface ")[-1] for key in found]
    valid = validity(r1, LINK_ROUTE, "blue", "red")
    if over == [interface] and all(valid.values()):
        return None
    return "on {}, valid {}, wanted over {}".format(found, valid, interface)


def installed_over(r1, interface):
    "zebra has the route in blue and red, and forwards it over interface alone."
    for vrf in ("blue", "red"):
        routes = show(r1, "show ipv6 route vrf %s %s json" % (vrf, LINK_ROUTE))
        over = {
            hop.get("interfaceName")
            for route in routes.get(LINK_ROUTE, [])
            if route.get("installed")
            for hop in route["nexthops"]
            if hop.get("fib")
        }
        if over != {interface}:
            return "installed in {} over {}, wanted {}".format(vrf, over, interface)
    return None


@contextmanager
def same_session(r1):
    starts = session_starts(r1, "2001:db8:5::5")
    yield
    assert session_starts(r1, "2001:db8:5::5") == starts


def move_address(r1, old, new):
    r1.cmd_raises("ip -6 addr del %s dev %s" % (ADDRESS, old))
    r1.cmd_raises("ip -6 addr add %s dev %s nodad" % (ADDRESS, new))


def test_address_moved_to_another_interface(r1):
    """The subnet of a session moves to another interface. Its routes with a
    link-local next hop follow, and the end of the old one is nothing to
    them."""
    expect(partial(route_over, r1, "uplink"))
    try:
        with same_session(r1):
            move_address(r1, "uplink", "r1-eth4")
            r1.cmd_raises("ip link set uplink down")
            expect(partial(route_over, r1, "r1-eth4"), count=20)
            expect(partial(installed_over, r1, "r1-eth4"), count=20)
    finally:
        r1.cmd_raises("ip link set uplink up")
        move_address(r1, "r1-eth4", "uplink")
        r1.vtysh_cmd("clear bgp vrf blue 2001:db8:5::5")
        expect(partial(route_over, r1, "uplink"), count=90)


def test_neighbor_back_over_another_interface(r1):
    """The neighbor restarts, and the new connection is over another interface.
    The kept route follows it at once, and not only when the session is up. The
    old interface is still there with its address, so nothing else moves it."""
    other = "2001:db8:5::2/96"
    expect(partial(route_over, r1, "uplink"))
    # the longer prefix has the neighbor: the next connection is over it
    r1.cmd_raises("ip -6 addr add %s dev r1-eth4 nodad" % other)
    try:
        assert route_over(r1, "uplink") is None
        with replaced("r5", "2001:db8:5::5", 65005, "silent") as peer:
            expect(partial(in_state, r1, "2001:db8:5::5", "OpenSent"), count=30)
            expect(partial(route_over, r1, "r1-eth4"), count=15)
            expect(partial(installed_over, r1, "r1-eth4"), count=15)
            assert in_state(r1, "2001:db8:5::5", "OpenSent") is None
            assert kept(r1, LINK_ROUTE) is None
            # r1 hears the end of the connection while it has the address
            peer.stdin.close()
            expect(partial(in_state, r1, "2001:db8:5::5", "Active"), count=15)
            r1.cmd_raises("ip -6 addr del %s dev r1-eth4" % other)
        expect(partial(sessions_up, r1), count=90)
        expect(partial(route_over, r1, "uplink"), count=60)
    finally:
        r1.cmd("ip -6 addr del %s dev r1-eth4" % other)


def test_interface_removed_and_made_again(r1):
    """The interface of a session is removed and made again within the hold
    time: its routes are valid again, over the new one."""
    expect(partial(route_over, r1, "uplink"))
    try:
        with same_session(r1):
            r1.cmd_raises("ip link del uplink")
            expect(partial(usable, r1, LINK_ROUTE, "red", False))
            make_uplink(r1)
            expect(partial(route_over, r1, "uplink"), count=20)
            expect(partial(installed_over, r1, "uplink"), count=20)
    finally:
        r1.vtysh_cmd("clear bgp vrf blue 2001:db8:5::5")
        expect(partial(route_over, r1, "uplink"), count=90)


#
# The link-local next hop capability
#


def set_capability(name, value):
    router = get_topogen().gears[name]
    vrf, interface = ("blue", "r1-eth5") if name == "r1" else ("default", "r6-eth0")
    bgp = vrf_xpath(vrf, BGP)
    neighbor = {"interface": interface, "capability": {"link-local-next-hop": value}}
    edit_ok(router, "merge", bgp, {"frr-bgp:bgp": {"interface-neighbor": [neighbor]}})


def tracked(r1, wanted):
    "Whether the route of the unnumbered neighbor is on an entry."
    found = asked_by(r1, UNNUMBERED_ROUTE)
    if bool(found) != wanted:
        return "on {}, wanted an entry: {}".format(found or "none", wanted)
    return all_valid(r1, UNNUMBERED_ROUTE, "blue", "vpn", "red")


def test_link_local_capability_on_a_running_session(r1):
    """With the capability on both sides a link-local address in the global
    field is not tracked, without it it is. r1's own is switched off and on
    again. r6 goes on sending that form: it has the capability of r1 from the
    start of the session."""
    try:
        for name in ("r6", "r1"):
            set_capability(name, True)
        r1.vtysh_cmd("clear bgp vrf blue r1-eth5")
        expect(partial(tracked, r1, False), count=60)
        starts = session_starts(r1, "r1-eth5")
        for value in (False, True):
            set_capability("r1", value)
            expect(partial(tracked, r1, not value), count=20)
        assert session_starts(r1, "r1-eth5") == starts
    finally:
        for name in ("r1", "r6"):
            set_capability(name, False)
        r1.vtysh_cmd("clear bgp vrf blue r1-eth5")
        expect(partial(sessions_up, r1), count=60)
        expect(partial(tracked, r1, True), count=60)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s", *sys.argv[1:]]))
