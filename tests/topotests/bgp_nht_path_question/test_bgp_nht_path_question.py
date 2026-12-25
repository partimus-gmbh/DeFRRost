#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What a path of bgpd asks of next-hop tracking. A received path asks for its
next hop, over the interface it was learned on. A copy of it in the VPN table
or in another instance asks what its source asks, in the instance of its
source. A path that left its table asks for nothing.

    r2 ---- r1-eth0 (blue)      unnumbered, 203.0.113.2/32, 2001:db8:113::2/128
    r3 ---- r1-eth1 (blue)      unnumbered, 203.0.113.3/32, 2001:db8:113::3/128
    r4 ---- r1-eth2 (blue)      10.0.2.0/24, r4 sets the next hop 10.9.9.9
    r4 ---- r1-eth3             10.0.3.0/24, EVPN, the next hop 10.10.10.4
                                10.0.5.0/24, a view, r4 sets the next hop 10.9.9.9
    r5 ---- r1-eth4 (blue)      10.0.4.0/24, iBGP, r5 sets the next hop 10.7.7.7

r1 is under test. Its VRF blue has the received routes, red imports them from
blue. held does the same in the cases that need it, with its selection held
back: a copy there stays after its source went. pink imports from the VPN
table by route target. mirror is a view, in the cases that need it.

The settings, each with its states:
- the import of blue's routes in red: by instance and by route target, there
  without a next hop for the export, with one of the routes' family and with
  one of the other family
- network-requires-rib-route of the source's instance unset, true and false,
  beside true and false of the importing one, also switched under the copy
- the link-local next hop capability of an unnumbered neighbor off and on
- connected-check of a single-hop neighbor unset, true and false
- route-reflector-client of r5 unset and true
- dampening of blue off and on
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
from lib.mgmt_edit import datastore, edit_ok, edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

BGP = "/frr-bgp:bgp"
DEFAULT = vrf_xpath("default", BGP)
BLUE, RED, HELD = (vrf_xpath(vrf, BGP) for vrf in ("blue", "red", "held"))
UNICAST = "/address-family/ipv4-unicast"
LEAKING = UNICAST + "/vpn-leaking"

FAR, OTHER = "10.9.9.9", "10.9.9.8"
# the entry of that address as a next hop that has to be connected
FAR_CONNECTED = FAR + " connected"
FAR_PREFIX = "203.0.113.4/32"
EVPN_NEXT_HOP = "10.10.10.4"
EVPN_PREFIX = "203.0.113.44/32"
NETWORK = "198.51.100.0/24"
COVERING = "198.51.0.0/16"
# r5's next hop, a route to it, and one behind it
OWN = "10.7.7.7"
OWN_PREFIX, BEHIND_PREFIX = OWN + "/32", "203.0.113.5/32"
LABELED = "/address-family/ipv4-labeled-unicast"

VRFS = {"blue": 11, "red": 12, "held": 13, "pink": 14}


def setup_module(mod):
    if not topotest.platform_has_vrf():
        pytest.skip("platform does not support VRF")
    tgen = Topogen(
        {
            "s1": ("r1", "r2"),
            "s2": ("r1", "r3"),
            "s3": ("r1", "r4"),
            "s4": ("r1", "r4"),
            "s5": ("r1", "r5"),
        },
        mod.__name__,
    )
    tgen.start_topology()
    r1 = tgen.gears["r1"]
    for vrf, table in VRFS.items():
        r1.cmd_raises("ip link add %s type vrf table %d" % (vrf, table))
        r1.cmd_raises("ip link set %s up" % vrf)
    for number in (0, 1, 2, 4):
        r1.cmd_raises("ip link set r1-eth%d master blue" % number)
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, name, "frr.conf"), extra_daemons=[("bgpd", "--model")]
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


@pytest.fixture(name="r1")
def fixture_r1():
    """r1 with blue's four sessions up. A failed case does not skip the next
    one: each case sets up what it needs and takes it back."""
    tgen = get_topogen()
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)
    r1 = tgen.gears["r1"]
    expect(partial(sessions_up, r1), count=90)
    return r1


def expect(func, count=60):
    "Poll func until it returns None, fail with its last answer."
    _, result = topotest.run_and_expect(func, None, count=count, wait=1)
    assert result is None, result


def sessions_up(r1):
    peers = show(r1, "show bgp vrf blue ipv4 unicast summary json")["peers"]
    states = {name: peer["state"] for name, peer in peers.items()}
    names = ("r1-eth0", "r1-eth1", "10.0.2.4", "10.0.4.5")
    wanted = dict.fromkeys(names, "Established")
    return None if states == wanted else "sessions of blue: {}".format(states)


#
# What r1 shows
#


def show(router, command):
    return json.loads(router.vtysh_cmd(command))


def entries(r1, vrf="blue"):
    "The next-hop entries of the instance of vrf, both families, by their key."
    out = show(r1, "show bgp vrf %s nexthop detail json" % vrf)
    return {**out.get("ipv4", {}), **out.get("ipv6", {})}


def holders(r1, key, vrf="blue"):
    """The paths on the entry key, each as its VRF, its table and its prefix,
    None without the entry."""
    entry = entries(r1, vrf).get(key)
    if entry is None:
        return None
    return sorted((p["vrf"], p["safi"], p["prefix"]) for p in entry["paths"])


def family(prefix):
    return "ipv6" if ":" in prefix else "ipv4"


def paths(r1, vrf, prefix):
    "The paths of prefix in the unicast table of vrf."
    out = show(r1, "show bgp vrf %s %s unicast %s json" % (vrf, family(prefix), prefix))
    return out.get("paths", [])


def vpn_paths(r1, prefix):
    "The paths of prefix in the VPN table, whatever their RD."
    out = show(r1, "show bgp %s vpn json" % family(prefix))
    rds = out.get("routes", {}).get("routeDistinguishers", {})
    return [path for routes in rds.values() for path in routes.get(prefix, [])]


def validity(r1, prefix, *vrfs):
    "Whether the one path of prefix is valid, per VRF, None without a path."
    found = {}
    for vrf in vrfs:
        have = vpn_paths(r1, prefix) if vrf == "vpn" else paths(r1, vrf, prefix)
        found[vrf] = bool(have[0].get("valid")) if have else None
    return found


def all_valid(r1, prefix, *vrfs):
    found = validity(r1, prefix, *vrfs)
    if all(found.values()):
        return None
    return "{}: valid {}, wanted everywhere".format(prefix, found)


def usable(r1, prefix, vrf, wanted):
    "None when vrf has a valid path of prefix, or has none, as wanted says."
    if bool(validity(r1, prefix, vrf)[vrf]) == wanted:
        return None
    return "{} in {}: {}, wanted valid: {}".format(
        prefix, vrf, paths(r1, vrf, prefix), wanted
    )


def same(what, wanted):
    "None when what() gives wanted."
    found = what()
    return None if found == wanted else "found {}, wanted {}".format(found, wanted)


#
# What the cases change
#


def announce(router, prefix, present=True, bgp=DEFAULT, family_at=UNICAST):
    network = bgp + family_at + "/network[prefix='%s']" % prefix
    if present:
        name = family_at.rsplit("/", maxsplit=1)[1]
        content = {"address-family": {name: {"network": [{"prefix": prefix}]}}}
        edit_ok(router, "merge", bgp, {"frr-bgp:bgp": content})
    else:
        edit_ok(router, "remove", network)


@contextmanager
def far_route(r1):
    "blue has r4's route, its next hop reached by a route of the kernel."
    r4 = get_topogen().gears["r4"]
    r1.cmd_raises("ip route replace %s/32 via 10.0.2.4 vrf blue" % FAR)
    announce(r4, FAR_PREFIX)
    try:
        expect(partial(all_valid, r1, FAR_PREFIX, "blue", "vpn", "red"))
        yield r4
    finally:
        announce(r4, FAR_PREFIX, False)
        r1.run("ip route del %s/32 vrf blue" % FAR)
        expect(partial(same, partial(paths, r1, "blue", FAR_PREFIX), []))


@contextmanager
def behind_route(r1, prefix=BEHIND_PREFIX, vrfs=("blue", "vpn", "red")):
    """blue has r5's route of prefix, valid in vrfs. In a case about another
    route: bgpd has the answer to a question it asked after the ones before."""
    r5 = get_topogen().gears["r5"]
    r1.cmd_raises("ip route replace %s/32 via 10.0.4.5 vrf blue" % OWN)
    announce(r5, prefix)
    try:
        expect(partial(all_valid, r1, prefix, *vrfs))
        yield
    finally:
        announce(r5, prefix, False)
        r1.run("ip route del %s/32 vrf blue" % OWN)
        expect(partial(same, partial(paths, r1, "blue", prefix), []))


def set_neighbor(r1, address, content):
    "Merge content into blue's neighbor address."
    neighbor = {"address": address, **content}
    edit_ok(r1, "merge", BLUE, {"frr-bgp:bgp": {"neighbor": [neighbor]}})


def set_reflector_client(r1, value):
    "route-reflector-client of r5 in blue, None to unset it."
    leaf = "route-reflector-client"
    if value is None:
        path = "/neighbor[address='10.0.4.5']" + UNICAST + "/" + leaf
        edit_ok(r1, "remove", BLUE + path)
    else:
        content = {"address-family": {"ipv4-unicast": {leaf: value}}}
        set_neighbor(r1, "10.0.4.5", content)
    expect(partial(sessions_up, r1), count=90)


@contextmanager
def single_hop(r1, check):
    """r4 is a single-hop neighbor of blue with check as its connected-check,
    None to leave it unset."""
    neighbor = BLUE + "/neighbor[address='10.0.2.4']"
    edit_ok(r1, "delete", neighbor + "/ebgp-multihop")
    if check is not None:
        set_neighbor(r1, "10.0.2.4", {"connected-check": check})
    try:
        expect(partial(sessions_up, r1), count=90)
        yield
    finally:
        edit_ok(r1, "remove", neighbor + "/connected-check")
        set_neighbor(r1, "10.0.2.4", {"ebgp-multihop": 2})
        expect(partial(sessions_up, r1), count=90)


def set_check(r1, bgp, value):
    "network-requires-rib-route of the instance bgp, None to unset it."
    if value is None:
        edit_ok(r1, "remove", bgp + "/network-requires-rib-route")
    else:
        content = {"network-requires-rib-route": value}
        edit_ok(r1, "merge", bgp, {"frr-bgp:bgp": content})


def importing(name):
    return {
        "autonomous-system": 65001,
        "router-id": "10.0.0.14",
        "ebgp-requires-policy": False,
        "address-family": {
            name: {"vpn-leaking": {"import-from-instance": [{"instance": "blue"}]}}
        },
    }


@contextmanager
def held_instance(r1):
    "held imports from blue and selects nothing."
    edit_ok(r1, "merge", HELD, {"frr-bgp:bgp": importing("ipv4-unicast")})
    r1.vtysh_cmd("bgp vrf held test metaq disable")
    try:
        yield
    finally:
        r1.vtysh_cmd("no bgp vrf held test metaq disable")
        edit_ok(r1, "remove", HELD)


#
# Copies of a route over an unnumbered link
#


def link_local(name):
    "The link-local address of the interface of a neighbor of r1."
    router = get_topogen().gears[name]
    links = json.loads(router.cmd_raises("ip -j -6 addr show dev %s-eth0" % name))
    for address in links[0]["addr_info"]:
        if address["scope"] == "link":
            return address["local"]
    raise AssertionError("no link-local address on " + name)


NEIGHBORS = {"r2": "r1-eth0", "r3": "r1-eth1"}


@pytest.mark.parametrize("prefix", ["203.0.113.%d/32", "2001:db8:113::%d/128"])
def test_copies_of_unnumbered_on_the_source_entry(r1, prefix):
    """The copies of a route over an unnumbered link are on the entry of their
    source, which names the interface. No entry asks for the link-local
    address without one."""
    for name, interface in NEIGHBORS.items():
        route = prefix % int(name[1:])
        expect(partial(all_valid, r1, route, "blue", "vpn", "red"))
        address = link_local(name)
        found = entries(r1)
        assert address not in found, "asked without an interface: {}".format(
            found[address]
        )
        wanted = {("blue", "unicast"), ("default", "vpn"), ("red", "unicast")}
        key = "%s interface %s" % (address, interface)
        on_it = holders(r1, key) or []
        assert {(vrf, safi) for vrf, safi, p in on_it if p == route} == wanted


@pytest.mark.parametrize("gone, stays", [("r2", "r3"), ("r3", "r2")])
def test_copies_of_unnumbered_when_the_other_link_goes(r1, gone, stays):
    """Another unnumbered link of the VRF goes: the copies of a route over the
    one that stays are valid as before."""
    lost, kept = ("203.0.113.%s/32" % name[1:] for name in (gone, stays))
    expect(partial(all_valid, r1, lost, "blue", "vpn", "red"))
    expect(partial(all_valid, r1, kept, "blue", "vpn", "red"))
    r1.cmd_raises("ip link set %s down" % NEIGHBORS[gone])
    try:
        expect(partial(same, partial(paths, r1, "blue", lost), []))
        # zebra answers in the order it is asked: here is the answer to a
        # question bgpd asks after the link went
        with far_route(r1):
            assert all_valid(r1, kept, "blue", "vpn", "red") is None
    finally:
        r1.cmd_raises("ip link set %s up" % NEIGHBORS[gone])


def set_link_local_capability(r1, value):
    r2 = get_topogen().gears["r2"]
    for router, bgp, interface in ((r1, BLUE, "r1-eth0"), (r2, DEFAULT, "r2-eth0")):
        neighbor = bgp + "/interface-neighbor[interface='%s']" % interface
        if value is None:
            edit_ok(router, "remove", neighbor + "/capability/link-local-next-hop")
            continue
        content = {
            "interface": interface,
            "capability": {"link-local-next-hop": value},
        }
        edit_ok(
            router, "merge", bgp, {"frr-bgp:bgp": {"interface-neighbor": [content]}}
        )


def test_untracked_link_local_next_hop(r1):
    """With the link-local next hop capability a route's next hop is not
    tracked: it and its copies are valid without an entry."""
    route = "2001:db8:113::2/128"

    def on_an_entry():
        return sorted(
            (key, p["vrf"])
            for key, entry in entries(r1).items()
            for p in entry["paths"]
            if p["prefix"] == route
        )

    set_link_local_capability(r1, True)
    try:
        r1.vtysh_cmd("clear bgp vrf blue r1-eth0")
        expect(partial(same, on_an_entry, []), count=30)
        expect(partial(all_valid, r1, route, "blue", "vpn", "red"))
        assert on_an_entry() == []
    finally:
        set_link_local_capability(r1, None)
        r1.vtysh_cmd("clear bgp vrf blue r1-eth0")
    expect(lambda: None if on_an_entry() else "no path is on an entry")
    expect(partial(all_valid, r1, route, "blue", "vpn", "red"))


#
# A copy whose source's VRF is down
#


def gateway(r1, key):
    entry = entries(r1).get(key, {})
    return [hop.get("ip") for hop in entry.get("nexthops", [])]


def test_answer_while_the_vrf_of_the_source_is_down(r1):
    """The device of the source's VRF goes down: its copy is refused. An
    answer about the next hop meanwhile does not make it valid. The device
    comes back and so do the copy and the import."""
    with far_route(r1):
        r1.cmd_raises("ip link set blue down")
        try:
            expect(partial(usable, r1, FAR_PREFIX, "red", False))
            assert not validity(r1, FAR_PREFIX, "vpn")["vpn"]
            r1.cmd_raises("ip route replace %s/32 via 10.0.2.5 vrf blue" % FAR)
            expect(partial(same, partial(gateway, r1, FAR), ["10.0.2.5"]))
            found = validity(r1, FAR_PREFIX, "vpn", "red")
            assert not found["vpn"] and not found["red"], found
        finally:
            r1.cmd_raises("ip link set blue up")
        expect(partial(all_valid, r1, FAR_PREFIX, "blue", "vpn", "red"))


def test_refused_copy_leaves_its_entry(r1):
    """While the device of the source's VRF is down the source keeps its entry,
    and its refused copies are on none: it does not depend on when a copy was
    made. The device comes back and so do the copies, on the source's entry."""
    copies = [("blue", "unicast", FAR_PREFIX), ("red", "unicast", FAR_PREFIX)]
    with far_route(r1):
        together = holders(r1, FAR)
        assert all(copy in together for copy in copies), together
        r1.cmd_raises("ip link set blue down")
        try:
            expect(partial(usable, r1, FAR_PREFIX, "red", False))
            expect(partial(same, partial(holders, r1, FAR), copies[:1]))
        finally:
            r1.cmd_raises("ip link set blue up")
        expect(partial(all_valid, r1, FAR_PREFIX, "blue", "vpn", "red"))
        expect(partial(same, partial(holders, r1, FAR), together))


def import_map(r1, name):
    """The import route-map of r4 in blue, None to unset it. r1 keeps the
    routes as received, r4 is not asked for them again."""
    leaf = "import-route-map"
    if name is None:
        path = "/neighbor[address='10.0.2.4']" + UNICAST + "/" + leaf
        edit_ok(r1, "remove", BLUE + path)
        return
    neighbor = {
        "address": "10.0.2.4",
        "address-family": {"ipv4-unicast": {leaf: name}},
    }
    edit_ok(r1, "merge", BLUE, {"frr-bgp:bgp": {"neighbor": [neighbor]}})


def source_on(r1, key):
    on_it = holders(r1, key) or []
    return None if ("blue", "unicast", FAR_PREFIX) in on_it else (key, on_it)


def test_answer_after_the_source_changed_its_next_hop(r1):
    """As above, and before the answer the source has another next hop for a
    while: the answer reaches the source before the refused copies."""
    r1.cmd_raises("ip route replace %s/32 via 10.0.2.4 vrf blue" % OTHER)
    try:
        with far_route(r1):
            r1.cmd_raises("ip link set blue down")
            try:
                expect(partial(usable, r1, FAR_PREFIX, "red", False))
                try:
                    import_map(r1, "other")
                    expect(partial(source_on, r1, OTHER))
                finally:
                    import_map(r1, None)
                expect(partial(source_on, r1, FAR))
                r1.cmd_raises("ip route replace %s/32 via 10.0.2.5 vrf blue" % FAR)
                expect(partial(same, partial(gateway, r1, FAR), ["10.0.2.5"]))
                found = validity(r1, FAR_PREFIX, "vpn", "red")
                assert not found["vpn"] and not found["red"], found
            finally:
                r1.cmd_raises("ip link set blue up")
            expect(partial(all_valid, r1, FAR_PREFIX, "blue", "vpn", "red"))
    finally:
        r1.run("ip route del %s/32 vrf blue" % OTHER)


#
# A source that left its table
#


COPY_IN_HELD = ("held", "unicast", FAR_PREFIX)


def registered(r1, address, vrf="blue"):
    "Whether zebra has a registration of address in vrf by bgpd."
    nht = show(r1, "show ip nht vrf %s json" % vrf)
    return address in nht.get(vrf, {}).get("ipv4", {})


def test_withdrawn_source_leaves_its_entry(r1):
    """A route is withdrawn while a copy of it waits for its removal: the
    route, and the copy in the VPN table between them, are on no entry any
    more. With the last copy the entry and its registration go."""
    with far_route(r1) as r4, held_instance(r1):
        expect(lambda: None if COPY_IN_HELD in holders(r1, FAR) else holders(r1, FAR))
        assert registered(r1, FAR)
        announce(r4, FAR_PREFIX, False)
        for vrf in ("blue", "red"):
            expect(partial(same, partial(paths, r1, vrf, FAR_PREFIX), []))
        expect(partial(same, partial(vpn_paths, r1, FAR_PREFIX), []))
        expect(partial(same, partial(holders, r1, FAR), [COPY_IN_HELD]), count=5)
        r1.vtysh_cmd("no bgp vrf held test metaq disable")
        expect(partial(same, partial(holders, r1, FAR), None))
        expect(partial(same, partial(registered, r1, FAR), False))


def test_instance_goes_before_the_copies(r1):
    """The source's instance is deleted while a copy waits for its removal:
    no registration stays in its VRF, also when the copy goes later."""
    blue = datastore(r1, "running", BLUE)
    assert blue, "blue is not configured"
    imports = "/address-family/%s/vpn-leaking/import-from-instance[instance='blue']"
    with far_route(r1), held_instance(r1):
        expect(lambda: None if COPY_IN_HELD in holders(r1, FAR) else holders(r1, FAR))
        edits_ok(
            r1,
            [
                ("delete", RED + imports % "ipv4-unicast", None),
                ("delete", RED + imports % "ipv6-unicast", None),
                ("delete", HELD + imports % "ipv4-unicast", None),
                ("delete", BLUE, None),
            ],
        )
        try:
            expect(partial(same, partial(registered, r1, FAR), False))
        finally:
            edits_ok(
                r1,
                [
                    ("merge", BLUE, blue),
                    ("merge", RED, {"frr-bgp:bgp": importing("ipv4-unicast")}),
                    ("merge", RED, {"frr-bgp:bgp": importing("ipv6-unicast")}),
                ],
            )
        expect(partial(sessions_up, r1), count=90)
        expect(partial(all_valid, r1, FAR_PREFIX, "blue", "vpn", "red"))


def set_dampening(r1, on):
    """blue suppresses a route that comes back within 50 seconds of its first
    withdrawal, and uses it again some 60 seconds after that."""
    if not on:
        edit_ok(r1, "remove", BLUE + UNICAST + "/dampening")
        return
    dampening = {
        "enabled": True,
        "half-life": 1,
        "reuse-threshold": 500,
        "suppress-threshold": 550,
        "max-suppress-time": 4,
    }
    content = {"address-family": {"ipv4-unicast": {"dampening": dampening}}}
    edit_ok(r1, "merge", BLUE, {"frr-bgp:bgp": content})


def dampened(r1, prefix):
    "What dampening says of the one path of prefix in blue."
    table = show(r1, "show bgp vrf blue ipv4 unicast json")["routes"]
    states = ("history", "damped")
    return [s for path in table.get(prefix, []) for s in states if path.get(s)]


def test_dampened_route_keeps_its_entry(r1):
    """A route that dampening keeps as history is in its table and on its
    entry, and so is a suppressed one, both without copies. Used again it has
    its copies, on the same entry."""
    source = [("blue", "unicast", FAR_PREFIX)]
    with far_route(r1) as r4:
        together = holders(r1, FAR)
        set_dampening(r1, True)
        try:
            announce(r4, FAR_PREFIX, False)
            for state in (["history", "damped"], ["damped"]):
                expect(partial(same, partial(dampened, r1, FAR_PREFIX), state))
                expect(partial(same, partial(paths, r1, "red", FAR_PREFIX), []))
                expect(partial(same, partial(vpn_paths, r1, FAR_PREFIX), []))
                assert holders(r1, FAR) == source
                assert registered(r1, FAR)
                if "history" in state:
                    announce(r4, FAR_PREFIX)
            expect(partial(same, partial(dampened, r1, FAR_PREFIX), []), count=120)
            expect(partial(all_valid, r1, FAR_PREFIX, "blue", "vpn", "red"))
            assert holders(r1, FAR) == together
        finally:
            set_dampening(r1, False)
    expect(partial(same, partial(holders, r1, FAR), None))
    expect(partial(same, partial(registered, r1, FAR), False))


def test_network_replaced_in_one_change(r1):
    "A network removed and given again in one change is on its entry, once."
    path = BLUE + UNICAST + "/network[prefix='%s']" % NETWORK
    content = {"address-family": {"ipv4-unicast": {"network": [{"prefix": NETWORK}]}}}
    r1.cmd_raises("ip route add %s dev r1-eth2 vrf blue" % NETWORK)
    announce(r1, NETWORK, bgp=BLUE)
    try:
        expect(partial(all_valid, r1, NETWORK, "blue", "red"))
        edits_ok(
            r1, [("delete", path, None), ("merge", BLUE, {"frr-bgp:bgp": content})]
        )
        expect(partial(all_valid, r1, NETWORK, "blue", "red"))
        table = show(r1, "show bgp vrf blue import-check-table detail json")["ipv4"]
        assert [p["vrf"] for p in table[NETWORK]["paths"]] == ["blue"]
        assert len(paths(r1, "blue", NETWORK)) == 1
    finally:
        announce(r1, NETWORK, False, bgp=BLUE)
        r1.run("ip route del %s vrf blue" % NETWORK)
    expect(partial(same, partial(paths, r1, "red", NETWORK), []))


#
# A network, asked for with the import check of its own instance
#


@pytest.mark.parametrize("importer", [True, False])
@pytest.mark.parametrize("source", [None, True, False])
def test_network_check_of_the_source(r1, source, importer):
    """A network and its copy follow the check of the network's instance. With
    it the route must be there exactly, a covering one does not count."""
    checked = source is not False
    set_check(r1, BLUE, source)
    set_check(r1, RED, importer)
    r1.cmd_raises("ip route add %s dev r1-eth2 vrf blue" % COVERING)
    announce(r1, NETWORK, bgp=BLUE)
    try:
        with far_route(r1):
            for vrf in ("blue", "red"):
                expect(partial(usable, r1, NETWORK, vrf, not checked), count=10)
        r1.cmd_raises("ip route add %s dev r1-eth2 vrf blue" % NETWORK)
        expect(partial(all_valid, r1, NETWORK, "blue", "red"))
        r1.cmd_raises("ip route del %s vrf blue" % NETWORK)
        if checked:
            expect(partial(usable, r1, NETWORK, "red", False))
        # both switched under the copy, the importer's says nothing
        set_check(r1, RED, not importer)
        set_check(r1, BLUE, not checked)
        for vrf in ("blue", "red"):
            expect(partial(usable, r1, NETWORK, vrf, checked))
    finally:
        announce(r1, NETWORK, False, bgp=BLUE)
        r1.run("ip route del %s vrf blue" % NETWORK)
        r1.run("ip route del %s vrf blue" % COVERING)
        set_check(r1, BLUE, None)
        set_check(r1, RED, None)
    expect(partial(same, partial(paths, r1, "red", NETWORK), []))


def networks(r1):
    "Who is on the import check entry of NETWORK in the default instance."
    table = show(r1, "show bgp vrf default import-check-table detail json")
    on_it = table.get("ipv4", {}).get(NETWORK, {}).get("paths", [])
    return sorted((p["vrf"], p["safi"]) for p in on_it)


@pytest.mark.parametrize("checked", [True, False])
@pytest.mark.parametrize(
    "first, second",
    [(UNICAST, LABELED), (LABELED, UNICAST)],
    ids=["unicast-first", "labeled-first"],
)
def test_network_in_two_tables(r1, first, second, checked):
    """A network of the unicast and of the labeled unicast table, in both
    orders, imported by an instance with the other setting: both networks are
    on one entry or on none, as the check of their instance says, and so is
    the import valid or not. Only the default instance has labeled unicast,
    and its show commands read the unicast table: of the labeled network only
    its place on the entry is seen."""

    def follow(valid):
        for vrf in ("default", "red"):
            expect(partial(usable, r1, NETWORK, vrf, valid))

    both = [("default", "labeled-unicast"), ("default", "unicast")]
    take = {"import-from-instance": [{"instance": "default"}]}
    taken = RED + LEAKING + "/import-from-instance[instance='default']"
    leaking = {"address-family": {"ipv4-unicast": {"vpn-leaking": take}}}
    set_check(r1, DEFAULT, checked)
    set_check(r1, RED, not checked)
    r1.cmd_raises("ip route add %s dev r1-eth3" % COVERING)
    try:
        edit_ok(r1, "merge", RED, {"frr-bgp:bgp": leaking})
        announce(r1, NETWORK, family_at=first)
        announce(r1, NETWORK, family_at=second)
        with behind_route(r1):
            follow(not checked)
            assert networks(r1) == (both if checked else [])
        r1.cmd_raises("ip route add %s dev r1-eth3" % NETWORK)
        follow(True)
        r1.cmd_raises("ip route del %s" % NETWORK)
        follow(not checked)
        # both switched under them, the importer's says nothing
        set_check(r1, RED, checked)
        set_check(r1, DEFAULT, not checked)
        follow(checked)
        assert networks(r1) == ([] if checked else both)
    finally:
        for where in (UNICAST, LABELED):
            announce(r1, NETWORK, False, family_at=where)
        edit_ok(r1, "remove", taken)
        r1.run("ip route del %s" % NETWORK)
        r1.run("ip route del %s" % COVERING)
        set_check(r1, DEFAULT, None)
        set_check(r1, RED, None)
    expect(partial(same, partial(paths, r1, "red", NETWORK), []))


#
# What a neighbor's settings say of its routes and of their copies
#


def nht_connected(r1, address):
    "Whether bgpd asked zebra for a connected next hop, one answer per question."
    nht = show(r1, "show ip nht vrf blue json")["blue"]["ipv4"][address]
    return [
        client["nhtConnected"]
        for resolution in nht["resolutions"]
        for client in resolution["clientList"]
        if client["protocol"] == "bgp"
    ]


@pytest.mark.parametrize(
    "check, connected, valid",
    [
        (None, True, True),
        (True, True, True),
        (None, False, False),
        (True, False, False),
        (False, False, True),
    ],
)
def test_connected_check(r1, check, connected, valid):
    """The next hop of a single-hop neighbor's route has to be on a connected
    subnet, unless the check of the neighbor is off. The copies ask as the
    route does, on its entry."""
    r4 = get_topogen().gears["r4"]
    entry = FAR if check is False else FAR_CONNECTED
    copies = [("default", "vpn", FAR_PREFIX), ("red", "unicast", FAR_PREFIX)]
    with single_hop(r1, check):
        if connected:
            r1.cmd_raises("ip addr add 10.9.9.1/24 dev r1-eth2")
        else:
            r1.cmd_raises("ip route add %s/32 via 10.0.2.4 vrf blue" % FAR)
        announce(r4, FAR_PREFIX)
        try:
            expect(partial(source_on, r1, entry))
            with behind_route(r1):
                found = validity(r1, FAR_PREFIX, "blue", "vpn", "red")
                assert [bool(v) for v in found.values()] == [valid] * 3, found
            assert nht_connected(r1, FAR) == [check is not False]
            if valid:
                source = [("blue", "unicast", FAR_PREFIX)]
                assert holders(r1, entry) == source + copies
        finally:
            announce(r4, FAR_PREFIX, False)
            r1.run("ip addr del 10.9.9.1/24 dev r1-eth2")
            r1.run("ip route del %s/32 vrf blue" % FAR)
            expect(partial(same, partial(paths, r1, "blue", FAR_PREFIX), []))


@pytest.mark.parametrize("checked", [True, False])
@pytest.mark.parametrize("client", [None, True])
def test_route_that_is_its_own_next_hop(r1, client, checked):
    """With the import check a route that is its own next hop is not valid and
    on no entry, but for a route of a reflector client. Its copies follow the
    check of their own instances, whoever sent the route."""
    route = [("blue", "unicast", OWN_PREFIX)]
    copies = [("default", "vpn", OWN_PREFIX), ("red", "unicast", OWN_PREFIX)]
    r5 = get_topogen().gears["r5"]
    source_valid = bool(client) or not checked
    instances = (DEFAULT, BLUE, RED)
    try:
        for bgp in instances:
            set_check(r1, bgp, checked)
        set_reflector_client(r1, client)
        with behind_route(r1):
            announce(r5, OWN_PREFIX)
            expect(partial(usable, r1, OWN_PREFIX, "blue", source_valid))
            if not checked:
                expect(partial(all_valid, r1, OWN_PREFIX, "vpn", "red"))
            with far_route(r1):
                found = validity(r1, OWN_PREFIX, "blue", "vpn", "red")
                wanted = [source_valid, not checked, not checked]
                assert [bool(v) for v in found.values()] == wanted, found
                on_it = [h for h in holders(r1, OWN) if h[2] == OWN_PREFIX]
                wanted = (route if source_valid else []) + ([] if checked else copies)
                assert on_it == sorted(wanted)
    finally:
        announce(r5, OWN_PREFIX, False)
        set_reflector_client(r1, None)
        for bgp in instances:
            set_check(r1, bgp, None)
        expect(partial(same, partial(paths, r1, "blue", OWN_PREFIX), []))


#
# A view
#


def view_paths(r1, prefix):
    out = show(r1, "show bgp view mirror ipv4 unicast %s json" % prefix)
    return out.get("paths", [])


def test_view_asks_and_does_not_wait(r1):
    """A route and a network of a view are valid whether zebra has a route to
    them or not: here it has none. Nothing of the view is registered."""
    view = {
        "name": "mirror",
        "autonomous-system": 65001,
        "router-id": "10.0.0.15",
        "ebgp-requires-policy": False,
        "network-requires-rib-route": True,
        "neighbor": [
            {
                "address": "10.0.5.4",
                "remote-as": 65004,
                "timers": {"connect-retry": 1},
            }
        ],
        "address-family": {"ipv4-unicast": {"network": [{"prefix": NETWORK}]}},
    }
    r4 = get_topogen().gears["r4"]

    def valid(prefix):
        return [bool(path.get("valid")) for path in view_paths(r1, prefix)]

    edit_ok(r1, "merge", BGP, {"frr-bgp:bgp": {"view": [view]}})
    try:
        announce(r4, FAR_PREFIX)
        expect(partial(same, partial(valid, FAR_PREFIX), [True]), count=90)
        assert valid(NETWORK) == [True]
        with behind_route(r1):
            assert valid(FAR_PREFIX) == valid(NETWORK) == [True]
        asked = show(r1, "show ip nht json").get("default", {}).get("ipv4", {})
        assert FAR not in asked
    finally:
        announce(r4, FAR_PREFIX, False)
        edit_ok(r1, "delete", BGP + "/view[name='mirror']")


#
# Copies that go through the VPN by route target
#

TARGET = {"as2": [{"global-admin": 65000, "local-admin": 77}]}


@contextmanager
def by_route_target(r1, next_hop):
    "red imports blue's IPv4 routes by route target, next_hop is the export's."
    export = {
        "export-to-vpn": True,
        "export-label": 1011,
        "export-route-target": TARGET,
    }
    if next_hop:
        export["export-next-hop"] = next_hop
    take = {"import-from-vpn": True, "import-route-target": TARGET}

    def leaking(content):
        return {
            "frr-bgp:bgp": {
                "address-family": {"ipv4-unicast": {"vpn-leaking": content}}
            }
        }

    by_instance = LEAKING + "/import-from-instance[instance='blue']"
    edits_ok(
        r1,
        [
            ("delete", RED + by_instance, None),
            ("merge", BLUE, leaking(export)),
            ("merge", RED, leaking(take)),
        ],
    )
    try:
        yield
    finally:
        edits = [("delete", BLUE + LEAKING + "/" + leaf, None) for leaf in export]
        edits += [("delete", RED + LEAKING + "/" + leaf, None) for leaf in take]
        back = {"import-from-instance": [{"instance": "blue"}]}
        edits_ok(r1, edits + [("merge", RED, leaking(back))])
        expect(partial(all_valid, r1, "203.0.113.2/32", "blue", "vpn", "red"))


@pytest.mark.parametrize(
    "next_hop, valid", [(None, True), ("10.0.3.1", True), ("2001:db8::1", False)]
)
def test_export_next_hop(r1, next_hop, valid):
    """A copy asks for the next hop of its source and not for the one the
    export gave it. A copy whose next hop is of the other family is not
    valid."""
    with far_route(r1), by_route_target(r1, next_hop):
        expect(partial(same, lambda: len(vpn_paths(r1, FAR_PREFIX)), 1))
        expect(partial(usable, r1, FAR_PREFIX, "red", valid))
        wanted = [("blue", "unicast", FAR_PREFIX)]
        if valid:
            wanted += [("default", "vpn", FAR_PREFIX), ("red", "unicast", FAR_PREFIX)]
        expect(partial(same, partial(holders, r1, FAR), wanted), count=10)


@contextmanager
def single_hop_route(r1):
    "blue has r4's route, r4 is a single-hop neighbor and its next hop connected."
    r4 = get_topogen().gears["r4"]
    with single_hop(r1, None):
        r1.cmd_raises("ip addr add 10.9.9.1/24 dev r1-eth2")
        announce(r4, FAR_PREFIX)
        try:
            expect(partial(all_valid, r1, FAR_PREFIX, "blue", "vpn", "red"))
            yield
        finally:
            announce(r4, FAR_PREFIX, False)
            r1.run("ip addr del 10.9.9.1/24 dev r1-eth2")
            expect(partial(same, partial(paths, r1, "blue", FAR_PREFIX), []))


@contextmanager
def client_route(r1):
    "blue has r5's route, r5 is a reflector client."
    set_reflector_client(r1, True)
    try:
        with behind_route(r1):
            yield
    finally:
        set_reflector_client(r1, None)


@pytest.mark.parametrize(
    "next_hop, valid", [(None, True), ("10.0.3.1", True), ("2001:db8::1", False)]
)
@pytest.mark.parametrize(
    "route, prefix, address",
    [
        (single_hop_route, FAR_PREFIX, FAR_CONNECTED),
        (client_route, BEHIND_PREFIX, OWN),
    ],
    ids=["single-hop", "client"],
)
def test_export_next_hop_of_other_neighbors(
    r1, route, prefix, address, next_hop, valid
):
    "As above for a route of a single-hop neighbor and one of a reflector client."
    with route(r1), by_route_target(r1, next_hop):
        expect(partial(same, lambda: len(vpn_paths(r1, prefix)), 1))
        expect(partial(usable, r1, prefix, "red", valid))
        wanted = [("blue", "unicast", prefix)]
        if valid:
            wanted += [("default", "vpn", prefix), ("red", "unicast", prefix)]
        expect(partial(same, partial(holders, r1, address), wanted))


def test_copy_of_evpn_route_for_the_vpn(r1):
    """An EVPN prefix route without a tunnel is a route of the VPN table. Its
    copy in pink asks for the route's next hop, which a single-hop neighbor
    announced and which is not on a connected subnet."""
    r4 = get_topogen().gears["r4"]
    network = {
        "administrator": 65004,
        "assigned-number": 7,
        "ethernet-tag": 0,
        "prefix": EVPN_PREFIX,
        "label": 100,
    }
    path = (
        "/address-family/l2vpn-evpn/network/rd-as2[administrator='65004']"
        "[assigned-number='7'][ethernet-tag='0'][prefix='%s']" % EVPN_PREFIX
    )
    r1.cmd_raises("modprobe mpls_iptunnel; sysctl -w net.mpls.platform_labels=1000")
    r1.cmd_raises("ip route add %s/32 encap mpls 200 via 10.0.3.4" % EVPN_NEXT_HOP)
    content = {"address-family": {"l2vpn-evpn": {"network": {"rd-as2": [network]}}}}
    edit_ok(r4, "merge", DEFAULT, {"frr-bgp:bgp": content})
    try:
        expect(partial(all_valid, r1, EVPN_PREFIX, "vpn", "pink"))
        assert ("pink", "unicast", EVPN_PREFIX) in holders(r1, EVPN_NEXT_HOP, "default")
        nht = show(r1, "show ip nht json")["default"]["ipv4"][EVPN_NEXT_HOP]
        asked = [
            client["nhtConnected"]
            for resolution in nht["resolutions"]
            for client in resolution["clientList"]
            if client["protocol"] == "bgp"
        ]
        assert asked == [False]
    finally:
        edit_ok(r4, "delete", DEFAULT + path)
        r1.run("ip route del %s/32" % EVPN_NEXT_HOP)
    expect(partial(same, partial(paths, r1, "pink", EVPN_PREFIX), []))
    expect(partial(same, partial(holders, r1, EVPN_NEXT_HOP, "default"), None))


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
