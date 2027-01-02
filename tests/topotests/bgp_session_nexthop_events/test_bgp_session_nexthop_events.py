#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# r1 announces 10.100.0.1/32 and 2001:db8:100::1/128 to five peers. Every
# case changes the addresses or the state of r1's interfaces while the
# sessions run and checks what r1 derives for the session (its next hops,
# whether the peer is on a shared network) and what follows from that: the
# next hops r1 sends, the hop count of BFD, the announcements.
#
#   r2  iBGP between the addresses of src0 (routed over r1-eth0), IPv4 and
#       IPv6 unicast, BFD. r1's src0 has no IPv6 address at all, so r1
#       sends its IPv4 address as IPv4-mapped IPv6 next hop. A route-map
#       sets the IPv6 next hop of 2001:db8:100::2/128, and r3's
#       2001:db8:300::1/128 keeps r3's next hop.
#   r3  eBGP multihop over IPv6 global addresses (r1-eth1), IPv4 unicast
#       with extended next hop and IPv6 unicast.
#   r4  iBGP between the addresses of src0 (routed over r1-eth2), IPv4
#       unicast only, BFD. r1 has r4's update-source as an address, r2's as
#       an interface.
#   r5  eBGP multihop from r1's src0 to r5's address on r1-eth3, IPv4
#       unicast, BFD. r1 redistributes a kernel route with a gateway on that
#       link, which r1 sends on to r5 as a third-party next hop.
#   r6  two iBGP sessions with IPv6 unicast and the link-local next hop
#       capability, both over r1-eth4: from r1-eth4's IPv4 address to
#       r6's src0 (routed, r1-eth4 has a link-local address), and from an
#       IPv6 address of r1's lo (no link-local address) to r6's address on
#       the link.
#   r7  eBGP over a point-to-point address of r1-eth5: r1's 198.51.100.1
#       with r7's 10.0.15.200 as the peer address, inside the prefix of
#       r1-eth3. r1 sends r7 the third-party route of r5 with its own
#       address: the next hop is on r1-eth3, r7 on r1-eth5.
#
# r1 also has the dummy interfaces spare0 (up) and down0 (down). Every case
# restores what it changed and resets its session at its end, and runs even
# when an earlier case failed.

import os
import sys
import json
import functools
import pytest

pytestmark = [pytest.mark.bgpd, pytest.mark.bfdd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

PREFIX4 = "10.100.0.1/32"
PREFIX6 = "2001:db8:100::1/128"
# r1 sends PREFIX6_SET to r2 with the IPv6 next hop SET_NEXT_HOP (route-map
# TO-R2). PREFIX6_R3 is r3's, r1 passes it on to r2 with r3's next hop.
PREFIX6_SET = "2001:db8:100::2/128"
SET_NEXT_HOP = "2001:db8:42::1"
PREFIX6_R3 = "2001:db8:300::1/128"

R1_SRC = "10.0.1.1"
R2_SRC = "10.0.2.2"
R4_SRC = "10.0.4.4"
R5_ETH0 = "10.0.15.5"
R6_SRC = "10.0.6.6"
R6_ETH0_V6 = "2001:db8:16::6"
R1_LO_V6 = "2001:db8:1::1"
R1_ETH5 = "198.51.100.1"
R7_ETH0 = "10.0.15.200"
THIRD_PARTY_PREFIX = "10.200.0.1/32"
THIRD_PARTY_NEXT_HOP = "10.0.15.6"
R1_ETH1_V6 = "2001:db8:13::1"
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
R3_ETH0_V6 = "2001:db8:13::3"


def build_topo(tgen):
    for rname in ("r1", "r2", "r3", "r4", "r5", "r6", "r7"):
        tgen.add_router(rname)
    for index, peer in (
        (2, "r2"),
        (3, "r3"),
        (4, "r4"),
        (5, "r5"),
        (6, "r6"),
        (7, "r7"),
    ):
        switch = tgen.add_switch("s{}".format(index))
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears[peer])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    r1 = tgen.gears["r1"]
    r1.cmd_raises(
        "ip link add src0 type dummy && ip link set src0 addrgenmode none && "
        "ip link set src0 up"
    )
    r1.cmd_raises("ip link add spare0 type dummy && ip link set spare0 up")
    r1.cmd_raises("ip link add down0 type dummy")
    for rname in ("r2", "r4", "r6"):
        tgen.gears[rname].cmd_raises(
            "ip link add src0 type dummy && ip link set src0 up"
        )

    for rname, router in tgen.routers().items():
        # r1's zebra installs IPv6 routes with IPv4 next hops, so r1 sends
        # IPv6 routes on a session without an IPv6 address of its own.
        extra = [("bgpd", "--model")]
        if rname == "r1":
            extra.append(("zebra", "--v6-with-v4-nexthops"))
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=extra,
        )

    tgen.start_router()

    r1.cmd_raises("ip route add {}/32 via 10.0.12.2".format(R2_SRC))
    r1.cmd_raises("ip route add {}/32 via 10.0.14.4".format(R4_SRC))
    tgen.gears["r2"].cmd_raises("ip route add {}/32 via 10.0.12.1".format(R1_SRC))
    tgen.gears["r4"].cmd_raises("ip route add {}/32 via 10.0.14.1".format(R1_SRC))
    tgen.gears["r5"].cmd_raises("ip route add {}/32 via 10.0.15.1".format(R1_SRC))
    r1.cmd_raises("ip route add {}/32 via 10.0.16.6".format(R6_SRC))
    tgen.gears["r6"].cmd_raises(
        "ip -6 route add {}/128 via 2001:db8:16::1".format(R1_LO_V6)
    )
    r1.cmd_raises(
        "ip route add {} via {} dev r1-eth3 onlink".format(
            THIRD_PARTY_PREFIX, THIRD_PARTY_NEXT_HOP
        )
    )


def teardown_module(mod):
    get_topogen().stop_topology()


def _start():
    # A failed case leaves an error in tgen that routers_have_failure()
    # reports to every later case. The cases restore their state, so only a
    # daemon that is gone stops the next one.
    tgen = get_topogen()
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)
    return tgen.gears["r1"]


def _neighbor(router, key):
    output = json.loads(router.vtysh_cmd("show bgp neighbors {} json".format(key)))
    return output.get(key, {})


def _bfd_entries(router, peer):
    peers = json.loads(router.vtysh_cmd("show bfd peers json"))
    counters = json.loads(router.vtysh_cmd("show bfd peers counters json"))
    entries = []
    for item in peers:
        if item.get("peer") != peer:
            continue
        entry = dict(item)
        for count in counters:
            if count.get("peer") == peer and count.get("multihop") == item.get(
                "multihop"
            ):
                entry.update(count)
        entries.append(entry)
    return entries


def _held(router, prefix):
    afi = "ipv6" if ":" in prefix else "ipv4"
    output = json.loads(
        router.vtysh_cmd("show bgp {} unicast {} json".format(afi, prefix))
    )
    return [
        (nh.get("ip"), nh.get("scope"))
        for path in output.get("paths", [])
        for nh in path.get("nexthops", [])
    ]


def _link_local(router, ifname):
    output = json.loads(
        router.cmd_raises("ip -6 -j address show dev {} scope link".format(ifname))
    )
    for entry in output:
        for addr in entry.get("addr_info", []):
            if "local" in addr:
                return addr["local"]
    assert False, "no link-local address on {}: {}".format(ifname, output)


def _session(r1, key):
    nbr = _neighbor(r1, key)
    bfd = _bfd_entries(r1, key)
    return {
        "state": nbr.get("bgpState"),
        "established": nbr.get("connectionsEstablished"),
        "connection": nbr.get("bgpConnection"),
        "updatesSent": nbr.get("messageStats", {}).get("updatesSent"),
        "bfd": [
            {
                "id": entry.get("id"),
                "status": entry.get("status"),
                "multihop": entry.get("multihop"),
                "local": entry.get("local"),
                "down": entry.get("session-down"),
            }
            for entry in bfd
        ],
    }


def _adds_seen(router, ifname, address):
    # bgpd logs every address add it receives (debug bgp zebra).
    log = router.run("cat {}/bgpd.log".format(router.gearlogdir))
    return log.count(
        "Rx Intf address add VRF default IF {} addr {}".format(ifname, address)
    )


def _add_address(router, ifname, address, family=""):
    adds = _adds_seen(router, ifname, address)
    router.cmd_raises("ip {} addr add {} dev {}".format(family, address, ifname))

    def _seen():
        return None if _adds_seen(router, ifname, address) > adds else False

    _, result = topotest.run_and_expect(_seen, None, count=20, wait=0.5)
    assert result is None, "bgpd never got the add of {} on {}".format(address, ifname)


def _wait_session(r1, key, multihop=None, what="session"):
    # Established, and with BFD up in the expected hop mode.
    def _settled():
        state = _session(r1, key)
        ok = state["state"] == "Established"
        if multihop is not None:
            ok = ok and [(e["status"], e["multihop"]) for e in state["bfd"]] == [
                ("up", multihop)
            ]
        return None if ok else state

    _, result = topotest.run_and_expect(_settled, None, count=60, wait=1)
    logger.info("%s %s: %s", what, key, _session(r1, key))
    return result


def _restore(r1, key, commands, multihop=None):
    for command in commands:
        r1.cmd("{} 2>/dev/null; true".format(command))
    r1.vtysh_cmd("clear bgp {}".format(key))
    _wait_session(r1, key, multihop, "after reset")


def _unchanged(r1, key, before, what, fields=None):
    # Watch the session well past the BFD detection time and the
    # announcement delays: nothing about it (or about fields of it) may
    # change.
    def _part(state):
        return {k: state[k] for k in fields} if fields else state

    def _changed():
        now = _session(r1, key)
        return now if _part(now) != _part(before) else None

    _, result = topotest.run_and_expect(_changed, "never", count=10, wait=0.5)
    after = _session(r1, key)
    logger.info("%s: before %s, after %s", what, before, after)
    assert result is None, "{}: the session changed: before {}, after {}".format(
        what, before, after
    )


def test_sessions_up():
    r1 = _start()
    for key, multihop in (
        (R2_SRC, True),
        (R3_ETH0_V6, None),
        (R4_SRC, True),
        (R5_ETH0, True),
        (R6_SRC, None),
        (R7_ETH0, None),
    ):
        result = _wait_session(r1, key, multihop, "initial")
        assert result is None, "session {} never came up: {}".format(key, result)


# r2: the IPv6 next hop of an IPv4 session whose interface has no IPv6
# address is the IPv4-mapped address of its IPv4 next hop.


def test_mapped_next_hop_unrelated_address_added():
    r1 = _start()
    r2 = get_topogen().gears["r2"]
    mapped = "::ffff:{}".format(R1_SRC)

    def _mapped_held():
        held = _held(r2, PREFIX6)
        return None if held == [(mapped, "global")] else held

    _, result = topotest.run_and_expect(_mapped_held, None, count=20, wait=0.5)
    assert result is None, "r2 does not hold {} via {}: {}".format(
        PREFIX6, mapped, result
    )
    before = _session(r1, R2_SRC)
    try:
        # An address that is nothing to the session: r1 announces nothing
        # again.
        _add_address(r1, "spare0", "192.0.2.1/32")
        _unchanged(r1, R2_SRC, before, "unrelated address added")
    finally:
        _restore(r1, R2_SRC, ["ip addr del 192.0.2.1/32 dev spare0"], True)


def test_ipv6_next_hops_kept_without_ipv6_address():
    # The mapped address stands in for the session's own address only: an
    # IPv6 next hop that r1 passes on unchanged or that a route-map sets
    # reaches r2 as it is.
    _start()
    r2 = get_topogen().gears["r2"]
    for prefix, expected in (
        (PREFIX6_R3, [(R3_ETH0_V6, "global")]),
        (PREFIX6_SET, [(SET_NEXT_HOP, "global")]),
    ):

        def _held_as(prefix, expected):
            held = _held(r2, prefix)
            return None if held == expected else held

        _, result = topotest.run_and_expect(
            functools.partial(_held_as, prefix, expected), None, count=20, wait=0.5
        )
        assert result is None, "r2 does not hold {} via {}: {}".format(
            prefix, expected, result
        )


# r4: an iBGP session between addresses that are not on a link of r1, so
# its BFD session is multihop. An address of an interface that is not
# operative does not put the peer on a shared network.


def test_address_on_down_interface_covers_peer():
    r1 = _start()
    before = _session(r1, R4_SRC)
    assert before["connection"] == "nonSharedNetwork", before
    try:
        _add_address(r1, "down0", "10.0.4.1/24")
        _unchanged(r1, R4_SRC, before, "address on a down interface")
    finally:
        _restore(r1, R4_SRC, ["ip addr del 10.0.4.1/24 dev down0"], True)


# BFD runs single hop only from the interface the peer is on a link of. A
# session from an address of src0 keeps multihop BFD while another
# interface covers the peer: single-hop BFD would leave by another device
# than the session.


def _becomes_shared(r1, key):
    def _shared():
        state = _session(r1, key)
        return None if state["connection"] == "sharedNetwork" else state

    _, result = topotest.run_and_expect(_shared, None, count=20, wait=0.5)
    return result


# The BGP session and its BFD session stay as they are.
KEPT = ("state", "established", "bfd")


def test_interface_with_covering_address_comes_up():
    # The address on an interface that comes up puts the peer on a shared
    # network.
    r1 = _start()
    before = _session(r1, R4_SRC)
    try:
        _add_address(r1, "down0", "10.0.4.1/24")
        r1.cmd_raises("ip link set down0 up")
        result = _becomes_shared(r1, R4_SRC)
        assert result is None, "r4 is not on a shared network: {}".format(result)
        _unchanged(r1, R4_SRC, before, "interface comes up", KEPT)
    finally:
        _restore(
            r1,
            R4_SRC,
            ["ip addr del 10.0.4.1/24 dev down0", "ip link set down0 down"],
            True,
        )


def test_covering_address_on_session_interface():
    # The peer on a link of src0 itself: BFD turns single hop.
    r1 = _start()
    try:
        _add_address(r1, "src0", "10.0.4.1/24")

        def _single_hop():
            state = _session(r1, R4_SRC)
            # BFD turns single hop at once. The BGP session may reset when
            # the peer's BFD session goes down, so only BFD is looked at.
            ok = [e["multihop"] for e in state["bfd"]] == [False]
            return None if ok else state

        _, result = topotest.run_and_expect(_single_hop, None, count=20, wait=0.5)
        logger.info("covering address on src0: %s", _session(r1, R4_SRC))
        assert result is None, "BFD with r4 is not single hop: {}".format(result)
    finally:
        _restore(r1, R4_SRC, ["ip addr del 10.0.4.1/24 dev src0"], True)


# r2 again: a session whose next hops cannot all be derived still learns
# that its peer is on a shared network.


def test_peer_on_shared_network_without_link_local():
    # The address puts r2 on a link of r1-eth0. On a shared network an IPv4
    # session that carries IPv6 needs a link-local address of src0, which
    # has none: the next hops cannot be derived, but the peer is on a
    # shared network all the same. BFD stays multihop.
    r1 = _start()
    before = _session(r1, R2_SRC)
    assert before["connection"] == "nonSharedNetwork", before
    try:
        _add_address(r1, "r1-eth0", "10.0.2.1/24")
        result = _becomes_shared(r1, R2_SRC)
        assert result is None, "r2 is not on a shared network: {}".format(result)
        _unchanged(r1, R2_SRC, before, "covering address added", KEPT)
    finally:
        _restore(r1, R2_SRC, ["ip addr del 10.0.2.1/24 dev r1-eth0"], True)


# r3: IPv4 routes with IPv6 next hops. On a shared network r1 sends its
# global and its link-local address, else its global address alone. r3
# takes a second address that is not link-local for none, so what r1 sent
# shows in r3's log only (debug bgp updates in).


def _second_address_not_link_local(router):
    log = router.run("cat {}/bgpd.log".format(router.gearlogdir))
    return log.count("Ignoring non-LL value")


def test_extended_next_hop_peer_leaves_shared_network():
    r1 = _start()
    r3 = get_topogen().gears["r3"]
    link_local = _link_local(r1, "r1-eth1")
    both = [(R1_ETH1_V6, "global"), (link_local, "link-local")]

    def _holds(expected):
        held = _held(r3, PREFIX4)
        return None if held == expected else held

    _, result = topotest.run_and_expect(
        functools.partial(_holds, both), None, count=20, wait=0.5
    )
    assert result is None, "r3 does not hold {} via {}: {}".format(
        PREFIX4, both, result
    )
    before = _session(r1, R3_ETH0_V6)
    assert before["connection"] == "sharedNetwork", before
    malformed = _second_address_not_link_local(r3)
    # r1 keeps its address and its route to r3, but r3's address is on no
    # link of r1 any more.
    r1.cmd_raises("ip -6 route add {}/128 dev r1-eth1".format(R3_ETH0_V6))
    r1.cmd_raises(
        "ip -6 addr del {0}/64 dev r1-eth1 && "
        "ip -6 addr add {0}/128 dev r1-eth1 nodad".format(R1_ETH1_V6)
    )
    try:

        def _not_shared():
            return (
                None
                if _session(r1, R3_ETH0_V6)["connection"] == "nonSharedNetwork"
                else False
            )

        _, result = topotest.run_and_expect(_not_shared, None, count=20, wait=0.5)
        assert result is None, "r3 is still on a shared network: {}".format(
            _session(r1, R3_ETH0_V6)
        )
        _, result = topotest.run_and_expect(
            functools.partial(_holds, [(R1_ETH1_V6, "global")]),
            None,
            count=20,
            wait=0.5,
        )
        logger.info("not shared: %s", _session(r1, R3_ETH0_V6))
        assert result is None, "r3 does not hold {} via {} alone: {}".format(
            PREFIX4, R1_ETH1_V6, result
        )
        assert (
            _session(r1, R3_ETH0_V6)["established"] == before["established"]
        ), "the session was reset, the run does not show the case"
        assert _second_address_not_link_local(r3) == malformed, (
            "r1 sent {} with a second address that is not link-local, "
            "see r3's bgpd.log".format(PREFIX4)
        )

        # Back on a shared network: the link-local address again.
        r1.cmd_raises(
            "ip -6 addr del {0}/128 dev r1-eth1 && "
            "ip -6 addr add {0}/64 dev r1-eth1 nodad".format(R1_ETH1_V6)
        )
        _, result = topotest.run_and_expect(
            functools.partial(_holds, both), None, count=20, wait=0.5
        )
        assert result is None, "r3 does not hold {} via {} again: {}".format(
            PREFIX4, both, result
        )
    finally:
        _restore(
            r1,
            R3_ETH0_V6,
            [
                "ip -6 addr del {}/128 dev r1-eth1".format(R1_ETH1_V6),
                "ip -6 addr add {}/64 dev r1-eth1 nodad".format(R1_ETH1_V6),
                "ip -6 route del {}/128 dev r1-eth1".format(R3_ETH0_V6),
            ],
        )


# r5: an external peer gets a next hop of a route as it is while the next
# hop is on the link r5 is on, else r1's own address.


def _held_via(router, prefix, address):
    def _holds():
        held = [ip for ip, _ in _held(router, prefix)]
        return None if held == [address] else held

    _, result = topotest.run_and_expect(_holds, None, count=20, wait=0.5)
    return result


def test_third_party_next_hop_follows_peer_link():
    r1 = _start()
    r5 = get_topogen().gears["r5"]
    result = _held_via(r5, THIRD_PARTY_PREFIX, THIRD_PARTY_NEXT_HOP)
    assert result is None, "r5 does not hold {} via {}: {}".format(
        THIRD_PARTY_PREFIX, THIRD_PARTY_NEXT_HOP, result
    )
    before = _session(r1, R5_ETH0)
    assert before["connection"] == "sharedNetwork", before
    # r1 keeps its address and its routes to r5 and to the next hop, but
    # neither is on a link of r1 any more. r1-eth3 keeps an IPv4 address
    # throughout: the kernel drops the routes of a device without one.
    r1.cmd_raises("ip route add {}/32 dev r1-eth3".format(R5_ETH0))
    r1.cmd_raises(
        "ip addr add 10.0.15.1/32 dev r1-eth3 && "
        "ip addr del 10.0.15.1/24 dev r1-eth3"
    )
    try:

        def _not_shared():
            state = _session(r1, R5_ETH0)
            return None if state["connection"] == "nonSharedNetwork" else state

        _, result = topotest.run_and_expect(_not_shared, None, count=20, wait=0.5)
        assert result is None, "r5 is still on a shared network: {}".format(result)
        result = _held_via(r5, THIRD_PARTY_PREFIX, R1_SRC)
        logger.info("not shared: %s", _session(r1, R5_ETH0))
        assert result is None, "r5 does not hold {} via {}: {}".format(
            THIRD_PARTY_PREFIX, R1_SRC, result
        )
        assert (
            _session(r1, R5_ETH0)["established"] == before["established"]
        ), "the session was reset, the run does not show the case"

        # Back on the link: the next hop of the route again.
        r1.cmd_raises(
            "ip addr add 10.0.15.1/24 dev r1-eth3 && "
            "ip addr del 10.0.15.1/32 dev r1-eth3"
        )
        result = _held_via(r5, THIRD_PARTY_PREFIX, THIRD_PARTY_NEXT_HOP)
        assert result is None, "r5 does not hold {} via {} again: {}".format(
            THIRD_PARTY_PREFIX, THIRD_PARTY_NEXT_HOP, result
        )
        assert (
            _session(r1, R5_ETH0)["established"] == before["established"]
        ), "the session was reset, the run does not show the case"
    finally:
        _restore(
            r1,
            R5_ETH0,
            [
                "ip addr add 10.0.15.1/24 dev r1-eth3",
                "ip addr del 10.0.15.1/32 dev r1-eth3",
                "ip route del {}/32 dev r1-eth3".format(R5_ETH0),
                "ip route replace {} via {} dev r1-eth3 onlink".format(
                    THIRD_PARTY_PREFIX, THIRD_PARTY_NEXT_HOP
                ),
            ],
        )


def test_third_party_next_hop_off_point_to_point_peer_link():
    # r7's address is in the prefix of r1-eth3, but r7 is on the link of
    # r1-eth5's point-to-point address: the next hop on r1-eth3 is not on
    # r7's link.
    r1 = _start()
    r7 = get_topogen().gears["r7"]
    result = _wait_session(r1, R7_ETH0, what="point-to-point peer")
    assert result is None, "session {} is not up: {}".format(R7_ETH0, result)
    result = _held_via(r7, THIRD_PARTY_PREFIX, R1_ETH5)
    logger.info("point-to-point peer: %s", _neighbor(r1, R7_ETH0).get("nexthop"))
    assert result is None, "r7 does not hold {} via {}: {}".format(
        THIRD_PARTY_PREFIX, R1_ETH5, result
    )


# A change of the hop count or of the source resets the session and the
# BFD session with it. The BGP session comes back with BFD.


def _neighbor_edit(address, data):
    entry = dict(data)
    entry["address"] = address
    return ("merge", BGP, {"frr-bgp:bgp": {"neighbor": [entry]}})


def _back_with_bfd(r1, key, before, multihop):
    def _back():
        state = _session(r1, key)
        ok = (
            state["state"] == "Established"
            and state["established"] > before["established"]
            and [(e["status"], e["multihop"]) for e in state["bfd"]]
            == [("up", multihop)]
        )
        return None if ok else state

    _, result = topotest.run_and_expect(_back, None, count=60, wait=1)
    logger.info("back %s: %s", key, _session(r1, key))
    return result


def test_bfd_back_after_multihop_change():
    r1 = _start()
    before = _session(r1, R5_ETH0)
    try:
        # Up and down again.
        for hops in (3, 2):
            edit_ok(r1, *_neighbor_edit(R5_ETH0, {"ebgp-multihop": hops}))
            result = _back_with_bfd(r1, R5_ETH0, before, True)
            assert result is None, "r5 is not back with BFD at {} hops: {}".format(
                hops, result
            )
            before = _session(r1, R5_ETH0)
    finally:
        edit_ok(r1, *_neighbor_edit(R5_ETH0, {"ebgp-multihop": 2}))
        _restore(r1, R5_ETH0, [], True)


def test_bfd_back_after_source_change():
    # From the address of src0 to src0 itself: the session keeps its
    # addresses.
    r1 = _start()
    before = _session(r1, R4_SRC)
    neighbor = "{}/neighbor[address='{}']".format(BGP, R4_SRC)
    try:
        edits_ok(
            r1,
            [
                ("remove", neighbor + "/transport/source-address", None),
                _neighbor_edit(R4_SRC, {"transport": {"source-interface": "src0"}}),
            ],
        )
        result = _back_with_bfd(r1, R4_SRC, before, True)
        assert result is None, "r4 is not back with BFD: {}".format(result)
    finally:
        edits_ok(
            r1,
            [
                ("remove", neighbor + "/transport/source-interface", None),
                _neighbor_edit(R4_SRC, {"transport": {"source-address": R1_SRC}}),
            ],
        )
        _restore(r1, R4_SRC, [], True)


# r6: the update group of a peer that takes a link-local next hop alone
# sends 16 bytes of next hop that only such peers can use.


def _held_from(router, prefix, peer):
    afi = "ipv6" if ":" in prefix else "ipv4"
    output = json.loads(
        router.vtysh_cmd("show bgp {} unicast {} json".format(afi, prefix))
    )
    return [
        (nh.get("ip"), nh.get("scope"))
        for path in output.get("paths", [])
        if path.get("peer", {}).get("peerId") == peer
        for nh in path.get("nexthops", [])
    ]


def test_peers_with_and_without_link_local_next_hop_only():
    # The session to r6's src0 takes link-local next hops alone, the one
    # from lo cannot: it gets the next hop r3 gave, on a shared network
    # without a link-local address of its own.
    r1 = _start()
    r6 = get_topogen().gears["r6"]
    result = _wait_session(r1, R6_SRC, what="link-local next hop only")
    assert result is None, "session {} is not up: {}".format(R6_SRC, result)
    # The session from lo comes up second, to the group the first made.
    r1.cmd_raises("ip -6 addr add {}/128 dev lo".format(R1_LO_V6))
    try:
        result = _wait_session(r1, R6_ETH0_V6, what="global next hop")
        assert result is None, "session {} never came up: {}".format(R6_ETH0_V6, result)
        expected = [(R3_ETH0_V6, "global")]

        def _held_as_expected():
            held = _held_from(r6, PREFIX6_R3, R1_LO_V6)
            return None if held == expected else held

        _, result = topotest.run_and_expect(_held_as_expected, None, count=20, wait=0.5)
        assert result is None, "r6 does not hold {} from {} via {}: {}".format(
            PREFIX6_R3, R1_LO_V6, expected, result
        )
    finally:
        r1.cmd("ip -6 addr del {}/128 dev lo 2>/dev/null; true".format(R1_LO_V6))
