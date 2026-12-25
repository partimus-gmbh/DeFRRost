#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# r1 announces 10.100.0.1/32 and 2001:db8:100::1/128 to four peers, so the
# next hops a peer receives are r1's next hops for that session:
#
#   r2  eBGP over IPv6 global addresses (r1-eth0), IPv4 and IPv6 unicast
#   r3  eBGP over IPv4 (r1-eth1), IPv4 and IPv6 unicast
#   r4  eBGP unnumbered (r1-eth2, no global address at the start)
#   r5  iBGP over IPv6 global addresses (r1-eth3) with BFD
#
# zebra withdraws and announces again an address when it goes away and comes
# back, and when only its flags change (the end of duplicate address
# detection is such a change). The sessions stay up through both. Every
# case changes the addresses of one interface of r1 and checks what r1
# sends afterwards without a session reset. Every case restores the
# addresses and resets the session at its end, and runs even when an
# earlier case failed.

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
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

PREFIX6 = "2001:db8:100::1/128"
PREFIX4 = "10.100.0.1/32"

# receiver: (r1's neighbor key, receiver's neighbor key, r1's interface)
SESSIONS = {
    "r2": ("2001:db8:12::2", "2001:db8:12::1", "r1-eth0"),
    "r3": ("10.0.13.3", "10.0.13.1", "r1-eth1"),
    "r4": ("r1-eth2", "r4-eth0", "r1-eth2"),
    "r5": ("2001:db8:15::5", "2001:db8:15::1", "r1-eth3"),
}

R1_ETH0_V6 = "2001:db8:12::1"
R1_ETH0_V4 = "10.0.12.1"
R1_ETH1_V6 = "2001:db8:13::1"
R1_ETH1_V4 = "10.0.13.1"
R1_ETH2_V6 = "2001:db8:14::1"
R1_ETH2_V6_2 = "2001:db8:14::11"
R1_ETH3_V6 = "2001:db8:15::1"


def build_topo(tgen):
    for rname in ("r1", "r2", "r3", "r4", "r5"):
        tgen.add_router(rname)
    for index, peer in enumerate(("r2", "r3", "r4", "r5"), start=1):
        switch = tgen.add_switch("s{}".format(index))
        switch.add_link(tgen.gears["r1"])
        switch.add_link(tgen.gears[peer])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=[("bgpd", "--model")],
        )

    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def _skip_if_daemons_down(tgen):
    # A failed case leaves an error in tgen that routers_have_failure()
    # reports to every later case. The cases restore their state, so only a
    # daemon that is gone stops the next one.
    for router in tgen.routers().values():
        down = router.check_router_running()
        if down:
            pytest.skip(down)


def _neighbor(router, key):
    output = json.loads(router.vtysh_cmd("show bgp neighbors {} json".format(key)))
    return output.get(key, {})


def _link_local(router, ifname):
    output = json.loads(
        router.cmd_raises("ip -6 -j address show dev {} scope link".format(ifname))
    )
    for entry in output:
        for addr in entry.get("addr_info", []):
            if "local" in addr:
                return addr["local"]
    assert False, "no link-local address on {}: {}".format(ifname, output)


def _held(receiver, prefix):
    afi = "ipv6" if ":" in prefix else "ipv4"
    output = json.loads(
        receiver.vtysh_cmd("show bgp {} unicast {} json".format(afi, prefix))
    )
    return [
        (nh.get("ip"), nh.get("scope"))
        for path in output.get("paths", [])
        for nh in path.get("nexthops", [])
    ]


def _state(r1, receiver):
    nbr = _neighbor(r1, SESSIONS[receiver.name][0])
    return {
        "nexthop": nbr.get("nexthop"),
        "nexthopGlobal": nbr.get("nexthopGlobal"),
        "nexthopLocal": nbr.get("nexthopLocal"),
        "established": nbr.get("connectionsEstablished"),
        "state": nbr.get("bgpState"),
        "held4": _held(receiver, PREFIX4),
        "held6": _held(receiver, PREFIX6),
    }


def _established(r1, receiver):
    return _state(r1, receiver)["established"]


def _wait_sending(r1, receiver, what, global6=None, nexthop4=None):
    # r1's next hops for the session are what it sends. Wait until r1 uses
    # the expected ones and the receiver holds them (it may still hold the
    # path from before the change).
    def _settled():
        state = _state(r1, receiver)
        ok = state["state"] == "Established"
        if global6 is not None:
            # A link-local address sent as global next hop may be shown
            # with link-local scope only.
            held = [ip for ip, _ in state["held6"]]
            held_global = [ip for ip, scope in state["held6"] if scope != "link-local"]
            ok = (
                ok
                and state["nexthopGlobal"] == global6
                and global6 in held
                and all(ip == global6 for ip in held_global)
            )
        if nexthop4 is not None:
            held = [ip for ip, _ in state["held4"]]
            ok = ok and state["nexthop"] == nexthop4 and held == [nexthop4]
        return None if ok else state

    _, result = topotest.run_and_expect(_settled, None, count=20, wait=0.5)
    state = _state(r1, receiver)
    logger.info("%s: %s", what, state)
    return result, state


def _check_after(r1, receiver, before, what, global6=None, nexthop4=None):
    result, state = _wait_sending(r1, receiver, what, global6, nexthop4)
    assert (
        state["established"] == before
    ), "{}: the session was reset, the run does not show the case " "({})".format(
        what, state
    )
    assert (
        result is None
    ), "{}: r1 does not send global next hop {} / next hop {} " "({})".format(
        what, global6, nexthop4, state
    )


def _restore(r1, receiver, commands, global6=None, nexthop4=None):
    for command in commands:
        r1.cmd("{} 2>/dev/null; true".format(command))
    r1.vtysh_cmd("clear bgp {}".format(SESSIONS[receiver.name][0]))
    _wait_sending(r1, receiver, "after reset", global6, nexthop4)


def _start(name):
    tgen = get_topogen()
    _skip_if_daemons_down(tgen)
    return tgen.gears["r1"], tgen.gears[name]


def test_initial_next_hops():
    tgen = get_topogen()
    _skip_if_daemons_down(tgen)
    r1 = tgen.gears["r1"]
    expected = {
        "r2": (R1_ETH0_V6, R1_ETH0_V4),
        "r3": (R1_ETH1_V6, R1_ETH1_V4),
        "r4": (_link_local(r1, "r1-eth2"), None),
        "r5": (R1_ETH3_V6, None),
    }
    for name, (global6, nexthop4) in expected.items():
        receiver = tgen.gears[name]

        def _up():
            return None if _state(r1, receiver)["state"] == "Established" else False

        _, result = topotest.run_and_expect(_up, None, count=60, wait=1)
        assert result is None, "r1 and {} never established".format(name)
        result, state = _wait_sending(
            r1, receiver, "initial " + name, global6, nexthop4
        )
        assert result is None, "{} never got r1's next hops: {}".format(name, state)


# r2: a session over IPv6 global addresses, the session's own address.


def test_address_flags_changed():
    r1, r2 = _start("r2")
    before = _established(r1, r2)
    # The address stays in the kernel all the time; only its flags change,
    # as at the end of duplicate address detection.
    r1.cmd_raises(
        "ip -6 addr change {0}/64 dev r1-eth0 noprefixroute && "
        "ip -6 addr change {0}/64 dev r1-eth0".format(R1_ETH0_V6)
    )
    try:
        _check_after(r1, r2, before, "address flags changed", global6=R1_ETH0_V6)
    finally:
        _restore(r1, r2, [], R1_ETH0_V6)


def test_address_removed_and_added_again():
    r1, r2 = _start("r2")
    before = _established(r1, r2)
    r1.cmd_raises(
        "ip -6 addr del {0}/64 dev r1-eth0 && "
        "ip -6 addr add {0}/64 dev r1-eth0 nodad".format(R1_ETH0_V6)
    )
    try:
        _check_after(r1, r2, before, "address removed and added", global6=R1_ETH0_V6)
    finally:
        _restore(
            r1,
            r2,
            ["ip -6 addr add {}/64 dev r1-eth0 nodad".format(R1_ETH0_V6)],
            R1_ETH0_V6,
        )


def test_address_gone():
    # The session's address is deleted and does not come back: the session
    # cannot last, until it goes down r1 sends its link-local address as the
    # global next hop (the only address it has on the link).
    r1, r2 = _start("r2")
    before = _established(r1, r2)
    link_local = _link_local(r1, "r1-eth0")
    r1.cmd_raises("ip -6 addr del {}/64 dev r1-eth0".format(R1_ETH0_V6))
    try:

        def _sends_link_local():
            state = _state(r1, r2)
            ok = (
                state["nexthopGlobal"] == link_local
                and state["nexthopLocal"] == link_local
            )
            return None if ok else state

        _, result = topotest.run_and_expect(_sends_link_local, None, count=10, wait=0.5)
        state = _state(r1, r2)
        logger.info("address gone: %s", state)
        assert state["established"] == before, "the session was reset first"
        assert result is None, (
            "address gone: r1 does not send its link-local address "
            "{} as global next hop ({})".format(link_local, state)
        )
    finally:
        _restore(
            r1,
            r2,
            ["ip -6 addr add {}/64 dev r1-eth0 nodad".format(R1_ETH0_V6)],
            R1_ETH0_V6,
        )


def test_ipv4_address_replaced_under_ipv6_session():
    # The IPv4 next hop of a session over IPv6 is its interface's IPv4
    # address.
    r1, r2 = _start("r2")
    before = _established(r1, r2)
    r1.cmd_raises(
        "ip addr del {}/24 dev r1-eth0 && "
        "ip addr add 10.0.12.11/24 dev r1-eth0".format(R1_ETH0_V4)
    )
    try:
        _check_after(
            r1,
            r2,
            before,
            "IPv4 address replaced",
            global6=R1_ETH0_V6,
            nexthop4="10.0.12.11",
        )
    finally:
        _restore(
            r1,
            r2,
            [
                "ip addr del 10.0.12.11/24 dev r1-eth0",
                "ip addr add {}/24 dev r1-eth0".format(R1_ETH0_V4),
            ],
            R1_ETH0_V6,
            R1_ETH0_V4,
        )


# r3: a session over IPv4 that carries IPv6, its IPv6 next hop is its
# interface's global address.


def test_ipv4_session_ipv6_removed_and_added_again():
    r1, r3 = _start("r3")
    before = _established(r1, r3)
    r1.cmd_raises(
        "ip -6 addr del {0}/64 dev r1-eth1 && "
        "ip -6 addr add {0}/64 dev r1-eth1 nodad".format(R1_ETH1_V6)
    )
    try:
        _check_after(
            r1,
            r3,
            before,
            "IPv4 session, IPv6 address removed and added",
            global6=R1_ETH1_V6,
            nexthop4=R1_ETH1_V4,
        )
    finally:
        _restore(
            r1,
            r3,
            ["ip -6 addr add {}/64 dev r1-eth1 nodad".format(R1_ETH1_V6)],
            R1_ETH1_V6,
            R1_ETH1_V4,
        )


def test_ipv4_session_ipv6_replaced():
    r1, r3 = _start("r3")
    before = _established(r1, r3)
    r1.cmd_raises(
        "ip -6 addr del {}/64 dev r1-eth1 && "
        "ip -6 addr add 2001:db8:13::11/64 dev r1-eth1 nodad".format(R1_ETH1_V6)
    )
    try:
        _check_after(
            r1,
            r3,
            before,
            "IPv4 session, IPv6 address replaced",
            global6="2001:db8:13::11",
            nexthop4=R1_ETH1_V4,
        )
    finally:
        _restore(
            r1,
            r3,
            [
                "ip -6 addr del 2001:db8:13::11/64 dev r1-eth1",
                "ip -6 addr add {}/64 dev r1-eth1 nodad".format(R1_ETH1_V6),
            ],
            R1_ETH1_V6,
            R1_ETH1_V4,
        )


def test_ipv4_session_address_flags_changed():
    r1, r3 = _start("r3")
    before = _established(r1, r3)
    r1.cmd_raises(
        "ip addr change {0}/24 dev r1-eth1 noprefixroute && "
        "ip addr change {0}/24 dev r1-eth1".format(R1_ETH1_V4)
    )
    try:
        _check_after(
            r1,
            r3,
            before,
            "IPv4 session, IPv4 address flags changed",
            global6=R1_ETH1_V6,
            nexthop4=R1_ETH1_V4,
        )
    finally:
        _restore(r1, r3, [], R1_ETH1_V6, R1_ETH1_V4)


# r4: an unnumbered session, its global next hop is its interface's global
# address, else its link-local address.


def _unnumbered_restore(r1, r4):
    _restore(
        r1,
        r4,
        [
            "ip -6 addr del {}/64 dev r1-eth2".format(R1_ETH2_V6),
            "ip -6 addr del {}/64 dev r1-eth2".format(R1_ETH2_V6_2),
        ],
        _link_local(r1, "r1-eth2"),
    )


def test_unnumbered_global_added():
    r1, r4 = _start("r4")
    before = _established(r1, r4)
    r1.cmd_raises("ip -6 addr add {}/64 dev r1-eth2 nodad".format(R1_ETH2_V6))
    try:
        _check_after(r1, r4, before, "unnumbered, global added", global6=R1_ETH2_V6)
    finally:
        _unnumbered_restore(r1, r4)


def test_unnumbered_global_added_and_removed():
    r1, r4 = _start("r4")
    link_local = _link_local(r1, "r1-eth2")
    r1.cmd_raises("ip -6 addr add {}/64 dev r1-eth2 nodad".format(R1_ETH2_V6))
    try:
        _wait_sending(r1, r4, "unnumbered, global added", R1_ETH2_V6)
        before = _established(r1, r4)
        r1.cmd_raises("ip -6 addr del {}/64 dev r1-eth2".format(R1_ETH2_V6))
        _check_after(r1, r4, before, "unnumbered, global removed", global6=link_local)
    finally:
        _unnumbered_restore(r1, r4)


def test_unnumbered_global_in_use_removed():
    # Of two global addresses the one in use goes: the other one is sent.
    r1, r4 = _start("r4")
    r1.cmd_raises("ip -6 addr add {}/64 dev r1-eth2 nodad".format(R1_ETH2_V6))
    try:
        _wait_sending(r1, r4, "unnumbered, first global added", R1_ETH2_V6)
        r1.cmd_raises("ip -6 addr add {}/64 dev r1-eth2 nodad".format(R1_ETH2_V6_2))
        before = _established(r1, r4)
        r1.cmd_raises("ip -6 addr del {}/64 dev r1-eth2".format(R1_ETH2_V6))
        _check_after(
            r1,
            r4,
            before,
            "unnumbered, global in use removed",
            global6=R1_ETH2_V6_2,
        )
    finally:
        _unnumbered_restore(r1, r4)


# r5: an iBGP session with BFD on a shared link. The BFD session must keep
# its source address and stay single hop.


def _bfd_peer(r1):
    peers = json.loads(r1.vtysh_cmd("show bfd peers json"))
    for entry in peers:
        if entry.get("peer") == SESSIONS["r5"][0]:
            return entry
    return {}


def _bfd_is(r1, expected):
    return topotest.json_cmp(_bfd_peer(r1), expected)


def test_bfd_address_removed_and_added_again():
    r1, r5 = _start("r5")
    expected = {
        "local": R1_ETH3_V6,
        "multihop": False,
        "interface": "r1-eth3",
        "status": "up",
    }
    _, result = topotest.run_and_expect(
        functools.partial(_bfd_is, r1, expected), None, count=30, wait=1
    )
    assert result is None, "BFD with r5 before the change: {}".format(_bfd_peer(r1))
    before = _established(r1, r5)
    r1.cmd_raises(
        "ip -6 addr del {0}/64 dev r1-eth3 && "
        "ip -6 addr add {0}/64 dev r1-eth3 nodad".format(R1_ETH3_V6)
    )
    try:
        _, result = topotest.run_and_expect(
            functools.partial(_bfd_is, r1, expected), None, count=10, wait=0.5
        )
        logger.info("BFD after the change: %s", _bfd_peer(r1))
        assert result is None, "BFD with r5 after the change: {}".format(_bfd_peer(r1))
        _check_after(
            r1, r5, before, "BFD session, address removed and added", R1_ETH3_V6
        )
    finally:
        _restore(
            r1,
            r5,
            ["ip -6 addr add {}/64 dev r1-eth3 nodad".format(R1_ETH3_V6)],
            R1_ETH3_V6,
        )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
