#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# r1 sends 2001:db8:200::/64 and 2001:db8:201::/64 to r2 and r3 (eBGP over
# IPv6 global addresses on two links, advertisement interval 30 s), the two
# sessions share one update group. The prefixes are networks that need a
# route in the RIB: r1 has blackhole routes for them.
#
# r1 withdraws 2001:db8:200::/64 right after an update, so the withdrawal
# waits for the advertisement interval. Meanwhile r1's address on the link to
# r3 becomes a /128 (with a host route to r3): r3 is no longer on a shared
# network and moves to an update group of its own. The withdrawal must reach
# r3 as it reaches r2.

import os
import sys
import json
import pytest

pytestmark = [pytest.mark.bgpd]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger

WITHDRAWN = "2001:db8:200::/64"
UPDATED = "2001:db8:201::/64"
R2 = "2001:db8:12::2"
R3 = "2001:db8:13::3"


def build_topo(tgen):
    for rname in ("r1", "r2", "r3"):
        tgen.add_router(rname)
    for index, peer in enumerate(("r2", "r3"), start=1):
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
    tgen.gears["r1"].cmd_raises("ip -6 route add blackhole {}".format(WITHDRAWN))


def teardown_module(mod):
    get_topogen().stop_topology()


def _has(router, prefix):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv6 unicast {} json".format(prefix))
    )
    return bool(output.get("paths"))


def _best(router, prefix):
    output = json.loads(
        router.vtysh_cmd("show bgp ipv6 unicast {} json".format(prefix))
    )
    return any(
        path.get("bestpath", {}).get("overall") for path in output.get("paths", [])
    )


def _groups(r1):
    reply = json.loads(r1.vtysh_cmd("show bgp ipv6 unicast update-groups json"))
    groups = []
    for group in reply.get("default", {}).values():
        peers = set()
        for subgroup in group.get("subGroup", []):
            peers.update(subgroup.get("peers", []))
        groups.append(sorted(peers))
    return groups


def _together(r1):
    return any(R2 in peers and R3 in peers for peers in _groups(r1))


def _established(r1, addr):
    output = json.loads(r1.vtysh_cmd("show bgp neighbors {} json".format(addr)))
    return output.get(addr, {}).get("connectionsEstablished")


def _wait(func, what, count=60, wait=1):
    _, result = topotest.run_and_expect(func, None, count=count, wait=wait)
    assert result is None, "{}: {}".format(what, result)


def test_moved_peer_gets_queued_withdrawal():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]

    _wait(
        lambda: None if _has(r2, WITHDRAWN) and _has(r3, WITHDRAWN) else False,
        "r2 and r3 never got {}".format(WITHDRAWN),
    )
    _wait(
        lambda: None if _together(r1) else _groups(r1),
        "r2 and r3 never shared an update group",
    )
    before = {addr: _established(r1, addr) for addr in (R2, R3)}

    # An update now starts the advertisement interval, the withdrawal
    # right after it waits for the interval.
    r1.cmd_raises("ip -6 route add blackhole {}".format(UPDATED))
    _wait(
        lambda: None if _has(r2, UPDATED) and _has(r3, UPDATED) else False,
        "r2 and r3 never got {}".format(UPDATED),
        count=40,
    )
    r1.cmd_raises("ip -6 route del blackhole {}".format(WITHDRAWN))
    # r1 has no best path for it any more: the withdrawal is queued.
    _wait(
        lambda: None if not _best(r1, WITHDRAWN) else False,
        "r1 kept a best path for {}".format(WITHDRAWN),
        count=20,
        wait=0.2,
    )

    # r3 leaves the shared network: a /128 and a host route to r3.
    r1.cmd_raises(
        "ip -6 route add {0}/128 dev r1-eth1 && "
        "ip -6 addr del 2001:db8:13::1/64 dev r1-eth1 && "
        "ip -6 addr add 2001:db8:13::1/128 dev r1-eth1 nodad".format(R3)
    )
    _wait(
        lambda: None if not _together(r1) else _groups(r1),
        "r3 never left r2's update group",
        count=20,
        wait=0.5,
    )
    held = _has(r2, WITHDRAWN)
    logger.info("after the move: r2 holds %s: %s", WITHDRAWN, held)
    assert held, (
        "r2 lost {} before r3 moved, the withdrawal was not held "
        "back: the run does not show the case".format(WITHDRAWN)
    )

    _wait(
        lambda: None if not _has(r2, WITHDRAWN) else False,
        "r2 kept {}".format(WITHDRAWN),
        count=45,
    )

    def _r3_without():
        return None if not _has(r3, WITHDRAWN) else "r3 holds it"

    _, result = topotest.run_and_expect(_r3_without, None, count=10, wait=1)
    after = {addr: _established(r1, addr) for addr in (R2, R3)}
    logger.info("sessions before %s after %s, groups %s", before, after, _groups(r1))
    assert after == before, "a session was reset: {} -> {}".format(before, after)
    assert result is None, "r3 kept {} after r2 lost it".format(WITHDRAWN)


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
