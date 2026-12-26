#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
# r1 and r2 run an eBGP multihop session between the addresses of their
# interfaces src0 (update-source src0), with BFD. zebra reports a change of
# the flags of r1's source address as a delete followed by an add. The BFD
# session must live through it: bfdd keeps the same session on both sides
# (same discriminator, no down event) and BGP does not reset.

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

ADDR = {"r1": "10.0.0.1", "r2": "10.0.0.2"}
PEER = {"r1": "r2", "r2": "r1"}


def build_topo(tgen):
    tgen.add_router("r1")
    tgen.add_router("r2")
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.gears["r1"])
    switch.add_link(tgen.gears["r2"])


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for rname, router in tgen.routers().items():
        router.cmd_raises("ip link add src0 type dummy && ip link set src0 up")
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(rname)),
            extra_daemons=[("bgpd", "--model")],
        )

    tgen.start_router()

    for rname, router in tgen.routers().items():
        other = PEER[rname]
        topotest.add_kernel_route(
            router, "{}/32 via 10.0.12.{}".format(ADDR[other], other[1])
        )


def teardown_module(mod):
    get_topogen().stop_topology()


def _bgp(router):
    key = ADDR[PEER[router.name]]
    output = json.loads(router.vtysh_cmd("show bgp neighbors {} json".format(key)))
    return output.get(key, {})


def _bfd(router):
    peer = ADDR[PEER[router.name]]
    counters = json.loads(router.vtysh_cmd("show bfd peers counters json"))
    peers = json.loads(router.vtysh_cmd("show bfd peers json"))
    entry = {}
    for item in peers:
        if item.get("peer") == peer:
            entry.update(item)
    for item in counters:
        if item.get("peer") == peer:
            entry.update(item)
    return entry


def _state(router):
    bgp = _bgp(router)
    bfd = _bfd(router)
    return {
        "bgpState": bgp.get("bgpState"),
        "established": bgp.get("connectionsEstablished"),
        "bfdId": bfd.get("id"),
        "bfdStatus": bfd.get("status"),
        "bfdLocal": bfd.get("local"),
        "bfdMultihop": bfd.get("multihop"),
        "bfdSessionDown": bfd.get("session-down"),
    }


def _address_adds_seen(router):
    # bgpd logs every address add it receives (debug bgp zebra).
    log = router.run("cat {}/bgpd.log".format(router.gearlogdir))
    needle = "Rx Intf address add VRF default IF src0 addr {}/32".format(
        ADDR[router.name]
    )
    return log.count(needle)


def _up(router):
    state = _state(router)
    ok = state["bgpState"] == "Established" and state["bfdStatus"] == "up"
    return None if ok else state


def test_source_address_flags_changed():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    for router in (r1, r2):
        _, result = topotest.run_and_expect(
            functools.partial(_up, router), None, count=60, wait=1
        )
        assert result is None, "{}: BGP and BFD not up: {}".format(router.name, result)

    before = {"r1": _state(r1), "r2": _state(r2)}
    logger.info("before: %s", before)
    assert before["r1"]["bfdLocal"] == ADDR["r1"], before
    assert before["r1"]["bfdMultihop"] is True, before
    adds = _address_adds_seen(r1)

    r1.cmd_raises(
        "ip addr change {0}/32 dev src0 noprefixroute && "
        "ip addr change {0}/32 dev src0".format(ADDR["r1"])
    )

    # bgpd received the add that ends the change.
    def _add_seen():
        return None if _address_adds_seen(r1) > adds else False

    _, result = topotest.run_and_expect(_add_seen, None, count=20, wait=0.5)
    assert result is None, "bgpd never got the address add back"

    # r1's BFD session is the one from before, up, from the same source,
    # and neither side counts a down event or resets BGP. A deregistered
    # session shows within the BFD detection time (a new discriminator, a
    # down count, a reset): watch the counters well past it.
    def _changed():
        now = {"r1": _state(r1), "r2": _state(r2)}
        return now if now != before else None

    _, result = topotest.run_and_expect(_changed, "never", count=10, wait=0.5)
    after = {"r1": _state(r1), "r2": _state(r2)}
    logger.info("after: %s", after)
    assert result is None, "the BFD or BGP session changed: before {}, after {}".format(
        before, after
    )


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
