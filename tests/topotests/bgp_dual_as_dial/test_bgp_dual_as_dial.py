#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
A neighbor with dual-as gets the AS that the other router expects, whoever
opens the connection.

r1 (AS 65000) has the local-as 65100 with dual-as toward r2 (AS 65200). In each
round r2 comes to expect the AS that r1 does not use, and both sessions start
at the same moment. Every packet needs 500 ms: when both routers open a
connection, the two cross, and each router has two OPENs of the other. Which of
the two connections goes on is the choice of the router identifiers (RFC 4271,
6.8). r1 is refused on it, and the next OPEN has the other AS.
"""

import os
import sys
import time

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import edits_ok, vrf_xpath
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

BGP = vrf_xpath("default", "/frr-bgp:bgp")
NEIGHBOR = BGP + "/neighbor[address='%s']"
ADDRESS = {"r1": "192.0.2.1", "r2": "192.0.2.2"}
OTHER = {"r1": "r2", "r2": "r1"}
# the AS of the instance and the local-as of each router
NUMBERS = {"r1": (65000, 65100), "r2": (65200, 65300)}
ROUNDS = 6
# one refusal, the start timer after it, the handshakes of 500 ms each way
SECONDS = 30


def build_topo(tgen):
    switch = tgen.add_switch("s1")
    switch.add_link(tgen.add_router("r1"))
    switch.add_link(tgen.add_router("r2"))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    for name, router in tgen.routers().items():
        router.cmd_raises("tc qdisc add dev %s-eth0 root netem delay 500ms" % name)
        router.vtysh_cmd("debug bgp neighbor-events")


def teardown_module(_mod):
    get_topogen().stop_topology()


def of(name):
    "The neighbor of a router, as it is in its configuration."
    return NEIGHBOR % ADDRESS[OTHER[name]]


def session(name):
    "What a router shows of its session."
    address = ADDRESS[OTHER[name]]
    router = get_topogen().gears[name]
    out = router.vtysh_cmd("show bgp neighbors %s json" % address, isjson=True)
    return out.get(address, {})


def up(expected):
    "Every router uses the AS that the other one expects, and the session is up."
    for name, number in expected.items():
        have = session(name)
        if have.get("bgpState") != "Established":
            return "%s is %s with AS %s" % (
                name,
                have.get("bgpState"),
                have.get("localAs"),
            )
        assert have["localAs"] == number, "%s opened with %s" % (name, have["localAs"])
    return None


def begin_a_round(expected):
    "Each router comes to expect these, and both start at the same moment."
    tgen = get_topogen()
    # nothing passes while the configuration changes
    for name, router in tgen.routers().items():
        router.cmd_raises("tc qdisc change dev %s-eth0 root netem loss 100%%" % name)
    for name, number in expected.items():
        edit = ("merge", of(OTHER[name]) + "/remote-as", {"frr-bgp:remote-as": number})
        edits_ok(tgen.gears[OTHER[name]], [edit])
    for name, router in tgen.routers().items():
        router.cmd_raises("tc qdisc change dev %s-eth0 root netem delay 500ms" % name)
    clears = [
        router.popen(["vtysh", "-c", "clear bgp *"])
        for router in tgen.routers().values()
    ]
    for clear in clears:
        clear.wait()


def set_up(dialling, first, both):
    """Which routers open a connection, which one has the lower identifier, and
    whether r2 has dual-as as well: r1 expects the AS that r2 uses."""
    tgen = get_topogen()
    for name, router in tgen.routers().items():
        number = 1 if name == first else 2
        passive = {"frr-bgp:passive-mode": name not in dialling}
        edits = [
            ("merge", BGP + "/router-id", {"frr-bgp:router-id": "10.0.0.%d" % number}),
            ("merge", of(name) + "/transport/passive-mode", passive),
        ]
        if name == "r2":
            edits.append(("remove", of(name) + "/local-as", None))
            if both:
                local = {"as-number": NUMBERS[name][1], "dual-as": True}
                local_as = {"frr-bgp:local-as": local}
                edits.append(("merge", of(name) + "/local-as", local_as))
        edits_ok(router, edits)


@pytest.mark.parametrize("both", [False, True], ids=["r1-has-it", "both-have-it"])
@pytest.mark.parametrize("first", ["r1", "r2"], ids=["r1-lower", "r2-lower"])
@pytest.mark.parametrize(
    "dialling",
    [("r1", "r2"), ("r1",), ("r2",)],
    ids=["both-dial", "r1-dials", "r2-dials"],
)
def test_the_other_as(dialling, first, both):
    "The session is up with the AS that the other router expects, in each round."
    set_up(dialling, first, both)
    took = []
    for number in range(ROUNDS):
        uses = session("r1")["localAs"]
        expected = {
            "r1": [n for n in NUMBERS["r1"] if n != uses][0],
            "r2": session("r2")["localAs"],
        }
        begin_a_round(expected)
        start = time.monotonic()
        _, result = topotest.run_and_expect(
            lambda wanted=expected: up(wanted), None, count=2 * SECONDS, wait=0.5
        )
        took.append(round(time.monotonic() - start, 1))
        assert result is None, "round %d, %s: %s" % (number + 1, took, result)
    topotest.logger.info("%s: up after %s seconds", (dialling, first, both), took)


if __name__ == "__main__":
    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
