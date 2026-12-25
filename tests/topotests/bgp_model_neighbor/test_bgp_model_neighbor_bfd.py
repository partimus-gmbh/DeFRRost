#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
BFD of the model's neighbors: one resolved configuration
keyed on bfd/enabled. Each leaf resolves alone; while enabled does not
resolve true the neighbor has no BFD session, whatever options a layer
sets, and the options set none up by themselves.

Seen at r2's bfdd (r2 runs `neighbor r1 bfd`): its BFD
peer 192.0.2.1 is up exactly while r1's bgpd has a BFD session to r2, and
it shows what r1 asks for (remote-detect-multiplier, remote-receive-
interval, remote-transmit-interval). The profile "slow" of r1's bfdd
sets a detect multiplier of 7: r2 sees 7 where r1's neighbor takes the
profile and sets no multiplier of its own. Changing BFD leaves the BGP
session alone.

An option changed while r1's BFD session to r2 runs reaches that session:
bfdd applies a new registration of the only client of a session to it
(bfdd_dest_register()), new intervals by a poll sequence. r2 sees the new
remote value from the same BFD session (its discriminators stay), and
neither its BFD nor its BGP session restarts. What r1's bgpd hands bfdd
(show bgp neighbors, peerBfdInfo) is checked as well.

wait-for-bfd-up (strict mode): with r2's BFD off, r1 holds the session
until its BFD session is up, so it does not come up; without strict mode
it does.

check-control-plane-failure is not observed: no bfdd shows the C bit it
received.
"""

import json
import os
import sys

import pytest
from lib import bfd_config
from lib.topogen import Topogen

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(CWD)

# pylint: disable=C0413
from neighbor_lib import (
    INSTANCE,
    R1,
    R2,
    backend,
    commit,
    established,
    loads_ok,
    neighbor,
    peer,
    remove,
    session,
    stays_up,
    wait_for,
)

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd, pytest.mark.bfdd]

NEIGHBOR = "/neighbor[address='%s']" % R2
GROUP = "/group[name='G']"
# r1's frr-bfd profile "slow" and r2's "calm". A loaded runner must not take
# a BFD session down by its detect time (RFC 5880 6.8.4): the local
# required receive interval or the remote's transmit interval, the larger,
# times the remote's multiplier. r2 detects r1 after 7 x 1000 ms under
# "slow" alone, 4 x 1000 ms with the neighbor's multiplier 4, 4 x 1500 ms
# with its transmit interval 1500; r1 detects r2 after 5 x 1000 ms, then
# 5 x 1200 ms with G's receive interval 1200. A stall of r1's or r2's bfdd
# longer than that fails the cases that keep the BGP session.
SLOW = 7
SLOW_PROFILE = [
    bfd_config.profile("slow") + " detect-multiplier %d" % SLOW,
    bfd_config.profile("slow") + " receive-interval 1000",
    bfd_config.profile("slow") + " transmit-interval 1000",
]
CALM_PROFILE = [bfd_config.profile("calm") + " detect-multiplier 5"]
MULTIPLIER, RX, TX = 4, 1200, 1500


@pytest.fixture(scope="module")
def tgen(request):
    "r1 and r2 (bgpd --model), both with bfdd, on one switch."
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(extra_daemons=[("bgpd", "--model"), "bfdd"])
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model"), "bfdd"])
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def bfd_peer(router, address):
    "router's bfdd session to address (show bfd peers json), {} if none."
    for entry in json.loads(router.vtysh_cmd("show bfd peers json")):
        if entry.get("peer") == address:
            return entry
    return {}


def present(r1, r2, **remote):
    """A check: r1 runs a BFD session to r2, r2's bfdd sees it up, and r2
    sees each value of remote (remote-detect-multiplier=7 as
    remote_detect_multiplier=7)."""

    def check():
        got = bfd_peer(r2, R1)
        if got.get("status") != "up":
            return "r2's BFD peer r1 is %s" % got.get("status")
        for name, value in remote.items():
            key = name.replace("_", "-")
            if got.get(key) != value:
                return "r2 sees %s %s, not %s" % (key, got.get(key), value)
        return None

    return check


def same_bfd(r2, before):
    """A check: r2's BFD peer r1 is the session of before (a bfd_peer()):
    the same discriminators at both ends, up."""

    def check():
        got = bfd_peer(r2, R1)
        if got.get("status") != "up":
            return "r2's BFD peer r1 is %s" % got.get("status")
        ids = (got.get("id"), got.get("remote-id"))
        if ids != (before.get("id"), before.get("remote-id")):
            return "r1's BFD session was made again: %s -> %s" % (
                (before.get("id"), before.get("remote-id")),
                ids,
            )
        return None

    return check


def handed(r1, **wanted):
    """A check: r1's bgpd runs its BFD session to r2 with each value of
    wanted (peerBfdInfo of show bgp neighbors: detectMultiplier=4 as
    detectMultiplier=4)."""

    def check():
        got = neighbor(r1, R2).get("peerBfdInfo", {})
        for name, value in wanted.items():
            if got.get(name) != value:
                return "r1's bgpd hands bfdd %s %s, not %s" % (
                    name,
                    got.get(name),
                    value,
                )
        return None

    return check


def absent(r1, r2):
    "A check: r1's bfdd has no session to r2, and r2's bfdd sees none up."

    def check():
        if bfd_peer(r1, R2):
            return "r1's bfdd has a session to r2: %s" % bfd_peer(r1, R2)
        if bfd_peer(r2, R1).get("status") == "up":
            return "r2's BFD peer r1 is up"
        return None

    return check


def test_the_configuration_loads(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    loads_ok(tgen)
    wait_for(backend(tgen.gears["r1"]), "bgpd is no backend of mgmtd")


def test_enabled_false_under_the_group_profile(tgen):
    "G enables BFD with the profile, r2's own enabled false: no BFD session."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    bfd_config.commit(r1, SLOW_PROFILE)
    bfd_config.commit(r2, CALM_PROFILE)
    peer(r2, 65002, {"bfd": {"enabled": True, "profile": "calm"}})
    tree = dict(INSTANCE)
    tree["group"] = [
        {
            "name": "G",
            "remote-as": "external",
            "timers": {"connect-retry": 1},
            "bfd": {"enabled": True, "profile": "slow"},
        }
    ]
    tree["neighbor"] = [{"address": R2, "group": "G", "bfd": {"enabled": False}}]
    commit(r1, tree)
    wait_for(established(r2, R1), "r2 never reached r1")
    wait_for(absent(r1, r2), "r1 runs BFD for a neighbor with enabled false")


def test_the_group_enables_it_with_its_profile(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    remove(r1, NEIGHBOR + "/bfd/enabled")
    wait_for(
        present(r1, r2, remote_detect_multiplier=SLOW), "no BFD with G's profile at r2"
    )
    wait_for(stays_up(r2, R1, before), "enabling BFD reset the BGP session")


def test_each_option_alone(tgen):
    """The neighbor's multiplier over the profile, G's receive interval,
    the neighbor's transmit interval: each reaches the running BFD session
    and shows at r2 as its remote value, the BFD session at r2 the same one,
    the BGP session at r2 untouched. A stall of r1's or r2's bfdd longer
    than the detect time (4 to 7 s, see SLOW_PROFILE) would fail it."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = session(r2, R1)
    bfd_before = bfd_peer(r2, R1)
    commit(
        r1, {"neighbor": [{"address": R2, "bfd": {"detect-multiplier": MULTIPLIER}}]}
    )
    wait_for(
        handed(r1, detectMultiplier=MULTIPLIER, profile="slow"),
        "the multiplier did not reach r1's BFD session",
    )
    wait_for(
        present(r1, r2, remote_detect_multiplier=MULTIPLIER),
        "the multiplier did not reach r2",
    )
    commit(r1, {"group": [{"name": "G", "bfd": {"receive-interval": RX}}]})
    wait_for(
        handed(r1, detectMultiplier=MULTIPLIER, rxMinInterval=RX),
        "G's interval did not reach r1's BFD session",
    )
    wait_for(
        present(
            r1, r2, remote_detect_multiplier=MULTIPLIER, remote_receive_interval=RX
        ),
        "G's interval did not reach r2",
    )
    commit(r1, {"neighbor": [{"address": R2, "bfd": {"transmit-interval": TX}}]})
    wait_for(
        handed(r1, detectMultiplier=MULTIPLIER, rxMinInterval=RX, txMinInterval=TX),
        "the transmit interval did not reach r1's BFD session",
    )
    wait_for(
        present(
            r1,
            r2,
            remote_detect_multiplier=MULTIPLIER,
            remote_receive_interval=RX,
            remote_transmit_interval=TX,
        ),
        "the transmit interval did not reach r2",
    )
    wait_for(same_bfd(r2, bfd_before), "r2's BFD session to r1 restarted")
    wait_for(stays_up(r2, R1, before), "a BFD option reset the BGP session")


def test_the_group_disables_it(tgen):
    "G's enabled false, the neighbor unset: no BFD, its options stay dormant."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"group": [{"name": "G", "bfd": {"enabled": False}}]})
    wait_for(absent(r1, r2), "BFD stayed under G's enabled false")


def test_the_neighbor_enables_it_under_the_disabled_group(tgen):
    """The neighbor's own true over G's false. The new BFD session carries
    each option as it resolves, seen at r2: the neighbor's multiplier over
    G's profile, G's receive interval, the neighbor's transmit interval."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    commit(r1, {"neighbor": [{"address": R2, "bfd": {"enabled": True}}]})
    wait_for(
        present(
            r1,
            r2,
            remote_detect_multiplier=MULTIPLIER,
            remote_receive_interval=RX,
            remote_transmit_interval=TX,
        ),
        "the neighbor's own enabled brought no BFD with its options",
    )


def test_unset_everywhere_is_off(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r1, GROUP + "/bfd/enabled")
    remove(r1, NEIGHBOR + "/bfd/enabled")
    wait_for(absent(r1, r2), "BFD stayed with enabled unset everywhere")
    wait_for(established(r2, R1), "the BGP session is down")


def test_wait_for_bfd_up_holds_the_session(tgen):
    """r2 stops BFD. With wait-for-bfd-up r1 holds every connection while
    its BFD session is down; without it the session comes up."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    remove(r2, "/neighbor[address='%s']/bfd" % R1)
    commit(
        r1,
        {
            "neighbor": [
                {
                    "address": R2,
                    "bfd": {
                        "enabled": True,
                        "wait-for-bfd-up": True,
                        "wait-for-bfd-up-time": 600,
                    },
                }
            ]
        },
    )
    r1.vtysh_cmd("clear bgp %s" % R2)

    def held():
        got = json.loads(r1.vtysh_cmd("show bgp neighbors %s json" % R2)).get(R2, {})
        if got.get("bgpState") == "Established":
            return "r1's session to r2 is Established"
        if bfd_peer(r1, R2).get("status") == "up":
            return "r1's BFD session to r2 is up"
        if not bfd_peer(r1, R2):
            return "r1's bfdd has no session to r2"
        return None

    wait_for(held, "r1 did not hold the session for BFD")
    assert established(r2, R1)() is not None
    remove(r1, NEIGHBOR + "/bfd/wait-for-bfd-up")
    wait_for(established(r2, R1), "without wait-for-bfd-up the session stayed down")
