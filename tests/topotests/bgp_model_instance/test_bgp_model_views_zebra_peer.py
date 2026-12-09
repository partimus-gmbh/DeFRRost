#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The router ID of the instances of the default VRF when the last
established peer of one of them goes.

r1 runs bgpd --model: a base instance with one neighbor, r2 (bgpd --model
as well), and a view v1 without one.
r1's only eligible IPv4 address is set in the kernel, not in the
configuration (r1/frr-kernel-address.conf), as in
test_bgp_model_views_zebra_restart.py.

zebra goes, then the base instance's session to r2 goes. zebra told
nothing new: no instance changes its router ID (bgp_zebra_disconnected(),
bgp_router_id_zebra_pending_apply()). When zebra is back it tells its
router ID and every instance takes it. A router ID zebra tells while an
instance has an established peer waits until that peer goes.
"""

import json

import pytest
from lib.mgmt_edit import edit_ok, edits_ok
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bgpd, pytest.mark.mgmtd]

ADDRESS = "192.0.2.1/24"
ZEBRA_ID = "192.0.2.1"
# loopback addresses rule over the others (router_id_get() of zebra), the
# higher one over the lower one
LOOPBACK_ID = "10.255.0.9"
LOOPBACK_ID_NEXT = "10.255.0.10"
PEER = "192.0.2.2"
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
TOP = "/frr-bgp:bgp"


@pytest.fixture(scope="module")
def tgen(request):
    "Setup/Teardown the environment and provide tgen argument to tests"
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        "frr-kernel-address.conf", extra_daemons=[("bgpd", "--model")]
    )
    tgen.gears["r2"].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    # after the start: it flushes the addresses of the interfaces
    # (removeIPs() in lib/topotest.py)
    tgen.gears["r1"].cmd_raises("ip address add %s dev r1-eth0" % ADDRESS)
    yield tgen
    tgen.stop_topology()


def bgpd_json(router, command):
    out = router.vtysh_cmd(command, daemon="bgpd")
    try:
        return json.loads(out)
    except ValueError as error:
        raise AssertionError("%s: no JSON (%s):\n%s" % (command, error, out))


def router_ids(router):
    "The router ID of the base instance and of the view v1."
    return {
        "base": bgpd_json(router, "show ip bgp json").get("routerId"),
        "v1": bgpd_json(router, "show ip bgp view v1 json").get("routerId"),
    }


@retry(retry_timeout=30)
def wait_router_ids(router, want):
    got = router_ids(router)
    return None if got == want else "router IDs %s where %s was due" % (got, want)


def peer_state(router):
    "The state of r1's session to r2."
    neighbor = bgpd_json(router, "show bgp neighbors %s json" % PEER)
    return neighbor.get(PEER, {}).get("bgpState")


@retry(retry_timeout=60)
def wait_established(router, want):
    got = peer_state(router)
    if (got == "Established") == want:
        return None
    return "session to %s %s where established %s was due" % (PEER, got, want)


@retry(retry_timeout=60)
def wait_bgpd_on_zebra(router):
    "bgpd is a client of the zebra that runs now."
    out = router.cmd("vtysh -c 'show zebra client summary'")
    return None if "bgp" in out else "bgpd is no client of zebra: %s" % out


def peer_instance(local_as, address, remote_as):
    "A base instance of AS local_as with the neighbor address, tried every 5 s."
    return {
        "autonomous-system": local_as,
        "neighbor": [
            {
                "address": address,
                "remote-as": remote_as,
                "timers": {"connect-retry": 5},
            }
        ],
    }


def r2_session(tgen, up):
    "r2 opens its session to r1 or shuts it down."
    neighbor = {"address": "192.0.2.1", "admin-state": "enable" if up else "disable"}
    edit_ok(tgen.gears["r2"], "merge", BGP, {"frr-bgp:bgp": {"neighbor": [neighbor]}})


def test_the_base_instance_has_a_session(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_bgpd_on_zebra(r1) is None
    edit_ok(
        tgen.gears["r2"],
        "merge",
        BGP,
        {"frr-bgp:bgp": peer_instance(65002, "192.0.2.1", 65001)},
    )
    edits_ok(
        r1,
        [
            ("merge", BGP, {"frr-bgp:bgp": peer_instance(65001, PEER, 65002)}),
            (
                "merge",
                TOP,
                {"frr-bgp:bgp": {"view": [{"name": "v1", "autonomous-system": 65010}]}},
            ),
        ],
    )
    assert wait_established(r1, True) is None
    assert wait_router_ids(r1, {"base": ZEBRA_ID, "v1": ZEBRA_ID}) is None


def test_a_session_that_goes_after_zebra_changes_no_router_id(tgen):
    """zebra goes, then the base instance's last established peer: the
    view and the base instance keep the router ID they run with."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r1.net.killRouterDaemons(["zebra"])
    # the next zebra tells another router ID: it shows whom it reached
    r1.cmd_raises("ip address add %s/32 dev lo" % LOOPBACK_ID)
    r2_session(tgen, False)
    assert wait_established(r1, False) is None
    # the FSM applies a pending router ID where the session leaves
    # Established (bgp_fsm_change_status()), before the state shows
    assert router_ids(r1) == {
        "base": ZEBRA_ID,
        "v1": ZEBRA_ID,
    }, "an instance changed its router ID though zebra told none"


def test_every_instance_takes_the_router_id_of_the_next_zebra(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    error = r1.net.startRouterDaemons(["zebra"], replay_config=False)
    assert error == "", "r1: starting zebra: %s" % error
    assert wait_bgpd_on_zebra(r1) is None
    assert wait_router_ids(r1, {"base": LOOPBACK_ID, "v1": LOOPBACK_ID}) is None


def test_an_established_peer_holds_the_router_id_until_it_goes(tgen):
    """zebra tells a router ID while the base instance has an established
    peer: the view takes it at once, the base instance when the peer
    goes."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    r2_session(tgen, True)
    assert wait_established(r1, True) is None
    r1.cmd_raises("ip address add %s/32 dev lo" % LOOPBACK_ID_NEXT)
    assert wait_router_ids(r1, {"base": LOOPBACK_ID, "v1": LOOPBACK_ID_NEXT}) is None
    assert peer_state(r1) == "Established", "the session went on its own"
    r2_session(tgen, False)
    assert wait_established(r1, False) is None
    assert (
        wait_router_ids(r1, {"base": LOOPBACK_ID_NEXT, "v1": LOOPBACK_ID_NEXT}) is None
    )
