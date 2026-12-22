#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
The TCP MSS of the listen sockets in a model bgpd from mss/. A listener
carries the smallest MSS of the passive peers of its own address family among
the instances it serves, recomputed whenever the peers it counts change.

r1 listens on the wildcard of both families. r2 is a neighbor of r1 over
IPv4 (192.0.2.2, passive, MSS 300) and over IPv6 (2001:db8:1::2, passive,
no MSS): each of r2's sessions comes in through r1's listener of its
family. r2 sees 288 where the listener carries 300 (300 less the
timestamp option, as in bgp_tcp_mss_passive) and the link's own, above
300, where it carries none. r3 is the neighbor of a view V that the test
makes and deletes: the view shares the listeners of the default VRF.

- Cold start and live edit: the IPv4 MSS reaches the IPv4 listener only.
- A neighbor bound to a peer-group with MSS and passive: the listener
  counts the MSS taken from the group, and drops it with the group's.
- A view with the only passive peer with an MSS: the shared listener
  carries it while the view runs and drops it when the view is deleted,
  while the base instance runs on.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.mgmt_edit import (
    edit_ok,
    vrf_xpath,
)
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bgpd]

TOPOLOGY = "mss"
V4 = "192.0.2.2"
V6 = "2001:db8:1::2"
# r1's addresses as r2 and r3 name them
R1_V4 = "192.0.2.1"
R1_V6 = "2001:db8:1::1"
R1_VIEW = "198.51.100.1"
# what the peer sees with MSS 300 on the listener (bgp_tcp_mss_passive)
SYNCED_300 = 288

VIEW = {
    "name": "V",
    "autonomous-system": 65009,
    "router-id": "10.0.0.9",
    "ebgp-requires-policy": False,
    "neighbor": [
        {
            "address": "198.51.100.3",
            "remote-as": "external",
            "timers": {"keepalive": 1, "holdtime": 3, "connect-retry": 1},
            "transport": {"passive-mode": True, "tcp-mss": 300},
        }
    ],
}
BASE = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2"), "s2": ("r1", "r3")}, mod.__name__)
    tgen.start_topology()
    for name, router in tgen.routers().items():
        router.load_frr_config(
            os.path.join(CWD, TOPOLOGY, name, "frr.conf"),
            extra_daemons=[("bgpd", "--model")],
        )
    tgen.start_router()


def teardown_module(mod):
    get_topogen().stop_topology()


def wait_for(check, what):
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "{}: {}".format(what, result)


def merge(router, bgp):
    "A merge of bgp into the base instance of router."
    edit_ok(
        router,
        "merge",
        vrf_xpath("default"),
        {"frr-vrf:vrf": [{"name": "default", "frr-bgp:bgp": bgp}]},
    )


def delete(router, xpath):
    "A delete of xpath below the base instance of router."
    edit_ok(router, "delete", BASE + xpath)


def neighbor(router, address):
    "router's answer about one neighbor (show bgp neighbors X json), {} if none."
    reply = json.loads(router.vtysh_cmd("show bgp neighbors {} json".format(address)))
    return reply.get(address, {})


def sessions(router, address):
    "The count of sessions router's neighbor address has had Established."
    return neighbor(router, address).get("connectionsEstablished", 0)


def established(router, address):
    "A check: router's session to address is Established."

    def check():
        state = neighbor(router, address).get("bgpState")
        if state == "Established":
            return None
        return "{} to {} is {}".format(router.name, address, state)

    return check


def synced(router, address, low, after=None):
    """A check: router's session to address is Established and sees the MSS
    of the listener it came in through: SYNCED_300 where low, else the
    link's own, above 300 (a missing field fails). after: a count of
    sessions (sessions()) that the session must come after."""

    def check():
        got = neighbor(router, address)
        if got.get("bgpState") != "Established":
            return "{} to {} is {}".format(router.name, address, got.get("bgpState"))
        if after is not None and got.get("connectionsEstablished", 0) <= after:
            return "{} to {}: still the session before the reset".format(
                router.name, address
            )
        mss = got.get("bgpTcpMssSynced")
        if not isinstance(mss, int):
            return "{} to {}: no bgpTcpMssSynced: {}".format(router.name, address, got)
        if low and mss != SYNCED_300:
            return "{} to {} sees MSS {}, {} was due".format(
                router.name, address, mss, SYNCED_300
            )
        if not low and mss <= 300:
            return "{} to {} sees MSS {}, the link's own was due".format(
                router.name, address, mss
            )
        return None

    return check


# r1's neighbor addresses of r2 to r2's addresses of r1
OF_R2 = {V4: R1_V4, V6: R1_V6}


def reconnect(r1, r2, *addresses):
    """r1 resets its sessions to r2's addresses: they come in again through
    a listener. The count of sessions r2 had before each (for synced())."""
    before = {address: sessions(r2, OF_R2[address]) for address in addresses}
    for address in addresses:
        r1.vtysh_cmd("clear bgp {}".format(address))
    return before


def new_session(r2, before, address, low, what):
    "r2's session to r1 of address comes after before and sees the MSS of low."
    wait_for(synced(r2, OF_R2[address], low, before[address]), what)


def test_each_family_its_own_mss_at_the_start():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r2 = tgen.gears["r2"]
    wait_for(synced(r2, R1_V4, True), "the IPv4 listener at the start")
    wait_for(synced(r2, R1_V6, False), "the IPv6 listener at the start")


def test_each_family_its_own_mss_by_a_live_edit():
    """The IPv4 MSS removed, then set again live: the IPv6 listener never
    carries it."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    delete(r1, "/neighbor[address='{}']/transport/tcp-mss".format(V4))
    before = reconnect(r1, r2, V4)
    new_session(r2, before, V4, False, "the IPv4 listener without the MSS")
    merge(r1, {"neighbor": [{"address": V4, "transport": {"tcp-mss": 300}}]})
    before = reconnect(r1, r2, V4, V6)
    new_session(r2, before, V4, True, "the IPv4 listener with the MSS again")
    new_session(r2, before, V6, False, "the IPv6 listener after the IPv4 edit")
    delete(r1, "/neighbor[address='{}']/transport/tcp-mss".format(V4))
    before = reconnect(r1, r2, V4)
    new_session(r2, before, V4, False, "the IPv4 listener without the MSS")


def test_a_neighbor_takes_the_mss_of_its_peer_group():
    """192.0.2.2 bound to MSS (passive, MSS 300): the IPv4 listener counts
    the MSS it took; the group's MSS removed, the listener drops it."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    before = {V4: sessions(r2, R1_V4)}
    merge(r1, {"neighbor": [{"address": V4, "group": "MSS"}]})
    # the bind resets the session itself where it changed it: clear it anyway
    r1.vtysh_cmd("clear bgp {}".format(V4))
    new_session(r2, before, V4, True, "the IPv4 listener with the group's MSS")
    delete(r1, "/group[name='MSS']/transport/tcp-mss")
    before = reconnect(r1, r2, V4)
    new_session(r2, before, V4, False, "the IPv4 listener without the group's MSS")


def test_a_view_shares_the_listener():
    """The view V with the only passive peer with an MSS: the listener of
    the default VRF carries it for the base instance's sessions too. r3
    tries to connect all the time: the kernel can take its connection
    before the commit has set the MSS on the listener. So the session looked
    at is one from after the first, by which the view runs."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2, r3 = tgen.gears["r1"], tgen.gears["r2"], tgen.gears["r3"]
    edit_ok(r1, "merge", "/frr-bgp:bgp", {"frr-bgp:bgp": {"view": [VIEW]}})
    wait_for(established(r3, R1_VIEW), "r3 in the view V")
    before = sessions(r3, R1_VIEW)
    r3.vtysh_cmd("clear bgp {}".format(R1_VIEW))
    wait_for(synced(r3, R1_VIEW, True, before), "r3 in the view V again")
    before = reconnect(r1, r2, V4)
    new_session(r2, before, V4, True, "the shared IPv4 listener with the view's MSS")


def test_the_deleted_view_takes_its_mss_along():
    """The view deleted, the base instance runs on: the shared listener
    drops the view's MSS, as at a start without the view."""
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    edit_ok(r1, "delete", "/frr-bgp:bgp/view[name='V']")

    def view_gone():
        out = r1.vtysh_cmd("show bgp views")
        return None if "V (AS" not in out else "the view V runs: {}".format(out)

    wait_for(view_gone, "the view V was not deleted")
    before = reconnect(r1, r2, V4, V6)
    new_session(r2, before, V4, False, "the shared IPv4 listener after the view")
    new_session(r2, before, V6, False, "the IPv6 listener after the view")


def test_memory_leak():
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
