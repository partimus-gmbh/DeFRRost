#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
A BFD session that several clients share without a configured entry runs,
of each ordered setting, the most demanding value any client asks for. A
client asks for its own value, else its own profile's, else the default.
r1 and r2 run a model bgpd with BFD for the neighbor, detect multiplier 3
and intervals of 1000 ms. On r1, staticd registers the same session as
well (a static route through r2 with bfd), so that two clients hold it.
The profiles are frr-bfd's.

- staticd joins asking for the defaults: the running session tightens to
  300 ms without going down.
- bgpd asks for multiplier 5, receive 1000 ms and transmit 200 ms: the
  session runs staticd's multiplier 3 and receive 300 ms, and bgpd's
  transmit 200 ms.
- bgpd names profile slow and keeps its own values, staticd names profile
  fast: the session runs fast's multiplier and receive interval and
  bgpd's transmit interval.
- a configured entry without a profile takes the session: it runs the
  defaults, the clients' profiles do not reach it. The entry deleted, the
  session runs what the clients ask for again.
- staticd's route removed: bgpd is the session's only client, its own
  values run (r2 sees r1's multiplier 5 on the same session).
- the control plane independent bit is sent while any client asks for it,
  in either order of registration, also when a client that does not ask
  leaves or joins again.
"""

import json
import os
import sys

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import static_model
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.md_cli import md_ok
from lib.mgmt_edit import edit_ok

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd, pytest.mark.staticd]

R1 = "192.168.1.1"
R2 = "192.168.1.2"
STATIC_PREFIX = "10.9.9.0/24"


def setup_module(mod):
    tgen = Topogen({"s1": ("r1", "r2")}, mod.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(extra_daemons=["bfdd", ("bgpd", "--model")])
    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def wait_for(check, what):
    "Run check until it answers None, at most 60 times a second apart."
    _, result = topotest.run_and_expect(check, None, count=60, wait=1)
    assert result is None, "%s: %s" % (what, result)


def bfd_peer(router, address):
    "router's bfdd session to address (show bfd peers json), {} if none."
    for peer in json.loads(router.vtysh_cmd("show bfd peers json")):
        if peer.get("peer") == address:
            return peer
    return {}


def notifications(router, address):
    """How many notifications router's bfdd sent its clients for the
    session to address: bfdd answers each registration with one."""
    out = json.loads(router.vtysh_cmd("show bfd peer %s counters json" % address))
    return out["zebra-notifications"]


def bfd_timers(router, address, multiplier, rx, tx, profile=None):
    "router's BFD timers and profile for its BGP neighbor address."
    bfd = {
        "detect-multiplier": multiplier,
        "receive-interval": rx,
        "transmit-interval": tx,
    }
    if profile:
        bfd["profile"] = profile
    edit_ok(
        router,
        "merge",
        "/frr-services:services",
        {
            "frr-services:services": {
                "l3vpn": [
                    {
                        "name": "default",
                        "frr-bgp:bgp": {"neighbor": [{"address": address, "bfd": bfd}]},
                    }
                ]
            }
        },
    )


def registered(what, configure):
    """Run configure on r1 and wait until r1's bfdd processed the
    registration it makes (one notification more for the session to r2)."""
    r1 = get_topogen().gears["r1"]
    count = notifications(r1, R2)
    configure(r1)

    def check():
        now = notifications(r1, R2)
        return None if now > count else "r1's bfdd sent %s notifications" % now

    wait_for(check, "r1's bfdd did not process the registration of %s" % what)


def r2_sees(multiplier, before=None):
    """A check: r2's BFD peer r1 is up with r1's multiplier as remote value,
    and, with before (a bfd_peer()), the same session."""
    r2 = get_topogen().gears["r2"]

    def check():
        got = bfd_peer(r2, R1)
        if got.get("status") != "up":
            return "r2's BFD peer r1 is %s" % got.get("status")
        if before and (got.get("id"), got.get("remote-id")) != (
            before.get("id"),
            before.get("remote-id"),
        ):
            return "the BFD session was made again: %s -> %s" % (
                (before.get("id"), before.get("remote-id")),
                (got.get("id"), got.get("remote-id")),
            )
        if got.get("remote-detect-multiplier") != multiplier:
            return "r2 sees multiplier %s, not %s" % (
                got.get("remote-detect-multiplier"),
                multiplier,
            )
        return None

    return check


def downs(router, address):
    "How often router's session to address went down."
    out = json.loads(router.vtysh_cmd("show bfd peer %s counters json" % address))
    return out["session-down"]


def r1_session():
    "r1's session to r2: its discriminator and how often it went down."
    r1 = get_topogen().gears["r1"]
    return {"id": bfd_peer(r1, R2).get("id"), "downs": downs(r1, R2)}


def r1_runs(want, since=None):
    """A check: r1's session to r2 is up and runs the values of want, and,
    with since (an r1_session()), it is that session and did not go down."""
    r1 = get_topogen().gears["r1"]

    def check():
        peer = bfd_peer(r1, R2)
        if peer.get("status") != "up":
            return "r1's BFD peer r2 is %s" % peer.get("status")
        got = {key: peer.get(key) for key in want}
        if got != want:
            return "r1's session runs %s, not %s" % (got, want)
        if since and r1_session() != since:
            return "r1's session was %s, now %s" % (since, r1_session())
        return None

    return check


def test_the_session_comes_up_with_bgp_alone():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    wait_for(r2_sees(3), "r1's BFD session never came up at r2")
    want = {"detect-multiplier": 3, "transmit-interval": 1000, "receive-interval": 1000}
    wait_for(r1_runs(want), "r1's session does not run bgpd's settings")


def test_staticd_joins_the_session_tightens():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    before = r1_session()
    registered(
        "the static route",
        lambda r1: static_model.vtysh_cmd(
            r1, "configure terminal\nip route %s %s bfd" % (STATIC_PREFIX, R2)
        ),
    )
    want = {"detect-multiplier": 3, "transmit-interval": 300, "receive-interval": 300}
    wait_for(
        r1_runs(want, before),
        "staticd's defaults do not run the shared session, or it went down",
    )


def test_staticd_shares_the_session_bgp_changes_its_settings():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    before = r1_session()
    registered(
        "bgpd's multiplier 5, receive 1000, transmit 200",
        lambda r1: bfd_timers(r1, R2, 5, 1000, 200),
    )
    want = {"detect-multiplier": 3, "transmit-interval": 200, "receive-interval": 300}
    wait_for(
        r1_runs(want, before),
        "the shared session does not run the most demanding value of each setting",
    )


def test_each_client_asks_through_its_own_profile():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    md_ok(
        r1,
        [
            "edit-config exclusive",
            '/configure bfd profile "slow" detect-multiplier 10',
            '/configure bfd profile "slow" transmit-interval 2000',
            '/configure bfd profile "slow" receive-interval 2000',
            '/configure bfd profile "fast" detect-multiplier 4',
            '/configure bfd profile "fast" receive-interval 250',
            "commit",
            "exit all",
            "quit-config",
        ],
    )
    before = r1_session()
    registered(
        "bgpd's profile slow beside its own values",
        lambda r1: bfd_timers(r1, R2, 5, 1000, 200, profile="slow"),
    )
    registered(
        "staticd's profile fast",
        lambda r1: static_model.vtysh_cmd(
            r1,
            "configure terminal\nip route %s %s bfd profile fast" % (STATIC_PREFIX, R2),
        ),
    )
    want = {"detect-multiplier": 4, "transmit-interval": 200, "receive-interval": 250}
    wait_for(
        r1_runs(want, before),
        "the shared session does not run what each client asks for through its profile",
    )


def test_a_configured_entry_runs_with_its_own_profile_or_none():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    entry = '/configure services l3vpn "default" bfd single-hop %s "r1-eth0"' % R2
    since = r1_session()
    md_ok(r1, ["edit-config exclusive", entry, "commit", "exit all", "quit-config"])
    want = {"detect-multiplier": 3, "transmit-interval": 300, "receive-interval": 300}
    wait_for(
        r1_runs(want, since),
        "an entry without a profile does not run the defaults beside the clients' profiles",
    )
    md_ok(
        r1,
        [
            "edit-config exclusive",
            "delete " + entry,
            "commit",
            "exit all",
            "quit-config",
        ],
    )
    want = {"detect-multiplier": 4, "transmit-interval": 200, "receive-interval": 250}
    wait_for(
        r1_runs(want, since),
        "the session of the deleted entry does not run what its clients ask for",
    )


def test_staticd_leaves_bgp_s_settings_run():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    before = bfd_peer(tgen.gears["r2"], R1)
    since = r1_session()
    static_model.vtysh_cmd(
        tgen.gears["r1"], "configure terminal\nno ip route %s %s" % (STATIC_PREFIX, R2)
    )
    wait_for(
        r2_sees(5, before),
        "the session left to bgpd alone does not run bgpd's multiplier",
    )
    want = {"detect-multiplier": 5, "transmit-interval": 200, "receive-interval": 1000}
    wait_for(
        r1_runs(want, since),
        "the session left to bgpd alone does not relax to bgpd's own values",
    )


def bgp_bfd(bfd):
    "Merge bfd into r1's BFD settings of its BGP neighbor r2."
    edit_ok(
        get_topogen().gears["r1"],
        "merge",
        "/frr-services:services",
        {
            "frr-services:services": {
                "l3vpn": [
                    {
                        "name": "default",
                        "frr-bgp:bgp": {"neighbor": [{"address": R2, "bfd": bfd}]},
                    }
                ]
            }
        },
    )


def static_route(add):
    "Add or remove staticd's route through r2 with BFD on r1."
    command = "ip route %s %s bfd" % (STATIC_PREFIX, R2)
    static_model.vtysh_cmd(
        get_topogen().gears["r1"],
        "configure terminal\n" + (command if add else "no " + command),
    )


def bfd_state(router, address):
    "router's entry of the frr-bfd session list to address, {} if none."
    out = router.vtysh_cmd("show mgmt get-data /frr-bfd:bfd/session json")
    tree = json.loads(out) if out.strip() else {}
    for session in tree.get("frr-bfd:bfd", {}).get("session", []):
        if session.get("address") == address:
            return session
    return {}


def cbit(want, clients, what):
    """Wait until r1's session to r2 has clients clients and sends the C bit
    as want says, and r2 sees that bit from r1."""
    tgen = get_topogen()

    def check():
        session = bfd_state(tgen.gears["r1"], R2)
        if session.get("local-state") != "up":
            return "r1's BFD session to r2 is %s" % session.get("local-state")
        got = (session.get("client-count"), session.get("control-plane-independent"))
        if got != (clients, want):
            return "r1's session has clients and C bit %s, not %s" % (
                got,
                (clients, want),
            )
        remote = bfd_state(tgen.gears["r2"], R1).get("remote-control-plane-independent")
        if remote != want:
            return "r2 sees the C bit %s from r1, not %s" % (remote, want)
        return None

    wait_for(check, what)


def test_the_c_bit_where_any_client_asks_for_it():
    """
    The control plane independent bit of the shared session is set while
    any client asks for it, whichever registered last, and a client that
    stays gets its bit back when another leaves.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    registered(
        "bgpd asks for the C bit",
        lambda r1: bgp_bfd({"check-control-plane-failure": True}),
    )
    cbit(True, 1, "bgpd alone asks for the C bit, the session does not send it")

    registered("staticd joins without it", lambda r1: static_route(True))
    cbit(True, 2, "staticd registered after bgpd: the C bit is not sent")

    bgp_bfd({"enabled": False})
    cbit(False, 1, "bgpd left: staticd alone does not ask for the C bit")

    registered(
        "bgpd comes back asking for the C bit",
        lambda r1: bgp_bfd({"enabled": True}),
    )
    cbit(True, 2, "bgpd registered after staticd: the C bit is not sent")

    static_route(False)
    cbit(True, 1, "staticd left: bgpd's C bit is not sent")

    registered("staticd joins again", lambda r1: static_route(True))
    cbit(True, 2, "staticd registered again: the C bit is not sent")

    registered(
        "bgpd stops asking for the C bit",
        lambda r1: bgp_bfd({"check-control-plane-failure": False}),
    )
    cbit(False, 2, "no client asks for the C bit, the session sends it")


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
