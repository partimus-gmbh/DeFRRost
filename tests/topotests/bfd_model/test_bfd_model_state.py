#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
frr-bfd's state of bfdd's sessions, read through mgmtd's frontend.

r1 runs frr-bfd's sessions and bgpd's, r2 answers the two sessions to it
(a classic peer and bgpd).

- /frr-bfd:bfd/session holds every session of bfdd keyed by its local
  discriminator: a configured session of each kind, one bgpd asks for
  alone, one that an entry and bgpd both hold. Each gives its identity,
  who holds it, its states and intervals, the authentication it runs with
  and its counters.
- The counters of a session that is Up move. send-failures counts the
  control packets that do not go out.
- detection-time is given while the session times its peer's packets
  only: not in demand mode, not down without word of the peer, not shut
  down.
- bfdd sends session-state-change at each change of a session's local
  state, with the session's identity and the old and new state: a
  frontend client that listens sees a session go Down and come Up again.
- One commit runs a session once, from the settings it ends with: a
  profile disabled while the session's entry enables it, or a session
  moved off a profile that is disabled, leaves an Up session Up. A commit
  that changes a key chain alone resolves its session once. A resolve
  takes the key chain first and ends with the administrative state.
- A state entry goes when its session goes.
- A query while sessions come and go gives whole entries, each once, and
  every session that stays.
- A query of a thousand sessions gives each once and whole, a query
  after the commit that deletes them gives exactly the sessions that
  stay.
- The local-discriminator of each configured entry leads to the state
  entry of its session.
"""

import json
import os
import threading
from decimal import Decimal

import pytest
from lib import bfd_config, key_chain_config, topotest
from lib.md_cli import md_ok
from lib.mgmt_edit import config_loads_ok, edit_ok
from lib.scapy_capture import start_capture, stop_capture
from lib.topogen import Topogen
from lib.topolog import logger
from munet.base import Timeout
from munet.testing.util import readline, retry
from scapy.all import IPv6, rdpcap

pytestmark = [pytest.mark.bfdd, pytest.mark.bgpd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))
FE_CLIENT = CWD + "/../lib/fe_client.py"

L3 = '/configure vrf "default" bfd'
SHOP_DOWN = L3 + ' single-hop 10.0.1.9 "r1-eth0"'
SHOP_BOTH = L3 + ' single-hop 10.0.1.2 "r1-eth0"'
MHOP = L3 + " multi-hop 10.0.9.9 10.0.1.1"
SBFD = L3 + ' sbfd "S1"'
SBFD_ECHO = L3 + ' sbfd "E1"'
SESSION = "/frr-bfd:bfd/session"
L3VPN_BFD = "/frr-vrf:vrf[name='default']/frr-bfd:bfd"
NOTIFICATION = "/frr-bfd:session-state-change"
BGP = "/frr-vrf:vrf[name='default']/frr-bgp:bgp"
R2_PEER = bfd_config.single_hop("10.0.1.1", "r2-eth0")

ENTRIES = [
    SHOP_DOWN,
    SHOP_BOTH,
    MHOP + ' authentication key-chain "KC"',
    SBFD + " source-address 10.0.1.1",
    SBFD + " initiator address 10.0.1.2",
    SBFD + " initiator remote-discriminator 777",
    SBFD + " srv6 source-address 2001:db8:1::1",
    SBFD + " srv6 segment [2001:db8:1::2]",
]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for name in ("r1", "r2"):
        tgen.gears[name].load_frr_config(
            os.path.join(CWD, "state/%s/frr.conf" % name),
            extra_daemons=["bfdd", ("bgpd", "--model")],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


#
# helpers
#


def configure(node, lines):
    "Commit lines in an exclusive MD-CLI session of their own."
    return md_ok(
        node, ["edit-config exclusive"] + lines + ["commit", "exit all", "quit-config"]
    )


def get_data(node, xpath):
    "The state and configuration below xpath through mgmtd's frontend."
    out = node.vtysh_cmd("show mgmt get-data %s json" % xpath)
    return json.loads(out) if out.strip() else {}


def sessions(node):
    return get_data(node, SESSION).get("frr-bfd:bfd", {}).get("session", [])


def by_address(node, address):
    """The sessions to address but S-BFD ones: an S-BFD initiator to the
    same address is found by its name."""
    return [
        s
        for s in sessions(node)
        if s.get("address") == address and not s.get("kind", "").startswith("sbfd")
    ]


def same(got, want):
    """want: a value, a Decimal for a decimal64 or a counter, a dict for a
    container, a function that tells, or ABSENT."""
    if want is ABSENT:
        return got is None
    if callable(want):
        return got is not None and bool(want(got))
    if isinstance(want, Decimal):
        return got is not None and Decimal(str(got)) == want
    if isinstance(want, dict):
        return isinstance(got, dict) and all(
            same(got.get(k), v) for k, v in want.items()
        )
    return got == want


ABSENT = object()


def present(value):
    return True


def above_zero(value):
    return Decimal(str(value)) > 0


@retry(retry_timeout=60, retry_sleep=1)
def wait_entry(node, address, want):
    "One state entry to address, with the values of want."
    have = by_address(node, address)
    if len(have) != 1:
        return "state entries to %s: %s, want one" % (address, have)
    wrong = {k: have[0].get(k) for k, v in want.items() if not same(have[0].get(k), v)}
    return "state of %s: %s, want %s" % (address, wrong, want) if wrong else None


def entry(node, address, want):
    assert wait_entry(node, address, want) is None
    return by_address(node, address)[0]


@retry(retry_timeout=60, retry_sleep=1)
def wait_no_entry(node, address):
    have = by_address(node, address)
    return "state entries to %s left: %s" % (address, have) if have else None


class Listener:
    "A frontend client of mgmtd that listens for session-state-change."

    def __init__(self, node):
        self.p = node.popen([FE_CLIENT, "--notify-count=0", "--listen=" + NOTIFICATION])
        self.text = ""

    def next(self, timeout=30):
        "The next notification, None for none in time."
        to = Timeout(timeout)
        while not to.is_expired():
            line = readline(self.p.stdout, timeout=max(1, int(to.remaining())))
            if not line:
                continue
            self.text += line
            try:
                notification = json.loads(self.text)
            except ValueError:
                continue
            self.text = ""
            return notification.get("frr-bfd:session-state-change", notification)
        return None

    def wait(self, want, timeout=60):
        "The first notification with the values of want, the ones before it."
        seen = []
        to = Timeout(timeout)
        while not to.is_expired():
            got = self.next(timeout=max(1, int(to.remaining())))
            if got is None:
                break
            seen.append(got)
            if all(same(got.get(k), v) for k, v in want.items()):
                return got, seen
        assert False, "no notification %s, seen %s" % (want, seen)

    def close(self):
        self.p.kill()
        self.p.wait()


#
# tests
#


def bgp_with_bfd(local_as, remote_as, neighbors):
    "An instance of BGP whose neighbors ask bfdd for a session each."
    return {
        "frr-bgp:bgp": {
            "autonomous-system": local_as,
            "ebgp-requires-policy": False,
            "neighbor": [
                {"address": a, "remote-as": remote_as, "bfd": {"enabled": True}}
                for a in neighbors
            ],
        }
    }


def test_startup_configuration_loaded(tgen):
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    config_loads_ok(r1)
    config_loads_ok(r2)
    edit_ok(r1, "merge", BGP, bgp_with_bfd(65001, 65002, ["10.0.1.2", "2001:db8:1::2"]))
    edit_ok(r2, "merge", BGP, bgp_with_bfd(65002, 65001, ["10.0.1.1", "2001:db8:1::1"]))
    configure(r1, ENTRIES)


def test_state_of_each_kind(tgen):
    """A configured session of each kind, one bgpd asks for alone and one
    an entry and bgpd both hold: their identity, holders, states,
    intervals and authentication."""
    r1 = tgen.gears["r1"]
    defaults = {
        "vrf": "default",
        "vrf": "default",
        "detect-multiplier": 3,
        "desired-transmit-interval": Decimal("300"),
        "required-receive-interval": Decimal("300"),
        "required-echo-receive-interval": Decimal("50"),
        "passive": False,
        "demand-mode": False,
        "control-plane-independent": False,
        "log-session-changes": False,
        "transmit-interval": present,
        "receive-interval": present,
        "detection-mode": "async-without-echo",
        "counters": {"control-packets-sent": present, "up-count": present},
    }
    down = dict(
        defaults,
        **{
            "configured": True,
            "client-count": 0,
            "local-state": "down",
            "remote-discriminator": 0,
            "last-down-time": present,
            "last-up-time": ABSENT,
            "authentication": ABSENT,
        }
    )
    up = dict(
        defaults,
        **{
            "client-count": 1,
            "local-state": "up",
            "remote-state": "up",
            "local-diagnostic": "none",
            "remote-discriminator": above_zero,
            "remote-desired-transmit-interval": Decimal("300"),
            "remote-required-receive-interval": Decimal("300"),
            "receive-interval": Decimal("300"),
            "transmit-interval": Decimal("300"),
            "detection-time": Decimal("900"),
            "last-up-time": present,
            "last-down-time": ABSENT,
            "counters": {"up-count": above_zero},
        }
    )

    entry(
        r1,
        "10.0.1.9",
        dict(
            down,
            kind="single-hop",
            interface="r1-eth0",
            **{"multi-hop": False, "source-address": "10.0.1.1", "name": ABSENT}
        ),
    )
    entry(
        r1,
        "10.0.9.9",
        dict(
            down,
            kind="multi-hop",
            **{
                "multi-hop": True,
                "source-address": "10.0.1.1",
                "minimum-ttl": 254,
                "authentication": {
                    "key-chain": "KC",
                    "active": True,
                    "meticulous": False,
                    "type": "simple-password",
                },
            }
        ),
    )
    sbfd = [s for s in sessions(r1) if s.get("name") == "S1"]
    assert len(sbfd) == 1, sessions(r1)
    want = {
        "kind": "sbfd-initiator",
        "multi-hop": False,
        "address": "10.0.1.2",
        "source-address": "10.0.1.1",
        "configured": True,
        "client-count": 0,
        "vrf": "default",
    }
    assert all(same(sbfd[0].get(k), v) for k, v in want.items()), (sbfd, want)
    entry(r1, "10.0.1.2", dict(up, kind="single-hop", configured=True))
    entry(r1, "2001:db8:1::2", dict(up, kind="single-hop", configured=False))


def test_keyed_by_local_discriminator(tgen):
    "The key of each entry is the session's local discriminator, once each."
    r1 = tgen.gears["r1"]
    have = sessions(r1)
    keys = [s["local-discriminator"] for s in have]
    assert len(keys) == len(set(keys)) == 5, have
    shown = json.loads(r1.vtysh_cmd("show bfd peers json"))
    assert sorted(keys) == sorted(p["id"] for p in shown), (have, shown)


def test_counters_move(tgen):
    "The counters of a session that is Up move."
    r1 = tgen.gears["r1"]
    before = entry(r1, "10.0.1.2", {"local-state": "up"})["counters"]
    received = Decimal(before["control-packets-received"])
    sent = Decimal(before["control-packets-sent"])
    entry(
        r1,
        "10.0.1.2",
        {
            "counters": {
                "control-packets-received": lambda v: Decimal(v) > received,
                "control-packets-sent": lambda v: Decimal(v) > sent,
            }
        },
    )


def test_send_failures_counted(tgen):
    """r1 has no route to the multi-hop peer 10.0.9.9: every control packet
    fails to go out, and send-failures counts each."""
    r1 = tgen.gears["r1"]
    first = entry(r1, "10.0.9.9", {"counters": {"send-failures": above_zero}})
    failures = Decimal(first["counters"]["send-failures"])
    entry(
        r1,
        "10.0.9.9",
        {"counters": {"send-failures": lambda v: Decimal(v) > failures}},
    )


def test_detection_time_only_while_timed(tgen):
    """detection-time is given while the session times its peer's control
    packets: on an Up session, not in demand mode, not on a session that is
    down and hears nothing (its detection time passed once, or it is
    passive), not on one that is shut down."""
    r1 = tgen.gears["r1"]
    entry(
        r1,
        "10.0.1.2",
        {"local-state": "up", "detection-time": Decimal("900")},
    )
    configure(r1, [SHOP_BOTH + " demand-mode true"])
    entry(
        r1,
        "10.0.1.2",
        {
            "local-state": "up",
            "detection-mode": "demand-without-echo",
            "detection-time": ABSENT,
        },
    )
    configure(r1, ["delete " + SHOP_BOTH + " demand-mode"])
    entry(
        r1,
        "10.0.1.2",
        {
            "local-state": "up",
            "detection-mode": "async-without-echo",
            "detection-time": Decimal("900"),
        },
    )

    # 10.0.1.9 never answers
    entry(r1, "10.0.1.9", {"local-state": "down", "detection-time": ABSENT})
    configure(r1, [SHOP_DOWN + " passive true"])
    entry(r1, "10.0.1.9", {"passive": True, "detection-time": ABSENT})
    configure(
        r1, ["delete " + SHOP_DOWN + " passive", SHOP_DOWN + " admin-state disable"]
    )
    entry(r1, "10.0.1.9", {"local-state": "admin-down", "detection-time": ABSENT})
    configure(r1, ["delete " + SHOP_DOWN + " admin-state"])
    entry(r1, "10.0.1.9", {"local-state": "down"})


def test_notification_down_and_up(tgen):
    """A frontend client that listens sees the session go Down when r2
    shuts it, and come Up again, with the session's identity."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    discr = entry(r1, "10.0.1.2", {"local-state": "up"})["local-discriminator"]
    probe = by_address(r1, "10.0.1.9")[0]["local-discriminator"]
    listener = Listener(r1.net)
    try:
        # the listener is subscribed once it sees a change of the probe
        @retry(retry_timeout=60, retry_sleep=0)
        def subscribed():
            configure(r1, [SHOP_DOWN + " admin-state disable"])
            got = listener.next(timeout=3)
            configure(r1, ["delete " + SHOP_DOWN + " admin-state"])
            return None if got else "no notification of the probe yet"

        assert subscribed() is None
        listener.wait({"local-discriminator": probe, "new-state": "down"})

        bfd_config.setting(r2, R2_PEER, "admin-state", "disable")
        got, seen = listener.wait({"local-discriminator": discr, "new-state": "down"})
        assert same(
            got,
            {
                "kind": "single-hop",
                "vrf": "default",
                "address": "10.0.1.2",
                "old-state": "up",
                "local-diagnostic": "neighbor-signaled-session-down",
            },
        ), got

        bfd_config.setting(r2, R2_PEER, "admin-state")
        got, seen = listener.wait({"local-discriminator": discr, "new-state": "up"})
        assert same(got, {"address": "10.0.1.2", "local-diagnostic": "none"}), got
        assert got["old-state"] in ("down", "init"), seen
    finally:
        listener.close()
    entry(r1, "10.0.1.2", {"local-state": "up", "counters": {"down-count": above_zero}})


PROFILE_1 = '/configure bfd profile "P1"'
PROFILE_2 = '/configure bfd profile "P2"'


def listen(node):
    """A listener for session-state-change, once it is subscribed: it has
    seen a change of the probe 10.0.1.9."""
    listener = Listener(node.net)

    @retry(retry_timeout=60, retry_sleep=0)
    def subscribed():
        configure(node, [SHOP_DOWN + " admin-state disable"])
        got = listener.next(timeout=3)
        configure(node, ["delete " + SHOP_DOWN + " admin-state"])
        return None if got else "no notification of the probe yet"

    assert subscribed() is None
    listener.wait({"address": "10.0.1.9", "new-state": "down"})
    return listener


def changes_of(listener, discr, seconds=5):
    "The notifications of session discr the listener gets within seconds."
    seen = []
    to = Timeout(seconds)
    while not to.is_expired():
        got = listener.next(timeout=max(1, int(to.remaining())))
        if got is None:
            break
        if str(got.get("local-discriminator")) == str(discr):
            seen.append(got)
    return seen


def peer_downs(node):
    "How often r2's session to r1 went down."
    out = node.vtysh_cmd("show bfd peer 10.0.1.1 interface r2-eth0 counters json")
    return json.loads(out)["session-down"]


def log_end(node):
    return os.path.getsize(os.path.join(node.gearlogdir, "bfdd.log"))


def resolves(node, since, peer):
    """The effects bfdd ran on the session to peer since offset since of
    its log, in their order (debug bfd peer)."""
    with open(os.path.join(node.gearlogdir, "bfdd.log")) as f:
        f.seek(since)
        text = f.read()
    tag = " peer:%s " % peer
    return [
        line.rsplit(": ", 1)[1].strip()
        for line in text.splitlines()
        if "session-resolve:" in line and tag in line
    ]


@retry(retry_timeout=30, retry_sleep=1)
def wait_resolves(node, since, peer, want):
    got = resolves(node, since, peer)
    return None if got == want else "resolves of %s: %s, want %s" % (peer, got, want)


def test_one_commit_leaves_an_up_session_up(tgen):
    """A profile disabled while the session that uses it is enabled on its
    own entry, the profile enabled again while the entry's setting goes,
    and the session moved to another profile while the old one is
    disabled, each in one commit: the session runs with the final settings
    alone. It stays Up, no notification of it, neither end counts it down."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    configure(
        r1,
        [
            PROFILE_1 + " admin-state enable",
            PROFILE_2 + " admin-state enable",
            SHOP_BOTH + ' profile "P1"',
        ],
    )
    st = entry(r1, "10.0.1.2", {"local-state": "up"})
    discr = st["local-discriminator"]
    downs = st["counters"]["down-count"]
    r2_downs = peer_downs(r2)
    listener = listen(r1)
    try:
        for lines in (
            [PROFILE_1 + " admin-state disable", SHOP_BOTH + " admin-state enable"],
            [PROFILE_1 + " admin-state enable", "delete " + SHOP_BOTH + " admin-state"],
            [PROFILE_1 + " admin-state disable", SHOP_BOTH + ' profile "P2"'],
        ):
            configure(r1, lines)
            seen = changes_of(listener, discr)
            assert not seen, (lines, seen)
            entry(
                r1, "10.0.1.2", {"local-state": "up", "counters": {"down-count": downs}}
            )
            assert peer_downs(r2) == r2_downs, lines
    finally:
        listener.close()
    configure(
        r1,
        [
            "delete " + SHOP_BOTH + " profile",
            "delete " + PROFILE_1,
            "delete " + PROFILE_2,
        ],
    )
    entry(r1, "10.0.1.2", {"local-state": "up"})


def test_key_chain_change_alone_resolves_once(tgen):
    """A commit that changes key chain KC alone, its key replaced by another
    with the same secret: the session that authenticates with KC is
    resolved once, with the new key, never with the chain half changed."""
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("debug bfd peer")
    for old, new in ((1, 2), (2, 1)):
        since = log_end(r1)
        key_chain_config.commit(
            r1,
            [key_chain_config.delete("KC", old)]
            + key_chain_config.key("KC", new, "cleartext", "fourteenbytes1"),
        )
        assert wait_resolves(r1, since, "10.0.9.9", ["keys", "publish"]) is None
        with open(os.path.join(r1.gearlogdir, "bfdd.log")) as f:
            f.seek(since)
            text = f.read()
        assert "no key it can use" not in text, text
    entry(r1, "10.0.9.9", {"authentication": {"key-chain": "KC", "active": True}})


def test_resolve_runs_in_its_order(tgen):
    """A key chain and administrative down in one commit: the session takes
    the key chain first, tells the data plane once, administrative down is
    the last effect. Their removal ends administrative down last."""
    r1 = tgen.gears["r1"]
    r1.vtysh_cmd("debug bfd peer")
    since = log_end(r1)
    configure(
        r1,
        [
            SHOP_DOWN + ' authentication key-chain "KC"',
            SHOP_DOWN + " admin-state disable",
        ],
    )
    want = ["keys", "settings", "publish", "admin-down"]
    assert wait_resolves(r1, since, "10.0.1.9", want) is None
    entry(r1, "10.0.1.9", {"local-state": "admin-down"})

    since = log_end(r1)
    configure(
        r1,
        [
            "delete " + SHOP_DOWN + " authentication",
            "delete " + SHOP_DOWN + " admin-state",
        ],
    )
    want = ["keys", "settings", "publish", "admin-up"]
    assert wait_resolves(r1, since, "10.0.1.9", want) is None
    entry(r1, "10.0.1.9", {"local-state": "down"})


def test_entry_goes_with_its_session(tgen):
    r1 = tgen.gears["r1"]
    configure(r1, ["delete " + MHOP])
    assert wait_no_entry(r1, "10.0.9.9") is None
    configure(r1, [MHOP + ' authentication key-chain "KC"'])
    entry(r1, "10.0.9.9", {"kind": "multi-hop", "configured": True})


def test_query_while_sessions_come_and_go(tgen):
    """Queries while twenty sessions are made and freed again and again:
    each gives whole entries, each once, and every session that stays."""
    r1 = tgen.gears["r1"]
    churn = [L3 + ' single-hop 10.0.1.%d "r1-eth0"' % i for i in range(100, 120)]
    stays = {"10.0.1.9", "10.0.1.2", "2001:db8:1::2", "10.0.9.9"}
    done = threading.Event()
    errors = []

    def come_and_go():
        try:
            for _ in range(10):
                configure(r1, churn)
                configure(r1, ["delete " + line for line in churn])
        except Exception as error:  # noqa: BLE001
            errors.append(error)
        finally:
            done.set()

    thread = threading.Thread(target=come_and_go)
    thread.start()
    queries = 0
    try:
        while not done.is_set():
            have = sessions(r1)
            queries += 1
            keys = [s.get("local-discriminator") for s in have]
            assert None not in keys and len(keys) == len(set(keys)), have
            for s in have:
                assert s.get("kind") and s.get("local-state"), s
            addresses = {s.get("address") for s in have}
            assert stays <= addresses, (stays - addresses, have)
    finally:
        thread.join()
    assert not errors, errors
    assert queries > 1
    for i in range(100, 120):
        assert wait_no_entry(r1, "10.0.1.%d" % i) is None


# Enough sessions that a query of them takes several parts: the walk of
# the list yields after each 50 ms of work. What a walk gives when
# sessions come and go between two of its parts is checked by the unit
# program of the index (tests/bfdd/test_bfd_discr.c) over every order.
BULK = 1000
BULK_PREFIX = "10.200."


def bulk_address(i):
    return BULK_PREFIX + "%d.%d" % (i // 250, i % 250 + 1)


@retry(retry_timeout=120, retry_sleep=1)
def wait_count(node, count):
    have = [s for s in sessions(node) if s.get("address", "").startswith(BULK_PREFIX)]
    return (
        None
        if len(have) == count
        else "%d state entries to %s*, want %d" % (len(have), BULK_PREFIX, count)
    )


def whole_sessions(node):
    """The names of S-BFD sessions and the addresses of the others one
    query gives, each entry once and whole."""
    have = sessions(node)
    keys = [s.get("local-discriminator") for s in have]
    assert None not in keys and len(keys) == len(set(keys)), keys
    for s in have:
        assert s.get("kind") and s.get("local-state"), s
        assert s.get("address") or s.get("name"), s
    return [s.get("name") or s.get("address") for s in have]


def test_query_of_many_sessions_before_and_after_they_go(tgen):
    """A query of a thousand sessions and the others gives each once and
    whole. After the commit that deletes the configured sessions a query
    gives exactly the sessions bgpd holds."""
    r1 = tgen.gears["r1"]
    stays = ["10.0.1.2", "2001:db8:1::2"]
    bulk = [bulk_address(i) for i in range(BULK)]
    configure(r1, [L3 + " multi-hop %s 10.0.1.1 admin-state disable" % a for a in bulk])
    assert wait_count(r1, BULK) is None

    before = whole_sessions(r1)
    want = bulk + stays + ["10.0.1.9", "10.0.9.9", "S1"]
    assert sorted(before) == sorted(want), (len(before), len(want))

    configure(r1, ["delete " + L3])
    after = whole_sessions(r1)
    assert sorted(after) == sorted(stays), after

    configure(r1, ENTRIES)
    entry(r1, "10.0.9.9", {"kind": "multi-hop", "configured": True})
    entry(r1, "10.0.1.2", {"local-state": "up", "configured": True})


def sbfd_lines(name, source, address, segments):
    "The lines of an S-BFD initiator from source to address through segments."
    sbfd = '%s sbfd "%s"' % (L3, name)
    return [
        sbfd + " source-address " + source,
        sbfd + " initiator address " + address,
        sbfd + " initiator remote-discriminator 778",
        sbfd + " srv6 source-address 2001:db8:1::1",
        sbfd + " srv6 segment [%s]" % " ".join(segments),
    ]


def sbfd_packets(tgen, name, router, tag, bpf):
    """The IPv6 packets of the filter bpf on the link, as router sees them,
    while r1's S-BFD session name sends three."""
    node = tgen.gears[router]
    pcap = os.path.join(tgen.logdir, router, "sbfd-%s.pcap" % tag)

    def sent():
        found = [s for s in sessions(tgen.gears["r1"]) if s.get("name") == name]
        return int(found[0]["counters"]["control-packets-sent"]) if found else 0

    proc = start_capture(node, router + "-eth0", pcap, bpf)
    begin = sent()
    _, result = topotest.run_and_expect(
        lambda: sent() >= begin + 3, True, count=60, wait=1
    )
    stop_capture(node, proc, pcap)
    assert result, "the session %s sends nothing" % name
    return [pkt[IPv6] for pkt in rdpcap(pcap) if IPv6 in pkt]


def test_segments_reordered(tgen):
    """The segments of an S-BFD session change places in a commit that changes
    nothing else: its packets go to the segment that is first now."""
    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]
    sbfd = L3 + ' sbfd "S6"'
    first, second = "2001:db8:1::2", "2001:db8:1::22"
    r2.cmd_raises("ip -6 address add %s/64 dev r2-eth0 nodad" % second)

    def outer(tag):
        "The outer destinations of the packets that arrive at r2."
        return {p.dst for p in sbfd_packets(tgen, "S6", "r2", tag, "ip6 proto 43")}

    configure(r1, sbfd_lines("S6", "2001:db8:1::1", first, [first, second]))
    assert outer("before") == {first}
    configure(r1, ["insert %s srv6 segment %s first" % (sbfd, second)])
    assert outer("after") == {second}
    configure(r1, ["delete " + sbfd])
    r2.cmd_raises("ip -6 address del %s/64 dev r2-eth0" % second)


SBFD_FAMILIES = {
    # source, address, the next header that announces the inner packet, version
    "ipv4": ("10.0.1.1", "10.0.1.2", 4, 4),
    "ipv6": ("2001:db8:1::1", "2001:db8:1::2", 41, 6),
}
SBFD_SEGMENTS = ["2001:db8:1::2", "2001:db8:a::1", "2001:db8:b::1"]


def inner_packet(raw):
    "The next header in front of the inner packet of raw, and that packet."
    proto, at = raw[6], 40
    if proto == 43:
        proto, at = raw[40], 40 + 8 * (raw[41] + 1)
    return proto, raw[at:]


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_sbfd_packet_in_segments(tgen, family):
    """What an S-BFD initiator sends through one, two and three segments: the
    header in front of the inner packet names its family, and the length of the
    outer header is that of what follows it. A node on the way drops a packet
    whose length is wrong."""
    r1 = tgen.gears["r1"]
    source, address, number, version = SBFD_FAMILIES[family]

    def facts(pkt):
        "Next header before the inner packet, its version, the outer length."
        raw = bytes(pkt)
        proto, inner = inner_packet(raw)
        return proto, inner[0] >> 4, pkt.plen - (len(raw) - 40)

    for n in (1, 2, 3):
        configure(r1, sbfd_lines("S7", source, address, SBFD_SEGMENTS[:n]))
        tag = "%s-%d" % (family, n)
        bpf = "ip6 proto %d" % (43 if n > 1 else number)
        found = {facts(p) for p in sbfd_packets(tgen, "S7", "r1", tag, bpf)}
        assert found == {(number, version, 0)}, "%d segments: %s" % (n, found)
        configure(r1, ["delete " + L3 + ' sbfd "S7"'])


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_sbfd_packet_traffic_class(tgen, family):
    """Every header of an S-BFD packet arrives with the class of internetwork
    control (CS6, 0xc0), and an IPv6 header without a flow label: a router that
    queues by the class puts the packet in front of the traffic it watches."""
    r1 = tgen.gears["r1"]
    source, address, number, _ = SBFD_FAMILIES[family]

    def ipv6_class(raw):
        "The traffic class and the flow label of an IPv6 header."
        word = int.from_bytes(raw[:4], "big")
        return hex(word >> 20 & 0xFF), hex(word & 0xFFFFF)

    def classes(pkt):
        raw = bytes(pkt)
        inner = inner_packet(raw)[1]
        return ipv6_class(raw), (
            ipv6_class(inner) if family == "ipv6" else hex(inner[1])
        )

    want = (("0xc0", "0x0"), ("0xc0", "0x0") if family == "ipv6" else "0xc0")
    for n in (1, 2):
        configure(r1, sbfd_lines("S8", source, address, SBFD_SEGMENTS[:n]))
        tag = "class-%s-%d" % (family, n)
        bpf = "ip6 proto %d" % (43 if n > 1 else number)
        found = {classes(p) for p in sbfd_packets(tgen, "S8", "r2", tag, bpf)}
        assert found == {want}, "%d segments: %s" % (n, found)
        configure(r1, ["delete " + L3 + ' sbfd "S8"'])


def test_local_discriminator_leads_to_the_state_entry(tgen):
    """The local-discriminator of each configured entry of vrf default is the
    key of its session's state entry."""
    r1 = tgen.gears["r1"]
    by_key = {s["local-discriminator"]: s for s in sessions(r1)}
    bfd = get_data(r1, L3VPN_BFD + "/single-hop")
    vrfs = bfd.get("frr-vrf:vrf", [])
    assert len(vrfs) == 1, bfd
    entries = vrfs[0].get("frr-bfd:bfd", {}).get("single-hop", [])
    assert sorted(e["address"] for e in entries) == ["10.0.1.2", "10.0.1.9"], bfd
    for e in entries:
        state = by_key.get(e.get("local-discriminator"))
        assert state and state["address"] == e["address"], (e, by_key)

    # mgmtd marks an answer that a backend gave an error for: in XML a
    # comment says so. Only bfdd is asked below frr-bfd's nodes, zebra
    # registered the vrf list and lacks frr-bfd
    out = r1.vtysh_cmd("show mgmt get-data %s xml" % (L3VPN_BFD + "/single-hop"))
    assert "some errors occurred" not in out, out
