#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
bfdd as a backend of mgmtd: mgmtd holds bfdd's configuration (frr-bfd's
sessions, profiles and sbfd reflector entries, and the key chains they
use) and gives it to bfdd whenever bfdd connects.

r1 and r2 share one link. Each has a session to the other with the profile
fast, which authenticates with the key chain kc1. r1 also has a multihop
session that never comes up.

- bfdd's own vty takes no line of that configuration.
- bfdd restarted alone, with no load of frr.conf, gets its sessions and
  profiles back from mgmtd.
- mgmtd restarted with the same configuration does not take a session down.
- A change of a key chain made in mgmtd alone reaches the profile that
  uses it.
- A session deleted while bfdd was down is gone when bfdd comes back.
- sbfd reflector entries: an entry that overlaps another is refused. The
  entries are the same in mgmtd and in bfdd, kept over a restart of
  either, and dropped when mgmtd starts with a configuration without them.
- The operational state of the sessions reads through mgmtd.
- An entry that bfdd could not run is refused by mgmtd, also while bfdd is
  down: running never holds what bfdd refuses.
- A configured entry takes a session at the apply of its commit: a
  validation of the first configuration that is aborted leaves no mark on
  a session a client holds, and a client that registers the session
  between the prepare and the apply shares the one session.
- SIGHUP changes nothing in bfdd.
"""

import contextlib
import json
import os
import re
import signal
import subprocess

import pytest
from lib import bfd_config, key_chain_config, vty_recorder
from lib.mgmt_apply_order import HOLD, RELEASE, held, hook, wait
from lib.mgmt_edit import (
    config,
    config_loads_ok,
    datastore,
    native_edit_refused,
    vtysh_ok,
)
from lib.topogen import Topogen
from lib.vty_recorder import CMD_SUCCESS
from munet.testing.util import retry

pytestmark = [pytest.mark.bfdd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

PEER = "10.0.1.2"
MHOP_PEER = "10.0.9.9"
SRC = "2001:db8:1::1"
# r2's address that no entry names, for sessions of clients
V6PEER = "2001:db8:1::2"
# a multihop peer that r1 reaches once the test gives it a route
MHOP_CLIENT_PEER = "10.0.8.8"
SRC2 = "2001:db8:1::2"

TOP = "/frr-bfd:bfd"
L3VPNS = "/frr-services:services/l3vpn"
SESSION = TOP + "/session"


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(
            os.path.join(CWD, "%s/frr.conf" % router.name),
            extra_daemons=["bfdd", "staticd"],
        )
    tgen.start_router()
    yield tgen
    tgen.stop_topology()


def peers(router):
    "bfdd's sessions: {peer address: the session's JSON}."
    out = json.loads(router.vtysh_cmd("show bfd peers json"))
    return {p["peer"]: p for p in out}


def counters(router, peer):
    out = json.loads(router.vtysh_cmd("show bfd peers counters json"))
    for entry in out:
        if entry.get("peer") == peer:
            return entry
    return {}


@retry(retry_timeout=60, retry_sleep=1)
def wait_session(router, peer=PEER, status="up"):
    "The session to peer is in status with the values of the profile fast."
    have = peers(router).get(peer)
    if not have:
        return "%s: no session to %s" % (router.name, peer)
    want = {
        "status": status,
        "profile": "fast",
        "detect-multiplier": 4,
        "receive-interval": 250,
        "transmit-interval": 250,
    }
    wrong = {k: have.get(k) for k in want if have.get(k) != want[k]}
    if wrong:
        return "%s: session to %s: %s, want %s" % (router.name, peer, wrong, want)
    auth = have.get("authentication", {})
    if status == "up" and (
        not auth.get("enabled") or auth.get("key-chain-name") != "kc1"
    ):
        return "%s: session to %s not authenticated with kc1: %s" % (
            router.name,
            peer,
            auth,
        )
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_not_up(router, peer=PEER):
    status = peers(router).get(peer, {}).get("status")
    return (
        None if status != "up" else "%s: session to %s still up" % (router.name, peer)
    )


@retry(retry_timeout=60, retry_sleep=1)
def wait_initial_config(router, daemon="bfdd"):
    "daemon is connected to mgmtd and has its first configuration."
    out = router.vtysh_cmd("show mgmt backend-adapter all json", isjson=True)
    states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
    if states.get(daemon) != "sent":
        return "%s: %s has no first configuration: %s" % (router.name, daemon, states)
    return None


def restart_bfdd(router):
    "bfdd restarted alone, frr.conf is not loaded: what it holds is mgmtd's."
    router.net.killRouterDaemons(["bfdd"])
    error = router.net.startRouterDaemons(["bfdd"], replay_config=False)
    assert error == "", error
    assert wait_initial_config(router) is None


def restart_mgmtd(router):
    "mgmtd restarted alone, it loads frr.conf as the service script does."
    router.net.killRouterDaemons(["mgmtd"])
    error = router.net.startRouterDaemons(["mgmtd"])
    assert error == "", error
    config_loads_ok(router)
    assert wait_initial_config(router) is None


def sessions_to(router, peer):
    "bfdd's sessions to peer: their JSON, one per session."
    out = json.loads(router.vtysh_cmd("show bfd peers json"))
    return [p for p in out if p.get("peer") == peer]


@retry(retry_timeout=60, retry_sleep=1)
def wait_one_session(router, peer, kind, interface=None):
    """bfdd has exactly one session to peer, of kind ("configured" or
    "dynamic"), on interface (None: on any)."""
    have = sessions_to(router, peer)
    got = [(p.get("type"), p.get("interface")) for p in have]
    if got != [(kind, interface)]:
        return "%s: sessions to %s %s, want one %s" % (
            router.name,
            peer,
            got,
            (kind, interface),
        )
    return None


@retry(retry_timeout=60, retry_sleep=1)
def wait_no_session(router, peer):
    have = sessions_to(router, peer)
    if have:
        return "%s: sessions to %s left: %s" % (
            router.name,
            peer,
            [(p.get("type"), p.get("refcount")) for p in have],
        )
    return None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_some_session(router, peer):
    return None if sessions_to(router, peer) else "no session to %s yet" % peer


@retry(retry_timeout=60, retry_sleep=0.5)
def wait_waiting_for_first_config(router, daemon="bfdd"):
    "daemon is connected to mgmtd and waits for its first configuration."
    out = router.vtysh_cmd("show mgmt backend-adapter all json", isjson=True)
    states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
    if states.get(daemon) not in ("held", "not in sync"):
        return "%s: %s does not wait: %s" % (router.name, daemon, states)
    return None


def default_bfd(tree):
    "The frr-bfd container of l3vpn default in a YANG section's tree."
    for l3vpn in tree["frr-services:services"]["l3vpn"]:
        if l3vpn["name"] == "default":
            return l3vpn.setdefault("frr-bfd:bfd", {})
    raise AssertionError("no l3vpn default in %s" % tree)


def l3vpn_default(bfd):
    "A tree to merge at the root: bfd as the frr-bfd container of l3vpn default."
    return {
        "frr-services:services": {"l3vpn": [{"name": "default", "frr-bfd:bfd": bfd}]}
    }


@contextlib.contextmanager
def frr_conf_with(router, lines=(), change=None):
    """/etc/frr/frr.conf meanwhile with lines before its YANG section, and
    the section's tree as change(tree) leaves it."""
    text = router.cmd_raises("cat /etc/frr/frr.conf")
    head, divider, section = text.partition("yang-config json\n")
    assert divider, "the frr.conf of %s has no YANG section" % router.name
    tree = json.loads(section)
    if change:
        change(tree)
    new = os.path.join(router.gearlogdir, "frr.conf.new")
    with open(new, "w", encoding="utf-8") as out:
        out.write(head + "".join(line + "\n" for line in lines))
        out.write(divider + json.dumps(tree, indent=2) + "\n")
    router.cmd_raises("cp /etc/frr/frr.conf /etc/frr/frr.conf.saved")
    router.cmd_raises("cp %s /etc/frr/frr.conf" % new)
    try:
        yield
    finally:
        router.cmd_raises("mv /etc/frr/frr.conf.saved /etc/frr/frr.conf")


def configured_entries(router, kind):
    "The entries of kind (single-hop, multi-hop) of l3vpn default in running."
    for l3vpn in datastore(router, "running", L3VPNS).get("frr-services:l3vpn", []):
        if l3vpn["name"] == "default":
            return l3vpn.get("frr-bfd:bfd", {}).get(kind, [])
    return []


@contextlib.contextmanager
def bfdd_down(router):
    """bfdd is stopped meanwhile, then started alone: it takes what mgmtd
    holds as its first configuration. A failure inside leaves bfdd down, so
    that the failure is the test's."""
    router.net.killRouterDaemons(["bfdd"])
    yield
    error = router.net.startRouterDaemons(["bfdd"], replay_config=False)
    assert error == "", error
    assert wait_initial_config(router) is None


def reflectors(router):
    """bfdd's sbfd reflector entries as 'show sbfd reflector' lists them: a
    set of (first, last), a single discriminator as (N, N)."""
    found = set()
    for line in router.vtysh_cmd("show sbfd reflector").splitlines():
        fields = line.split()
        if fields and re.match(r"^\d+(-\d+)?$", fields[0]):
            first, _, last = fields[0].partition("-")
            found.add((int(first), int(last or first)))
    return found


def stored_reflectors(router, name="running"):
    "The sbfd reflector entries of mgmtd's datastore name: a set of (first, last)."
    entries = (
        datastore(router, name, TOP).get("frr-bfd:bfd", {}).get("sbfd-reflector", [])
    )
    return {(e["first-discriminator"], e["last-discriminator"]) for e in entries}


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_reflectors(router, want):
    "mgmtd's running configuration and bfdd hold the entries of want."
    wrong = []
    stored = stored_reflectors(router)
    if stored != want:
        wrong.append("mgmtd's running has %s" % sorted(stored))
    have = reflectors(router)
    if have != want:
        wrong.append("bfdd has %s" % sorted(have))
    if wrong:
        return "%s: want %s, but %s" % (router.name, sorted(want), ", ".join(wrong))
    return None


def reflector_lines(*ranges):
    "The MD-CLI lines of reflector entries (first, last)."
    return [
        bfd_config.reflector(first) + " last-discriminator %d" % last
        for first, last in ranges
    ]


def fresh_reflectors(router, *ranges):
    "No reflector entry but those of ranges, (first, last) each, in one commit."
    lines = [
        "delete " + bfd_config.reflector(first)
        for first, _ in sorted(stored_reflectors(router))
    ]
    bfd_config.commit(router, lines + reflector_lines(*ranges))


def reflector_tree(first, last):
    "A tree to merge at the root: the reflector entry first..last."
    entry = {"first-discriminator": first, "last-discriminator": last}
    return {"frr-bfd:bfd": {"sbfd-reflector": [entry]}}


def test_started(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    for router in tgen.routers().values():
        config_loads_ok(router)
        assert wait_initial_config(router) is None
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    assert wait_session(r1) is None
    assert wait_session(r2, "10.0.1.1") is None
    assert MHOP_PEER in peers(r1)


def test_bfdd_vty_refuses_bfd_lines(tgen):
    """bfdd's own vty takes neither a bfd line nor a key chain line: they
    are mgmtd's."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    recorder = vty_recorder.Recorder(r1, daemon="bfdd")
    for line in ("bfd", "key chain kc9"):
        replies = recorder.run(["enable", "configure terminal", line])
        codes = [reply.code for reply in replies]
        assert codes[:2] == [CMD_SUCCESS, CMD_SUCCESS], replies
        assert codes[2] != CMD_SUCCESS, "bfdd's vty took %r: %s" % (line, replies)
    assert "kc9" not in r1.vtysh_cmd("show running-config")
    assert wait_session(r1) is None


def test_sessions_read_through_mgmtd(tgen):
    """The operational state of bfdd's sessions, read through mgmtd, lists
    the single-hop and the multi-hop session of l3vpn default."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    out = json.loads(r1.vtysh_cmd("show mgmt get-data %s json" % SESSION) or "{}")
    found = {
        (
            s.get("kind"),
            s.get("l3vpn"),
            s.get("address"),
            s.get("interface") or s.get("source-address"),
            s.get("configured"),
        )
        for s in out.get("frr-bfd:bfd", {}).get("session", [])
    }
    for want in (
        ("single-hop", "default", PEER, "r1-eth0", True),
        ("multi-hop", "default", MHOP_PEER, "10.0.1.1", True),
    ):
        assert want in found, "sessions read through mgmtd: %s, want %s" % (
            sorted(found, key=str),
            want,
        )
    assert MHOP_PEER in peers(r1)


# What bfdd could not run, refused by mgmtd's own rules: (id, the frr-bfd
# container of l3vpn default, the text of the refusal).
REFUSED = [
    (
        "multi-hop-link-local",
        {"multi-hop": [{"address": "fe80::1", "source-address": "fe80::2"}]},
        "l3vpn default: bfd multi-hop fe80::1 fe80::2: "
        "a multi-hop session takes no link-local address (fe80::1)",
    ),
    (
        "sbfd-echo-without-srv6",
        {"sbfd": [{"name": "echo1", "source-address": SRC, "echo": {}}]},
        "An S-BFD echo session needs srv6.",
    ),
    (
        "sbfd-initiator-srv6-without-source",
        {
            "sbfd": [
                {
                    "name": "init1",
                    "source-address": SRC,
                    "initiator": {"address": SRC2, "remote-discriminator": 100},
                    "srv6": {"segment": ["2001:db8:9::1"]},
                }
            ]
        },
        'Mandatory node "source-address"',
    ),
]


@pytest.mark.parametrize(
    "bfd,message", [case[1:] for case in REFUSED], ids=[case[0] for case in REFUSED]
)
def test_refused_by_mgmtd_while_bfdd_is_down(tgen, bfd, message):
    """mgmtd refuses the entry while bfdd is down: running never holds what
    bfdd would refuse. bfdd then gets its configuration and its session to
    PEER comes up again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    with bfdd_down(r1):
        native_edit_refused(
            r1, "merge", "/", l3vpn_default(bfd), message, [TOP, L3VPNS]
        )
    assert wait_session(r1) is None


def test_validated_first_configuration_leaves_no_mark(tgen):
    """A static route's BFD holds a session to V6PEER that no entry names.
    mgmtd restarts, and while bfdd waits for its first configuration a
    commit adds the entry of V6PEER: bfdd validates the configuration the
    commit would give it (a prepare that is aborted), then gets the entry
    with its first configuration. Once the entry and the route are gone,
    so is the session."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    route = "ipv6 route 2001:db8:9::/64 %s bfd" % V6PEER
    entry = {"address": V6PEER, "interface": "r1-eth0"}
    line = bfd_config.single_hop(V6PEER, "r1-eth0")
    config(r1, "configure terminal\n%s\n" % route)
    assert wait_one_session(r1, V6PEER, "dynamic") is None

    def with_entry(tree):
        default_bfd(tree)["single-hop"].append(entry)

    with frr_conf_with(r1, [route], with_entry):
        r1.net.killRouterDaemons(["mgmtd"])
        error = r1.net.startRouterDaemons(["mgmtd"], replay_config=False)
        assert error == "", error
        assert wait_waiting_for_first_config(r1) is None
        bfd_config.commit(r1, [line])
        status, out, _ = r1.net.cmd_status("vtysh -b", warn=False)
        assert status == 0, "the load of frr.conf failed, exit %s\n%s" % (status, out)
        assert wait_initial_config(r1) is None
    assert wait_one_session(r1, V6PEER, "configured") is None
    bfd_config.commit(r1, ["delete " + line])
    assert wait_one_session(r1, V6PEER, "dynamic") is None
    config(r1, "configure terminal\nno %s\n" % route)
    assert wait_no_session(r1, V6PEER) is None
    assert wait_session(r1) is None


def test_registration_between_prepare_and_apply_shares_the_session(tgen):
    """A commit adds the multihop entry of MHOP_CLIENT_PEER and bfdd keeps
    its apply. Meanwhile a static route's BFD registers the same multihop
    session: its source is known once a route to the peer exists. After the
    apply bfdd has one session to the peer, configured, and once the entry
    and the route are gone none."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    route = "ip route 192.0.2.0/24 %s bfd multi-hop" % MHOP_CLIENT_PEER
    line = bfd_config.multi_hop(MHOP_CLIENT_PEER, "10.0.1.1")
    config(r1, "configure terminal\n%s\n" % route)
    assert wait_no_session(r1, MHOP_CLIENT_PEER) is None
    hook(r1, "bfdd", HOLD)
    commit = None
    try:
        args = ["vtysh"]
        for arg in [
            "/!md-cli",
            "edit-config exclusive",
            line,
            "commit",
            "exit all",
            "quit-config",
        ]:
            args += ["-c", arg]
        commit = r1.net.popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        wait(lambda: held(r1, "bfdd"), "bfdd keeps no apply of the commit")
        r1.cmd_raises("ip route add 10.0.8.0/24 via %s" % PEER)
        assert wait_some_session(r1, MHOP_CLIENT_PEER) is None
    finally:
        r1.net.cmd_status("vtysh -d bfdd -c '%s'" % RELEASE, warn=False)
        if commit:
            out, _ = commit.communicate(timeout=60)
            vtysh_ok(r1, "the commit of the entry", commit.returncode, out)
    assert wait_one_session(r1, MHOP_CLIENT_PEER, "configured") is None
    bfd_config.commit(r1, ["delete " + line])
    config(r1, "configure terminal\nno %s\n" % route)
    r1.cmd_raises("ip route del 10.0.8.0/24 via %s" % PEER)
    assert wait_no_session(r1, MHOP_CLIENT_PEER) is None


def test_bfdd_restart_alone_keeps_peers_and_profiles(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    restart_bfdd(r1)
    assert wait_session(r1) is None
    assert MHOP_PEER in peers(r1)


def test_mgmtd_restart_with_the_same_tree_keeps_sessions(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_session(r1) is None
    before = peers(r1)[PEER]
    downs = counters(r1, PEER).get("session-down")

    restart_mgmtd(r1)

    for _ in range(6):
        after = peers(r1)[PEER]
        assert after["status"] == "up", after
        assert after["id"] == before["id"], (before, after)
        assert counters(r1, PEER).get("session-down") == downs
        assert after["uptime"] >= before["uptime"], (before, after)
        r1.cmd_raises("sleep 0.5")


def test_key_chain_change_in_mgmtd_reaches_the_profile(tgen):
    """r1's key of kc1 changed in mgmtd alone: the session goes down. Back
    to r2's key: it comes up again."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert wait_session(r1) is None
    key_chain_config.commit(r1, key_chain_config.key("kc1", 1, string="otherbytes1234"))
    assert wait_not_up(r1) is None
    key_chain_config.commit(r1, key_chain_config.key("kc1", 1, string="fourteenbytes1"))
    assert wait_session(r1) is None


def test_peer_deleted_while_bfdd_down(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert MHOP_PEER in peers(r1)
    with bfdd_down(r1):
        bfd_config.commit(r1, ["delete " + bfd_config.multi_hop(MHOP_PEER, "10.0.1.1")])
        entries = configured_entries(r1, "multi-hop")
        assert not [e for e in entries if e["address"] == MHOP_PEER], entries
    assert wait_session(r1) is None
    assert MHOP_PEER not in peers(r1)


def test_sbfd_reflector_overlap_refused(tgen):
    """An entry that overlaps another, set in mgmtd's model directly, is
    refused with both ranges named, and so is an entry that ends below its
    first discriminator. Nothing changes."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(r1, (100, 199))
    want = {(100, 199)}
    assert wait_reflectors(r1, want) is None

    def unchanged():
        assert wait_reflectors(r1, want) is None

    for first, last, message in [
        (150, 160, "100-199 and 150-160 overlap"),
        (50, 100, "50-100 and 100-199 overlap"),
        (199, 199, "100-199 and 199 overlap"),
        (300, 299, "last-discriminator is lower than first-discriminator."),
    ]:
        native_edit_refused(
            r1,
            "merge",
            "/",
            reflector_tree(first, last),
            message,
            [TOP],
            unchanged,
        )


def test_sbfd_reflector_kept_over_restarts(tgen):
    """bfdd restarted alone gets the entries back from mgmtd. mgmtd
    restarted with a frr.conf that holds the same entries has them, and so
    has bfdd."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    ranges = [(7, 7), (100, 199), (200, 299)]
    fresh_reflectors(r1, *ranges)
    want = set(ranges)
    assert wait_reflectors(r1, want) is None

    restart_bfdd(r1)
    assert wait_reflectors(r1, want) is None

    def with_entries(tree):
        tree["frr-bfd:bfd"]["sbfd-reflector"] = [
            {"first-discriminator": first, "last-discriminator": last}
            for first, last in ranges
        ]

    with frr_conf_with(r1, change=with_entries):
        restart_mgmtd(r1)
        assert wait_reflectors(r1, want) is None
        assert wait_session(r1) is None


def test_sbfd_reflector_gone_with_a_new_mgmtd(tgen):
    """mgmtd restarted with frr.conf, which has no reflector entry: bfdd
    drops the entry it holds, and keeps its sessions."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(r1, (7, 7))
    assert wait_reflectors(r1, {(7, 7)}) is None
    restart_mgmtd(r1)
    assert wait_reflectors(r1, set()) is None
    assert wait_session(r1) is None


def test_sighup_changes_nothing(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    before = peers(r1)
    r1.signal_locked_pidfile("/var/run/frr/bfdd.pid", signal.SIGHUP)
    r1.cmd_raises("sleep 2")
    after = peers(r1)
    assert sorted(after) == sorted(before)
    assert after[PEER]["id"] == before[PEER]["id"]
    assert wait_session(r1) is None


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()
