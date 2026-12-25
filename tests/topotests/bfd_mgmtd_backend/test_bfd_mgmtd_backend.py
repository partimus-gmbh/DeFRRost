#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
bfdd as a backend of mgmtd: mgmtd holds bfdd's configuration (the sessions,
the profiles, the sbfd reflectors and the key chains they use) and gives it
to bfdd whenever bfdd connects.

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
- sbfd reflectors: a range of discriminators is one entry. A range over
  entries of its source merges with them, one over entries of another
  source leaves them as they are. An entry that overlaps another is
  refused. A delete cuts and splits entries. The entries are the same in
  mgmtd and in bfdd, read back from the running configuration, kept over a
  restart of either, and dropped when mgmtd starts with a configuration
  without them.
- The operational state of the sessions reads through mgmtd.
- A peer or an sbfd session that bfdd would refuse from the configuration
  alone is refused by mgmtd, also while bfdd is down: running never holds
  what bfdd refuses.
- A reflector command asks for the candidate before it reads it, also
  when it changes nothing, and refuses to compute from an entry another
  session left incomplete in the candidate.
- A configured peer takes a session at the apply of its commit: a
  validation of the first configuration that is aborted leaves no mark on
  a session a client holds, a client that registers the peer between the
  prepare and the apply shares the one session, and a first configuration
  that replaces a peer on any interface by the same peer on one makes the
  session of the new peer.
- SIGHUP changes nothing in bfdd.
"""

import contextlib
import json
import os
import re
import shlex
import signal
import subprocess

import pytest
from lib import topotest, vty_recorder
from lib.mgmt_apply_order import HOLD, RELEASE, held, hook, wait
from lib.mgmt_edit import (
    config,
    config_loads_ok,
    datastore,
    native_edit_refused,
    refused,
    vtysh_lines,
    vtysh_ok,
)
from lib.topogen import Topogen
from lib.vty_recorder import CMD_SUCCESS, CMD_WARNING_CONFIG_FAILED
from munet.testing.util import retry

pytestmark = [pytest.mark.bfdd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

PEER = "10.0.1.2"
MHOP_PEER = "10.0.9.9"
SRC = "2001:db8:1::1"
# r2's address that no peer entry names, for sessions of clients
V6PEER = "2001:db8:1::2"
# a multihop peer that r1 reaches once the test gives it a route
MHOP_CLIENT_PEER = "10.0.8.8"
SRC2 = "2001:db8:1::2"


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


# mgmtd shows a container, not the instances of a list alone
BFDD = "/frr-bfdd:bfdd"


def reflectors(router):
    """bfdd's sbfd reflectors as 'show sbfd reflector' lists them:
    {(first, last): source address}, a single discriminator as (N, N)."""
    found = {}
    for line in router.vtysh_cmd("show sbfd reflector").splitlines():
        fields = line.split()
        if len(fields) < 2 or not re.match(r"^\d+(-\d+)?$", fields[0]):
            continue
        first, _, last = fields[0].partition("-")
        found[(int(first), int(last or first))] = fields[1]
    return found


def stored_reflectors(router, name="running"):
    """The sbfd reflector entries of mgmtd's datastore name:
    {(first, last): source address}."""
    tree = datastore(router, name, BFDD)
    entries = tree.get("frr-bfdd:bfdd", {}).get("bfd", {}).get("sbfd-reflector", [])
    return {
        (e.get("first-discriminator"), e.get("last-discriminator")): e.get(
            "source-address"
        )
        for e in entries
    }


def running_reflectors(router):
    "The sbfd reflector lines of the running configuration of the router."
    return sorted(
        line.strip()
        for line in router.vtysh_cmd("show running-config").splitlines()
        if line.strip().startswith("sbfd reflector")
    )


def reflector_line(first, last, source):
    "The running configuration's line of the entry first..last."
    discr = str(first) if first == last else "%d-%d" % (first, last)
    return "sbfd reflector source-address %s discriminator %s" % (source, discr)


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_reflectors(router, want):
    """mgmtd's running configuration and bfdd hold the entries of want,
    {(first, last): source address}, and the running configuration has a
    line for each."""
    wrong = []
    stored = stored_reflectors(router)
    if stored != want:
        wrong.append("mgmtd's running has %s" % stored)
    have = reflectors(router)
    if have != want:
        wrong.append("bfdd has %s" % have)
    lines = running_reflectors(router)
    want_lines = sorted(reflector_line(f, l, s) for (f, l), s in want.items())
    if lines != want_lines:
        wrong.append("the running configuration has %s" % lines)
    if wrong:
        return "%s: want %s, but %s" % (router.name, want, ", ".join(wrong))
    return None


def reflector_config(router, *lines):
    "lines in the bfd node, each committed: none may be rejected."
    config(router, "\n".join(["configure terminal", "bfd"] + list(lines)) + "\n")


def fresh_reflectors(router, *lines):
    """No reflector, then lines in the bfd node: each test of the reflectors
    starts from what it sets."""
    reflector_config(router, "no sbfd reflector all", *lines)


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


def refused_without_bfdd(router, sessions, message):
    """mgmtd refuses sessions (the data of /frr-bfdd:bfdd/bfd/sessions),
    merged at the root, with message while bfdd is down: running never
    holds what bfdd would refuse. bfdd then gets its configuration and its
    session to PEER comes up again."""
    with bfdd_down(router):
        native_edit_refused(
            router,
            "merge",
            "/",
            {"frr-bfdd:bfdd": {"bfd": {"sessions": sessions}}},
            message,
            [BFDD],
        )
    assert wait_session(router) is None


# One process: a vty session of mgmtd enters the bfd node, a native session
# stages an edit of the candidate (no lock, no commit), the vty session runs
# a command, and the native session merges what running holds back into the
# candidate. Prints the command's reply [output, code] as JSON, null when
# mgmtd answered nothing.
BESIDE_STAGED = r"""
import json, socket, sys

sys.path.insert(0, sys.argv[1])
from lib import fe_client as fe
from lib import vty_recorder as vr

op, xpath, command, restore = sys.argv[2:6]
vty = vr.Session.connect("mgmtd")
for line in ("enable", "configure terminal", "bfd"):
    assert vty.run(line).code == vr.CMD_SUCCESS, line
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect("/var/run/frr/mgmtd_fe.sock")
sess = fe.Session(sock)
sess.edit(op, xpath, None, candidate=True)
try:
    reply = vty.run(command)
    out = [vr.text(reply.output), reply.code]
except Exception:
    out = None
try:
    with open(restore, encoding="utf-8") as f:
        sess.edit("merge", "/", f.read(), candidate=True)
    sess.close()
    vty.close()
except Exception:
    pass
print(json.dumps(out))
"""


def command_beside_staged(router, op, xpath, command):
    """command in mgmtd's bfd node while a native session has op at xpath
    staged in the candidate: its reply [output, code], None when mgmtd
    answered nothing. The candidate holds what running holds afterwards."""
    restore = os.path.join(router.gearlogdir, "bfdd-running.json")
    with open(restore, "w", encoding="utf-8") as out:
        json.dump(datastore(router, "running", BFDD), out)
    script = topotest.get_file(BESIDE_STAGED)
    out = router.cmd_raises(
        " ".join(
            shlex.quote(arg)
            for arg in (
                "python3",
                script,
                os.path.dirname(CWD),
                op,
                xpath,
                command,
                restore,
            )
        )
    )
    return json.loads(out.strip().splitlines()[-1])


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


@contextlib.contextmanager
def frr_conf_with(router, *lines):
    "/etc/frr/frr.conf with lines appended meanwhile."
    router.cmd_raises("cp /etc/frr/frr.conf /etc/frr/frr.conf.saved")
    router.cmd_raises(
        "printf '%%s\\n' %s >> /etc/frr/frr.conf"
        % " ".join(shlex.quote(line) for line in lines)
    )
    try:
        yield
    finally:
        router.cmd_raises("mv /etc/frr/frr.conf.saved /etc/frr/frr.conf")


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
    the single-hop and the multi-hop session with their keys."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    out = json.loads(
        r1.vtysh_cmd("show mgmt get-data %s/bfd/sessions json" % BFDD) or "{}"
    )
    sessions = out.get("frr-bfdd:bfdd", {}).get("bfd", {}).get("sessions", {})
    single = {
        (s.get("dest-addr"), s.get("interface"), s.get("vrf"))
        for s in sessions.get("single-hop", [])
    }
    multi = {
        (s.get("source-addr"), s.get("dest-addr"), s.get("vrf"))
        for s in sessions.get("multi-hop", [])
    }
    want_single = (PEER, "r1-eth0", "default")
    want_multi = ("10.0.1.1", MHOP_PEER, "default")
    assert (
        want_single in single and want_multi in multi
    ), "sessions read through mgmtd: single-hop %s, multi-hop %s, want %s and %s" % (
        single,
        multi,
        want_single,
        want_multi,
    )
    assert MHOP_PEER in peers(r1)


def test_link_local_peer_without_interface_refused_by_mgmtd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    refused_without_bfdd(
        tgen.gears["r1"],
        {"single-hop": [{"dest-addr": "fe80::1", "interface": "*", "vrf": "default"}]},
        "When using link-local you must specify an interface",
    )


def test_link_local_multihop_peer_refused_by_mgmtd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    refused_without_bfdd(
        tgen.gears["r1"],
        {
            "multi-hop": [
                {"source-addr": "fe80::2", "dest-addr": "fe80::1", "vrf": "default"}
            ]
        },
        "Cannot use link-local address for multihop sessions",
    )


def test_wildcard_peer_beside_a_specific_one_refused_by_mgmtd(tgen):
    "r1 has the peer PEER on r1-eth0: the same peer on any interface is refused."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    refused_without_bfdd(
        tgen.gears["r1"],
        {"single-hop": [{"dest-addr": PEER, "interface": "*", "vrf": "default"}]},
        "It is not allowed to configure the same peer with and without ifname",
    )


def test_sbfd_echo_without_destination_refused_by_mgmtd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    refused_without_bfdd(
        tgen.gears["r1"],
        {
            "sbfd-echo": [
                {
                    "source-addr": SRC,
                    "bfd-name": "echo1",
                    "vrf": "default",
                    "srv6-source-ipv6": SRC,
                    "srv6-encap-data": ["2001:db8:9::1"],
                }
            ]
        },
        "sbfd-echo session echo1 has no dest-addr",
    )


def test_sbfd_initiator_without_encapsulation_source_refused_by_mgmtd(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    refused_without_bfdd(
        tgen.gears["r1"],
        {
            "sbfd-init": [
                {
                    "source-addr": SRC,
                    "dest-addr": SRC2,
                    "bfd-name": "init1",
                    "vrf": "default",
                    "remote-discr": 100,
                    "srv6-encap-data": ["2001:db8:9::1"],
                }
            ]
        },
        "sbfd-init session init1 has srv6-encap-data without srv6-source-ipv6",
    )


def test_first_configuration_replaces_a_wildcard_peer_by_an_interface_peer(tgen):
    """bfdd holds the peer V6PEER on any interface. mgmtd restarts with a
    frr.conf that has the same peer on r1-eth0 instead: bfdd's one session
    to it is the configured peer on r1-eth0."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    config(r1, "configure terminal\nbfd\npeer %s\n" % V6PEER)
    assert wait_one_session(r1, V6PEER, "configured") is None
    with frr_conf_with(r1, "bfd", " peer %s interface r1-eth0" % V6PEER, "exit"):
        restart_mgmtd(r1)
    assert wait_one_session(r1, V6PEER, "configured", "r1-eth0") is None
    config(r1, "configure terminal\nbfd\nno peer %s interface r1-eth0\n" % V6PEER)
    assert wait_no_session(r1, V6PEER) is None


def test_validated_first_configuration_leaves_no_mark(tgen):
    """A static route's BFD holds a session to V6PEER that no peer entry
    names. mgmtd restarts, and while bfdd waits for its first configuration
    a commit adds the peer V6PEER: bfdd validates the configuration the
    commit would give it (a prepare that is aborted), then gets the peer
    with its first configuration. Once the peer and the route are gone, so
    is the session."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    route = "ipv6 route 2001:db8:9::/64 %s bfd" % V6PEER
    config(r1, "configure terminal\n%s\n" % route)
    assert wait_one_session(r1, V6PEER, "dynamic") is None
    with frr_conf_with(r1, route):
        r1.net.killRouterDaemons(["mgmtd"])
        error = r1.net.startRouterDaemons(["mgmtd"], replay_config=False)
        assert error == "", error
        assert wait_waiting_for_first_config(r1) is None
        config(r1, "configure terminal\nbfd\npeer %s\n" % V6PEER)
        status, out, _ = r1.net.cmd_status("vtysh -b", warn=False)
        assert status == 0, "the load of frr.conf failed, exit %s\n%s" % (status, out)
        assert wait_initial_config(r1) is None
    assert wait_one_session(r1, V6PEER, "configured") is None
    config(r1, "configure terminal\nbfd\nno peer %s\n" % V6PEER)
    assert wait_one_session(r1, V6PEER, "dynamic") is None
    config(r1, "configure terminal\nno %s\n" % route)
    assert wait_no_session(r1, V6PEER) is None
    assert wait_session(r1) is None


def test_registration_between_prepare_and_apply_shares_the_session(tgen):
    """A commit adds the multihop peer MHOP_CLIENT_PEER and bfdd keeps its
    apply. Meanwhile a static route's BFD registers the same multihop
    session: its source is known once a route to the peer exists. After the
    apply bfdd has one session to the peer, configured, and once the peer
    and the route are gone none."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    route = "ip route 192.0.2.0/24 %s bfd multi-hop" % MHOP_CLIENT_PEER
    peer = "peer %s multihop local-address 10.0.1.1" % MHOP_CLIENT_PEER
    config(r1, "configure terminal\n%s\n" % route)
    assert wait_no_session(r1, MHOP_CLIENT_PEER) is None
    hook(r1, "bfdd", HOLD)
    commit = None
    try:
        commit = r1.net.popen(
            ["vtysh", "-c", "configure terminal", "-c", "bfd", "-c", peer],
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
            vtysh_ok(r1, "the commit of the peer", commit.returncode, out)
    assert wait_one_session(r1, MHOP_CLIENT_PEER, "configured") is None
    config(r1, "configure terminal\nbfd\nno %s\n" % peer)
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
    key = "configure terminal\nkey chain kc1\nkey 1\nkey-string %s\n"
    r1.vtysh_cmd(key % "otherbytes1234", daemon="mgmtd")
    assert wait_not_up(r1) is None
    r1.vtysh_cmd(key % "fourteenbytes1", daemon="mgmtd")
    assert wait_session(r1) is None


def test_peer_deleted_while_bfdd_down(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    assert MHOP_PEER in peers(r1)
    r1.net.killRouterDaemons(["bfdd"])
    status, out, err = r1.net.cmd_status(
        "vtysh -c 'configure terminal' -c 'bfd' "
        "-c 'no peer %s multihop local-address 10.0.1.1'" % MHOP_PEER,
        warn=False,
    )
    vtysh_ok(r1, "the delete of the multihop peer", status, out + err)
    running = r1.vtysh_cmd("show running-config")
    assert "peer %s multihop" % MHOP_PEER not in running, running
    error = r1.net.startRouterDaemons(["bfdd"], replay_config=False)
    assert error == "", error
    assert wait_initial_config(r1) is None
    assert wait_session(r1) is None
    assert MHOP_PEER not in peers(r1)


def test_sbfd_reflector_set(tgen):
    """A value and two ranges of one command: one entry each, a range from
    its first to its last discriminator."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(
        r1, "sbfd reflector source-address %s discriminator 100 200-202 300-399" % SRC
    )
    want = {(100, 100): SRC, (200, 202): SRC, (300, 399): SRC}
    assert wait_reflectors(r1, want) is None


def test_sbfd_reflector_overlap_with_the_same_source_merges(tgen):
    """A range over entries of its own source adds what they lack: the
    entries and the range become one entry."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(
        r1, "sbfd reflector source-address %s discriminator 100-199 300-310" % SRC
    )
    reflector_config(r1, "sbfd reflector source-address %s discriminator 150-250" % SRC)
    assert wait_reflectors(r1, {(100, 250): SRC, (300, 310): SRC}) is None
    reflector_config(r1, "sbfd reflector source-address %s discriminator 240-305" % SRC)
    assert wait_reflectors(r1, {(100, 310): SRC}) is None
    reflector_config(
        r1, "sbfd reflector source-address %s discriminator 120 130-140" % SRC
    )
    assert wait_reflectors(r1, {(100, 310): SRC}) is None


def test_sbfd_reflector_overlap_with_another_source_keeps_it(tgen):
    """A range over entries of another source leaves their discriminators
    with their source and adds the rest with its own."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(r1, "sbfd reflector source-address %s discriminator 100-199" % SRC)
    reflector_config(
        r1, "sbfd reflector source-address %s discriminator 150-250" % SRC2
    )
    assert wait_reflectors(r1, {(100, 199): SRC, (200, 250): SRC2}) is None
    reflector_config(r1, "sbfd reflector source-address %s discriminator 120" % SRC2)
    assert wait_reflectors(r1, {(100, 199): SRC, (200, 250): SRC2}) is None
    reflector_config(r1, "sbfd reflector source-address %s discriminator 50-300" % SRC2)
    want = {(50, 99): SRC2, (100, 199): SRC, (200, 300): SRC2}
    assert wait_reflectors(r1, want) is None


def test_sbfd_reflector_overlap_refused(tgen):
    """An entry that overlaps another, set in mgmtd's model directly, is
    refused with both ranges named, and so is an entry that ends below its
    first discriminator. Nothing changes."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(r1, "sbfd reflector source-address %s discriminator 100-199" % SRC)
    want = {(100, 199): SRC}
    assert wait_reflectors(r1, want) is None

    def entry(first, last, source):
        return {
            "frr-bfdd:bfdd": {
                "bfd": {
                    "sbfd-reflector": [
                        {
                            "first-discriminator": first,
                            "last-discriminator": last,
                            "source-address": source,
                        }
                    ]
                }
            }
        }

    def unchanged():
        assert wait_reflectors(r1, want) is None

    for first, last, source, message in [
        (150, 160, SRC2, "100-199 and 150-160 overlap"),
        (50, 100, SRC, "50-100 and 100-199 overlap"),
        (199, 199, SRC, "100-199 and 199 overlap"),
        (300, 299, SRC, "last discriminator"),
    ]:
        native_edit_refused(
            r1,
            "merge",
            "/",
            entry(first, last, source),
            message,
            [BFDD],
            unchanged,
        )


def test_sbfd_reflector_delete_exact(tgen):
    "A delete of exactly an entry's range, or of its single value, deletes it."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(
        r1, "sbfd reflector source-address %s discriminator 100-199 300" % SRC
    )
    reflector_config(r1, "no sbfd reflector 100 199")
    assert wait_reflectors(r1, {(300, 300): SRC}) is None
    reflector_config(r1, "no sbfd reflector 300")
    assert wait_reflectors(r1, {}) is None


def test_sbfd_reflector_delete_cuts_and_splits(tgen):
    """A delete of a part of an entry cuts it at either end, or splits it in
    two where the part lies inside, a single value included."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(r1, "sbfd reflector source-address %s discriminator 100-199" % SRC)
    reflector_config(r1, "no sbfd reflector 100 120")
    assert wait_reflectors(r1, {(121, 199): SRC}) is None
    reflector_config(r1, "no sbfd reflector 190 199")
    assert wait_reflectors(r1, {(121, 189): SRC}) is None
    reflector_config(r1, "no sbfd reflector 150")
    assert wait_reflectors(r1, {(121, 149): SRC, (151, 189): SRC}) is None
    reflector_config(r1, "no sbfd reflector 130 140")
    want = {(121, 129): SRC, (141, 149): SRC, (151, 189): SRC}
    assert wait_reflectors(r1, want) is None


def test_sbfd_reflector_delete_across_entries(tgen):
    """A delete over several entries deletes those inside and cuts those
    across its ends. A range with nothing in it is no error, a single value
    that is not there is, as before."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(
        r1,
        "sbfd reflector source-address %s discriminator 100-199 300-399 500" % SRC,
        "sbfd reflector source-address %s discriminator 200-299" % SRC2,
    )
    reflector_config(r1, "no sbfd reflector 150 350")
    want = {(100, 149): SRC, (351, 399): SRC, (500, 500): SRC}
    assert wait_reflectors(r1, want) is None
    reflector_config(r1, "no sbfd reflector 600 700")
    assert wait_reflectors(r1, want) is None
    status, out = vtysh_lines(
        r1, ["configure terminal", "bfd", "no sbfd reflector 600"]
    )
    refused(r1, "no sbfd reflector 600", status, out, "does not exist")
    assert wait_reflectors(r1, want) is None


def test_sbfd_reflector_delete_all(tgen):
    "no sbfd reflector, with or without all, deletes every entry."
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    for command in ("no sbfd reflector all", "no sbfd reflector"):
        fresh_reflectors(
            r1,
            "sbfd reflector source-address %s discriminator 7 100-199" % SRC,
            "sbfd reflector source-address %s discriminator 4294967000-4294967295"
            % SRC2,
        )
        want = {(7, 7): SRC, (100, 199): SRC, (4294967000, 4294967295): SRC2}
        assert wait_reflectors(r1, want) is None
        reflector_config(r1, command)
        assert wait_reflectors(r1, {}) is None


def test_sbfd_reflector_command_beside_an_incomplete_candidate_entry(tgen):
    """Another session removed the last discriminator of an entry from the
    candidate and did not commit: a reflector command refuses to compute
    from that entry, mgmtd answers and nothing changes."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(r1, "sbfd reflector source-address %s discriminator 100-199" % SRC)
    assert wait_reflectors(r1, {(100, 199): SRC}) is None
    reply = command_beside_staged(
        r1,
        "delete",
        BFDD + "/bfd/sbfd-reflector[first-discriminator='100']/last-discriminator",
        "sbfd reflector source-address %s discriminator 300" % SRC,
    )
    want = "The sbfd reflector entry 100 of the candidate has no last-discriminator"
    assert (
        reply is not None and reply[1] == CMD_WARNING_CONFIG_FAILED and want in reply[0]
    ), "the command beside the incomplete entry answered %r, want %r" % (reply, want)
    assert wait_reflectors(r1, {(100, 199): SRC}) is None


def test_sbfd_reflector_command_asks_for_the_candidate_also_without_a_change(tgen):
    """While a load (configure terminal file-lock) of another session holds
    the candidate, a reflector command is refused, also one that would
    change nothing."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    line = "sbfd reflector source-address %s discriminator 100-199" % SRC
    fresh_reflectors(r1, line)
    assert wait_reflectors(r1, {(100, 199): SRC}) is None
    steps = [
        ["a", "mgmtd", "enable", CMD_SUCCESS],
        ["a", "mgmtd", "configure terminal", CMD_SUCCESS],
        ["a", "mgmtd", "bfd", CMD_SUCCESS],
        ["b", "mgmtd", "enable", CMD_SUCCESS],
        ["b", "mgmtd", "configure terminal file-lock", CMD_SUCCESS],
        ["a", "mgmtd", line],
    ]
    replies = vty_recorder.run_steps(r1, steps)
    assert len(replies) == len(steps), "a setup step failed: %s" % replies
    reply = replies[-1]
    assert (
        reply.code != CMD_SUCCESS and b"could not lock candidate DS" in reply.output
    ), (
        "the command that changes nothing answered %r while the load held the candidate"
        % (reply,)
    )
    assert wait_reflectors(r1, {(100, 199): SRC}) is None


def test_sbfd_reflector_running_config_read_back(tgen):
    """The reflector lines of the running configuration, entered again
    after a delete of all, give the same entries."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(
        r1,
        "sbfd reflector source-address %s discriminator 7 100-199 300-399" % SRC,
        "sbfd reflector source-address %s discriminator 200-299 4294967295" % SRC2,
    )
    want = {
        (7, 7): SRC,
        (100, 199): SRC,
        (200, 299): SRC2,
        (300, 399): SRC,
        (4294967295, 4294967295): SRC2,
    }
    assert wait_reflectors(r1, want) is None
    lines = running_reflectors(r1)
    fresh_reflectors(r1, *lines)
    assert wait_reflectors(r1, want) is None


def test_sbfd_reflector_kept_over_restarts(tgen):
    """bfdd restarted alone gets the entries back from mgmtd. mgmtd
    restarted with a frr.conf that holds the reflector lines of the running
    configuration has the same entries, and so has bfdd."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(
        r1,
        "sbfd reflector source-address %s discriminator 7 100-199" % SRC,
        "sbfd reflector source-address %s discriminator 200-299" % SRC2,
    )
    want = {(7, 7): SRC, (100, 199): SRC, (200, 299): SRC2}
    assert wait_reflectors(r1, want) is None

    restart_bfdd(r1)
    assert wait_reflectors(r1, want) is None

    lines = ["bfd"] + running_reflectors(r1) + ["exit"]
    r1.cmd_raises("cp /etc/frr/frr.conf /etc/frr/frr.conf.saved")
    r1.cmd_raises(
        "printf '%%s\\n' %s >> /etc/frr/frr.conf"
        % " ".join(shlex.quote(line) for line in lines)
    )
    try:
        restart_mgmtd(r1)
        assert wait_reflectors(r1, want) is None
        assert wait_session(r1) is None
    finally:
        r1.cmd_raises("mv /etc/frr/frr.conf.saved /etc/frr/frr.conf")


def test_sbfd_reflector_gone_with_a_new_mgmtd(tgen):
    """mgmtd restarted with frr.conf, which has no reflector: bfdd drops
    the reflector it holds, and keeps its sessions."""
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    r1 = tgen.gears["r1"]
    fresh_reflectors(r1, "sbfd reflector source-address %s discriminator 7" % SRC)
    assert wait_reflectors(r1, {(7, 7): SRC}) is None
    restart_mgmtd(r1)
    assert wait_reflectors(r1, {}) is None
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
