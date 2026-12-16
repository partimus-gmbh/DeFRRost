#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
frr-bfd with bfdd: the sessions bfdd runs from frr-bfd's configuration.

- Every setting that inherits, unset, set to its default and set to
  another value, against a profile that sets it: the session runs the
  value of the nearest layer that sets it, else the default. The key chain
  and meticulous come from one layer.
- A profile or a key chain that a session uses cannot be deleted, and the
  session keeps running with it.
- A key chain name longer than 32 bytes is kept whole: the session runs
  the chain it names, not one named by the name's first bytes.
- A client (staticd) and an entry of frr-bfd share one session in both
  orders: the entry's settings run it while the entry exists, the session
  goes when the last of them does.
- A client that sends no presence flags (staticd) sends the defaults:
  they are unset, its session runs its profile's values.
- A static route's BFD may name a profile that frr-bfd does not hold: the
  session runs on the defaults meanwhile. A name that no profile of
  frr-bfd can have is refused.
- Two entries to a static route's gateway on two interfaces both find the
  session the route asked for without an interface: the second holds no
  session and says why until the first goes.
- bfdd restarted alone, and mgmtd restarted alone, leave the session with
  the same settings, mgmtd's restart without making it again.
- A first configuration after mgmtd's restart that replaces an entry by
  another on the same session ends with the new entry's session alone.
"""

import contextlib
import json
import os

import pytest
from lib import static_model
from lib.md_cli import md_ok
from lib import key_chain_config
from lib.mgmt_edit import config, config_loads_ok, datastore, refused, vtysh_lines
from lib.topogen import Topogen
from munet.testing.util import retry

pytestmark = [pytest.mark.bfdd, pytest.mark.mgmtd, pytest.mark.staticd]

CWD = os.path.dirname(os.path.realpath(__file__))

BFD = "/configure bfd"
L3 = '/configure services l3vpn "default" bfd'
PROFILE = BFD + ' profile "P"'
PEER = "10.0.1.2"
SHOP = L3 + ' single-hop %s "r1-eth0"' % PEER
MHOP_PEER = "10.0.9.9"
MHOP = L3 + " multi-hop %s 10.0.1.1" % MHOP_PEER
TOP = "/frr-bfd:bfd"
L3VPNS = "/frr-services:services/l3vpn"
KEY_CHAINS = "/frr-key-chain:key-chains"
ROUTE = "ip route 10.9.9.0/24 %s bfd" % PEER
# A key chain name of 33 bytes, and one of its first 32 bytes.
LONG_KC = "KC-a-key-chain-name-of-33-bytes-1"
SHORT_KC = LONG_KC[:32]


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1",)}, request.module.__name__)
    tgen.start_topology()
    tgen.gears["r1"].load_frr_config(
        os.path.join(CWD, "r1/frr.conf"), extra_daemons=["bfdd", "staticd"]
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


def md_refused(node, what, lines, message):
    "lines committed in an exclusive MD-CLI session must be refused with message."
    status, out = vtysh_lines(
        node, ["/!md-cli", "edit-config exclusive"] + lines + ["commit", "quit-config"]
    )
    refused(node, what, status, out, message)


def clear(node):
    "No frr-bfd configuration, no l3vpn."
    lines = []
    if datastore(node, "running", TOP).get("frr-bfd:bfd"):
        lines.append("delete " + BFD)
    for l3vpn in datastore(node, "running", L3VPNS).get("frr-services:l3vpn", []):
        lines.append('delete /configure services l3vpn "%s"' % l3vpn["name"])
    if lines:
        configure(node, lines)
    assert wait_no_session(node, PEER) is None
    assert wait_no_session(node, MHOP_PEER) is None


def sessions_to(node, peer):
    "bfdd's sessions to peer: their JSON, one per session."
    out = json.loads(node.vtysh_cmd("show bfd peers json"))
    return [p for p in out if p.get("peer") == peer]


@retry(retry_timeout=60, retry_sleep=1)
def wait_no_session(node, peer):
    have = sessions_to(node, peer)
    return "sessions to %s left: %s" % (peer, have) if have else None


@retry(retry_timeout=30, retry_sleep=0.5)
def wait_session(node, peer, want):
    """bfdd has one session to peer, whose JSON has the values of want (a
    key with a dict value: the values of that object)."""
    have = sessions_to(node, peer)
    if len(have) != 1:
        return "sessions to %s: %s, want one" % (peer, have)
    wrong = {}
    for key, value in want.items():
        got = have[0].get(key)
        if isinstance(value, dict):
            got = {k: (got or {}).get(k) for k in value}
        if got != value:
            wrong[key] = got
    return "session to %s: %s, want %s" % (peer, wrong, want) if wrong else None


def session(node, peer, want):
    assert wait_session(node, peer, want) is None


def wait_initial_config(node, daemon="bfdd"):
    @retry(retry_timeout=60, retry_sleep=1)
    def check():
        out = node.vtysh_cmd("show mgmt backend-adapter all json", isjson=True)
        states = {a["name"]: a["initialConfig"] for a in out.get("adapters", [])}
        if states.get(daemon) != "sent":
            return "%s has no first configuration: %s" % (daemon, states)
        return None

    assert check() is None


def restart_mgmtd(node):
    "mgmtd restarted alone, it loads frr.conf as the service script does."
    node.net.killRouterDaemons(["mgmtd"])
    error = node.net.startRouterDaemons(["mgmtd"])
    assert error == "", error
    config_loads_ok(node)
    wait_initial_config(node)


@contextlib.contextmanager
def frr_conf_with(node, lines=(), yang=None):
    """/etc/frr/frr.conf meanwhile with lines before its YANG section, and
    the modules of yang added to the section's tree (the file holds one
    section, to its end)."""
    text = node.cmd_raises("cat /etc/frr/frr.conf")
    head, divider, section = text.partition("yang-config json\n")
    tree = json.loads(section) if divider else {}
    for module in yang or {}:
        assert module not in tree, "frr.conf already holds %s" % module
        tree[module] = yang[module]
    new = os.path.join(node.gearlogdir, "frr.conf.new")
    with open(new, "w", encoding="utf-8") as out:
        out.write(head + "".join(line + "\n" for line in lines))
        if tree:
            out.write("yang-config json\n" + json.dumps(tree, indent=2) + "\n")
    node.cmd_raises("cp /etc/frr/frr.conf /etc/frr/frr.conf.saved")
    node.cmd_raises("cp %s /etc/frr/frr.conf" % new)
    try:
        yield
    finally:
        node.cmd_raises("mv /etc/frr/frr.conf.saved /etc/frr/frr.conf")


def sessions_tree(*entries):
    "The YANG section of l3vpn default with these single-hop entries."
    return {
        "frr-services:services": {
            "l3vpn": [{"name": "default", "frr-bfd:bfd": {"single-hop": list(entries)}}]
        }
    }


#
# Every setting that inherits: (name, kind, lines of the profile, lines of
# the session for unset, default and other, the JSON of each).
#

ECHO_ON = " echo enabled true"


def number(leaf, json_key, profile, default, other, kind=SHOP, extra=""):
    return (
        leaf.replace(" ", "-"),
        kind,
        [PROFILE + " %s %s" % (leaf, profile)],
        {
            "unset": ([kind + extra] if extra else [], {json_key: profile}),
            "default": ([kind + " %s %s" % (leaf, default)], {json_key: default}),
            "other": ([kind + " %s %s" % (leaf, other)], {json_key: other}),
        },
    )


def boolean(leaf, json_key, on, off):
    return (
        leaf.replace(" ", "-"),
        SHOP,
        [PROFILE + " %s true" % leaf],
        {
            "unset": ([], {json_key: on}),
            "default": ([SHOP + " %s false" % leaf], {json_key: off}),
        },
    )


SETTINGS = [
    number("detect-multiplier", "detect-multiplier", 5, 3, 7),
    number("transmit-interval", "transmit-interval", 400, 300, 500),
    number("receive-interval", "receive-interval", 400, 300, 500),
    number("echo receive-interval", "echo-receive-interval", 70, 50, 80),
    number("minimum-ttl", "minimum-ttl", 200, 254, 100, kind=MHOP),
    boolean("log-session-changes", "log-session-changes", True, False),
    boolean("passive", "passive-mode", True, False),
    boolean("demand-mode", "demand-mode", True, False),
    boolean("echo enabled", "echo-transmit-interval", 50, 0),
    (
        "echo-transmit-interval",
        SHOP,
        [PROFILE + " echo transmit-interval 70"],
        {
            "unset": ([SHOP + ECHO_ON], {"echo-transmit-interval": 70}),
            "default": (
                [SHOP + ECHO_ON, SHOP + " echo transmit-interval 50"],
                {"echo-transmit-interval": 50},
            ),
            "other": (
                [SHOP + ECHO_ON, SHOP + " echo transmit-interval 80"],
                {"echo-transmit-interval": 80},
            ),
        },
    ),
    (
        "admin-state",
        SHOP,
        [PROFILE + " admin-state disable"],
        {
            "unset": ([], {"status": "shutdown"}),
            "default": ([SHOP + " admin-state enable"], {"status": "down"}),
        },
    ),
    (
        "authentication",
        SHOP,
        [
            PROFILE + ' authentication key-chain "KC"',
            PROFILE + " authentication meticulous true",
        ],
        {
            "unset": (
                [],
                {
                    "authentication": {
                        "key-chain-name": "KC",
                        "key-algorithm-meticulous": True,
                    }
                },
            ),
            "other": (
                [SHOP + ' authentication key-chain "KC2"'],
                {
                    "authentication": {
                        "key-chain-name": "KC2",
                        "key-algorithm-meticulous": False,
                    }
                },
            ),
        },
    ),
]

CASES = [
    (name + "-" + state, kind, profile, lines, want)
    for name, kind, profile, states in SETTINGS
    for state, (lines, want) in states.items()
]


#
# tests
#


def test_startup_configuration_loaded(tgen):
    """frr.conf reached running whole: bfdd's validation takes its key
    chains, which the cases below name."""
    r1 = tgen.gears["r1"]
    config_loads_ok(r1)
    wait_initial_config(r1)
    data = datastore(r1, "running", KEY_CHAINS)
    chains = data.get("frr-key-chain:key-chains", {}).get("key-chain", [])
    assert sorted(c["name"] for c in chains) == ["KC", "KC2"]


@pytest.mark.parametrize(
    "kind,profile,lines,want", [c[1:] for c in CASES], ids=[c[0] for c in CASES]
)
def test_setting_against_a_profile(tgen, kind, profile, lines, want):
    """The session names a profile that sets the setting: unset it runs the
    profile's value, set it runs its own, the default included."""
    r1 = tgen.gears["r1"]
    clear(r1)
    configure(r1, profile + [kind + ' profile "P"'] + lines)
    peer = MHOP_PEER if kind == MHOP else PEER
    session(r1, peer, dict(want, type="configured", profile="P"))


def test_profile_in_use_not_deleted(tgen):
    """A profile that a session names cannot be deleted, the session keeps
    running with it."""
    r1 = tgen.gears["r1"]
    clear(r1)
    configure(r1, [PROFILE + " detect-multiplier 5", SHOP + ' profile "P"'])
    want = {"profile": "P", "detect-multiplier": 5}
    session(r1, PEER, want)
    md_refused(
        r1, "delete profile P", ["delete " + PROFILE], 'Invalid leafref value "P"'
    )
    session(r1, PEER, want)
    configure(r1, ["delete " + SHOP + " profile", "delete " + PROFILE])
    session(r1, PEER, {"profile": None, "detect-multiplier": 3})
    clear(r1)


def test_key_chain_in_use_not_deleted(tgen):
    """A key chain that a session's profile names cannot be deleted, the
    session keeps authenticating with it."""
    r1 = tgen.gears["r1"]
    clear(r1)
    configure(r1, [PROFILE + ' authentication key-chain "KC"', SHOP + ' profile "P"'])
    want = {"authentication": {"enabled": True, "key-chain-name": "KC"}}
    session(r1, PEER, want)
    key_chain_config.commit_refused(
        r1, [key_chain_config.delete("KC")], 'Invalid leafref value "KC"'
    )
    session(r1, PEER, want)
    clear(r1)


@pytest.mark.parametrize("layer", ["session", "profile"])
def test_key_chain_name_kept_whole(tgen, layer):
    """A key chain whose name is longer than 32 bytes, beside one named by
    its first 32 bytes: the session authenticates with the chain it names
    (a password it can send, the other chain's is longer than a simple
    password may be), from its own entry and from its profile."""
    r1 = tgen.gears["r1"]
    clear(r1)
    key_chain_config.commit(
        r1,
        key_chain_config.key(SHORT_KC, 1, "cleartext", "seventeen-bytes-3")
        + key_chain_config.key(LONG_KC, 1, "cleartext", "fourteenbytes4"),
    )
    if layer == "session":
        lines = [SHOP + ' authentication key-chain "%s"' % LONG_KC]
    else:
        lines = [
            PROFILE + ' authentication key-chain "%s"' % LONG_KC,
            SHOP + ' profile "P"',
        ]
    configure(r1, lines)
    want = {
        "authentication": {
            "enabled": True,
            "key-chain-name": LONG_KC,
            "cryptoName": "simple-password",
        }
    }
    session(r1, PEER, want)
    clear(r1)
    key_chain_config.commit(
        r1, [key_chain_config.delete(SHORT_KC), key_chain_config.delete(LONG_KC)]
    )


@pytest.mark.parametrize("entry_first", [False, True], ids=["client", "entry"])
def test_client_and_entry_share_the_session(tgen, entry_first):
    """staticd and an entry of frr-bfd hold one session, in both orders:
    the entry's settings run it while the entry exists, the client's
    defaults after, and it goes with the last of them."""
    r1 = tgen.gears["r1"]
    clear(r1)
    entry = {"type": "configured", "detect-multiplier": 7}
    client = {"type": "dynamic", "detect-multiplier": 3}
    if entry_first:
        configure(r1, [SHOP + " detect-multiplier 7"])
        session(r1, PEER, entry)
        static_model.config(r1, "configure terminal\n%s\n" % ROUTE)
    else:
        static_model.config(r1, "configure terminal\n%s\n" % ROUTE)
        session(r1, PEER, client)
        configure(r1, [SHOP + " detect-multiplier 7"])
    session(r1, PEER, entry)
    configure(r1, ["delete " + SHOP])
    session(r1, PEER, client)
    static_model.config(r1, "configure terminal\nno %s\n" % ROUTE)
    assert wait_no_session(r1, PEER) is None


def test_client_without_flags_takes_the_profile(tgen):
    """staticd sends bfdd's default timers without presence flags: each
    reads as unset, so the session runs the values of the profile it
    names."""
    r1 = tgen.gears["r1"]
    clear(r1)
    configure(
        r1,
        [
            PROFILE + " detect-multiplier 5",
            PROFILE + " receive-interval 700",
            PROFILE + " transmit-interval 800",
        ],
    )
    static_model.config(r1, "configure terminal\n%s profile P\n" % ROUTE)
    want = {
        "type": "dynamic",
        "profile": "P",
        "detect-multiplier": 5,
        "receive-interval": 700,
        "transmit-interval": 800,
    }
    session(r1, PEER, want)
    static_model.config(r1, "configure terminal\nno ip route 10.9.9.0/24 %s\n" % PEER)
    assert wait_no_session(r1, PEER) is None
    clear(r1)


def test_static_route_names_a_profile_of_frr_bfd(tgen):
    """A static route's BFD names a profile that frr-bfd does not hold: it
    is taken, and the session runs on the defaults until the profile
    exists, then on its values, and on the defaults again once the profile
    is deleted. A name that no profile of frr-bfd can have is refused."""
    r1 = tgen.gears["r1"]
    clear(r1)
    static_model.config(r1, "configure terminal\n%s profile P\n" % ROUTE)
    defaults = {
        "type": "dynamic",
        "detect-multiplier": 3,
        "receive-interval": 300,
        "transmit-interval": 300,
    }
    session(r1, PEER, defaults)
    configure(r1, [PROFILE + " detect-multiplier 5"])
    session(r1, PEER, dict(defaults, profile="P", **{"detect-multiplier": 5}))
    configure(r1, ["delete " + PROFILE])
    session(r1, PEER, defaults)
    static_model.config(r1, "configure terminal\nno ip route 10.9.9.0/24 %s\n" % PEER)
    assert wait_no_session(r1, PEER) is None

    # 64 bytes: one more than a profile name of frr-bfd has
    status, out = vtysh_lines(
        r1, ["configure terminal", "%s profile %s" % (ROUTE, "P" * 64)]
    )
    refused(r1, "a profile name of 64 bytes", status, out, "length")
    assert wait_no_session(r1, PEER) is None
    clear(r1)


SHOP_OTHER = L3 + ' single-hop %s "r1-other"' % PEER
SINGLE_HOPS = L3VPNS + "[name='default']/frr-bfd:bfd/single-hop"


def single_hops(node):
    """The single-hop entries of the l3vpn default by interface: their local
    discriminator and the reason they hold no session."""
    out = node.vtysh_cmd("show mgmt get-data %s json" % SINGLE_HOPS)
    tree = json.loads(out) if out.strip() else {}
    return {
        e["interface"]: (e.get("local-discriminator"), e.get("no-session-reason"))
        for l3vpn in tree.get("frr-services:services", {}).get("l3vpn", [])
        for e in l3vpn.get("frr-bfd:bfd", {}).get("single-hop", [])
    }


@retry(retry_timeout=30, retry_sleep=1)
def wait_entries(node, want):
    "want: per interface, whether the entry holds a session, and its reason."
    have = {k: (d is not None, r) for k, (d, r) in single_hops(node).items()}
    return None if have == want else "single-hop entries: %s, want %s" % (have, want)


def test_entry_says_another_entry_holds_its_session(tgen):
    """A static route's BFD asks for a session to its gateway without an
    interface. Two entries to the gateway on two interfaces both find that
    session: the first takes it, the second holds no session and says that
    another entry holds it, also in the show command, until the first
    goes."""
    r1 = tgen.gears["r1"]
    clear(r1)
    r1.cmd_raises(
        "ip link add r1-other type dummy && ip link set r1-other up && "
        "ip address add 10.0.2.1/24 dev r1-other"
    )
    static_model.config(r1, "configure terminal\n%s\n" % ROUTE)
    session(r1, PEER, {"type": "dynamic"})
    configure(r1, [SHOP])
    assert wait_entries(r1, {"r1-eth0": (True, None)}) is None
    configure(r1, [SHOP_OTHER])
    want = {"r1-eth0": (True, None), "r1-other": (False, "another-entry-holds-it")}
    assert wait_entries(r1, want) is None
    shown = r1.vtysh_cmd("show bfd peers")
    assert (
        "[interface='r1-other']: holds no session, another entry holds the session"
        in shown
    ), shown

    configure(r1, ["delete " + SHOP])
    assert wait_entries(r1, {"r1-other": (True, None)}) is None
    static_model.config(r1, "configure terminal\nno %s\n" % ROUTE)
    clear(r1)
    r1.cmd_raises("ip link del r1-other")


def test_bfdd_restarted_alone(tgen):
    "bfdd restarted alone runs frr-bfd's session again with its settings."
    r1 = tgen.gears["r1"]
    clear(r1)
    configure(r1, [PROFILE + " transmit-interval 400", SHOP + ' profile "P"'])
    want = {"type": "configured", "profile": "P", "transmit-interval": 400}
    session(r1, PEER, want)
    r1.net.killRouterDaemons(["bfdd"])
    error = r1.net.startRouterDaemons(["bfdd"], replay_config=False)
    assert error == "", error
    wait_initial_config(r1)
    session(r1, PEER, want)
    clear(r1)


def test_mgmtd_restarted_alone(tgen):
    """mgmtd restarted alone with the same configuration: bfdd keeps the
    session it runs, with the same settings."""
    r1 = tgen.gears["r1"]
    clear(r1)
    entry = {"address": PEER, "interface": "r1-eth0", "detect-multiplier": 6}
    configure(r1, [SHOP + " detect-multiplier 6"])
    want = {"type": "configured", "detect-multiplier": 6}
    session(r1, PEER, want)
    discriminator = sessions_to(r1, PEER)[0]["id"]
    with frr_conf_with(r1, yang=sessions_tree(entry)):
        restart_mgmtd(r1)
    session(r1, PEER, dict(want, id=discriminator))
    clear(r1)


def test_first_configuration_replaces_an_entry_on_the_session(tgen):
    """bfdd runs an entry without source address. mgmtd restarts with the
    same session given a source address and another multiplier: the
    session of the new entry runs alone."""
    r1 = tgen.gears["r1"]
    clear(r1)
    configure(r1, [SHOP + " detect-multiplier 6"])
    session(r1, PEER, {"type": "configured", "detect-multiplier": 6})
    entry = {
        "address": PEER,
        "interface": "r1-eth0",
        "source-address": "10.0.1.1",
        "detect-multiplier": 4,
    }
    with frr_conf_with(r1, yang=sessions_tree(entry)):
        restart_mgmtd(r1)
    session(r1, PEER, {"type": "configured", "detect-multiplier": 4})
    clear(r1)
