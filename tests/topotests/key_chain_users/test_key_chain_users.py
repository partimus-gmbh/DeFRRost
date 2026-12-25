#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#

"""
BFD of frr-bfd and IS-IS authenticated with key chains of frr-key-chain.

r1 and r2 run mgmtd, zebra, bfdd and isisd over one link. Each file holds
the classic IS-IS lines, which name the key chains "hello" (the hellos of
the link) and "lsp" (the level-2 LSPs and SNPs), then a tree with the key
chains of frr-key-chain and a single hop BFD session authenticated with
the chain "bfd".

- The files load: IS-IS names chains that its lines come before, frr-bfd
  names a chain of the same tree.
- BFD: the session is up and authenticated, goes down when one side
  changes its key and up again when the other follows, takes a new chain
  that replaces the old one in one commit, and keeps the chain it names:
  deleting it is refused, deleting it with its user is taken.
- IS-IS: the adjacency is up and the routes are there, the LSPs are signed
  with the key of "lsp". A chain that IS-IS names can be deleted: r1 sends
  no hellos, the adjacency goes down, and comes up again when the chain
  is back. A chain named before it exists is taken and used once it
  exists. A key changed on one side takes the adjacency down until the
  other follows.

    r1 --- s1 --- r2
"""

import json
import os

import pytest
from lib import key_chain_config as kc
from lib import topotest
from lib.mgmt_edit import config, config_loads_ok
from lib.topogen import Topogen, get_topogen

pytestmark = [pytest.mark.bfdd, pytest.mark.isisd, pytest.mark.mgmtd]

CWD = os.path.dirname(os.path.realpath(__file__))

ROUTERS = ("r1", "r2")
PEER = {"r1": ("10.0.12.2", "r1-eth0"), "r2": ("10.0.12.1", "r2-eth0")}
LOOPBACK = {"r1": "10.255.0.1/32", "r2": "10.255.0.2/32"}


@pytest.fixture(scope="module")
def tgen(request):
    tgen = Topogen({"s1": ("r1", "r2")}, request.module.__name__)
    tgen.start_topology()
    for router in tgen.routers().values():
        router.load_frr_config(os.path.join(CWD, "%s/frr.conf" % router.name))
    tgen.start_router()
    for router in tgen.routers().values():
        config_loads_ok(router)
    yield tgen
    tgen.stop_topology()


@pytest.fixture(autouse=True)
def skip_on_failure(tgen):
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)


#
# helpers
#


def session_path(router):
    peer, ifname = PEER[router.name]
    return '/configure services l3vpn "default" bfd single-hop %s "%s"' % (
        peer,
        ifname,
    )


def session(router):
    "The BFD session's status and whether a key is in effect."
    out = json.loads(router.vtysh_cmd("show bfd peers json"))
    if not out:
        return None, False
    return out[0].get("status"), out[0].get("authentication", {}).get("enabled")


def wait_sessions(status, authenticated=True):
    "Both sessions reach status, with a key in effect where authenticated."
    tgen = get_topogen()
    for name in ROUTERS:
        router = tgen.gears[name]
        want = (status, True) if authenticated else status
        test_func = (
            (lambda: session(router)) if authenticated else (lambda: session(router)[0])
        )
        _, result = topotest.run_and_expect(test_func, want, count=60, wait=0.5)
        assert result == want, "%s: session %s, expected %s" % (name, result, want)


def has_route(router, prefix):
    out = json.loads(router.vtysh_cmd("show ip route %s json" % prefix))
    return any(route.get("protocol") == "isis" for route in out.get(prefix, []))


def wait_routes(present):
    "Each router has the IS-IS route to the other's loopback, or has none."
    tgen = get_topogen()
    for name, other in (("r1", "r2"), ("r2", "r1")):
        router = tgen.gears[name]
        test_func = lambda: has_route(router, LOOPBACK[other])
        _, result = topotest.run_and_expect(test_func, present, count=60, wait=1)
        assert result == present, "%s: route to %s %s" % (
            name,
            LOOPBACK[other],
            "missing" if present else "still there",
        )


def interface_auth(router):
    "The authentication of router's link, as show isis interface gives it."
    out = json.loads(router.vtysh_cmd("show isis interface detail json"))
    for area in out["areas"]:
        for circuit in area["circuits"]:
            interface = circuit.get("interface", {})
            if interface.get("name") == PEER[router.name][1]:
                return interface.get("authentication", {})
    return {}


def level2_auth(router):
    "The authentication of level 2, as show isis summary gives it."
    out = json.loads(router.vtysh_cmd("show isis summary json"))
    for level in out["vrfs"][0]["areas"][0]["levels"]:
        if level["id"] == 2:
            return level["authentication"]
    return {}


def signing(auth, chain, key_id):
    "auth names chain and signs with key_id, or with no key where None."
    want = {"type": "key-chain", "key-chain": chain, "key-chain-exists": True}
    if key_id is not None:
        want["send-key-id"] = key_id
    got = {field: auth.get(field) for field in want}
    assert got == want and (key_id is not None or "send-key-id" not in auth), (
        auth,
        want,
    )


#
# tests
#


def test_files_loaded(tgen):
    """Both files loaded (the fixture checks every load): the session is up
    and authenticated, the routes are there, the hellos and the LSPs are
    signed with key 1 of their chains."""
    for name in ROUTERS:
        assert kc.names(tgen.gears[name]) == ["bfd", "hello", "lsp"]
    wait_sessions("up")
    wait_routes(True)
    for name in ROUTERS:
        signing(interface_auth(tgen.gears[name]), "hello", 1)
        signing(level2_auth(tgen.gears[name]), "lsp", 1)


def test_bfd_key_changed(tgen):
    """A key changed on r1 alone takes the session down, the same key on
    r2 brings it up again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    kc.commit(r1, kc.key("bfd", 1, "cleartext", "bfd-key-1b"))
    wait_sessions("down", authenticated=False)
    kc.commit(r2, kc.key("bfd", 1, "cleartext", "bfd-key-1b"))
    wait_sessions("up")


def test_bfd_chain_replaced(tgen):
    """One commit on each router makes the chain bfd2, points the session
    at it and deletes bfd: the session comes up with bfd2's key."""
    for name in ROUTERS:
        router = tgen.gears[name]
        kc.commit(
            router,
            kc.key("bfd2", 2, "cleartext", "bfd-key-2")
            + [
                session_path(router) + ' authentication key-chain "bfd2"',
                kc.delete("bfd"),
            ],
        )
        assert kc.names(router) == ["bfd2", "hello", "lsp"]
    wait_sessions("up")


def test_bfd_chain_in_use_kept(tgen):
    """The chain the session names is not deleted: the commit is refused
    and the session stays up. Deleted with the session's key chain, it
    goes, and the session runs without authentication once both sides
    did so."""
    for name in ROUTERS:
        router = tgen.gears[name]
        kc.commit_refused(
            router,
            [kc.delete("bfd2")],
            'Invalid leafref value "bfd2"',
        )
        assert kc.names(router) == ["bfd2", "hello", "lsp"]
    wait_sessions("up")
    for name in ROUTERS:
        router = tgen.gears[name]
        kc.commit(
            router,
            [
                "delete %s authentication" % session_path(router),
                kc.delete("bfd2"),
            ],
        )
        assert kc.names(router) == ["hello", "lsp"]
    wait_sessions("up", authenticated=False)
    for name in ROUTERS:
        assert not session(tgen.gears[name])[1], name


def test_isis_chain_deleted_while_named(tgen):
    """The chain of the hellos deleted on r1 is taken: r1 has no key to
    sign its hellos with and sends none, the adjacency and the routes go.
    The chain made again brings them back."""
    r1 = tgen.gears["r1"]
    kc.commit(r1, [kc.delete("hello")])
    assert kc.names(r1) == ["lsp"]
    auth = interface_auth(r1)
    assert auth.get("key-chain") == "hello" and not auth.get("key-chain-exists"), auth
    wait_routes(False)
    kc.commit(r1, kc.key("hello", 1, "hmac-sha-256", "hello-key-1"))
    wait_routes(True)
    signing(interface_auth(r1), "hello", 1)


def test_isis_chain_named_before_it_exists(tgen):
    """r1's link names the chain hello2, which does not exist yet: taken,
    the adjacency goes. hello2 made with r2's hello key brings it back."""
    r1 = tgen.gears["r1"]
    config(
        r1,
        "configure terminal\ninterface r1-eth0\n isis password key-chain hello2\n",
    )
    assert not interface_auth(r1).get("key-chain-exists")
    wait_routes(False)
    kc.commit(r1, kc.key("hello2", 1, "hmac-sha-256", "hello-key-1"))
    wait_routes(True)
    signing(interface_auth(r1), "hello2", 1)
    config(
        r1,
        "configure terminal\ninterface r1-eth0\n isis password key-chain hello\n",
    )
    kc.commit(r1, [kc.delete("hello2")])
    wait_routes(True)
    signing(interface_auth(r1), "hello", 1)


def test_isis_key_changed(tgen):
    """The key of the hellos changed on r1 alone takes the adjacency down,
    the same key on r2 brings it up again."""
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]
    kc.commit(r1, kc.key("hello", 1, "hmac-sha-256", "hello-key-1b"))
    wait_routes(False)
    kc.commit(r2, kc.key("hello", 1, "hmac-sha-256", "hello-key-1b"))
    wait_routes(True)


def test_memory_leak(tgen):
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main(["-s"] + sys.argv[1:]))
