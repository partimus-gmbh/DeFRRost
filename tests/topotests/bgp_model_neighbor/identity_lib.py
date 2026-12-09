# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of the capabilities and identity tests share, on top of
neighbor_lib: their routers load frr-dual-stack.conf, which gives each one an
IPv6 address beside the IPv4 one (2001:db8::1 to 2001:db8::3), so that a
session over IPv6 can carry the extended next hop capability.
"""

import json

from lib.topogen import Topogen
from neighbor_lib import established, neighbor, session

R1_6 = "2001:db8::1"
R2_6 = "2001:db8::2"


def start_dual_stack(request, names=("r1", "r2", "r3")):
    "r1 with bgpd --model and the others with a classic bgpd, each on frr-dual-stack.conf."
    tgen = Topogen({"s1": tuple(names)}, request.module.__name__)
    tgen.start_topology()
    for name in names:
        if name == "r1":
            tgen.gears[name].load_frr_config(
                "frr-dual-stack.conf", extra_daemons=[("bgpd", "--model")]
            )
        else:
            tgen.gears[name].load_frr_config(
                "frr-dual-stack.conf", extra_daemons=["bgpd"]
            )
    tgen.start_router()
    return tgen


def reset_once(router, address, before):
    """A check: since before (neighbor_lib.session()), router received one
    NOTIFICATION from address and its session came up once more."""

    def check():
        now = session(router, address)
        state = neighbor(router, address).get("bgpState")
        if (
            state == "Established"
            and now["notes"] == before["notes"] + 1
            and now["connections"] == before["connections"] + 1
        ):
            return None
        return "%s: the session to %s is %s, %s -> %s" % (
            router.name,
            address,
            state,
            before,
            now,
        )

    return check


def clear(router, address):
    """A classic router closes its session to address (an administrative
    reset of its own): the next OPEN of the model router shows what it
    holds now."""
    router.vtysh_cmd("clear bgp %s" % address)


def reopened(router, address, before):
    "A check: router's session to address came up again after before."

    def check():
        now = session(router, address)
        if now["connections"] > before["connections"]:
            return established(router, address)()
        return "%s: the session to %s did not come up again: %s" % (
            router.name,
            address,
            now,
        )

    return check


def capabilities(router, address):
    "The capabilities router shows for its session to address (Established only)."
    return neighbor(router, address).get("neighborCapabilities", {})


def refused_by(router, address, reason):
    """A check: router's session to address is down and its last
    NOTIFICATION, sent or received, is reason."""

    def check():
        got = neighbor(router, address)
        if (
            got.get("bgpState") != "Established"
            and got.get("lastNotificationReason") == reason
        ):
            return None
        return "%s: the session to %s is %s, last NOTIFICATION %r" % (
            router.name,
            address,
            got.get("bgpState"),
            got.get("lastNotificationReason"),
        )

    return check


def best_path(router, prefix):
    "The first path router shows for the IPv4 unicast prefix, {} if none."
    reply = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix))
    paths = reply.get("paths", [])
    return paths[0] if paths else {}


def path_from(router, prefix, peer):
    """The path router shows for the IPv4 unicast prefix as received from
    the session to peer, {} if none."""
    reply = json.loads(router.vtysh_cmd("show bgp ipv4 unicast %s json" % prefix))
    for path in reply.get("paths", []):
        if path.get("peer", {}).get("peerId") == peer:
            return path
    return {}


def path_has(router, prefix, key, value):
    """A check: router has a path of prefix, and it has value at key (None:
    no such key)."""

    def check():
        path = best_path(router, prefix)
        if not path:
            return "%s: no path of %s" % (router.name, prefix)
        got = path.get(key)
        if isinstance(got, dict):
            got = got.get("string")
        if got == value:
            return None
        return "%s: %s has %s %r, not %r" % (router.name, prefix, key, got, value)

    return check
