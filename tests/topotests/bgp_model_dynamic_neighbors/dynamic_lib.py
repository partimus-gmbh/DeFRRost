# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the modules of bgp_model_dynamic_neighbors share. r1 runs mgmtd and
bgpd in model mode and has only ranges of dynamic neighbors, r2 and r3 run
a model bgpd that connects to r1 every second; all on one switch
(192.0.2.1 to 192.0.2.3 and 2001:db8::1 to ::3). The model's helpers are
those of bgp_model_neighbor (neighbor_lib.py).

What a commit does is observed where it shows: at r2 and r3 (their
sessions, the count of established sessions, the NOTIFICATIONs and their
Cease subcode) and in what r1's bgpd runs (its summary and group
shows). A show that fails or lacks its container fails the check.
"""

import json
import os
import sys

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../bgp_model_neighbor"))

# pylint: disable=C0413,W0611
from neighbor_lib import (  # noqa: F401
    BGP,
    INSTANCE,
    MODULE,
    R1,
    R2,
    R3,
    backend,
    commit,
    established,
    loads_ok,
    neighbor,
    not_established,
    notifications,
    remove,
    restart_bgpd,
    session,
    start,
    stays_up,
    wait_for,
)
from lib.mgmt_edit import edits_ok

R1_V6 = "2001:db8::1"
R2_V6 = "2001:db8::2"

# The Cease r2 shows (bgp_notify_subcode_str(), bgp_debug.c)
UNCONFIGURED = "Cease/Peer De-configured"
CONFIG_CHANGE = "Cease/Other Configuration Change"
ADMIN_SHUTDOWN = "Cease/Administrative Shutdown"


def group(name, remote_as, **leaves):
    "A group entry name with remote-as and leaves."
    entry = {"name": name, "remote-as": remote_as}
    entry.update(leaves)
    return entry


def ranges(*pairs, maximum=None):
    "dynamic-neighbors with the ranges of pairs (prefix, group) and maximum."
    data = {"range": [{"prefix": prefix, "group": name} for prefix, name in pairs]}
    if maximum is not None:
        data["maximum"] = maximum
    return {"dynamic-neighbors": data}


def replace_ranges(r1, *pairs, maximum=None):
    """r1's ranges become pairs (and maximum, the default where None) in one
    commit: the old container goes and the new one comes."""
    edits = [("remove", BGP + "/dynamic-neighbors", None)]
    if pairs or maximum is not None:
        edits.append(("merge", BGP, {MODULE: ranges(*pairs, maximum=maximum)}))
    edits_ok(r1, edits)


def peer_to(router, local_as, address=R1, remote_as=65001):
    """router's instance with address (r1) as neighbor of remote_as, tried
    every second, IPv6 enabled for an IPv6 address; a neighbor more of an
    instance there already."""
    entry = {"address": address, "remote-as": remote_as, "timers": {"connect-retry": 1}}
    if ":" in address:
        entry["address-family"] = {"ipv6-unicast": {"admin-state": "enable"}}
    data = {
        "autonomous-system": local_as,
        "ebgp-requires-policy": False,
        "neighbor": [entry],
    }
    commit(router, data)


def at(address, path=""):
    "The path of router's neighbor address (and below it) below BGP."
    return "/neighbor[address='%s']%s" % (address, path)


def summary_of(router, command):
    """The answer of the summary command at router. bgpd answers {} for an
    instance without a peer: that is no peers. Text that is no JSON (a
    failed show, an empty one) fails, and so does an answer without peers."""
    out = router.vtysh_cmd(command)
    reply = json.loads(out)
    if reply == {}:
        return {"peers": {}}
    assert "peers" in reply, "%s: %s answers %s" % (router.name, command, reply)
    return reply


def summary(router, afi="ipv4"):
    "router's summary of afi unicast in the default instance (summary_of())."
    return summary_of(router, "show bgp %s unicast summary json" % afi)


def dynamic(router, address, is_dynamic=True, afi="ipv4"):
    """A check: router runs a peer at address, Established, which is a
    dynamic neighbor (is_dynamic) or a configured one."""

    def check():
        got = summary(router, afi)["peers"].get(address)
        if not got:
            return "%s runs no peer %s" % (router.name, address)
        if got.get("state") != "Established":
            return "%s: the peer %s is %s" % (router.name, address, got.get("state"))
        if bool(got.get("dynamicPeer")) != is_dynamic:
            return "%s: the peer %s is dynamic: %s" % (
                router.name,
                address,
                got.get("dynamicPeer"),
            )
        return None

    return check


def no_peer(router, address, afi="ipv4"):
    "A check: router runs no peer at address."

    def check():
        if address in summary(router, afi)["peers"]:
            return "%s still runs a peer %s" % (router.name, address)
        return None

    return check


def dynamic_count(router, count):
    """A check: router's default instance runs count dynamic neighbors, the
    ones of its IPv4 and of its IPv6 summary (each counts its own peers)."""

    def check():
        got = sum(
            summary(router, afi).get("dynamicPeers", 0) for afi in ("ipv4", "ipv6")
        )
        if got != count:
            return "%s counts %s dynamic neighbors, not %s" % (router.name, got, count)
        return None

    return check


def told(router, address, before, reason):
    """A check: the session of router to address of before (session())
    ended with one NOTIFICATION more, of reason, and a new one is
    Established."""

    def check():
        got = neighbor(router, address)
        now = session(router, address)
        if now["notes"] != before["notes"] + 1:
            return "%s: %s NOTIFICATIONs from %s, not %s" % (
                router.name,
                now["notes"],
                address,
                before["notes"] + 1,
            )
        if got.get("lastNotificationReason") != reason:
            return "%s: the last NOTIFICATION is %s, not %s" % (
                router.name,
                got.get("lastNotificationReason"),
                reason,
            )
        if got.get("bgpState") != "Established":
            return "%s: the session to %s is %s" % (
                router.name,
                address,
                got.get("bgpState"),
            )
        if now["connections"] != before["connections"] + 1:
            return "%s: %s sessions established, not %s" % (
                router.name,
                now["connections"],
                before["connections"] + 1,
            )
        return None

    return check


def told_down(router, address, before, reason):
    """A check: the session of router to address of before ended with one
    NOTIFICATION more, of reason, and none came back."""

    def check():
        got = neighbor(router, address)
        now = session(router, address)
        if now["notes"] != before["notes"] + 1:
            return "%s: %s NOTIFICATIONs, not %s" % (
                router.name,
                now["notes"],
                before["notes"] + 1,
            )
        if got.get("lastNotificationReason") != reason:
            return "%s: the last NOTIFICATION is %s" % (
                router.name,
                got.get("lastNotificationReason"),
            )
        if got.get("bgpState") == "Established":
            return "%s: the session to %s is Established" % (router.name, address)
        return None

    return check


def stays_down(router, address, seconds=5):
    """router's session to address does not come up for seconds (polled
    every second)."""
    for _ in range(seconds):
        assert (
            not_established(router, address)() is None
        ), "%s: the session to %s came up" % (router.name, address)
        router.run("sleep 1")
