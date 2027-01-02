# SPDX-License-Identifier: ISC
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
"""
What the session tests of bgp_model_neighbor share: r1 runs mgmtd and bgpd
in model mode (bgpd --model), r2 and r3 run a model bgpd as well and peer
with r1, all on one switch (192.0.2.1 to 192.0.2.3; the frr.conf files hold
the addresses and, for r2 and r3, debug bgp neighbor-events). Each test
module configures BGP itself, in its own topology.

A promise of the model is observed where it shows: at the other router
(its session, uptime, NOTIFICATIONs, the OPEN it received) or in what r1's
bgpd runs with (the negotiated timers, the update groups), never in the
configured JSON of r1 alone.
"""

import json

from lib import topotest
from lib.bgp_restart_peers import sessions_before, wait_sessions_back
from lib.mgmt_edit import config, config_loads_ok, edit_ok, edits_ok
from lib.topogen import Topogen

R1 = "192.0.2.1"
R2 = "192.0.2.2"
R3 = "192.0.2.3"

# The instance of the default VRF: the BGP of l3vpn default.
BGP = "/frr-services:services/l3vpn[name='default']/frr-bgp:bgp"
# The top of frr-bgp: the views and all-instances, no instance.
TOP = "/frr-bgp:bgp"
MODULE = "frr-bgp:bgp"
# The nodes of a tree of commit() that belong to TOP.
TOP_NODES = ("view", "all-instances")

# r1's instance: eBGP without policy, and an administrative shutdown that
# stays one at the other end (no Hard Reset, RFC 8538).
INSTANCE = {
    "autonomous-system": 65001,
    "ebgp-requires-policy": False,
    "send-hard-reset-on-administrative-reset": False,
}


def start(request, names=("r1", "r2", "r3"), classic=()):
    """The routers names with bgpd --model on one switch, the ones of
    classic with a classic bgpd."""
    tgen = Topogen({"s1": tuple(names)}, request.module.__name__)
    tgen.start_topology()
    for name in names:
        if name in classic:
            tgen.gears[name].load_frr_config(extra_daemons=["bgpd"])
        else:
            tgen.gears[name].load_frr_config(extra_daemons=[("bgpd", "--model")])
    tgen.start_router()
    return tgen


def loads_ok(tgen):
    "Every router's frr.conf loaded with exit 0 (lib.mgmt_edit.config_loads_ok)."
    for router in tgen.routers().values():
        config_loads_ok(router)


def wait_for(check, what, count=60, wait=1):
    """Run check until it answers None, at most count times wait seconds
    apart (topotest.run_and_expect()). Fail with what and its last answer."""
    _, result = topotest.run_and_expect(check, None, count=count, wait=wait)
    assert result is None, "%s: %s" % (what, result)


def adapters(router):
    return router.vtysh_cmd("show mgmt backend-adapter all")


def backend(router, present=True):
    "A check: bgpd is (present) or is not a backend of router's mgmtd."

    def check():
        out = adapters(router)
        if ("bgpd" in out) == present:
            return None
        return "bgpd %s a backend of mgmtd: %s" % (
            "is not" if present else "is still",
            out,
        )

    return check


def split(data):
    """data, a tree of r1's BGP, as the edits of its parts: the nodes of
    TOP_NODES below TOP, the others below BGP (the instance of l3vpn
    default). A list of (path, data), the part data has nothing of
    left out."""
    top = {key: value for key, value in data.items() if key in TOP_NODES}
    base = {key: value for key, value in data.items() if key not in TOP_NODES}
    return [(path, {MODULE: part}) for path, part in ((BGP, base), (TOP, top)) if part]


def edit_path(data):
    """The one path (BGP or TOP) below which all of data goes, for an edit
    of one path (a refusal): data must not span both."""
    parts = split(data)
    assert len(parts) == 1, "data spans the instance and the top: %s" % data
    return parts[0][0]


def commit(r1, data):
    """Merge data (split() into the instance of l3vpn default and the top)
    of r1 and commit it in one commit: it must succeed."""
    edits_ok(r1, [("merge", path, part) for path, part in split(data)])


def replace(r1, data):
    """Replace r1's instance of l3vpn default and the top by data
    (split()) in one commit: a part data has nothing of is removed."""
    parts = dict(split(data))
    edits_ok(
        r1,
        [
            ("replace", path, parts[path]) if path in parts else ("remove", path, None)
            for path in (BGP, TOP)
        ],
    )


def remove(r1, path):
    "Remove the node at BGP + path of r1 (also an absent one) and commit."
    edit_ok(r1, "remove", BGP + path)


def classic(router, text):
    """Configure router from 'configure terminal' on with classic text (bfdd,
    a classic bgpd): it must succeed."""
    config(router, "configure terminal\n" + text)


def bgp_set(action, leaf, value):
    "A set-action of bgpd's route-map clauses (frr-bgp-route-map)."
    return {
        "action": "frr-bgp-route-map:" + action,
        "rmap-set-action": {"frr-bgp-route-map:" + leaf: value},
    }


def policy(router, route_maps, prefix_lists=()):
    """Merge route_maps and prefix_lists (entries of frr-route-map's and
    frr-filter's lists) into router's mgmtd in one commit. Every daemon of
    router, a classic bgpd too, takes its policy from there."""
    edits = []
    if prefix_lists:
        filters = {"frr-filter:lib": {"prefix-list": list(prefix_lists)}}
        edits.append(("merge", "/frr-filter:lib", filters))
    maps = {"frr-route-map:lib": {"route-map": list(route_maps)}}
    edits.append(("merge", "/frr-route-map:lib", maps))
    edits_ok(router, edits)


def merged(data, more):
    """data with more merged into it, containers key by key (a copy, the
    lists of more replace those of data)."""
    out = dict(data)
    for key, value in more.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merged(out[key], value)
        else:
            out[key] = value
    return out


def peer_tree(local_as, neighbor=None, tree=None, remote_as=65001):
    """The instance of AS local_as of a peer of r1, without eBGP policy:
    r1 its neighbor of AS remote_as, which it tries every second, with the
    leaves of neighbor, and the instance with those of tree (its neighbor
    list goes after r1)."""
    entry = merged(
        {"address": R1, "remote-as": remote_as, "timers": {"connect-retry": 1}},
        neighbor or {},
    )
    data = merged(
        {"autonomous-system": local_as, "ebgp-requires-policy": False}, tree or {}
    )
    data["neighbor"] = [entry] + list(data.get("neighbor", []))
    return data


def peer(router, local_as, neighbor=None, tree=None, remote_as=65001):
    "Commit peer_tree() at router."
    commit(router, peer_tree(local_as, neighbor, tree, remote_as))


def interface_peer(router, local_as, interface, neighbor=None):
    """Commit at router its instance of AS local_as, without eBGP policy,
    with the interface neighbor interface of remote-as external, tried
    every second, with the leaves of neighbor."""
    entry = merged(
        {
            "interface": interface,
            "remote-as": "external",
            "timers": {"connect-retry": 1},
        },
        neighbor or {},
    )
    commit(
        router,
        {
            "autonomous-system": local_as,
            "ebgp-requires-policy": False,
            "interface-neighbor": [entry],
        },
    )


def neighbor(router, address):
    "bgpd's answer about one neighbor (show bgp neighbors X json), {} if none."
    reply = json.loads(router.vtysh_cmd("show bgp neighbors %s json" % address))
    return reply.get(address, {})


def notifications(router, address):
    "How many NOTIFICATIONs router received from address."
    return neighbor(router, address).get("messageStats", {}).get("notificationsRecv", 0)


def established(router, address):
    "A check: router's session to address is Established."

    def check():
        got = neighbor(router, address).get("bgpState")
        if got == "Established":
            return None
        return "%s: the session to %s is %s" % (router.name, address, got)

    return check


def not_established(router, address):
    "A check: router's session to address is down."

    def check():
        got = neighbor(router, address).get("bgpState")
        if got != "Established":
            return None
        return "%s: the session to %s is still Established" % (router.name, address)

    return check


def session(router, address):
    """What tells one session from the next at router: its NOTIFICATIONs
    received, its count of established sessions and its uptime."""
    got = neighbor(router, address)
    return {
        "notes": got.get("messageStats", {}).get("notificationsRecv", 0),
        "connections": got.get("connectionsEstablished", 0),
        "up": got.get("bgpTimerUpMsec", 0),
    }


def stays_up(router, address, before, by_ms=3000):
    """A check: the session of before (session()) is still the one at
    router, Established, with no NOTIFICATION more, and its uptime grew by
    by_ms at least."""

    def check():
        got = neighbor(router, address)
        now = session(router, address)
        if got.get("bgpState") != "Established":
            return "%s: the session to %s is %s" % (
                router.name,
                address,
                got.get("bgpState"),
            )
        if (
            now["notes"] != before["notes"]
            or now["connections"] != before["connections"]
        ):
            return "%s: the session to %s was replaced: %s -> %s" % (
                router.name,
                address,
                before,
                now,
            )
        if now["up"] < before["up"] + by_ms:
            return "%s: uptime to %s %s ms, waiting for %s" % (
                router.name,
                address,
                now["up"],
                before["up"] + by_ms,
            )
        return None

    return check


def restart_bgpd(router, *, peers):
    """Stop and start router's bgpd; a model one takes mgmtd's running at its
    start. peers: the (peer router, address of router)
    whose sessions must be new before this returns (lib/bgp_restart_peers.py),
    so that a check at a peer reads what the new bgpd sent."""
    before = sessions_before(peers)
    router.net.killRouterDaemons(["bgpd"])
    wait_for(backend(router, present=False), "bgpd did not stop")
    router.net.startRouterDaemons(["bgpd"])
    config_loads_ok(router)
    wait_for(backend(router), "bgpd did not come back")
    wait_sessions_back(peers, before)


def log_length(router, daemon="bgpd"):
    "The length of daemon's log of router, to read what comes after."
    return len(router.run("cat %s/%s.log" % (router.gearlogdir, daemon)))


def log_since(router, at, daemon="bgpd"):
    "The lines of daemon's log of router from the length at on."
    return router.run("cat %s/%s.log" % (router.gearlogdir, daemon))[at:].splitlines()
